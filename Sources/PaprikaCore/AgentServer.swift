import Foundation
import Darwin
import LocalAuthentication
import os

// All daemon diagnostics flow through the macOS unified log system.
// Rotation, redaction, and subsystem-level filtering are handled by the
// OS; users can tail the log with:
//   log stream --predicate 'subsystem == "com.paprika.agent"'
// or query historical events with:
//   log show --predicate 'subsystem == "com.paprika.agent"' --last 1h
private let logger = Logger(subsystem: "com.paprika.agent", category: "server")

extension String {
    /// A single terminal line, with the same character exclusions as the
    /// approval prompt but no length limit on paths or audit details.
    package var terminalSafe: String { AgentServer.promptSafe(self, limit: .max) }
}

public class AgentServer {
    // SSH agent protocol caps messages around 256 KB. Anything larger is
    // spec-violating and, left unbounded, lets a local client force the
    // agent to buffer gigabytes before a message is complete — a trivial DoS.
    public static let maxMessageLength: UInt32 = 256 * 1024

    /// Most clients connected at once. launchd gives agents a soft
    /// RLIMIT_NOFILE of 256, and every client holds a descriptor, so an
    /// unbounded pile of idle connections (say, from a malicious host over
    /// agent forwarding) would stop the agent from accepting anyone. At
    /// the cap, the longest-idle client is dropped to make room.
    public static let maxClients = 128

    /// Most sign requests waiting for (or showing) Touch ID at once. Past
    /// this, a new sign request fails immediately instead of lining up
    /// yet another prompt behind the others.
    public static let maxPendingSigns = 8

    /// Most requests one client may have queued. Agent clients wait for
    /// each reply before sending the next request; a deep pipeline is abuse.
    static let maxQueuedPerClient = 4

    /// A client that sends part of a message and then stalls is dropped
    /// after this long, so it can't hold a connection slot forever.
    static let partialMessageTimeout: TimeInterval = 10

    /// A client that stops reading its replies, so that its socket buffer
    /// fills, is dropped after this long instead of being buffered for.
    static let replyTimeout: TimeInterval = 10

    public let socketPath: String
    public let keyManager: KeyManager

    // Sign operations run on a dedicated serial queue so concurrent
    // client connections cannot interleave Touch ID prompts. Without
    // this, two clients racing to sign at the same moment would produce
    // two overlapping prompts and the user would have no way to tell
    // which one they're approving. All signing goes through here.
    private let signQueue = DispatchQueue(label: "com.paprika.agent.sign")

    /// Append-only audit log, ~/Library/Logs/paprika/signatures.log by
    /// default. Records every successful sign.
    private let auditLog: AuditLog

    /// Shows each sign request in its own window. Nil leaves the asking
    /// to the system Touch ID dialog.
    private let approver: SignApprover?
    public let session: SigningSession

    /// Names the server a login is for, from its host key.
    private let knownHosts: KnownHosts

    /// The listening socket is plain POSIX rather than Network.framework,
    /// which keeps the descriptor to itself: naming the process that asked
    /// to sign needs getsockopt(LOCAL_PEERPID) on each connection.
    /// Connections are accepted, and stop() runs, on this queue.
    private let acceptQueue = DispatchQueue(label: "com.paprika.agent.accept")
    private var acceptSource: DispatchSourceRead?            // acceptQueue only

    private let lock = NSLock()
    private var clients: [ObjectIdentifier: Client] = [:]  // guarded by lock
    private var pendingSigns = 0                            // guarded by lock

    /// One connected agent client.
    ///
    /// The socket is read by a dispatch source on `io` and written only
    /// from `work`. It is closed only on `work`, after the read source is
    /// cancelled, so no reply can ever land on a recycled descriptor.
    /// Each field is confined to one queue or guarded by the server lock,
    /// as noted.
    private final class Client: @unchecked Sendable {
        let fd: Int32
        /// The process that connected, read once at accept.
        let peerPID: pid_t?
        /// When that process started, also read at accept. A later look
        /// at the PID checks against it, in case the PID was reused.
        let peerStarted: UInt64?
        /// Reads and message framing.
        let io = DispatchQueue(label: "com.paprika.agent.client.io")
        /// Requests run here one at a time, so replies go out in request
        /// order even while a sign is waiting on Touch ID.
        let work = DispatchQueue(label: "com.paprika.agent.client.work")
        var reader: DispatchSourceRead?  // io queue only
        var closed = false            // work queue only
        var buffer = Data()           // io queue only
        var partialSince: Date?       // io queue only
        var lastActivity = Date()     // guarded by server lock
        var queued = 0                // guarded by server lock
        /// The peer has closed. Its queued sign requests are dropped:
        /// nobody is waiting for those Touch ID prompts any more.
        var gone = false              // guarded by server lock
        /// The connections this client has said it is signing for.
        var bindings = SessionBindings()  // work queue only
        /// Set when ssh tried to bind this connection and Paprika refused:
        /// it may be forwarded, so it never gets a timed approval.
        var bindRefused = false  // work queue only

        init(fd: Int32, peerPID: pid_t?) {
            self.fd = fd
            self.peerPID = peerPID
            peerStarted = peerPID.flatMap { PeerProcess.instance($0)?.started }
        }
    }

    enum FrameError: Error, CustomStringConvertible {
        case badLength(UInt32)
        var description: String {
            switch self {
            case .badLength(let n): return "message length \(n) outside 1...\(AgentServer.maxMessageLength)"
            }
        }
    }

    public init(socketPath: String, keyManager: KeyManager, auditLog: AuditLog = .default(),
                approver: SignApprover? = nil, knownHosts: KnownHosts = .user()) {
        self.socketPath = socketPath
        self.keyManager = keyManager
        self.auditLog = auditLog
        self.approver = approver
        self.knownHosts = knownHosts
        self.session = SigningSession(currentPolicy: keyManager.sessionPolicy)
    }

    public func start() throws {
        unlink(socketPath)

        var addr = sockaddr_un()
        let path = Array(socketPath.utf8)
        guard path.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            throw POSIXError(.ENAMETOOLONG)
        }
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: path) }

        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Self.lastPOSIXError() }
        func fail() -> Error {
            let error = Self.lastPOSIXError()
            close(fd)
            return error
        }
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bound == 0 else { throw fail() }

        // Restrict the socket to owner-only, before listen(2) so nobody can
        // connect in between. File system permissions are our peer-auth
        // fence: only the process owner can connect(2) to a 0600 Unix socket.
        if chmod(socketPath, 0o600) != 0 {
            let err = String(cString: strerror(errno))
            logger.warning("could not chmod socket to 0600: \(err, privacy: .public)")
        }
        guard listen(fd, SOMAXCONN) == 0,
              fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw fail() }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        source.setEventHandler { [self] in acceptConnections(on: fd, source: source) }
        source.setCancelHandler { close(fd) }
        acceptQueue.sync { acceptSource = source }
        source.resume()
        logger.info("agent \(BuildVersion.current, privacy: .public) listening on \(self.socketPath, privacy: .public)")
    }

    /// Stop accepting and drop every client. `paprika serve` just exits;
    /// tests call this so finished servers don't linger.
    public func stop() {
        session.end()
        acceptQueue.sync {
            acceptSource?.cancel()   // its cancel handler closes the socket
            acceptSource = nil
            for client in lock.withLock({ Array(clients.values) }) {
                disconnect(client)
            }
        }
    }

    private static func lastPOSIXError() -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }

    // MARK: - Connections

    /// Accept everything pending. Runs on acceptQueue.
    private func acceptConnections(on listener: Int32, source: DispatchSourceRead) {
        while !source.isCancelled {
            let fd = accept(listener, nil, nil)
            if fd >= 0 {
                handleConnection(fd)
                continue
            }
            switch errno {
            case EAGAIN:   // also EWOULDBLOCK: nothing more to accept
                return
            case EINTR, ECONNABORTED:
                continue
            case EMFILE, ENFILE, ENOBUFS, ENOMEM:
                // Out of descriptors or memory. The connection waits in the
                // backlog; pause rather than spin on a source that stays
                // readable until it is accepted.
                let err = String(cString: strerror(errno))
                logger.error("accept failed: \(err, privacy: .public); pausing")
                source.suspend()
                acceptQueue.asyncAfter(deadline: .now() + 0.25) { source.resume() }
                return
            default:
                let err = String(cString: strerror(errno))
                logger.error("listener failed: \(err, privacy: .public)")
                exit(1)
            }
        }
    }

    /// Runs on acceptQueue, like stop(), so a client is always reading
    /// before anything else can disconnect it.
    private func handleConnection(_ fd: Int32) {
        // Non-blocking, so the io queue never stalls in read(2). No
        // SIGPIPE: by default, writing to a client that has gone kills
        // the whole agent.
        var on: Int32 = 1
        guard fcntl(fd, F_SETFL, O_NONBLOCK) == 0,
              fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
              setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            close(fd)
            return
        }

        let client = Client(fd: fd, peerPID: PeerProcess.pid(ofSocket: fd))
        var evicted: Client?
        let admitted: Bool = lock.withLock {
            if clients.count >= Self.maxClients,
               let idlest = clients.values.filter({ $0.queued == 0 }).min(by: { $0.lastActivity < $1.lastActivity }) {
                idlest.gone = true
                clients[ObjectIdentifier(idlest)] = nil
                evicted = idlest
            }
            guard clients.count < Self.maxClients else { return false }
            clients[ObjectIdentifier(client)] = client
            return true
        }
        if let evicted {
            logger.warning("client limit (\(Self.maxClients)) reached; dropping the longest-idle client")
            disconnect(evicted)
        }
        guard admitted else {
            logger.warning("client limit (\(Self.maxClients)) reached and every client is busy; refusing connection")
            close(fd)
            return
        }

        // The source's handlers hold the client (and the server) until it
        // is cancelled, which every way of ending a connection does.
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: client.io)
        source.setEventHandler { [self] in readAvailable(client) }
        source.setCancelHandler { [self] in
            // Reading is over. Close from the work queue once the requests
            // already queued there have been answered.
            client.reader = nil
            client.work.async { [self] in
                client.closed = true
                close(client.fd)
                forget(client)
            }
        }
        client.reader = source
        source.resume()
    }

    private func forget(_ client: Client) {
        lock.withLock {
            client.gone = true
            clients[ObjectIdentifier(client)] = nil
        }
    }

    /// Drop a client from any queue.
    private func disconnect(_ client: Client) {
        client.io.async { [self] in hangUp(client) }
    }

    /// Drop a client now (io queue): stop reading, and shut the socket so
    /// the peer sees EOF and a reply stuck in write(2) fails. Its queued
    /// sign requests don't prompt. The read source's cancel handler closes
    /// the descriptor.
    private func hangUp(_ client: Client) {
        forget(client)
        guard let reader = client.reader, !reader.isCancelled else { return }
        shutdown(client.fd, SHUT_RDWR)
        reader.cancel()
    }

    /// The socket is readable. Runs on the client's io queue.
    private func readAvailable(_ client: Client) {
        guard let reader = client.reader, !reader.isCancelled else { return }
        let count = withUnsafeTemporaryAllocation(byteCount: 64 * 1024, alignment: 1) { chunk -> Int in
            let n = read(client.fd, chunk.baseAddress, chunk.count)
            if n > 0 { client.buffer.append(contentsOf: UnsafeRawBufferPointer(rebasing: chunk[..<n])) }
            return n
        }
        if count < 0 {
            if errno == EAGAIN || errno == EINTR { return }
            let err = String(cString: strerror(errno))
            logger.error("connection error: \(err, privacy: .public)")
            hangUp(client)
            return
        }
        if count == 0 {
            // The peer closed its end. Still answer what it already sent
            // (`printf ... | nc -U` style clients rely on that), then
            // close once the work queue has drained. Its sign requests
            // are skipped rather than prompted: see performSign.
            lock.withLock { client.gone = true }
            reader.cancel()
            return
        }

        do {
            while let frame = try Self.nextFrame(from: &client.buffer) {
                guard enqueue(frame, for: client) else {
                    logger.warning("client queued more than \(Self.maxQueuedPerClient) requests; disconnecting")
                    hangUp(client)
                    return
                }
            }
        } catch {
            logger.warning("rejecting agent message: \(String(describing: error), privacy: .public)")
            hangUp(client)
            return
        }
        armPartialMessageTimer(client)
    }

    /// Pops one complete length-prefixed message off the front of
    /// `buffer`. Returns nil until the whole message has arrived; throws
    /// on a zero or oversized length so the caller can drop the client.
    static func nextFrame(from buffer: inout Data) throws -> Data? {
        guard buffer.count >= 4 else { return nil }
        let start = buffer.startIndex
        let length = buffer[start..<start + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard length > 0, length <= maxMessageLength else { throw FrameError.badLength(length) }
        let end = start + 4 + Int(length)
        guard buffer.endIndex >= end else { return nil }
        let frame = Data(buffer[(start + 4)..<end])
        buffer = Data(buffer[end...])
        return frame
    }

    /// Drop the client if a partly received message doesn't complete in
    /// time. Runs on the client's io queue.
    private func armPartialMessageTimer(_ client: Client) {
        guard !client.buffer.isEmpty else {
            client.partialSince = nil
            return
        }
        guard client.partialSince == nil else { return }
        let started = Date()
        client.partialSince = started
        client.io.asyncAfter(deadline: .now() + Self.partialMessageTimeout) { [self] in
            guard client.partialSince == started else { return }
            logger.warning("dropping client: message incomplete after \(Int(Self.partialMessageTimeout))s")
            hangUp(client)
        }
    }

    /// Queue one request on the client's work queue. Returns false if the
    /// client already has too many requests queued.
    private func enqueue(_ message: Data, for client: Client) -> Bool {
        let isSign = message.first == 13
        var admitted = false
        var holdsSignSlot = false
        lock.withLock {
            client.lastActivity = Date()
            guard client.queued < Self.maxQueuedPerClient else { return }
            admitted = true
            client.queued += 1
            if isSign && pendingSigns < Self.maxPendingSigns {
                pendingSigns += 1
                holdsSignSlot = true
            }
        }
        guard admitted else { return false }

        client.work.async { [self] in
            defer {
                lock.withLock {
                    client.queued -= 1
                    if holdsSignSlot { pendingSigns -= 1 }
                }
            }
            if isSign && !holdsSignSlot {
                logger.warning("\(Self.maxPendingSigns) sign requests already pending; refusing another")
                sendFailure(to: client)
                return
            }
            processMessage(message, client: client)
        }
        return true
    }

    // MARK: - Messages

    private func processMessage(_ data: Data, client: Client) {
        var reader = SSHReader(data: data)

        do {
            let msgType = try reader.readByte()

            switch msgType {
            case 11: // SSH2_AGENTC_REQUEST_IDENTITIES
                try handleRequestIdentities(client)
            case 13: // SSH2_AGENTC_SIGN_REQUEST
                try handleSignRequest(reader: &reader, client: client)
            case 27: // SSH_AGENTC_EXTENSION
                handleExtension(reader: &reader, client: client)
            default:
                sendFailure(to: client)
            }
        } catch {
            logger.error("protocol error: \(error.localizedDescription, privacy: .public)")
            sendFailure(to: client)
        }
    }

    private static let failure = Data([5])   // SSH_AGENT_FAILURE
    private static let success = Data([6])   // SSH_AGENT_SUCCESS

    private func sendFailure(to client: Client) {
        send(Self.failure, to: client)
    }

    /// Write one framed reply. Work queue only. Waits while the client's
    /// socket buffer is full, up to replyTimeout, then drops the client.
    private func send(_ payload: Data, to client: Client) {
        guard !client.closed else { return }
        var writer = SSHWriter()
        writer.write(UInt32(payload.count))
        writer.writeRaw(payload)

        let deadline = Date() + Self.replyTimeout
        let problem: String? = writer.data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let n = write(client.fd, bytes.baseAddress! + offset, bytes.count - offset)
                if n > 0 {
                    offset += n
                    continue
                }
                if n < 0 && errno == EINTR { continue }
                guard n < 0 && errno == EAGAIN else { return String(cString: strerror(errno)) }
                let wait = Int32(deadline.timeIntervalSinceNow * 1000)
                guard wait > 0 else { return "client not reading its replies" }
                var pfd = pollfd(fd: client.fd, events: Int16(POLLOUT), revents: 0)
                _ = poll(&pfd, 1, wait)
            }
            return nil
        }
        if let problem {
            logger.error("send error: \(problem, privacy: .public)")
            disconnect(client)
        }
    }

    // MARK: - Handlers

    private func handleRequestIdentities(_ client: Client) throws {
        let keys = try keyManager.allKeyNames()
        var writer = SSHWriter()
        writer.write(UInt8(12)) // SSH2_AGENT_IDENTITIES_ANSWER

        var identitiesBuffer = Data()
        var validKeyCount: UInt32 = 0

        for name in keys {
            if let blob = try? keyManager.publicKeyBlob(name: name) {
                var idWriter = SSHWriter()
                idWriter.write(blob)
                idWriter.write(name)

                identitiesBuffer.append(idWriter.data)
                validKeyCount += 1
            }
        }

        writer.write(validKeyCount)
        writer.writeRaw(identitiesBuffer)

        send(writer.data, to: client)
    }

    /// The one extension Paprika takes is ssh saying which server a
    /// connection is to. ssh carries on without it if this fails, and the
    /// login's host then goes unnamed.
    private func handleExtension(reader: inout SSHReader, client: Client) {
        guard (try? reader.readString()) == SessionBinding.extensionName else {
            sendFailure(to: client)
            return
        }
        do {
            try client.bindings.add(SessionBinding(reader: &reader))
            send(Self.success, to: client)
        } catch {
            logger.info("session-bind refused: \(String(describing: error), privacy: .public)")
            client.bindRefused = true
            sendFailure(to: client)
        }
    }

    private func handleSignRequest(reader: inout SSHReader, client: Client) throws {
        let keyBlob = try reader.readData()
        let dataToSign = try reader.readData()
        let _ = try reader.readUInt32() // flags

        // signQueue serializes Touch ID prompts across clients. sync keeps
        // this client's later requests waiting until this reply is sent.
        // The reply is written after leaving signQueue, so a client that
        // won't read it holds up only itself, not everyone's prompts.
        let reply = signQueue.sync {
            performSign(keyBlob: keyBlob, dataToSign: dataToSign, client: client)
        }
        if let reply { send(reply, to: client) }
    }

    /// The reply to a sign request, or nil to send nothing (the client
    /// has gone). Runs on signQueue, called from the client's work queue.
    private func performSign(keyBlob: Data, dataToSign: Data, client: Client) -> Data? {
        if lock.withLock({ client.gone }) {
            logger.info("dropping sign request: client disconnected before its turn")
            return nil
        }

        let keys: [String]
        do {
            keys = try keyManager.allKeyNames()
        } catch {
            logger.error("listKeys failed: \(error.localizedDescription, privacy: .public)")
            return Self.failure
        }

        guard let keyName = keys.first(where: { (try? keyManager.publicKeyBlob(name: $0)) == keyBlob }) else {
            return Self.failure
        }

        let purpose = SignPurpose(dataToSign: dataToSign)
        let destination: SignDestination?
        do {
            destination = try self.destination(of: dataToSign, client: client)
        } catch {
            logger.notice("refusing to sign: \(String(describing: error), privacy: .public)")
            return Self.failure
        }
        let requester = client.peerPID.flatMap(PeerProcess.requester(pid:))
        var reason = purpose.reason + (destination?.reasonSuffix ?? "")
        if let requester { reason += ", from \(requester)" }

        // Last look before prompting: a client that sent its request and
        // hung up at once may not have been noticed by its io queue yet.
        if peerHasLeft(client) {
            logger.info("dropping sign request: client disconnected before its turn")
            lock.withLock { client.gone = true }
            return nil
        }
        logger.info("signing: \(reason, privacy: .public) with key \(keyName, privacy: .public)")

        let postQuantum: Bool
        do {
            postQuantum = try keyManager.isPostQuantum(name: keyName)
        } catch {
            logger.error("refusing to sign: can't tell what kind of key \(keyName, privacy: .public) is: \(error.localizedDescription, privacy: .public)")
            return Self.failure
        }
        if postQuantum {
            logger.warning("key \(keyName, privacy: .public) is a software post-quantum key: its private key is held in agent memory while signing")
        }

        // A policy turned off or changed since the grant opened ends it
        // here too, not only on the menu bar's next tick.
        session.revalidate()
        let fingerprint = SSHKeyFormat.fingerprint(blob: keyBlob)
        let scope: SigningSession.Scope?
        let origin: PeerProcess.Origin?
        if approver != nil, !postQuantum, !client.bindRefused,
           let target = SigningTarget(data: dataToSign, key: keyBlob, destination: destination),
           let limit = keyManager.sessionPolicy(fingerprint)?.limit(for: target),
           let pid = client.peerPID, let started = client.peerStarted,
           let found = PeerProcess.origin(of: pid, started: started) {
            origin = found
            scope = .init(fingerprint: fingerprint, target: target, limit: limit, origin: found.id)
        } else {
            origin = nil
            scope = nil
        }
        let requesterName = requester?.description ?? ""
        let active = scope.flatMap { session.claim($0, requester: requesterName) }
        let epoch = session.epoch
        let authentication = active?.context ?? LAContext()
        var retained = active != nil
        defer { if !retained { authentication.invalidate() } }
        var chosen: SessionAllowance?

        if let approver, active == nil {
            var request = SignApprovalRequest(
                action: purpose.action(to: destination?.host),
                reason: reason,
                keyName: Self.promptSafe(keyName),
                keyType: SSHKeyFormat.keyTypeName(blob: keyBlob),
                keyInEnclave: !postQuantum,
                fingerprint: fingerprint,
                requester: requester,
                destination: destination)
            if let scope {
                request.session = .init(kind: scope.target.kind,
                                        choices: SessionAllowance.choices(under: scope.limit.allowance))
            }
            do {
                chosen = try approver.approve(request, context: authentication) { [lock] in
                    lock.withLock { client.gone }
                }
            } catch SignApprovalError.unavailable(let why) {
                // Nothing was asked. The signature below brings up the
                // system Touch ID dialog, as it does with no approver.
                logger.info("approval window unavailable (\(why, privacy: .public)); using the system Touch ID dialog")
            } catch SignApprovalError.abandoned {
                logger.info("dropping sign request: client disconnected while it was on screen")
                return nil
            } catch {
                logger.notice("sign request \(String(describing: error), privacy: .public)")
                return Self.failure
            }
        }

        // The SSH signature blob for the key's own type.
        let signature: Data
        do {
            signature = try keyManager.sshSignature(
                data: dataToSign, keyName: keyName, reason: reason, context: authentication,
                expectedEnclaveKey: scope == nil ? nil : keyBlob)
        } catch {
            if active != nil { session.end() }
            logger.error("signing error: \(error.localizedDescription, privacy: .public)")
            return Self.failure
        }

        // Only audit on success — a denied Touch ID prompt throws above
        // and we don't want to record "something tried to sign X."
        var sessionID = active?.id
        var context = reason
        if let active {
            session.settle(active.id)
            context += "; session signature \(active.used) of \(active.allowance.signatures)"
        } else if let scope, let origin, let chosen, !peerHasLeft(client),
                  keyManager.sessionPolicy(fingerprint)?.limit(for: scope.target) == scope.limit {
            sessionID = session.open(scope: scope, name: Self.promptSafe(keyName), allowance: chosen,
                                     context: authentication, epoch: epoch, requester: requesterName)
            retained = sessionID != nil
            // The opening entry says what the session covers, so the log
            // shows what each later signature was allowed under.
            if retained {
                context += "; opened session: up to \(chosen.signatures) signatures within \(chosen.minutes) min"
                    + " for \(scope.target.label), from \(origin.auditDescription)"
            }
        }
        auditLog.record(keyName: keyName, data: dataToSign, context: context,
                        approval: active == nil ? "touch" : "session", session: sessionID,
                        action: purpose.action(to: destination?.host))

        var responseWriter = SSHWriter()
        responseWriter.write(UInt8(14)) // SSH2_AGENT_SIGN_RESPONSE
        responseWriter.write(signature)
        return responseWriter.data
    }

    /// Where a signature is headed, from the connections the client has
    /// bound. Nil when there is nothing to say: not a login, and not from
    /// a forwarded agent. Throws if a login contradicts its own binding.
    /// Call only while holding up the client's work queue.
    private func destination(of dataToSign: Data, client: Client) throws -> SignDestination? {
        let login = UserAuthRequest(dataToSign: dataToSign)
        let route = try client.bindings.route(for: login)
        guard login != nil || !route.forwardedThrough.isEmpty else { return nil }
        return SignDestination(isLogin: login != nil, host: route.host.map(knownHosts.host(for:)),
                               forwardedThrough: route.forwardedThrough.map(knownHosts.host(for:)))
    }

    /// True if the client has closed its end. Call only while holding up
    /// the client's work queue.
    private func peerHasLeft(_ client: Client) -> Bool {
        guard !client.closed else { return true }
        var byte: UInt8 = 0
        return recv(client.fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0
    }

    // MARK: - Context extraction

    /// One line saying what `data` is a request to sign, for the system
    /// Touch ID dialog and the audit log. See `SignPurpose`.
    internal static func signContextDescription(for data: Data) -> String {
        SignPurpose(dataToSign: data).reason
    }

    /// Make client-supplied text safe to show in a Touch ID prompt.
    /// Control, format (bidi overrides, zero-width), and line/paragraph
    /// separator characters become "?", and long text is cut short, so a
    /// sign request can't reorder the prompt or push the real context
    /// out of view.
    internal static func promptSafe(_ text: String, limit: Int = 64) -> String {
        var out = String.UnicodeScalarView()
        for (i, scalar) in text.unicodeScalars.enumerated() {
            if i == limit {
                out.append("…")
                break
            }
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator,
                 .surrogate, .privateUse, .unassigned:
                out.append("?")
            default:
                out.append(scalar)
            }
        }
        return String(out)
    }

    /// RFC 4251 §5 mpint from an unsigned big-endian magnitude: no
    /// leading zero bytes, a single 0x00 prefix when the top bit is set,
    /// and zero encoded as the empty string.
    internal static func writeMpint(_ value: Data, to writer: inout SSHWriter) {
        // Rebase into a fresh Data: drop(while:) returns a slice whose
        // startIndex isn't 0, and insert(_:at: 0) on that slice traps.
        var data = Data(value.drop(while: { $0 == 0 }))
        if let first = data.first, (first & 0x80) != 0 {
            data.insert(0, at: 0)
        }
        writer.write(data)
    }
}

/// What a sign request is for, decoded on a best-effort basis from the
/// data to sign.
///
/// Two payload shapes are recognized:
///
///   * **SSHSIG** (OpenSSH PROTOCOL.sshsig, used by `ssh-keygen -Y
///     sign` and therefore by `git commit -S`). The signed data is
///     the ASCII magic `SSHSIG` followed by length-prefixed namespace,
///     reserved, hash algorithm, and message hash strings. There is
///     no version field: that only appears in the armored signature
///     file. We extract the namespace (`git`, `file`, etc.).
///
///   * **SSH publickey auth request** (RFC 4252 §7). The signed
///     blob starts with a length-prefixed session identifier, then
///     a single byte equal to 50 (`SSH_MSG_USERAUTH_REQUEST`),
///     then length-prefixed username, service, method strings.
///     OpenSSH 8.9+ sends method `publickey-hostbound-v00@openssh.com`
///     instead of `publickey` whenever the server supports it; the
///     leading fields are the same. We extract username + service.
///
/// Client-supplied strings pass through `promptSafe` on the way in. Any
/// parse failure is `.unknown`: a prompt that says "authorize SSH
/// signing" is a bad UX, not a security failure.
enum SignPurpose: Equatable {
    /// An SSHSIG signature. The namespace is nil if it can't be read.
    case signature(namespace: String?)
    /// A login as `user`.
    case login(user: String, service: String)
    case unknown

    init(dataToSign data: Data) {
        // SSHSIG path
        let sigMagic = Data("SSHSIG".utf8)
        if data.count >= 6, data.prefix(6) == sigMagic {
            // Wrap in fresh Data so the slice has 0-based indices —
            // SSHReader does subdata(in: 0..<N) which would otherwise
            // trap on a Data.SubSequence whose startIndex is 6.
            var reader = SSHReader(data: Data(data.dropFirst(6)))
            if let namespace = try? reader.readString(), !namespace.isEmpty {
                self = .signature(namespace: AgentServer.promptSafe(namespace))
            } else {
                self = .signature(namespace: nil)
            }
            return
        }

        // SSH auth request path
        if let login = UserAuthRequest(dataToSign: data) {
            self = .login(user: AgentServer.promptSafe(login.user), service: AgentServer.promptSafe(login.service))
            return
        }

        self = .unknown
    }

    /// One line for the system Touch ID dialog and the audit log.
    var reason: String {
        switch self {
        case .signature(namespace: "git"): return "Paprika: sign git commit or tag"
        case .signature(namespace: "file"): return "Paprika: sign file"
        case .signature(namespace: let namespace?): return "Paprika: sign \(namespace)"
        case .signature(namespace: nil): return "Paprika: sign SSHSIG request"
        case .login(let user, let service): return "Paprika: SSH auth as \(user) (\(service))"
        case .unknown: return "Paprika: authorize SSH signing"
        }
    }

    /// The same, worded for the approval window, which already says who
    /// is asking and with which key.
    var action: String { action(to: nil) }

    /// With the server a login is for, when that is known. One that
    /// known_hosts has no name for is called out.
    func action(to host: SignDestination.Host?) -> String {
        guard case .login(let user, let service) = self, let host else { return plainAction }
        let extra = service == "ssh-connection" ? "" : " (\(service))"
        // What is wrong with the host comes before the user name, which
        // the client chose: a long one mustn't push the warning out of view.
        let who = ", as \(user)\(extra)"
        if host.revoked { return "SSH login to a host with a revoked key" + who }
        if host.names.isEmpty {
            if host.known { return "SSH login to a host with a hashed name" + who }
            if host.lookupIncomplete { return "SSH login to a host with an incomplete known_hosts check" + who }
            return "SSH login to a host not in known_hosts" + who
        }
        return "SSH login to \(host.displayName) as \(user)\(extra)"
    }

    private var plainAction: String {
        switch self {
        case .signature(namespace: "git"): return "Sign a Git commit or tag"
        case .signature(namespace: "file"): return "Sign a file"
        case .signature(namespace: let namespace?): return "Sign data (namespace \(namespace))"
        case .signature(namespace: nil): return "Sign data"
        case .login(let user, "ssh-connection"): return "SSH login as \(user)"
        case .login(let user, let service): return "SSH login as \(user) (\(service))"
        case .unknown: return "Sign unrecognized data"
        }
    }
}
