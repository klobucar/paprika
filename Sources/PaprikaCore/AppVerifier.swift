import CryptoKit
import Foundation
import Security

/// What an app's signature vouches for. See `AppVerifier`.
struct AppIdentity: Equatable {
    /// The app's own name for itself, made prompt-safe.
    let name: String
    /// Whether the app declares an icon. A command-line tool shipped in
    /// a bundle doesn't, and isn't what anyone thinks of as the app.
    let hasIcon: Bool
    /// Where its icon can safely come from, if anywhere.
    var icon: AppIcon?
}

/// Decides which app bundles may be shown as apps, under their own name
/// and icon.
///
/// An app bundle is just a folder: whatever asked to sign could have made
/// one and filled it with anything, and showing a name and an icon means
/// reading a property list and an image out of it inside the agent. So
/// nothing is taken from a bundle unless its signature names Apple, the
/// Mac App Store, or a Developer ID, and then only what that signature
/// covers: the Info.plist as Security validated it, and an icon file whose
/// bytes, once in memory, hash to the value under the seal. A file swapped
/// in after the check is never decoded. Apple's own apps keep their icons
/// in an asset catalog instead, and are read where they are: on the sealed
/// system volume there is nothing to swap.
///
/// This says nothing about whether the request should be approved: a
/// genuine app can be made to run anything.
final class AppVerifier: @unchecked Sendable {
    static let shared = AppVerifier()

    /// Apple's own software, the Mac App Store, or a Developer ID: what
    /// Gatekeeper calls "App Store and identified developers".
    static let identifiedDeveloper = """
        anchor apple or (anchor apple generic and (\
        certificate leaf[field.1.2.840.113635.100.6.1.9] exists or (\
        certificate 1[field.1.2.840.113635.100.6.2.6] exists and \
        certificate leaf[field.1.2.840.113635.100.6.1.13] exists)))
        """

    private let requirement: SecRequirement?

    /// Tests pass a requirement they can satisfy without a developer
    /// certificate. An unparsable one vouches for nothing.
    init(requirement: String = AppVerifier.identifiedDeveloper) {
        var parsed: SecRequirement?
        SecRequirementCreateWithString(requirement as CFString, [], &parsed)
        self.requirement = parsed
    }

    /// Where Security puts the table of sealed resources it validated.
    /// The SDK marks this part of the answer as Apple's own and liable to
    /// change. If it does, apps lose their icons here and nothing else.
    private static let sealedResources = "ResourceDirectory"

    /// Larger than any real icon file; an app with a bigger one gets the
    /// plain tile.
    static let iconLimit = 8 << 20

    /// A check costs a few milliseconds to a few tenths of a second, so a
    /// verdict is reused for as long as the files it rests on are
    /// untouched.
    private struct Verdict {
        let stamps: [String: Stamp?]
        let identity: AppIdentity?
    }

    /// Enough of stat(2) to tell that a file is still the one checked.
    /// ctime moves on any change and, unlike mtime, can't be set back.
    private struct Stamp: Equatable {
        let device: dev_t, inode: ino_t, size: off_t
        let modified: Int, modifiedNanos: Int, changed: Int, changedNanos: Int

        init?(_ path: String) {
            var st = stat()
            guard stat(path, &st) == 0 else { return nil }
            device = st.st_dev; inode = st.st_ino; size = st.st_size
            modified = st.st_mtimespec.tv_sec; modifiedNanos = st.st_mtimespec.tv_nsec
            changed = st.st_ctimespec.tv_sec; changedNanos = st.st_ctimespec.tv_nsec
        }
    }

    private static let cacheLimit = 16
    private let lock = NSLock()
    private var verdicts: [String: Verdict] = [:]   // guarded by lock

    /// The identity of the app at `bundle`, or nil if nothing vouches
    /// for it.
    func identity(ofBundle bundle: String) -> AppIdentity? {
        if let known = lock.withLock({ verdicts[bundle] }),
           known.stamps == Self.stamps(of: Array(known.stamps.keys)) {
            return known.identity
        }

        // Stamped before the check, so a change made during it voids the
        // verdict the next time round.
        var files = Self.stamps(of: Self.fixedFiles(of: bundle))
        let (identity, more) = examine(bundle)
        files.merge(Self.stamps(of: more)) { early, _ in early }
        lock.withLock {
            if verdicts.count >= Self.cacheLimit { verdicts.removeAll() }
            verdicts[bundle] = Verdict(stamps: files, identity: identity)
        }
        return identity
    }

    private static func stamps(of paths: [String]) -> [String: Stamp?] {
        Dictionary(paths.map { ($0, Stamp($0)) }) { first, _ in first }
    }

    private static func fixedFiles(of bundle: String) -> [String] {
        [bundle, bundle + "/Contents/Info.plist", bundle + "/Contents/_CodeSignature/CodeResources"]
    }

    /// Validate `bundle` and read its identity. Also returns the further
    /// files the verdict rests on: the executable, which carries the
    /// signature, and wherever the icon would be.
    private func examine(_ bundle: String) -> (AppIdentity?, files: [String]) {
        let contents = bundle + "/Contents"
        var code: SecStaticCode?
        // The signature, the executable and the Info.plist are checked.
        // The rest of the sealed resources are not: hashing all of a large
        // app takes seconds, and the one resource used is checked below.
        // Nothing here waits on the network.
        let checks: SecCSFlags = [SecCSFlags(rawValue: kSecCSDoNotValidateResources), .noNetworkAccess]
        guard let requirement,
              SecStaticCodeCreateWithPath(URL(fileURLWithPath: bundle) as CFURL, [], &code) == errSecSuccess,
              let code,
              SecStaticCodeCheckValidity(code, checks, requirement) == errSecSuccess
        else { return (nil, []) }

        // Both dictionaries are the copies Security checked against the
        // signature just now, not a second read of the files.
        var signing: CFDictionary?
        let wanted = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSInternalInformation)
        guard SecCodeCopySigningInformation(code, wanted, &signing) == errSecSuccess,
              let info = signing as? [String: Any],
              let plist = info[kSecCodeInfoPList as String] as? [String: Any]
        else { return (nil, []) }

        func text(_ key: String) -> String? {
            (plist[key] as? String).flatMap { $0.isEmpty ? nil : $0 }
        }
        var files: [String] = []
        if let executable = text("CFBundleExecutable"), !executable.contains("/") {
            files.append(contents + "/MacOS/" + executable)
        }

        let declaresIcon = text("CFBundleIconFile") != nil || text("CFBundleIconName") != nil
        var icon: AppIcon?
        if declaresIcon, Self.sealedSystemPath(bundle) == bundle {
            icon = .systemApp(path: bundle)
        } else if let name = text("CFBundleIconFile"), !name.contains("/") {
            let sealed = (info[Self.sealedResources] as? [String: Any])?["files2"] as? [String: Any]
            let candidates = name.hasSuffix(".icns") ? [name] : [name + ".icns", name]
            files += candidates.map { contents + "/Resources/" + $0 }
            for candidate in candidates where icon == nil {
                // A missing entry, or one without a SHA-256, means no icon.
                guard let entry = sealed?["Resources/" + candidate] as? [String: Any],
                      let hash = entry["hash2"] as? Data,
                      let data = Self.regularFile(contents + "/Resources/" + candidate, limit: Self.iconLimit),
                      Data(SHA256.hash(data: data)) == hash
                else { continue }
                icon = .file(data)
            }
        }

        let fallback = URL(fileURLWithPath: bundle).deletingPathExtension().lastPathComponent
        let name = text("CFBundleDisplayName") ?? text("CFBundleName") ?? fallback
        let identity = AppIdentity(name: AgentServer.promptSafe(name, limit: 32),
                                   hasIcon: declaresIcon,
                                   icon: icon)
        return (identity, files)
    }

    /// The true path of `bundle` if it is on the sealed system volume,
    /// which is read-only and signed as a whole. A path there can't be
    /// made to lead anywhere else, by a symlink or otherwise, so reading
    /// from it later is reading what Apple shipped.
    private static func sealedSystemPath(_ bundle: String) -> String? {
        let fd = open(bundle, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var fs = statfs()
        let sealed = UInt32(MNT_ROOTFS | MNT_RDONLY)
        var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        guard fstatfs(fd, &fs) == 0, fs.f_flags & sealed == sealed, fcntl(fd, F_GETPATH, &path) == 0
        else { return nil }
        return String(cString: path)
    }

    /// The bytes of a regular file no larger than `limit`. Never blocks:
    /// a signature on the bundle doesn't stop someone leaving a FIFO
    /// where the icon was.
    private static func regularFile(_ path: String, limit: Int) -> Data? {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_size <= limit,
              let data = try? handle.read(upToCount: limit + 1), data.count <= limit
        else { return nil }
        return data
    }
}
