import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import PaprikaCore
import SwiftUI
import os

private let logger = Logger(subsystem: "com.paprika.agent", category: "approval")

/// Asks for each signature in a window of Paprika's own, in place of the
/// system Touch ID dialog: who is asking, what for, and with which key.
///
/// The window decides nothing. Approving is still a fingerprint on the
/// sensor, read by the system into the request's `LAContext` through an
/// `LAAuthenticationView`, and the Secure Enclave still checks that
/// context before it signs.
///
/// Needs an `NSApplication` running on the main thread.
public final class ApprovalWindow: SignApprover {
    public init() {}

    public func approve(_ request: SignApprovalRequest, context: LAContext,
                        isAbandoned: @escaping @Sendable () -> Bool) throws -> SessionAllowance? {
        precondition(!Thread.isMainThread, "approve blocks; the window needs the main thread")

        // Only take over from the system dialog when Touch ID can run in
        // the window. With the lid shut and no Touch ID keyboard, say, it
        // can't, and the system dialog is the one that knows what to tell
        // the user.
        var cannot: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &cannot) else {
            throw SignApprovalError.unavailable(cannot?.localizedDescription ?? "Touch ID is not available")
        }

        let answer = Answer()
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                guard NSApp != nil, !NSScreen.screens.isEmpty else {
                    answer.set(.failure(.unavailable("no screen to show it on")))
                    return
                }
                ApprovalSession(request: request, context: context, isAbandoned: isAbandoned) {
                    answer.set($0)
                }.begin()
            }
        }
        return try answer.wait().get()
    }

    /// The window's verdict, handed from the main thread to the waiting one.
    private final class Answer: @unchecked Sendable {
        private let ready = DispatchSemaphore(value: 0)
        private let lock = NSLock()
        private var result: Result<SessionAllowance?, SignApprovalError>?

        func set(_ result: Result<SessionAllowance?, SignApprovalError>) {
            let first = lock.withLock { () -> Bool in
                guard self.result == nil else { return false }
                self.result = result
                return true
            }
            if first { ready.signal() }
        }

        func wait() -> Result<SessionAllowance?, SignApprovalError> {
            ready.wait()
            return lock.withLock { result! }
        }
    }
}

/// One request on screen, from the window opening to its answer.
@MainActor
private final class ApprovalSession {
    /// Requests come one at a time; this keeps the one on screen alive.
    private static var current: ApprovalSession?

    private let request: SignApprovalRequest
    private let context: LAContext
    private let isAbandoned: @Sendable () -> Bool
    private var choice: SessionAllowance?
    private let completion: (Result<SessionAllowance?, SignApprovalError>) -> Void
    private var panel: ApprovalPanel?
    private var watch: Timer?
    private var finished = false

    init(request: SignApprovalRequest, context: LAContext, isAbandoned: @escaping @Sendable () -> Bool,
         completion: @escaping (Result<SessionAllowance?, SignApprovalError>) -> Void) {
        self.request = request
        self.context = context
        self.isAbandoned = isAbandoned
        self.completion = completion
    }

    func begin() {
        Self.current?.finish(.denied("another request took its place"))
        Self.current = self

        // Pairing the glyph with the context is what moves Touch ID out of
        // the system dialog and into this window.
        // .small is the 32-point glyph; the sizes double up to 128 for .large.
        let glyph = LAAuthenticationView(context: context, controlSize: .small)
        let view = ApprovalView(
            request: request,
            requesterIcon: Self.image(for: request.requester?.appIcon),
            glyph: glyph,
            selectSession: { [weak self] in self?.choice = $0 },
            deny: { [weak self] in self?.finish(.denied("denied in the approval window")) })

        let panel = ApprovalPanel(content: view)
        panel.onCancel = { [weak self] in self?.finish(.denied("denied in the approval window")) }
        self.panel = panel
        panel.present()

        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics,
                               localizedReason: request.reason) { [weak self] success, error in
            let failure: SignApprovalError? = success ? nil : .denied(
                error?.localizedDescription ?? "Touch ID did not succeed")
            DispatchQueue.main.async {
                MainActor.assumeIsolated { self?.finish(failure) }
            }
        }

        // Nobody is waiting for the answer once the client has hung up
        // (Ctrl-C in ssh, say), so take the window down with it.
        let watch = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self, self.isAbandoned() else { return }
                self.finish(.abandoned)
            }
        }
        RunLoop.main.add(watch, forMode: .common)
        self.watch = watch
    }

    /// Both sources are ones `AppVerifier` has cleared: nothing reaches
    /// an image decoder here that the app's signer didn't ship.
    private static func image(for icon: AppIcon?) -> NSImage? {
        switch icon {
        case .file(let data): NSImage(data: data)
        case .systemApp(let path): NSWorkspace.shared.icon(forFile: path)
        case nil: nil
        }
    }

    /// Nil means approved. Only the first call counts.
    private func finish(_ error: SignApprovalError?) {
        guard !finished else { return }
        finished = true
        watch?.invalidate()
        watch = nil
        // Anything but approval also stops Touch ID listening.
        if error != nil { context.invalidate() }
        panel?.close()
        panel = nil
        if Self.current === self { Self.current = nil }
        if let error { logger.info("request \(String(describing: error), privacy: .public)") }
        completion(error.map { .failure($0) } ?? .success(choice))
    }
}

/// A floating panel that takes the keyboard without pulling the agent in
/// front of the app the user is working in. When it closes, focus is
/// back where it was.
final class ApprovalPanel: NSPanel {
    var onCancel: (() -> Void)?

    init(content view: ApprovalView) {
        // The title bar is hidden and the view lays itself out over the
        // whole window, so there is no safe area to keep clear of.
        let content = NSHostingView(rootView: view)
        content.safeAreaRegions = []
        super.init(contentRect: NSRect(origin: .zero, size: content.fittingSize),
                   styleMask: [.titled, .fullSizeContentView, .nonactivatingPanel],
                   backing: .buffered, defer: false)
        title = "Paprika"
        titleVisibility = .hidden
        titlebarAppearsTransparent = true
        for button in [ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
            standardWindowButton(button)?.isHidden = true
        }
        isMovableByWindowBackground = true
        isFloatingPanel = true
        level = .modalPanel
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        animationBehavior = .alertPanel
        // Over full-screen apps too, and on whichever Space is in front.
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        contentView = content
        setContentSize(content.fittingSize)
    }

    override var canBecomeKey: Bool { true }

    /// Escape.
    override func cancelOperation(_ sender: Any?) {
        onCancel?()
    }

    /// Show it where the user is looking: the screen with the pointer,
    /// a little above the middle, as alerts sit.
    func present() {
        let pointer = NSEvent.mouseLocation
        let screen = NSScreen.screens.first { NSMouseInRect(pointer, $0.frame, false) } ?? NSScreen.main
        if let visible = screen?.visibleFrame {
            setFrameOrigin(NSPoint(
                x: visible.midX - frame.width / 2,
                y: visible.minY + (visible.height - frame.height) * 0.62))
        } else {
            center()
        }
        makeKeyAndOrderFront(nil)
    }
}
