import AppKit
import PaprikaCore

/// The menu bar item for an open timed approval: signatures used, time
/// left, who signed lately, and a way to end it.
/// Owned by the accessory app for the duration of the agent's run loop.
public final class SessionMonitor: NSObject {
    private let session: SigningSession
    private var item: NSStatusItem?
    private var timer: Timer?
    /// When the item last flashed for a signature made without a prompt.
    private var flashedAt: Date?
    private var finalStatus: SessionStatus?
    private let workspace: NotificationCenter
    private let screen: NotificationCenter
    /// Keychain reads stay off the main thread. One check at a time.
    private let checks = DispatchQueue(label: "com.paprika.session-monitor", qos: .utility)
    private var checking = false
    private static let clock: DateFormatter = {
        let format = DateFormatter()
        format.dateFormat = "HH:mm:ss"
        return format
    }()

    public convenience init(_ session: SigningSession) {
        self.init(session, workspace: NSWorkspace.shared.notificationCenter, screen: DistributedNotificationCenter.default())
    }

    init(_ session: SigningSession, workspace: NotificationCenter, screen: NotificationCenter) {
        self.session = session
        self.workspace = workspace
        self.screen = screen
        super.init()
        for event in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                      NSWorkspace.sessionDidResignActiveNotification] {
            workspace.addObserver(self, selector: #selector(end), name: event, object: nil)
        }
        let locked = Notification.Name("com.apple.screenIsLocked")
        if let center = screen as? DistributedNotificationCenter {
            center.addObserver(self, selector: #selector(end), name: locked, object: nil,
                               suspensionBehavior: .deliverImmediately)
        } else {
            screen.addObserver(self, selector: #selector(end), name: locked, object: nil)
        }
        session.observe { [weak self] event in
            guard let self else { return }
            switch event {
            case .opened, .ended:
                flashedAt = nil
                finalStatus = nil
            case .signed(let snapshot):
                finalStatus = snapshot.used == snapshot.signatures ? snapshot : nil
                flash()
            }
            redraw()
        }
    }

    deinit {
        timer?.invalidate()
        workspace.removeObserver(self)
        screen.removeObserver(self)
    }

    @objc private func end(_ sender: Any) {
        flashedAt = nil
        session.end()
        redraw()
    }

    /// Each tick: check the key's policy off the main thread, so
    /// `paprika session` and `paprika delete` end a session within about
    /// a second, then redraw.
    private func tick() {
        redraw()
        guard !checking else { return }
        checking = true
        checks.async { [weak self, session] in
            session.revalidate()
            DispatchQueue.main.async {
                self?.checking = false
                self?.redraw()
            }
        }
    }

    /// Unexpected activity should be noticeable without opening anything.
    private func flash() {
        flashedAt = Date()
        NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested,
                             userInfo: [.announcement: "Paprika signed without a prompt",
                                        .priority: NSAccessibilityPriorityLevel.medium.rawValue])
    }

    private func redraw() {
        let flashing = flashedAt.map { Date().timeIntervalSince($0) < 1.5 } ?? false
        guard let status = session.status ?? (flashing ? finalStatus : nil) else {
            finalStatus = nil
            if let item { NSStatusBar.system.removeStatusItem(item) }
            timer?.invalidate()
            timer = nil
            item = nil
            return
        }
        if item == nil {
            let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.tick() }
            RunLoop.main.add(timer, forMode: .common)
            self.timer = timer
            item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        }
        guard let item, let button = item.button else { return }

        let time = String(format: "%d:%02d", status.seconds / 60, status.seconds % 60)
        button.image = NSImage(systemSymbolName: flashing ? "key.radiowaves.forward.fill" : "key.fill",
                               accessibilityDescription: "Paprika session")
        button.imagePosition = .imageLeading
        button.title = Self.title(for: status, time: time, flashing: flashing)
        button.contentTintColor = flashing ? .systemOrange : nil
        button.toolTip = "\(status.used) of \(status.signatures) signatures used, \(time) left"
        item.menu = menu(for: status, time: time)
    }

    static func title(for status: SessionStatus, time: String, flashing: Bool) -> String {
        let count = "\(status.used)/\(status.signatures)"
        return flashing ? "Signed · \(count)" : "\(count) · \(time)"
    }

    func menu(for status: SessionStatus, time: String) -> NSMenu {
        let menu = NSMenu()
        func line(_ title: String, header: Bool = false) {
            let entry = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            entry.isEnabled = false
            if header {
                entry.attributedTitle = NSAttributedString(
                    string: title, attributes: [.font: NSFont.menuFont(ofSize: 0).bold])
            }
            menu.addItem(entry)
        }
        switch status.kind {
        case .git:
            line("Git signing session", header: true)
            line("Every repository")
        case .ssh(let user, let host, _):
            line("SSH login session", header: true)
            line("\(user) at \(host)")
        }
        line("\(status.keyName) · \(time) left · \(status.used) of \(status.signatures) signatures")
        menu.addItem(.separator())
        line("Recent signatures", header: true)
        for use in status.recent.reversed() {
            let who = use.requester.isEmpty ? "unknown program" : use.requester
            line("\(Self.clock.string(from: use.at))   \(who)")
        }
        if status.used < status.signatures {
            menu.addItem(.separator())
            menu.addItem(withTitle: "End session now", action: #selector(end), keyEquivalent: "").target = self
        }
        return menu
    }
}

private extension NSFont {
    var bold: NSFont { NSFontManager.shared.convert(self, toHaveTrait: .boldFontMask) }
}
