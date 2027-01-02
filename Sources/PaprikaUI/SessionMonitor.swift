import AppKit
import PaprikaCore

/// The menu bar item for an open timed approval: signatures used, time
/// left, who signed lately, and a way to end it.
/// Owned by the accessory app for the duration of the agent's run loop.
public final class SessionMonitor: NSObject {
    private let session: SigningSession
    private var item: NSStatusItem?
    private var timer: Timer?
    private let sessionMenu = NSMenu()
    static let icon: NSImage? = {
        let image = NSImage(data: Data(PackageResources.PaprikaMenu_png))
        image?.size = NSSize(width: 18, height: 18)
        image?.isTemplate = true
        image?.accessibilityDescription = "Paprika session"
        return image
    }()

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
            sessionMenu.cancelTracking()
            sessionMenu.removeAllItems()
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
            item?.button?.image = Self.icon
            item?.button?.imagePosition = .imageLeading
            item?.menu = sessionMenu
        }
        guard let button = item?.button else { return }

        let time = String(format: "%d:%02d", status.seconds / 60, status.seconds % 60)
        button.title = Self.title(for: status, time: time, flashing: flashing)
        button.contentTintColor = flashing ? .systemOrange : nil
        button.toolTip = "\(status.used) of \(status.signatures) signatures used, \(time) left"
        updateMenu(for: status, time: time)
    }

    static func title(for status: SessionStatus, time: String, flashing: Bool) -> String {
        let count = "\(status.used)/\(status.signatures)"
        return flashing ? "Signed · \(count)" : "\(count) · \(time)"
    }

    /// AppKit keeps tracking the menu it opened. Update its labels in place
    /// on the common-mode timer, including while the user is in the menu.
    @discardableResult
    func updateMenu(for status: SessionStatus, time: String) -> NSMenu {
        let menu = sessionMenu
        let canEnd = status.used < status.signatures
        var index = 0
        func line(_ text: String, header: Bool = false) {
            let row: MenuLine
            if index < menu.numberOfItems, let existing = menu.item(at: index) as? MenuLine {
                row = existing
            } else {
                row = MenuLine(header: header)
                menu.insertItem(row, at: index)
            }
            row.update(text)
            index += 1
        }
        switch status.kind {
        case .git:
            line("Git signing session", header: true)
            line("Every repository")
        case .ssh(let user, let host, _):
            line("SSH login session", header: true)
            line("\(user) at \(host)")
        }
        line(status.keyName)
        line("\(time) left · \(status.used) of \(status.signatures) signatures")
        if index == menu.numberOfItems { menu.addItem(.separator()) }
        index += 1
        line("Recent signatures", header: true)
        for use in status.recent.reversed() {
            let who = use.requester.isEmpty ? "unknown program" : use.requester
            line("\(Self.clock.string(from: use.at))   \(who)")
        }
        // The history shrinks when another session replaces this one.
        while index < menu.numberOfItems, menu.item(at: index) is MenuLine {
            menu.removeItem(at: index)
        }
        if canEnd && index == menu.numberOfItems {
            menu.addItem(.separator())
            menu.addItem(withTitle: "End session now", action: #selector(end), keyEquivalent: "").target = self
        } else if !canEnd {
            while menu.numberOfItems > index { menu.removeItem(at: index) }
        }
        return menu
    }
}

/// A read-only label keeps normal text contrast without acting like a command.
private final class MenuLine: NSMenuItem {
    private let label = NSTextField(labelWithString: "")

    init(header: Bool = false) {
        super.init(title: "", action: nil, keyEquivalent: "")
        isEnabled = false
        let font = NSFont.menuFont(ofSize: 0)
        label.font = header ? NSFontManager.shared.convert(font, toHaveTrait: .boldFontMask) : font
        label.textColor = .labelColor
        label.lineBreakMode = .byTruncatingMiddle
        label.maximumNumberOfLines = 1
        let row = NSStackView(views: [label])
        row.alignment = .centerY
        row.edgeInsets = NSEdgeInsets(top: 3, left: 16, bottom: 3, right: 16)
        view = row
    }

    required init(coder: NSCoder) { fatalError("MenuLine is created programmatically") }

    func update(_ text: String) {
        guard title != text else { return }
        title = text
        label.stringValue = text
        if let view {
            let size = view.fittingSize
            view.setFrameSize(NSSize(width: min(480, size.width), height: size.height))
        }
    }
}
