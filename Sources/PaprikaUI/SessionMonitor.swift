import AppKit
import PaprikaCore

/// Paprika stays in the menu bar while the agent is running. Only active
/// sessions need a timer and a countdown beside the icon.
/// Owned by the accessory app for the duration of the agent's run loop.
public final class SessionMonitor: NSObject {
    private let session: SigningSession
    private var item: NSStatusItem?
    private var timer: Timer?
    private let menu = AgentMenu()
    private var started = false
    private var hideWhenIdle = false
    private var sessionRows: [String] = []
    private let countdown = MenuLine()

    static let icon: NSImage? = {
        let image = NSImage(data: Data(PackageResources.PaprikaMenu_png))
        image?.size = NSSize(width: 18, height: 18)
        image?.isTemplate = true
        image?.accessibilityDescription = "Paprika"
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

    public func start(manager: KeyManager, audit: AuditLog, hideWhenIdle: Bool,
                      quit: @escaping () -> Void) {
        self.hideWhenIdle = hideWhenIdle
        started = true
        menu.start(manager: manager, log: audit, quit: quit)
        redraw()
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
        let status = session.status ?? (flashing ? finalStatus : nil)
        if started && item == nil && (status != nil || !hideWhenIdle) {
            item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            item?.button?.image = Self.icon
            item?.button?.imagePosition = .imageLeading
            item?.menu = menu.root
        }
        guard let status else {
            finalStatus = nil
            timer?.invalidate()
            timer = nil
            item?.button?.title = ""
            item?.button?.contentTintColor = nil
            item?.button?.toolTip = "Paprika · Agent running"
            updateMenu(for: nil, time: "")
            if hideWhenIdle, let item {
                menu.root.cancelTracking()
                NSStatusBar.system.removeStatusItem(item)
                self.item = nil
            }
            return
        }
        guard let button = item?.button else { return }
        if timer == nil {
            let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.tick() }
            RunLoop.main.add(timer, forMode: .common)
            self.timer = timer
        }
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
    func updateMenu(for status: SessionStatus?, time: String) -> NSMenu {
        let root = menu.root
        guard let status else {
            if !sessionRows.isEmpty || root.index(of: menu.sessionEnd) == 1 {
                replaceSession(with: [MenuLine("No active session")])
                sessionRows = []
            }
            return root
        }
        let heading: String
        let scope: String
        switch status.kind {
        case .git:
            heading = "Git signing session"
            scope = "Every repository"
        case .ssh(let user, let host, _):
            heading = "SSH login session"
            scope = "\(user) at \(host)"
        }
        let recent = status.recent.reversed().map { use in
            let who = use.requester.isEmpty ? "unknown program" : use.requester
            return "\(Self.clock.string(from: use.at))   \(who)"
        }
        let count = "\(status.used) of \(status.signatures) signatures"
        countdown.update("\(time) left · \(count)")
        let rows = [heading, scope, status.keyName, count] + recent
        guard rows != sessionRows else { return root }
        sessionRows = rows
        var items: [NSMenuItem] = [MenuLine(heading, header: true), MenuLine(scope),
                                  MenuLine(status.keyName), countdown]
        let history = NSMenuItem(title: "Session signatures", action: nil, keyEquivalent: "")
        let submenu = NSMenu()
        for line in recent { submenu.addItem(MenuLine(line)) }
        history.submenu = submenu
        items.append(history)
        if status.used < status.signatures {
            let end = NSMenuItem(title: "End session now", action: #selector(end), keyEquivalent: "")
            end.target = self
            items.append(end)
        }
        replaceSession(with: items)
        return root
    }

    private func replaceSession(with items: [NSMenuItem]) {
        let root = menu.root
        while root.index(of: menu.sessionEnd) > 1 { root.removeItem(at: 1) }
        for (offset, item) in items.enumerated() { root.insertItem(item, at: 1 + offset) }
    }
}

/// A read-only label keeps normal text contrast without acting like a command.
final class MenuLine: NSMenuItem {
    private let label = NSTextField(labelWithString: "")

    init(_ text: String = "", header: Bool = false) {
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
        update(text)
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
