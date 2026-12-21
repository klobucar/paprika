import AppKit
import PaprikaCore

/// Owned by the accessory app for the duration of the agent's run loop.
public final class SessionMonitor: NSObject {
    private let session: SigningSession
    private var item: NSStatusItem?
    private var timer: Timer?

    public init(_ session: SigningSession) {
        self.session = session
        super.init()
        let workspace = NSWorkspace.shared.notificationCenter
        for event in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification,
                      NSWorkspace.sessionDidResignActiveNotification] {
            workspace.addObserver(self, selector: #selector(end), name: event, object: nil)
        }
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(end), name: .init("com.apple.screenIsLocked"), object: nil)
        session.observeOpening { [weak self] in self?.refresh() }
    }

    deinit {
        timer?.invalidate()
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        DistributedNotificationCenter.default().removeObserver(self)
    }

    @objc private func end(_ sender: Any) {
        session.end()
        refresh()
    }

    private func refresh() {
        guard let status = session.status else {
            if let item { NSStatusBar.system.removeStatusItem(item) }
            timer?.invalidate()
            timer = nil
            item = nil
            return
        }
        if item == nil {
            let timer = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.refresh() }
            RunLoop.main.add(timer, forMode: .common)
            self.timer = timer
            let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            let menu = NSMenu()
            menu.addItem(withTitle: "", action: nil, keyEquivalent: "")
            menu.addItem(withTitle: "End now", action: #selector(end), keyEquivalent: "").target = self
            item.menu = menu
            self.item = item
        }
        item?.menu?.items.first?.title = status.label
        item?.button?.title = String(format: "Paprika %d:%02d · %d", status.seconds / 60,
                                     status.seconds % 60, status.uses)
        item?.button?.toolTip = "\(status.label) · \(status.uses) signatures without a prompt"
    }
}
