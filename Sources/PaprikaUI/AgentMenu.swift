import AppKit
import PaprikaCore

/// Only public material crosses from the keychain worker into AppKit.
struct MenuKey: Equatable, Sendable {
    struct Limits: Equatable, Sendable {
        let git: SessionAllowance?
        let ssh: SessionAllowance?
    }
    let name: String
    let type: String
    let publicKey: String?
    let fingerprint: String?
    let limits: Limits?

    static func load(from manager: KeyManager) throws -> [MenuKey] {
        try manager.allKeyNames().sorted().map { name in
            guard let blob = try? manager.publicKeyBlob(name: name),
                  let line = SSHKeyFormat.publicKeyLine(blob: blob) else {
                return MenuKey(name: name, type: "Unavailable", publicKey: nil, fingerprint: nil, limits: nil)
            }
            let settings = try? manager.sessionLimits(name: name)
            return MenuKey(name: name, type: SSHKeyFormat.keyTypeName(blob: blob),
                           publicKey: line, fingerprint: SSHKeyFormat.fingerprint(blob: blob),
                           limits: settings.map { Limits(git: $0.git, ssh: $0.ssh) })
        }
    }
}

struct MenuSignature: Equatable, Sendable {
    let title: String
    let detail: String

    static func history(_ entries: [AuditLog.Entry]) -> [MenuSignature] {
        let iso = ISO8601DateFormatter()
        let clock = DateFormatter()
        clock.dateStyle = .short
        clock.timeStyle = .medium
        clock.doesRelativeDateFormatting = true
        return entries.map { entry in
            let time = iso.date(from: entry.ts).map(clock.string(from:)) ?? "Unknown time"
            let context = entry.context.terminalSafe
            // Shown as recorded. Part of it is the client's, so nothing is
            // read back out of it: an older entry shows its whole context.
            let kind = (entry.action ?? (context.hasPrefix("Paprika: ") ? String(context.dropFirst(9)) : context))
                .terminalSafe
            let key = entry.key.terminalSafe
            // What signed without asking is what most needs noticing.
            let unprompted = entry.approval == "session" ? "  ·  no prompt" : ""
            return MenuSignature(title: "\(time)   \(kind)  ·  \(key)\(unprompted)",
                                 detail: "\(key)\n\(context)")
        }
    }
}

/// The persistent sections of the status menu. Reopening it refreshes keys
/// created or deleted by other processes. Audit appends also refresh history.
final class AgentMenu: NSObject, NSMenuDelegate {
    let root = NSMenu()
    let sessionEnd = NSMenuItem.separator()
    private let keysHeader = MenuLine("Keys", header: true)
    private let keysEnd = NSMenuItem.separator()
    private let historyEnd = NSMenuItem.separator()
    private let historyHeader = MenuLine("Recent signatures", header: true)
    private let worker = DispatchQueue(label: "com.paprika.menu-data", qos: .userInitiated)
    private var keys: [MenuKey]?
    private var signatures: [MenuSignature]?
    /// Until the first read, no history is "loading", not "unavailable".
    private var historyLoaded = false
    private var manager: KeyManager?
    private var log: AuditLog?
    private var quit: (() -> Void)?
    private var editing = false
    private let defaults: UserDefaults
    private static let hideHistory = "hideRecentSignatures"
    private var showHistory: Bool { !defaults.bool(forKey: Self.hideHistory) }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        super.init()
        root.delegate = self
        root.addItem(MenuLine("Paprika  ·  Agent running", header: true))
        root.addItem(sessionEnd)
        root.addItem(keysHeader)
        root.addItem(MenuLine("Loading keys…"))
        root.addItem(keysEnd)
        root.addItem(historyHeader)
        root.addItem(historyEnd)
        let settings = NSMenu()
        let toggle = settings.addItem(withTitle: "Show Recent Signatures", action: #selector(toggleHistory), keyEquivalent: "")
        toggle.target = self
        toggle.state = showHistory ? .on : .off
        root.addItem(withTitle: "Settings", action: nil, keyEquivalent: "").submenu = settings
        root.addItem(withTitle: "Quit Paprika…", action: #selector(quitAgent), keyEquivalent: "").target = self
        displayHistory(nil)
    }

    func start(manager: KeyManager, log: AuditLog, quit: @escaping () -> Void) {
        self.manager = manager
        self.log = log
        self.quit = quit
        log.observeAppends { [weak self] in self?.refreshHistory() }
        refreshKeys()
        refreshHistory()
    }

    func menuWillOpen(_ menu: NSMenu) {
        refreshKeys()
        refreshHistory()
    }

    private func refreshKeys() {
        guard let manager else { return }
        worker.async { [weak self] in
            let result = try? MenuKey.load(from: manager)
            DispatchQueue.main.async { [weak self] in self?.displayKeys(result) }
        }
    }

    private func refreshHistory() {
        guard let log, showHistory else { return }
        worker.async { [weak self] in
            let result = try? MenuSignature.history(log.recentEntries(limit: 5))
            DispatchQueue.main.async { [weak self] in
                self?.historyLoaded = true
                self?.displayHistory(result)
            }
        }
    }

    private func replace(after header: NSMenuItem, before end: NSMenuItem, with items: [NSMenuItem]) {
        let first = root.index(of: header) + 1
        while root.index(of: end) > first { root.removeItem(at: first) }
        for (offset, item) in items.enumerated() { root.insertItem(item, at: first + offset) }
    }

    func displayHistory(_ history: [MenuSignature]?) {
        historyHeader.isHidden = !showHistory
        historyEnd.isHidden = !showHistory
        let visible = showHistory ? history : nil
        guard signatures != visible || visible == nil else { return }
        signatures = visible
        var rows = (visible ?? []).map { signature in
            let row = MenuLine(signature.title)
            row.view?.toolTip = signature.detail
            return row
        }
        if showHistory && rows.isEmpty {
            rows.append(MenuLine(!historyLoaded ? "Loading…" : history == nil ? "History unavailable" : "No signatures yet"))
        }
        replace(after: historyHeader, before: historyEnd, with: rows)
    }

    @objc private func toggleHistory(_ sender: NSMenuItem) {
        defaults.set(showHistory, forKey: Self.hideHistory)
        sender.state = showHistory ? .on : .off
        historyLoaded = false
        displayHistory(nil)
        refreshHistory()
    }

    func displayKeys(_ result: [MenuKey]?) {
        guard keys != result || result == nil else { return }
        keys = result
        var rows = (result ?? []).map(keyItem)
        if rows.isEmpty { rows.append(MenuLine(result == nil ? "Keys unavailable" : "No keys yet")) }
        replace(after: keysHeader, before: keysEnd, with: rows)
    }

    private func keyItem(_ key: MenuKey) -> NSMenuItem {
        let name = key.name.terminalSafe
        let item = NSMenuItem(title: "\(name)  ·  \(key.type)", action: nil, keyEquivalent: "")
        guard let line = key.publicKey, let fingerprint = key.fingerprint else { return item }
        let menu = NSMenu()
        item.submenu = menu
        menu.addItem(MenuLine(fingerprint))
        for (title, value) in [("Copy Public Key", line), ("Copy Fingerprint", fingerprint)] {
            let copy = menu.addItem(withTitle: title, action: #selector(copyText), keyEquivalent: "")
            copy.target = self
            copy.representedObject = value
        }
        menu.addItem(.separator())
        guard let limits = key.limits else {
            menu.addItem(MenuLine("Timed approvals unavailable"))
            return item
        }
        menu.addItem(MenuLine("Timed approvals", header: true))
        for (kind, current) in [(Kind.git, limits.git), (.ssh, limits.ssh)] {
            let parent = menu.addItem(withTitle: "\(kind.rawValue)  ·  \(Self.describe(current))",
                                      action: nil, keyEquivalent: "")
            let choices = NSMenu()
            parent.submenu = choices
            let presets: [SessionAllowance?] = [nil, .init(minutes: 2, signatures: 2),
                                               .init(minutes: 5, signatures: 5), .init(minutes: 15, signatures: 15)]
            for allowance in presets {
                let enabled = allowance == nil || CodeSignatureCheck.sessionSettingsNote == nil
                let option = choices.addItem(withTitle: Self.describe(allowance), action: enabled ? #selector(changeLimit) : nil,
                                             keyEquivalent: "")
                option.target = self
                option.state = current == allowance ? .on : .off
                option.representedObject = Edit(name: key.name, fingerprint: fingerprint, kind: kind,
                                                change: allowance.map(SessionChange.allow) ?? .off)
            }
        }
        if CodeSignatureCheck.sessionSettingsNote != nil {
            menu.addItem(MenuLine("Saved limits only in this build"))
        }
        return item
    }

    private enum Kind: String { case git = "Git signing", ssh = "SSH logins" }
    private struct Edit {
        let name: String
        let fingerprint: String
        let kind: Kind
        let change: SessionChange
    }

    private static func describe(_ limit: SessionAllowance?) -> String {
        limit.map { "\($0.signatures) signatures in \($0.minutes) min" } ?? "Off"
    }

    @objc private func copyText(_ sender: NSMenuItem) {
        guard let value = sender.representedObject as? String else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
    }

    @objc private func changeLimit(_ sender: NSMenuItem) {
        guard !editing, sender.state != .on, let manager, let edit = sender.representedObject as? Edit else { return }
        editing = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = Result {
                try manager.changeSessions(name: edit.name, expectedFingerprint: edit.fingerprint,
                                           git: edit.kind == .git ? edit.change : .keep,
                                           ssh: edit.kind == .ssh ? edit.change : .keep)
            }
            DispatchQueue.main.async { [weak self] in
                self?.editing = false
                self?.refreshKeys()
                // Cancelling Touch ID needs no alert. Anything else is shown
                // after this block returns, so the alert doesn't hold up the
                // main queue, where sign requests and signals are handled.
                if case .failure(let error) = result, !(error is SignApprovalError) {
                    RunLoop.main.perform(inModes: [.common]) {
                        Self.alert("Couldn't change timed approvals", String(describing: error))
                    }
                }
            }
        }
    }

    /// An accessory app's alert opens behind the frontmost app, without
    /// focus, unless Paprika comes forward first.
    @discardableResult
    private static func alert(_ message: String, _ detail: String,
                              buttons: [String] = []) -> NSApplication.ModalResponse {
        let alert = NSAlert()
        alert.messageText = message
        alert.informativeText = detail
        for title in buttons { alert.addButton(withTitle: title) }
        NSApp.activate(ignoringOtherApps: true)
        return alert.runModal()
    }

    @objc private func quitAgent() {
        let answer = Self.alert("Quit Paprika?",
                                "This ends any active session and stops the SSH agent until you start it again.",
                                buttons: ["Cancel", "Quit Paprika"])
        if answer == .alertSecondButtonReturn { quit?() }
    }
}
