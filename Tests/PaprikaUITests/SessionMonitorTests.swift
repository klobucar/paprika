import AppKit
import LocalAuthentication
import XCTest
@testable import PaprikaCore
@testable import PaprikaUI

final class SessionMonitorTests: XCTestCase {
    private let limit = SessionAllowance(minutes: 5, signatures: 2)

    @MainActor
    func testApprovalStartsSingleUseAndCanReturnToSingleUse() {
        let larger = SessionAllowance(minutes: 15, signatures: 20)
        let offer = SessionOffer(kind: .git, choices: [limit, larger])
        var selection = ApprovalView.Selection()
        XCTAssertNil(selection.allowance(in: offer))
        selection.timed = true
        XCTAssertEqual(selection.allowance(in: offer), limit)
        selection.choice = 1
        XCTAssertEqual(selection.allowance(in: offer), larger)
        selection.timed = false
        XCTAssertNil(selection.allowance(in: offer))
        selection.timed = true
        XCTAssertNil(selection.allowance(in: SessionOffer(kind: .git, choices: [limit])))
        XCTAssertNil(ApprovalView.Selection().allowance(in: offer))
    }

    @MainActor
    func testHostDetailsDistinguishRevokedAndIncompleteLookups() {
        func detail(known: Bool, revoked: Bool = false, incomplete: Bool = false) -> String {
            ApprovalView.describe(SignDestination.Host(names: [], known: known, fingerprint: "id",
                                                        keyType: "Ed25519", revoked: revoked,
                                                        lookupIncomplete: incomplete))
        }
        XCTAssertTrue(detail(known: false).contains("Not in known_hosts"))
        for known in [true, false] {
            let revoked = detail(known: known, revoked: true)
            XCTAssertTrue(revoked.contains("revoked"))
            XCTAssertFalse(revoked.contains("Not in known_hosts"))
            let incomplete = detail(known: known, incomplete: true)
            XCTAssertTrue(incomplete.contains("Could not read all"))
            XCTAssertEqual(incomplete.contains("hashed name"), known)
            XCTAssertFalse(incomplete.contains("Not in known_hosts"))
        }
    }

    private func open(_ session: SigningSession) {
        let scope = SigningSession.Scope(fingerprint: "id", target: .git, limit: .init(limit),
                                         origin: .init(pid: 42, started: 1))
        XCTAssertNotNil(session.open(scope: scope, name: "work", allowance: limit, context: LAContext(),
                                     epoch: session.epoch, requester: "git"))
    }

    @MainActor
    func testLockSleepAndUserSwitchRevokeAndCancelPrompts() {
        let workspace = NotificationCenter(), screen = NotificationCenter()
        let session = SigningSession(currentPolicy: { _ in nil })
        let monitor = SessionMonitor(session, workspace: workspace, screen: screen)
        defer { withExtendedLifetime(monitor) {} }
        for (center, name) in [(workspace, NSWorkspace.willSleepNotification),
                               (workspace, NSWorkspace.screensDidSleepNotification),
                               (workspace, NSWorkspace.sessionDidResignActiveNotification),
                               (screen, Notification.Name("com.apple.screenIsLocked"))] {
            open(session)
            let epoch = session.epoch
            center.post(name: name, object: nil)
            XCTAssertNil(session.status)
            XCTAssertNotEqual(epoch, session.epoch)
        }
    }

    @MainActor
    func testMenuDisplaysHistoryAndEndsSession() throws {
        let session = SigningSession(currentPolicy: { _ in nil })
        let monitor = SessionMonitor(session, workspace: NotificationCenter(), screen: NotificationCenter())
        open(session)
        let status = try XCTUnwrap(session.status)
        let menu = monitor.updateMenu(for: status, time: "4:30")
        XCTAssertTrue(menu.item(withTitle: "Session signatures")!.submenu!.items.contains { $0.title.hasSuffix("   git") })
        XCTAssertEqual(SessionMonitor.title(for: status, time: "4:30", flashing: false), "1/2 · 4:30")
        let end = try XCTUnwrap(menu.item(withTitle: "End session now"))
        XCTAssertEqual(end.title, "End session now")
        XCTAssertTrue(end.target === monitor)
        _ = monitor.perform(try XCTUnwrap(end.action), with: end)
        XCTAssertNil(session.status)
    }

    @MainActor
    func testMenuUpdatesVisibleLabelInPlaceWithoutDimmingText() throws {
        let session = SigningSession(currentPolicy: { _ in nil })
        let monitor = SessionMonitor(session, workspace: NotificationCenter(), screen: NotificationCenter())
        open(session)
        let status = try XCTUnwrap(session.status)
        let menu = monitor.updateMenu(for: status, time: "4:30")
        let row = try XCTUnwrap(menu.items.first { $0.title.contains("4:30 left") })
        let label = try XCTUnwrap(row.view?.subviews.first as? NSTextField)
        XCTAssertEqual(label.textColor, .labelColor)
        XCTAssertFalse(row.isEnabled)
        XCTAssertNil(row.action)
        XCTAssertGreaterThan(try XCTUnwrap(row.view).frame.height, 10)
        let next = monitor.updateMenu(for: status, time: "4:29")
        XCTAssertTrue(menu === next)
        XCTAssertTrue(row.menu === next)
        XCTAssertEqual(label.stringValue, "4:29 left · 1 of 2 signatures")
        XCTAssertEqual(label.stringValue, row.title)
        XCTAssertEqual(next.items.filter { $0.title == "End session now" }.count, 1)
    }

    @MainActor
    func testOpenMenuFollowsFinalSignatureAndReplacement() throws {
        let session = SigningSession(currentPolicy: { _ in nil })
        let monitor = SessionMonitor(session, workspace: NotificationCenter(), screen: NotificationCenter())
        open(session)
        let initial = try XCTUnwrap(session.status)
        let menu = monitor.updateMenu(for: initial, time: "4:30")
        let final = SessionStatus(keyName: "work", kind: .git, seconds: 260, used: 2, signatures: 2,
                                  recent: initial.recent + [.init(at: Date(), requester: "last")])
        monitor.updateMenu(for: final, time: "4:20")
        XCTAssertTrue(menu.item(withTitle: "Session signatures")!.submenu!.items.contains { $0.title.hasSuffix("   last") })
        XCTAssertNil(menu.item(withTitle: "End session now"))
        let replacement = SessionStatus(keyName: "new", kind: .ssh(user: "dev", host: "server", fingerprint: "id"),
                                        seconds: 120, used: 1, signatures: 3, recent: initial.recent)
        monitor.updateMenu(for: replacement, time: "2:00")
        XCTAssertFalse(menu.item(withTitle: "Session signatures")!.submenu!.items.contains { $0.title.hasSuffix("   last") })
        XCTAssertNotNil(menu.item(withTitle: "dev at server"))
        XCTAssertNil(menu.item(withTitle: "Every repository"))
        XCTAssertNotNil(menu.item(withTitle: "End session now"))
    }

    @MainActor
    func testPaprikaMenuIconIsTemplate() throws {
        let image = try XCTUnwrap(SessionMonitor.icon)
        XCTAssertTrue(image.isValid)
        XCTAssertTrue(image.isTemplate)
        XCTAssertEqual(image.size, NSSize(width: 18, height: 18))
        XCTAssertEqual(image.accessibilityDescription, "Paprika")
    }

    @MainActor
    func testFinalFlashShowsFullCountAndNoRevokeAction() {
        let session = SigningSession(currentPolicy: { _ in nil })
        let monitor = SessionMonitor(session, workspace: NotificationCenter(), screen: NotificationCenter())
        let status = SessionStatus(keyName: "key", kind: .git, seconds: 60, used: 2, signatures: 2,
                                   recent: [.init(at: Date(), requester: "last")])
        XCTAssertEqual(SessionMonitor.title(for: status, time: "1:00", flashing: true), "Signed · 2/2")
        let menu = monitor.updateMenu(for: status, time: "1:00")
        XCTAssertTrue(menu.item(withTitle: "Session signatures")!.submenu!.items.contains { $0.title.hasSuffix("   last") })
        XCTAssertNil(menu.item(withTitle: "End session now"))
    }
}
