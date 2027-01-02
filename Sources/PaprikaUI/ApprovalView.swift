import AppKit
import PaprikaCore
import SwiftUI

/// The contents of the approval window: who is asking, what for, with
/// which key, and a Touch ID sensor glyph to approve with.
///
/// Everything from the request is drawn with `Text(verbatim:)`. A plain
/// `Text` would read a process named `[x](https://…)` as Markdown.
struct ApprovalView: View {
    let request: SignApprovalRequest
    /// The requesting app's icon, if it runs under an app whose signature
    /// checks out. Anything else gets a drawn glyph.
    let requesterIcon: NSImage?
    /// The Touch ID glyph, already paired with the request's context.
    let glyph: NSView
    /// Told the timed approval chosen, or nil for one signature.
    let selectSession: (SessionAllowance?) -> Void
    struct Selection: Equatable {
        var timed = false
        var choice = 0

        func allowance(in offer: SessionOffer) -> SessionAllowance? {
            guard timed, offer.choices.indices.contains(choice) else { return nil }
            return offer.choices[choice]
        }
    }
    @State private var selection = Selection()
    let deny: () -> Void

    /// Whether the programs are listed one to a line.
    @State private var unfolded = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    static let width: CGFloat = 420
    /// Paprika's logo, compiled into the binary.
    private static let logo = NSImage(data: Data(PackageResources.PaprikaLogo_png))

    var body: some View {
        VStack(spacing: 20) {
            parties
            summary
            details
            if let offer = request.session {
                sessionChoice(offer)
            }
            actions
        }
        .padding(.horizontal, 24)
        .padding(.top, 28)
        .padding(.bottom, 20)
        .frame(width: Self.width)
        // The window is as tall as this view's least height. Without
        // this, unfolding the programs would take the room from the
        // headline's second and third lines.
        .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: Who and what

    private var parties: some View {
        HStack(spacing: 10) {
            tile {
                if let requesterIcon {
                    Image(nsImage: requesterIcon).resizable().interpolation(.high)
                } else {
                    symbolTile("terminal.fill", background: Color.secondary.opacity(0.55))
                }
            }
            connector
            tile { logoTile }
        }
        .accessibilityHidden(true)
    }

    private func tile<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        content().frame(width: 56, height: 56)
    }

    private func symbolTile(_ name: String, background: Color) -> some View {
        RoundedRectangle(cornerRadius: 13, style: .continuous)
            .fill(background.gradient)
            .overlay {
                Image(systemName: name)
                    .font(.system(size: 24, weight: .semibold))
                    .foregroundStyle(.white)
            }
            // App icons leave a margin inside their square; match it.
            .padding(4)
    }

    /// The logo is a plain square; give it an app icon's corners and edge.
    @ViewBuilder private var logoTile: some View {
        let shape = RoundedRectangle(cornerRadius: 11, style: .continuous)
        if let logo = Self.logo {
            Image(nsImage: logo)
                .resizable()
                .interpolation(.high)
                .clipShape(shape)
                .overlay { shape.strokeBorder(.primary.opacity(0.12), lineWidth: 0.5) }
                .padding(4)
        } else {
            symbolTile("key.horizontal.fill", background: Color(red: 0.80, green: 0.16, blue: 0.12))
        }
    }

    /// Deliberately not a tick: it says who is asking whom, not that the
    /// request is one to approve.
    private var connector: some View {
        HStack(spacing: 5) {
            ForEach(0..<3, id: \.self) { _ in
                Circle().fill(.tertiary).frame(width: 4, height: 4)
            }
            Image(systemName: "chevron.right")
                .font(.system(size: 10, weight: .bold))
                .foregroundStyle(.tertiary)
        }
    }

    /// The headline says what is asked. The key has its own row below,
    /// where a long name is cut in the middle rather than wrapped.
    private var summary: some View {
        headline
            .font(.title3)
            .multilineTextAlignment(.center)
            .lineLimit(3)
            .frame(maxWidth: .infinity)
            .accessibilityElement(children: .combine)
    }

    private var headline: Text {
        guard let name = request.requester?.displayName else {
            return Text(verbatim: request.action + "?")
        }
        return Text(verbatim: name).fontWeight(.semibold) + Text(verbatim: " " + Self.wants(request.action))
    }

    /// "Sign a file" reads as "wants to sign a file", and "SSH login to
    /// … as git" as "wants an SSH login to … as git".
    static func wants(_ action: String) -> String {
        if action.hasPrefix("Sign ") { return "wants to s" + action.dropFirst() }
        if action.hasPrefix("SSH ") { return "wants an " + action }
        return "wants to: " + action
    }

    // MARK: Details

    private var details: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 9) {
            if programs.count > 1 {
                GridRow {
                    Text(verbatim: chainLabel)
                        .foregroundStyle(.secondary)
                        .gridColumnAlignment(.trailing)
                    if request.requester?.unverifiedContainer != nil {
                        staircase
                    } else {
                        chainToggle
                    }
                }
                .font(.callout)
            } else {
                row(chainLabel, chainText)
            }
            if let destination = request.destination {
                destinationRows(destination)
            }
            Divider().gridCellUnsizedAxes(.horizontal)
            row("Key", request.keyName)
            row("Type", request.keyType + (request.keyInEnclave ? " · Secure Enclave" : " · software key"))
            row("Fingerprint", request.fingerprint, monospaced: true)
            if let container = request.requester?.unverifiedContainer {
                Divider().gridCellUnsizedAxes(.horizontal)
                GridRow {
                    Label("Unverified container details", systemImage: "exclamationmark.triangle")
                        .font(.callout.weight(.semibold))
                        .gridCellColumns(2)
                        .gridCellAnchor(.leading)
                }
                row("Container", container.id)
                row("Image", container.image)
                if let workspace = container.workspace {
                    row("Workspace", workspace)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    /// The server a login is for, and any servers the request was
    /// forwarded through. A server is named as known_hosts has it; one
    /// that isn't there is shown by its key's fingerprint.
    @ViewBuilder private func destinationRows(_ destination: SignDestination) -> some View {
        if let host = destination.host {
            if host.names.isEmpty {
                row("Host key", host.fingerprint, monospaced: true, help: Self.describe(host))
            } else {
                row("Host", host.displayName, help: Self.describe(host))
            }
        } else if destination.isLogin {
            row("Host", "Unknown",
                help: "The client didn't say which server this login is for, or Paprika couldn't check that server's key.")
        }
        if !destination.forwardedThrough.isEmpty {
            row("Forwarded via", destination.forwardedThrough.map(\.displayName).joined(separator: " → "),
                help: destination.forwardedThrough.map(Self.describe).joined(separator: "\n"))
        }
        // Said in the window, not only in a tooltip.
        let hosts = [destination.host].compactMap { $0 } + destination.forwardedThrough
        if let warning = Self.warning(for: hosts) {
            GridRow {
                Label(warning, systemImage: "exclamationmark.triangle.fill")
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                    .gridCellColumns(2)
                    .gridCellAnchor(.leading)
            }
        }
    }

    /// Revocation first: it's the one that means "don't".
    static func warning(for hosts: [SignDestination.Host]) -> String? {
        if hosts.contains(where: \.revoked) { return "known_hosts revokes a host key on this route" }
        if hosts.contains(where: \.lookupIncomplete) { return "Paprika couldn't read all of known_hosts" }
        return nil
    }

    /// Every name known_hosts has for a server, and its key.
    static func describe(_ host: SignDestination.Host) -> String {
        var lines: [String] = []
        if host.revoked { lines.append("Host key revoked in known_hosts") }
        if !host.names.isEmpty {
            lines.append(host.names.joined(separator: ", "))
        } else if host.known {
            lines.append("In known_hosts under a hashed name")
        } else if !host.revoked && !host.lookupIncomplete {
            lines.append("Not in known_hosts")
        }
        if host.lookupIncomplete { lines.append("Could not read all known_hosts entries") }
        lines.append("\(host.keyType) host key \(host.fingerprint)")
        return lines.joined(separator: "\n")
    }

    /// What ran, outermost first, down to the program that connected.
    private var programs: [String] { request.requester?.programs ?? [] }

    /// The headline and the icon already name the app, so the row lists
    /// only what ran inside it. With no app, those programs are the
    /// requester.
    private var chainLabel: String {
        request.requester?.appName != nil && !programs.isEmpty ? "Via" : "Requested by"
    }

    private var chainText: String {
        guard !programs.isEmpty else { return request.requester?.appName ?? "Unknown process" }
        return programs.joined(separator: " → ")
    }

    /// The chain on one line. A click unfolds it into a line for each
    /// program, so one too long to fit can still be read in full.
    ///
    /// The window resizes in one step. Nothing here animates a position:
    /// the layout runs once at the old window size and again at the new
    /// one, and an animation would play the first of those out on screen.
    private var chainToggle: some View {
        Button {
            unfolded.toggle()
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Group {
                    if unfolded { staircase } else { chainLine(chainText) }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.down")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .animation(reduceMotion ? nil : .easeOut(duration: 0.15)) {
                        $0.rotationEffect(.degrees(unfolded ? 180 : 0))
                    }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text(verbatim: chainLabel + " " + programs.joined(separator: ", then ")))
        .accessibilityValue(Text(verbatim: unfolded ? "Expanded" : "Collapsed"))
    }

    private var staircase: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(Array(programs.enumerated()), id: \.offset) { depth, name in
                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    if depth > 0 {
                        Image(systemName: "arrow.turn.down.right")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.tertiary)
                            // A deep chain keeps stepping down but stops moving right.
                            .padding(.leading, CGFloat(min(depth - 1, 6)) * 14)
                    }
                    // Room for the longest name there can be.
                    chainLine(name, lines: 2)
                }
            }
        }
    }

    private func chainLine(_ text: String, lines: Int = 1) -> some View {
        Text(verbatim: text)
            .lineLimit(lines)
            .truncationMode(.middle)
            .help(text)
    }

    private func row(_ label: String, _ value: String, monospaced: Bool = false,
                     help: String? = nil) -> some View {
        GridRow {
            Text(verbatim: label)
                .foregroundStyle(.secondary)
                .gridColumnAlignment(.trailing)
            Text(verbatim: value)
                .font(monospaced ? .system(.callout, design: .monospaced) : .callout)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(help ?? value)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }

    // MARK: Timed approval

    /// A checkbox, off until the user selects it: a session is an extra on
    /// this approval, not a second way to answer. The disclosure is
    /// always shown: who asked is context, and the window never suggests
    /// the session is theirs alone.
    private func sessionChoice(_ offer: SessionOffer) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Group {
                if offer.choices.count == 1 {
                    Toggle(Self.describe(offer.choices[0]), isOn: $selection.timed)
                } else {
                    // Picking a size selects the box: that's what it's for.
                    let choice = Binding(get: { selection.choice },
                                         set: { selection.choice = $0; selection.timed = true })
                    let menu = Picker("Signatures", selection: choice) {
                        ForEach(offer.choices.indices, id: \.self) { index in
                            Text(Self.describe(offer.choices[index], short: true)).tag(index)
                        }
                    }
                    .labelsHidden()
                    .fixedSize()
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 6) {
                            Toggle("Don't ask again for the next", isOn: $selection.timed)
                            menu
                        }
                        VStack(alignment: .leading, spacing: 6) {
                            Toggle("Don't ask again for the next", isOn: $selection.timed)
                            menu.padding(.leading, 20)
                        }
                    }
                }
            }
            .toggleStyle(.checkbox)
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(.quaternary))

            Label {
                disclosure(offer.kind)
                    .font(.callout)
                    .foregroundStyle(selection.timed ? .primary : .secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(selection.timed ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
            }
            .accessibilityElement(children: .combine)
        }
        .onChange(of: selection) { _, value in selectSession(value.allowance(in: offer)) }
    }

    /// Counts the signatures that won't ask: the one being approved is
    /// asked for now, so a limit of 5 leaves 4.
    static func describe(_ allowance: SessionAllowance, short: Bool = false) -> String {
        let more = allowance.signatures - 1
        let signatures = more == 1 ? "signature" : "\(more) signatures"
        let minutes = "\(allowance.minutes) min"
        return short ? "\(more == 1 ? "1 signature" : signatures) · \(minutes)"
                     : "Don't ask again for the next \(signatures) (\(minutes))"
    }

    /// Host and user come from the request, so they're drawn verbatim.
    /// Until the box is selected it says what ticking it would allow.
    private func disclosure(_ kind: SessionKind) -> Text {
        let who = selection.timed ? "Any process running as you can "
                                  : "If you select this, any process running as you could "
        switch kind {
        case .git:
            return Text(verbatim: who + "sign Git data in ")
                + Text(verbatim: "every repository").bold()
                + Text(verbatim: " until the session ends, not only the one asking. Paprika can't tell which repository a signature is for.")
        case .ssh(let user, let host, _):
            return Text(verbatim: who + "log in as ")
                + Text(verbatim: user).bold()
                + Text(verbatim: " to ")
                + Text(verbatim: host).bold()
                + Text(verbatim: " until the session ends. Connections opened meanwhile stay open after it ends.")
        }
    }

    private var actions: some View {
        HStack(spacing: 12) {
            Button("Deny", role: .cancel, action: deny)
                .keyboardShortcut(.cancelAction)
                .controlSize(.large)
            Spacer(minLength: 12)
                .background { KeepDrawing().frame(width: 1, height: 1).accessibilityHidden(true) }
            Text(verbatim: "Authorize with ") + Text(verbatim: "Touch ID").fontWeight(.semibold)
            HostedView(view: glyph)
                .frame(width: 32, height: 32)
                .accessibilityLabel("Touch ID")
        }
    }
}

/// Puts one ready-made AppKit view into SwiftUI.
private struct HostedView: NSViewRepresentable {
    let view: NSView

    func makeNSView(context: Context) -> NSView { view }
    func updateNSView(_ nsView: NSView, context: Context) {}
}

/// Keeps the window being drawn.
///
/// The Touch ID view only counts itself as visible while the window
/// server has lately drawn it, and a window in which nothing moves stops
/// being drawn. About a second in, the view decides it is covered, pauses
/// Touch ID and dims; the dimming is itself a redraw, so it carries on,
/// and does the same again a second later for as long as the window is
/// up. A window with a text cursor in it never sees this. This one has
/// nothing that moves, so it gets a single point, too faint to see, that
/// never stops pulsing. Covering the view for real is still noticed.
private struct KeepDrawing: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { PulsingPoint() }
    func updateNSView(_ nsView: NSView, context: Context) {}
}

private final class PulsingPoint: NSView {
    private static let pulse = "pulse"

    override init(frame: NSRect) {
        super.init(frame: frame)
        let point = CALayer()
        point.backgroundColor = NSColor.labelColor.withAlphaComponent(0.02).cgColor
        layer = point
        wantsLayer = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError("not decoded") }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        layer?.removeAnimation(forKey: Self.pulse)
        guard window != nil else { return }
        let pulse = CABasicAnimation(keyPath: "opacity")
        pulse.fromValue = 1.0
        pulse.toValue = 0.5
        pulse.duration = 0.5
        pulse.autoreverses = true
        pulse.repeatCount = .infinity
        // A few frames a second are plenty.
        pulse.preferredFrameRateRange = CAFrameRateRange(minimum: 2, maximum: 10, preferred: 5)
        layer?.add(pulse, forKey: Self.pulse)
    }
}
