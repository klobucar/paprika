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
    let deny: () -> Void

    static let width: CGFloat = 420
    /// Paprika's logo, compiled into the binary.
    private static let logo = NSImage(data: Data(PackageResources.PaprikaLogo_png))

    var body: some View {
        VStack(spacing: 20) {
            parties
            summary
            details
            actions
        }
        .padding(.horizontal, 24)
        .padding(.top, 28)
        .padding(.bottom, 20)
        .frame(width: Self.width)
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

    private var summary: some View {
        VStack(spacing: 6) {
            headline
                .font(.title3)
                .multilineTextAlignment(.center)
                .lineLimit(3)
            Text(verbatim: request.action)
                .font(.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .lineLimit(2)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }

    private var headline: Text {
        let key = Text(verbatim: request.keyName).fontWeight(.semibold)
        guard let name = request.requester?.displayName else {
            return Text(verbatim: "Sign with ") + key + Text(verbatim: "?")
        }
        return Text(verbatim: name).fontWeight(.semibold) + Text(verbatim: " wants to sign with ") + key
    }

    // MARK: Details

    private var details: some View {
        Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 9) {
            row("Requested by", request.requester?.description ?? "Unknown process")
            Divider().gridCellUnsizedAxes(.horizontal)
            row("Key", request.keyName)
            row("Type", request.keyType + (request.keyInEnclave ? " · Secure Enclave" : " · software key"))
            row("Fingerprint", request.fingerprint, monospaced: true)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func row(_ label: String, _ value: String, monospaced: Bool = false) -> some View {
        GridRow {
            Text(verbatim: label)
                .foregroundStyle(.secondary)
                .gridColumnAlignment(.trailing)
            Text(verbatim: value)
                .font(monospaced ? .system(.callout, design: .monospaced) : .callout)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(value)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.callout)
        .accessibilityElement(children: .combine)
    }

    // MARK: Actions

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
