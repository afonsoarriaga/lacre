import AppKit
import LacreCore
import MailKit
import SwiftUI

/// What Mail shows in Lacre's panel (D27, UX §8a): clicking "Signed (…)" in an email's Security
/// line (who signed, and whether you verified their key in Lacre, by address), or Lacre's icon
/// in its header (whether Lacre decrypted or checked it). Each item: an emoji (as in the banner), a bold line and
/// short lines under it; the panel fits its text.
typealias SignerInfo = MailResult.Signer

extension MailResult.Signer {
    init?(context: Data) {
        guard let signer = try? JSONDecoder().decode(MailResult.Signer.self, from: context) else { return nil }
        self = signer
    }
}

/// One item in the panel.
struct PanelItem: Sendable {
    enum Tint: Sendable { case blue, green, orange, red, plain }
    struct Line: Sendable {
        var text: String
        var tint: Tint = .plain
    }
    /// An emoji, the same as in Mail's banner for that case.
    var symbol: String
    var tint: Tint
    var title: String
    var lines: [Line] = []

    static func signer(_ signer: SignerInfo) -> PanelItem {
        if signer.isYou {
            return PanelItem(
                symbol: "✅", tint: .green, title: "Signed by you", lines: [Line(text: "With your own key.")])
        }
        let title = "Signed by \(signer.name)"
        if !signer.senderOnKey, let sender = signer.sender {
            // Someone else's From address on a signature: possibly a forgery.
            return PanelItem(
                symbol: "⛔️", tint: .red, title: "Key mismatch",
                lines: [
                    Line(text: "Key associated with \(signer.address),", tint: .red),
                    Line(text: "not the sender \(sender)", tint: .red),
                ])
        }
        if signer.verified {
            return PanelItem(
                symbol: "✅", tint: .green, title: title,
                lines: [Line(text: "Verified: \(signer.address)", tint: .green)])
        }
        return PanelItem(
            symbol: "⚠️", tint: .orange, title: title,
            lines: [Line(text: "Not verified: \(signer.address)", tint: .orange), Line(text: "Verify the key in Lacre's contacts.")])
    }

    static let encrypted = PanelItem(
        symbol: "🔐", tint: .blue, title: "Encrypted with OpenPGP",
        lines: [Line(text: "Click Decrypt in the banner to read it.")])
    static let decrypted = PanelItem(
        symbol: "🔓", tint: .green, title: "Decrypted by Lacre",
        lines: [Line(text: "Readable here until you quit Mail.")])
    static let checked = PanelItem(
        symbol: "✅", tint: .green, title: "Checked by Lacre", lines: [Line(text: "The signature is valid.")])
    static let unknownSigner = PanelItem(
        symbol: "❓", tint: .plain, title: "Not checked yet",
        lines: [Line(text: "The signer's key isn't in your contacts.")])
    /// With the warning itself (the banner's and Mail's).
    static func signatureProblem(_ error: Error?) -> PanelItem {
        PanelItem(
            symbol: "⛔️", tint: .red, title: "Signature problem",
            lines: error.map { [Line(text: $0.localizedDescription, tint: .red)] } ?? [])
    }
    static let signed = PanelItem(
        symbol: "✍️", tint: .plain, title: "Signed with OpenPGP", lines: [Line(text: "Set up Lacre to check it.")])
    static let about = PanelItem(symbol: "🔐", tint: .plain, title: "Lacre decrypts and checks OpenPGP emails.")
}

final class SignerViewController: MEExtensionViewController {
    private let items: [PanelItem]

    init(items: [PanelItem]) {
        self.items = items
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { fatalError() }

    override func loadView() {
        let host = NSHostingView(rootView: PanelView(items: items))
        let size = host.fittingSize
        host.frame = NSRect(origin: .zero, size: size)
        view = host
        preferredContentSize = size
    }

    /// Mail asks from any thread; views are made on the main one.
    nonisolated static func make(_ items: [PanelItem]) -> MEExtensionViewController {
        nonisolated(unsafe) var made: MEExtensionViewController?
        let build = { made = MainActor.assumeIsolated { SignerViewController(items: items) } }
        if Thread.isMainThread { build() } else { DispatchQueue.main.sync(execute: build) }
        return made!
    }
}

private struct PanelView: View {
    let items: [PanelItem]

    var body: some View {
        // Mail's panel already says "Lacre" in its title bar.
        VStack(alignment: .leading, spacing: 14) {
            ForEach(items.indices, id: \.self) { index in
                let item = items[index]
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text(item.symbol)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.title).font(.headline)
                        ForEach(item.lines.indices, id: \.self) { i in
                            Text(item.lines[i].text)
                                .foregroundStyle(item.lines[i].tint == .plain ? .secondary : color(item.lines[i].tint))
                                .textSelection(.enabled)
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .frame(maxWidth: 380, alignment: .leading)
        .fixedSize()
    }

    private func color(_ tint: PanelItem.Tint) -> Color {
        switch tint {
        case .blue: .blue
        case .green: .green
        case .orange: .orange
        case .red: .red
        case .plain: .secondary
        }
    }
}
