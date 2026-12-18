import AppKit
import SwiftUI

// Lacre's own look (UX §11): paper, ink and a red wax seal, as in the app icon and the
// website. The seal only appears where something is sealed or welcomed (the first launch, an
// empty Read, a message encrypted or signed, About); red stays the colour of danger
// everywhere else, and green, orange and red keep meaning trust.

enum Brand {
    /// The wax, as on the website: #A3242E, lighter in dark mode for contrast.
    static let waxColor = nsDynamic(light: (0xA3, 0x24, 0x2E), dark: (0xD9, 0x53, 0x5C))
    static let wax = Color(nsColor: waxColor)
    /// The page behind paper: warm cream, or warm near-black.
    static let page = dynamic(light: (0xF7, 0xF3, 0xEC), dark: (0x1A, 0x18, 0x16))
    /// An envelope or a sheet of paper on the page.
    static let paper = dynamic(light: (0xFF, 0xFD, 0xF9), dark: (0x2A, 0x27, 0x24))
    /// Fine lines on paper (an envelope's folds).
    static let fold = dynamic(light: (0xE2, 0xD9, 0xCC), dark: (0x45, 0x40, 0x3B))

    /// Serif titles (New York) for the moments that are about the seal.
    static func title(_ style: Font.TextStyle = .title) -> Font {
        .system(style, design: .serif).weight(.semibold)
    }

    private static func dynamic(light: (Int, Int, Int), dark: (Int, Int, Int)) -> Color {
        Color(nsColor: nsDynamic(light: light, dark: dark))
    }

    private static func nsDynamic(light: (Int, Int, Int), dark: (Int, Int, Int)) -> NSColor {
        func color(_ c: (Int, Int, Int)) -> NSColor {
            NSColor(srgbRed: CGFloat(c.0) / 255, green: CGFloat(c.1) / 255, blue: CGFloat(c.2) / 255, alpha: 1)
        }
        return NSColor(name: nil) { appearance in
            appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? color(dark) : color(light)
        }
    }

    /// Lacre ▸ About Lacre: the standard panel, with the tagline in wax above the credits.
    @MainActor
    static func showAboutPanel() {
        var options: [NSApplication.AboutPanelOptionKey: Any] = [:]
        if let url = Bundle.main.url(forResource: "Credits", withExtension: "html"),
            let data = try? Data(contentsOf: url),
            let credits = try? NSMutableAttributedString(
                data: data,
                options: [
                    .documentType: NSAttributedString.DocumentType.html,
                    .characterEncoding: String.Encoding.utf8.rawValue,
                ],
                documentAttributes: nil)
        {
            let centred = NSMutableParagraphStyle()
            centred.alignment = .center
            centred.paragraphSpacing = 10
            let serif =
                NSFont.systemFont(ofSize: 13, weight: .semibold).fontDescriptor.withDesign(.serif)
                .flatMap { NSFont(descriptor: $0, size: 13) } ?? .systemFont(ofSize: 13, weight: .semibold)
            let tagline = NSMutableAttributedString(
                string: "OpenPGP for your Mac. Works with YubiKey and Apple Mail.\n",
                attributes: [.font: serif, .foregroundColor: waxColor, .paragraphStyle: centred])
            tagline.append(credits)
            options[.credits] = tagline
        }
        NSApp.orderFrontStandardAboutPanel(options: options)
        NSApp.activate()
    }
}

/// A red wax seal with a keyhole, like the app icon's. Drawn, so it stays sharp at any size.
struct WaxSeal: View {
    var size: CGFloat = 88
    /// Pressed into place when it appears, like sealing a letter (not with Reduce Motion).
    var stamps = false

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var pressed = false

    // The wax itself is the same in light and dark mode: it's an object, not a colour of the UI.
    private static let top = Color(red: 0.84, green: 0.26, blue: 0.30)
    private static let middle = Color(red: 0.64, green: 0.14, blue: 0.18)
    private static let deep = Color(red: 0.43, green: 0.07, blue: 0.11)

    var body: some View {
        ZStack {
            WaxBlob()
                .fill(
                    RadialGradient(
                        colors: [Self.top, Self.middle, Self.deep], center: UnitPoint(x: 0.35, y: 0.3),
                        startRadius: 0, endRadius: size * 0.7))
                .shadow(color: .black.opacity(0.28), radius: size * 0.05, y: size * 0.03)
            // The pressed ring of the stamp.
            Circle()
                .fill(
                    LinearGradient(
                        colors: [Self.deep.opacity(0.55), Self.middle.opacity(0.2)], startPoint: .topLeading,
                        endPoint: .bottomTrailing)
                )
                .frame(width: size * 0.6, height: size * 0.6)
            Circle()
                .strokeBorder(
                    LinearGradient(
                        colors: [Self.deep.opacity(0.9), Self.top.opacity(0.9)], startPoint: .topLeading,
                        endPoint: .bottomTrailing),
                    lineWidth: max(1, size * 0.028)
                )
                .frame(width: size * 0.62, height: size * 0.62)
            Keyhole()
                .fill(Self.deep)
                .frame(width: size * 0.2, height: size * 0.3)
                .offset(y: size * 0.01)
                .shadow(color: Self.top.opacity(0.7), radius: 0, x: size * 0.006, y: size * 0.012)
        }
        .frame(width: size, height: size)
        .scaleEffect(stamps && !reduceMotion && !pressed ? 1.35 : 1)
        .opacity(stamps && !reduceMotion && !pressed ? 0 : 1)
        .onAppear {
            guard stamps, !reduceMotion else { return }
            withAnimation(.spring(response: 0.38, dampingFraction: 0.62).delay(0.08)) { pressed = true }
        }
        .accessibilityHidden(true)
    }
}

/// Melted wax: a circle with soft, slightly uneven scallops.
private nonisolated struct WaxBlob: Shape {
    func path(in rect: CGRect) -> Path {
        let center = CGPoint(x: rect.midX, y: rect.midY)
        let radius = min(rect.width, rect.height) / 2
        let lobes = 11.0
        let steps = 220
        var path = Path()
        for i in 0...steps {
            let angle = Double(i) / Double(steps) * 2 * .pi
            // Scallops, plus a gentle wobble so it doesn't look machine-made.
            let r =
                radius
                * (0.93 + 0.055 * pow(abs(cos(angle * lobes / 2)), 0.6) + 0.012 * sin(angle * 3 + 1)
                    + 0.008 * sin(angle * 5))
            let point = CGPoint(x: center.x + r * cos(angle), y: center.y + r * sin(angle))
            i == 0 ? path.move(to: point) : path.addLine(to: point)
        }
        path.closeSubpath()
        return path
    }
}

/// A keyhole: a round head and a tapered slot.
private nonisolated struct Keyhole: Shape {
    func path(in rect: CGRect) -> Path {
        let w = rect.width
        let head = w * 0.5
        var path = Path()
        path.addEllipse(in: CGRect(x: rect.midX - head, y: rect.minY, width: head * 2, height: head * 2))
        path.move(to: CGPoint(x: rect.midX - w * 0.2, y: rect.minY + head * 1.4))
        path.addLine(to: CGPoint(x: rect.midX + w * 0.2, y: rect.minY + head * 1.4))
        path.addLine(to: CGPoint(x: rect.midX + w * 0.34, y: rect.maxY))
        path.addLine(to: CGPoint(x: rect.midX - w * 0.34, y: rect.maxY))
        path.closeSubpath()
        return path
    }
}

/// A sealed envelope, as in the app icon: the empty Read and the first launch.
struct SealedEnvelope: View {
    var width: CGFloat = 168

    var body: some View {
        let height = width * 0.64
        let shape = RoundedRectangle(cornerRadius: width * 0.045, style: .continuous)
        ZStack(alignment: .top) {
            shape
                .fill(Brand.paper)
                .overlay(shape.strokeBorder(Brand.fold, lineWidth: 1))
                .shadow(color: .black.opacity(0.08), radius: 10, y: 4)
            // The flap's folds, meeting under the seal.
            Path { p in
                p.move(to: CGPoint(x: width * 0.04, y: height * 0.06))
                p.addLine(to: CGPoint(x: width / 2, y: height * 0.56))
                p.addLine(to: CGPoint(x: width * 0.96, y: height * 0.06))
            }
            .stroke(Brand.fold, style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
            WaxSeal(size: width * 0.36)
                .offset(y: height * 0.56 - width * 0.18)
        }
        .frame(width: width, height: height)
        .accessibilityHidden(true)
    }
}
