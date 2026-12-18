import SwiftUI

// Shared visual pieces, so every screen speaks the same design language: soft tinted icon
// circles, status banners, initials badges. Colours come from the system and the ink accent;
// the paper and wax are in Brand.swift.

/// A symbol in a softly tinted circle: the "hero" of an empty state or a result.
struct HeroIcon: View {
    let symbol: String
    var tint: Color = .accentColor
    var size: CGFloat = 76

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.42, weight: .medium))
            .symbolRenderingMode(.hierarchical)
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(Circle().fill(tint.opacity(0.13)))
            .overlay(Circle().strokeBorder(tint.opacity(0.22), lineWidth: 1))
            .accessibilityHidden(true)
    }
}

/// A coloured banner for an outcome: a signature, a problem, a note.
struct StatusBanner<Accessory: View>: View {
    enum Tone {
        case good, neutral, warning, problem

        var color: Color {
            switch self {
            case .good: .green
            case .neutral: .accentColor
            case .warning: .orange
            case .problem: .red
            }
        }

        var symbol: String {
            switch self {
            case .good: "checkmark.seal.fill"
            case .neutral: "info.circle.fill"
            case .warning: "exclamationmark.triangle.fill"
            case .problem: "xmark.octagon.fill"
            }
        }
    }

    let tone: Tone
    let title: String
    var message: String?
    var symbol: String?
    @ViewBuilder var accessory: Accessory

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Image(systemName: symbol ?? tone.symbol)
                .font(.title3)
                .foregroundStyle(tone.color)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.headline)
                if let message {
                    Text(message).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                accessory
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .background(tone.color.opacity(0.09), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(tone.color.opacity(0.22), lineWidth: 1)
        )
        .accessibilityElement(children: .combine)
    }
}

extension StatusBanner where Accessory == EmptyView {
    init(tone: Tone, title: String, message: String? = nil, symbol: String? = nil) {
        self.init(tone: tone, title: title, message: message, symbol: symbol) { EmptyView() }
    }
}

/// Initials in a coloured circle, like Contacts.
struct Monogram: View {
    let name: String
    var size: CGFloat = 34

    var body: some View {
        Text(initials)
            .font(.system(size: size * 0.4, weight: .semibold, design: .rounded))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(
                Circle().fill(
                    LinearGradient(colors: [color.opacity(0.85), color], startPoint: .top, endPoint: .bottom)))
            .accessibilityHidden(true)
    }

    private var initials: String {
        let words = name.split(whereSeparator: { $0 == " " || $0 == "@" || $0 == "." })
        let letters = words.prefix(2).compactMap(\.first).map { String($0).uppercased() }
        return letters.isEmpty ? "?" : letters.joined()
    }

    /// A stable colour per name.
    private var color: Color {
        let palette: [Color] = [.blue, .indigo, .purple, .pink, .orange, .teal, .green, .brown]
        let sum = name.unicodeScalars.reduce(0) { $0 &+ Int($1.value) }
        return palette[sum % palette.count]
    }
}

/// A small pill: "Ready", "Not verified yet".
struct Pill: View {
    let text: String
    var tint: Color = .accentColor
    var symbol: String?

    var body: some View {
        HStack(spacing: 4) {
            if let symbol { Image(systemName: symbol) }
            Text(text)
        }
        .font(.caption.weight(.semibold))
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .foregroundStyle(tint)
        .background(tint.opacity(0.14), in: Capsule())
    }
}

/// Keeps a scrolling page at a comfortable reading width on wide windows, centred, like Mail and
/// System Settings: long lines are hard to read and wide forms look empty.
struct ReadableWidth: ViewModifier {
    var maxWidth: CGFloat = 760

    func body(content: Content) -> some View {
        GeometryReader { geometry in
            content.contentMargins(
                .horizontal, max(0, (geometry.size.width - maxWidth) / 2), for: .scrollContent)
        }
    }
}

extension View {
    func readableWidth(_ maxWidth: CGFloat = 760) -> some View {
        modifier(ReadableWidth(maxWidth: maxWidth))
    }
}

/// A sheet of paper on the page: messages you read and write sit on one.
struct Paper: ViewModifier {
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content
            .background(Brand.paper, in: shape)
            .overlay(shape.strokeBorder(Color.primary.opacity(0.1), lineWidth: 0.5))
            .shadow(color: .black.opacity(0.07), radius: 6, y: 2)
    }
}

extension View {
    func paper() -> some View { modifier(Paper()) }

    /// The page behind paper: warm cream, a shade darker than the paper (UX §11).
    func pageBackground() -> some View {
        background(Brand.page)
    }
}
