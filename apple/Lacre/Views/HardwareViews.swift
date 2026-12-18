import AppKit
import LacreCore
import SwiftUI

// Views for the hardware moments in UX §5, shared by setup, My Key, Change PIN, decrypting and
// signing.

/// UX §5 "Busy". Lacre scans again by itself while the YubiKey is busy; the button just
/// makes that happen now.
struct BusyView: View {
    var device = DeviceName(kind: .yubiKey)
    let tryAgain: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Your \(device.name) is being used by another app").font(.headline)
            Text("Quit the other app, for example Thunderbird, then try again.")
                .foregroundStyle(.secondary)
            Button("Try Again", action: tryAgain)
                .keyboardShortcut(.defaultAction)
        }
    }
}

/// Shown only when fewer than 3 PIN attempts are left (UX §5), in warning style.
struct PinAttemptsWarning: View {
    let attemptsLeft: UInt8
    var device = DeviceName(kind: .yubiKey)

    var body: some View {
        if let text {
            Label(text, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .symbolRenderingMode(.multicolor)
        }
    }

    private var text: String? {
        switch attemptsLeft {
        case 2: "2 attempts left before your \(device.name)'s PIN locks."
        case 1: "Last attempt. If this PIN is wrong, your \(device.name)'s PIN locks."
        default: nil
        }
    }
}

/// UX §5 "Locked", shown instead of the PIN field.
struct PinLockedView: View {
    var device = DeviceName(kind: .yubiKey)
    /// During the YubiKey setup (D8): erasing it unlocks it.
    var duringSetup = false
    /// Unlock PIN… with the Admin PIN (D9), when the Admin PIN isn't locked too.
    var unlock: (() -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Your \(device.name)'s PIN is locked", systemImage: "lock.fill")
                .font(.headline)
            Text(text)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let unlock {
                Button("Unlock PIN…", action: unlock).padding(.top, 2)
            }
        }
    }

    private var text: String {
        if duringSetup {
            return "Too many wrong attempts. Erase this YubiKey to unlock it, then start again with the same key."
        }
        if unlock != nil {
            return "Too many wrong attempts. Your Admin PIN unlocks it, and you choose a new PIN."
        }
        return "Too many wrong attempts. You can unlock it with your reset code or Admin PIN in \(device.setupApp ?? "the app you set it up with")."
    }
}

// MARK: Wording shared by the PIN screens

func busyText(_ device: DeviceName) -> String {
    "Your \(device.name) is being used by another app. Quit the other app, for example Thunderbird, then try again."
}

func unpluggedText(_ device: DeviceName) -> String {
    "Your \(device.name) was unplugged. Plug it back in and try again."
}

/// "Something went wrong…", with the detail on its own line.
func failedText(_ detail: String, nothing: String = "Nothing was changed.") -> String {
    "Something went wrong. \(nothing) Try again.\nIf it keeps happening, this detail helps: \(detail)"
}

/// After a wrong PIN: one sentence, with what's left.
func wrongPinText(_ left: UInt8, device: DeviceName = DeviceName(kind: .yubiKey)) -> String {
    left == 1
        ? "That PIN wasn't right. 1 attempt left: if it's wrong again, your \(device.name)'s PIN locks."
        : "That PIN wasn't right. \(left) attempts left before your \(device.name)'s PIN locks."
}

func wrongAdminPinText(_ left: UInt8) -> String {
    left == 1
        ? "That Admin PIN wasn't right. 1 attempt left: if it's wrong again, the Admin PIN locks."
        : "That Admin PIN wasn't right. \(left) attempts left before the Admin PIN locks."
}

/// UX §5 "Touch": an animated security key with a pulsing contact (a still one with Reduce Motion).
struct TouchPrompt: View {
    var device = DeviceName(kind: .yubiKey)
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(spacing: 14) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(.quaternary)
                    .frame(width: 64, height: 110)
                Circle()
                    .fill(Color.accentColor)
                    .frame(width: 26, height: 26)
                    .phaseAnimator(reduceMotion ? [false] : [false, true]) { contact, glowing in
                        contact
                            .shadow(color: .accentColor.opacity(glowing ? 0.9 : 0.2), radius: glowing ? 14 : 4)
                            .scaleEffect(glowing ? 1.12 : 1)
                    } animation: { _ in .easeInOut(duration: 0.8) }
                    .offset(y: 22)
            }
            .accessibilityHidden(true)
            Text(device.touchTitle).font(.title3).fontWeight(.semibold)
            Text(device.kind == .ledger ? "Check its screen." : "Its light is blinking.").foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isHeader)
    }
}

extension DeviceName {
    /// UX §2 "not set up": "This YubiKey isn't set up for encryption yet".
    var notSetUpTitle: String { "This \(name) isn't set up for encryption yet" }

    var notSetUpMessage: String {
        // Lacre sets up empty YubiKey 5s (UX §6a); this screen is for the ones it can't.
        let lacre = kind == .yubiKey ? "" : " Lacre doesn't set up \(plural)."
        return "It doesn't hold private keys for decrypting and signing.\(lacre) Set it up for OpenPGP in another app, then come back."
    }
}

/// The guide for setting up a YubiKey by hand, the safest way (UX §6a): keys made on a computer
/// that's never online.
let yubiKeyGuideURL = URL(string: "https://github.com/drduh/YubiKey-Guide")!

/// "YubiKey Guide" link, for YubiKeys only (Ledgers make their keys from the recovery phrase).
struct YubiKeyGuideLink: View {
    var title = "Set it up by hand with the YubiKey Guide"

    var body: some View {
        Link(destination: yubiKeyGuideURL) {
            Label(title, systemImage: "arrow.up.right.square")
        }
        .help(yubiKeyGuideURL.absoluteString)
    }
}

func copyToPasteboard(_ string: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(string, forType: .string)
}

/// Copy something private (decrypted text): this Mac only, never to other devices through
/// Universal Clipboard.
func copyToPasteboardOnThisMac(_ string: String) {
    NSPasteboard.general.prepareForNewContents(with: .currentHostOnly)
    NSPasteboard.general.setString(string, forType: .string)
}

#Preview("Touch") {
    TouchPrompt().padding(40)
}

#Preview("Busy") {
    BusyView {}.padding().frame(width: 380)
}
