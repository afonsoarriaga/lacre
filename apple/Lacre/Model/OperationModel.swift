import LacreCore
import Foundation
import Observation

/// The YubiKey sheet for one decrypt or sign (UX §5): waits for the YubiKey, asks for the PIN,
/// shows Touch, and reports problems. Never retries on its own: each PIN attempt is the user's.
///
/// With a key on this Mac (D10) there's no sheet: macOS asks for Touch ID, the work is done,
/// and the sheet only appears to report a problem.
@Observable
final class OperationModel: Identifiable {
    enum Work {
        /// `about`: what it is, when that helps: an email's subject, "“Lunch”".
        case decrypt(Data, fileName: String?, about: String? = nil)
        case write(text: String, recipients: [Contact], encrypt: Bool)
        case file(ComposeModel.File, recipients: [Contact], encrypt: Bool)
        /// Several files, or a message with files, as one archive (from `makeArchive`).
        case archive(Data, withText: Bool, recipients: [Contact], encrypt: Bool)
        /// Change your key: renew it, add an email, or stop using one (My Key).
        case editKey(MyKeyEdit)
        /// An email Apple Mail is about to send: signed and, with `encrypt`, encrypted to
        /// `recipients` and you. `about`: its subject, quoted.
        case mail(Data, about: String, recipients: [Contact], encrypt: Bool)
    }

    enum Step: Equatable {
        /// A key on this Mac: macOS is asking for Touch ID or the Mac's password.
        case unlocking
        /// "Plug in your YubiKey": continues by itself.
        case waiting
        case busy
        case different
        case pin
        case working
        case touch
        /// Unplugged during the operation.
        case unplugged
        case touchTimeout
        case locked
        case failed(String)
    }

    let id = UUID()
    let work: Work
    private(set) var step = Step.waiting
    /// Shown under the PIN field ("That PIN wasn't right…").
    var problem: String?
    private(set) var attemptsLeft: UInt8 = 3
    /// The YubiKey to use, once it's plugged in and ready.
    private(set) var yubiKey: YubiKeyInfo?

    /// The key is on this Mac (D10), not on a YubiKey.
    let onThisMac: Bool

    init(work: Work, onThisMac: Bool = false) {
        self.work = work
        self.onThisMac = onThisMac
        if onThisMac { step = .unlocking }
    }

    /// Whether the sheet shows. With a key on this Mac, only to report a problem.
    var showsSheet: Bool {
        !(onThisMac && (step == .unlocking || step == .working))
    }

    /// For Touch ID: macOS shows "Lacre is trying to {reason}."
    var unlockReason: String {
        switch work {
        case .decrypt(_, _, let about?): "decrypt \(about)"
        case .decrypt(_, let name?, _): "decrypt \"\(name)\""
        case .decrypt: "decrypt this message"
        case .write(_, _, true): "sign this message"
        case .write: "sign this message"
        case .file(let file, _, _): "sign \"\(file.name)\""
        case .archive(_, true, _, _): "sign this message and its files"
        case .archive: "sign these files"
        case .editKey(.renew): "renew your key"
        case .editKey(.addEmail): "add the address to your key"
        case .editKey(.stopUsingEmail): "mark the address as no longer used"
        case .mail(_, let about, _, _): "sign \(about)"
        }
    }

    /// What to call the device in use (UX §1).
    var deviceName: DeviceName {
        yubiKey?.deviceName ?? .generic
    }

    var subtitle: String {
        switch work {
        case .decrypt(_, _, let about?): "To decrypt \(about)."
        case .decrypt(_, let name?, _): "To decrypt \"\(name)\"."
        case .decrypt: "To decrypt this message."
        case .write: "To sign this message."
        case .file(let file, _, _): "To sign \"\(file.name)\"."
        case .archive(_, true, _, _): "To sign this message and its files."
        case .archive: "To sign these files."
        case .editKey(.renew): "To renew your key."
        case .editKey(.addEmail): "To add the address to your key."
        case .editKey(.stopUsingEmail): "To mark the address as no longer used."
        case .mail(_, let about, _, _): "To sign \(about)."
        }
    }

    var workingText: String {
        switch work {
        case .decrypt: "Decrypting…"
        case .write, .file, .archive, .editKey, .mail: "Signing…"
        }
    }

    /// Follow the YubiKey while waiting for it or for the PIN. Not while working, and not over
    /// a result the user has to acknowledge.
    func follow(_ status: YubiKeyStatus) {
        guard !onThisMac else { return }
        switch step {
        case .unlocking, .working, .touch, .locked, .failed, .unplugged, .touchTimeout: return
        case .waiting, .busy, .different, .pin: break
        }
        switch status {
        case .ready(_, let info):
            yubiKey = info
            attemptsLeft = info.pinAttemptsLeft
            if info.pinAttemptsLeft == 0 {
                step = .locked
            } else if step != .pin {
                problem = nil
                step = .pin
            }
        case .busy:
            step = .busy
        case .different:
            yubiKey = nil
            step = .different
        case .checking:
            break
        case .notPluggedIn, .several, .notSetUpForEncryption, .failed:
            yubiKey = nil
            step = .waiting
        }
    }

    /// "Try Again" after an unplug or a missed touch: back to waiting, then the PIN.
    func tryAgain(_ status: YubiKeyStatus) {
        problem = nil
        step = .waiting
        follow(status)
    }

    func begin() {
        problem = nil
        step = .working
    }

    func touchNeeded() {
        if step == .working { step = .touch }
    }

    func failed(_ error: OperationError) {
        switch error {
        case .WrongPin(attemptsLeft: 0), .PinLocked:
            attemptsLeft = 0
            step = .locked
        case .WrongPin(let left):
            attemptsLeft = left
            problem = wrongPinText(left, device: deviceName)
            step = .pin
        case .PinTooShort:
            problem = "\(deviceName.capitalized) PINs have at least 6 characters."
            step = .pin
        case .PinTooLong(let max):
            problem = "That PIN is too long. Your \(deviceName.name)'s PIN has at most \(max) characters."
            step = .pin
        case .Busy:
            step = .busy
        case .NotFound:
            step = .unplugged
        case .TouchTimeout:
            step = .touchTimeout
        case .PinEverySignature:
            step = .failed("Your \(deviceName.name) asks for the PIN before every signature, which Lacre doesn't support.")
        case .KeyMismatch:
            step = .failed("This \(deviceName.name)'s keys aren't yours.")
        case .Damaged(let detail), .Other(let detail):
            step = .failed(detail)
        }
    }

    func fail(_ detail: String) {
        step = .failed(detail)
    }
}
