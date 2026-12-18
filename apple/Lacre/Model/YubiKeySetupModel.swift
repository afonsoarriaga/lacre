import AppKit
import LacreCore
import Observation

/// Putting a key on an empty YubiKey (UX §6a, D8, D11), one step at a time. The key always
/// comes from a recovery phrase: just made, typed in, or the key on this Mac.
///
/// - `.firstKey`: first launch, onto the empty YubiKey plugged in. Setup is done once it's on.
/// - `.moveFromThisMac`: the key on this Mac moves to a YubiKey and is removed from the Mac.
/// - `.spare`: your key on another YubiKey too, from its recovery phrase.
///
/// The secret keys stay in Rust: `key` is only a handle, dropped when the sheet closes. PINs
/// are passed straight on, one attempt per click, and cleared by the views after each attempt.
@MainActor
@Observable
final class YubiKeySetupModel {
    enum Purpose: Equatable {
        case firstKey
        case moveFromThisMac
        case spare
        /// Your YubiKey, erased because its Admin PIN was locked: the same key goes back (D9).
        case putBack
    }

    enum Step: Equatable {
        /// Waiting for an empty YubiKey to be plugged in.
        case waitForYubiKey
        case pin
        case adminPin
        case working
        /// First launch: the key is on the YubiKey and setup is saved; the sheet closes.
        case finished
        /// The spare YubiKey is ready, or your YubiKey works again (put back).
        case ready
        /// The key on this Mac is on the YubiKey now, and no longer on this Mac.
        case moved
        /// Writing to the YubiKey failed halfway.
        case partial
    }

    let purpose: Purpose
    private(set) var step: Step
    /// The YubiKey being set up now.
    private(set) var target: YubiKeyInfo?
    /// Said on the next screen, e.g. that the Admin PIN couldn't be changed.
    private(set) var note: String?
    /// On the waiting screen: the YubiKey plugged in can't be set up.
    private(set) var waitingProblem: String?
    /// On the waiting screen: that YubiKey, when erasing it would let Lacre set it up.
    private(set) var waitingOther: YubiKeyInfo?
    var problem: String?
    private(set) var pinAttemptsLeft: UInt8 = 3
    private(set) var adminPinAttemptsLeft: UInt8 = 3

    @ObservationIgnored private let key: NewKey
    /// The main key's and the encryption subkey's fingerprints.
    @ObservationIgnored private let fingerprints: [String]
    @ObservationIgnored private let source: SetupRecord.Source
    @ObservationIgnored private let isYours: (YubiKeyInfo) -> Bool
    @ObservationIgnored private let done: (SetupRecord) -> Void

    /// Put `key` (with these `fingerprints`) on `target`, or on the first empty YubiKey plugged
    /// in. `done` gets the setup to save (first key, move); a spare saves nothing.
    init(
        putting key: NewKey, fingerprints: [String], on target: YubiKeyInfo? = nil, purpose: Purpose,
        source: SetupRecord.Source = .madeByLacre, isYours: @escaping (YubiKeyInfo) -> Bool = { _ in false },
        done: @escaping (SetupRecord) -> Void = { _ in }
    ) {
        self.key = key
        self.fingerprints = fingerprints
        self.purpose = purpose
        self.source = source
        self.isYours = isYours
        self.done = done
        step = .waitForYubiKey
        if let target { use(target) }
    }

    // MARK: PINs on the YubiKey being set up

    /// Change the PIN of `target` (one attempt), then on to the Admin PIN.
    func changePin(current: String, new: String) async {
        guard let target else { return }
        problem = nil
        do {
            try await YubiKeys.changePin(ident: target.ident, current: current, new: new)
            note = nil
            step = .adminPin
        } catch let error as PinChangeError {
            switch error {
            case .Wrong(let left):
                pinAttemptsLeft = left
                problem = left == 0 ? nil : wrongPinText(left)
            case .Locked: pinAttemptsLeft = 0
            case .TooShort, .TooLong: problem = "PINs must be 6 to 127 characters."
            case .Busy: problem = Self.busy
            case .NotFound: problem = Self.unplugged
            case .Other(let detail): problem = Self.failed(detail)
            }
        } catch {
            problem = Self.failed(error.localizedDescription)
        }
    }

    /// Put the key on `target` and change its Admin PIN (one attempt). The user confirmed.
    func setUp(adminPin: String, newAdminPin: String) async {
        guard let target else { return }
        problem = nil
        step = .working
        do {
            try await YubiKeys.setUp(ident: target.ident, key: key, adminPin: adminPin, newAdminPin: newAdminPin)
            await keysAreOn(target)
        } catch let error as SetUpError {
            switch error {
            case .WrongAdminPin(let left):
                adminPinAttemptsLeft = left
                problem = left == 0 ? nil : wrongAdminPinText(left)
                step = .adminPin
            case .AdminPinLocked:
                adminPinAttemptsLeft = 0
                step = .adminPin
            case .AdminPinTooShort, .AdminPinTooLong:
                problem = "Admin PINs must be 8 to 127 characters."
                step = .adminPin
            case .NewPinTooShort, .NewPinTooLong, .Unfinished:
                problem = Self.failed(error.localizedDescription)
                step = .adminPin
            case .NotPossible(let reason):
                problem = Self.cantSetUp(reason)
                step = .adminPin
            case .Busy:
                problem = Self.busy
                step = .adminPin
            case .NotFound:
                problem = Self.unplugged
                step = .adminPin
            case .Partial:
                step = .partial
            case .AdminPinNotChanged:
                note = "Your key is on your YubiKey, but its Admin PIN wasn't changed. Change it in My Key."
                await keysAreOn(target)
            case .Other(let detail):
                problem = Self.failed(detail)
                step = .adminPin
            }
        } catch {
            problem = Self.failed(error.localizedDescription)
            step = .adminPin
        }
    }

    /// The key is on `target`: save the setup (first key, move) or say the spare is ready.
    private func keysAreOn(_ target: YubiKeyInfo) async {
        guard purpose != .spare else {
            step = .ready
            return
        }
        // Read it again: the setup records the YubiKey's key fingerprints. It was just locked
        // again (reset), so it may need a moment.
        var info: YubiKeyInfo?
        for attempt in 0..<4 where info?.hasKeys != true {
            if attempt > 0 { try? await Task.sleep(for: .milliseconds(500)) }
            info = (try? await YubiKeys.scan())?
                .compactMap { if case .ready(_, let info) = $0 { info } else { nil } }
                .first { $0.ident == target.ident }
        }
        let publicKey = Data(((try? key.publicKey()) ?? "").utf8)
        if let info, let own = try? matchOwnKey(data: publicKey, cardFingerprints: info.keyFingerprints) {
            let record = SetupRecord(yubiKey: info, key: own, source: purpose == .moveFromThisMac ? .movedFromThisMac : source, fromRecoveryPhrase: true)
            done(record)
            step =
                switch purpose {
                case .moveFromThisMac: .moved
                case .putBack: .ready
                case .firstKey, .spare: .finished
                }
        } else if purpose == .firstKey, let own = try? matchOwnKey(data: publicKey, cardFingerprints: fingerprints) {
            // The YubiKey said the keys are on it; its fingerprints are filled in when it's next
            // read (AppModel.yubiKeyStatusChanged).
            done(SetupRecord(yubiKey: target, key: own, source: source, fromRecoveryPhrase: true))
            step = .finished
        } else {
            // The key stays on this Mac until Lacre has read it back from the YubiKey.
            problem = purpose == .moveFromThisMac
                ? "Lacre couldn't read your key back from the YubiKey, so it's still on this Mac too."
                : "Lacre couldn't read your key back from the YubiKey."
            step = .partial
        }
    }

    // MARK: When it didn't work

    /// "Try Again" after a setup that didn't finish: the same key, from the Admin PIN step. The
    /// keys already on the YubiKey are this very key, so they may be written again (D8).
    func tryAgain() {
        problem = nil
        step = .adminPin
    }

    /// The YubiKey being set up was erased (D8): its PINs are the defaults again, so start over
    /// from the PIN, with the same key.
    func erased() {
        pinAttemptsLeft = 3
        adminPinAttemptsLeft = 3
        problem = nil
        note = "This YubiKey is erased. Its PIN is 123456 and its Admin PIN is 12345678 again."
        step = .pin
    }

    // MARK: Waiting for an empty YubiKey

    /// Follow what's plugged in while waiting for an empty YubiKey.
    func follow(_ readers: [ReaderState]) {
        guard step == .waitForYubiKey else { return }
        let others = readers
            .compactMap { if case .ready(_, let info) = $0 { info } else { nil } }
            .filter { !isYours($0) }
        if let empty = others.first(where: \.canBeSetUp) {
            waitingOther = nil
            use(empty)
        } else if let other = others.first {
            waitingProblem = Self.cantSetUp(other.setUp)
            // Not yours (filtered above): erasing it lets Lacre set it up (D8).
            let erasable = other.isYubiKey && (other.hasAnyKey || other.pinAttemptsLeft == 0 || other.adminPinAttemptsLeft == 0)
            waitingOther = erasable ? other : nil
        } else {
            waitingProblem = nil
            waitingOther = nil
        }
    }

    private func use(_ yubiKey: YubiKeyInfo) {
        target = yubiKey
        pinAttemptsLeft = yubiKey.pinAttemptsLeft
        adminPinAttemptsLeft = yubiKey.adminPinAttemptsLeft
        waitingProblem = nil
        problem = nil
        step = .pin
    }

    // MARK: Wording

    static let busy = busyText(.init(kind: .yubiKey))
    static let unplugged = unpluggedText(.init(kind: .yubiKey))

    private static func failed(_ detail: String) -> String { failedText(detail) }

    static func cantSetUp(_ reason: SetUpCheck) -> String {
        switch reason {
        case .possible: ""
        case .hasKeys: "This YubiKey already has keys. Lacre only puts your key on an empty YubiKey."
        case .notYubiKey: "Lacre can only set up YubiKeys."
        case .oldFirmware: "This YubiKey is too old for the keys Lacre makes. Lacre sets up YubiKey 5 (firmware 5.2.3 or later)."
        case .pinLocked: "This YubiKey's PIN is locked. Erase it in My Key, then Lacre can set it up."
        case .adminPinLocked: "This YubiKey's Admin PIN is locked. Erase it in My Key, then Lacre can set it up."
        }
    }
}

extension YubiKeySetupModel: Identifiable {}

#if DEBUG
    extension YubiKeySetupModel {
        /// Snapshots only (DebugSnapshots): show a step with made-up state. Sends nothing.
        func debugShow(
            _ step: Step, target: YubiKeyInfo? = nil, pinAttempts: UInt8 = 3, adminAttempts: UInt8 = 3,
            problem: String? = nil, waitingProblem: String? = nil, note: String? = nil
        ) {
            self.step = step
            if let target { self.target = target }
            pinAttemptsLeft = pinAttempts
            adminPinAttemptsLeft = adminAttempts
            self.problem = problem
            self.waitingProblem = waitingProblem
            self.note = note
        }
    }
#endif
