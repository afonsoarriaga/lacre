import LacreCore
import Foundation
import Observation

/// First-launch setup (UX §2): plug in → read the YubiKey → find the key → "You're ready".
@Observable
final class SetupModel {
    enum Step: Equatable {
        case waiting
        case reading
        case finding
        case done(SetupRecord)
        case notFound
        case offline
        case serviceDown
        /// A dropped key that isn't this YubiKey's.
        case wrongKey
        case privateKey
        case notAKey
        /// The YubiKey has no keys for decrypting and signing.
        case noKeys
        case busy
        case several
        case failed(String)
    }

    private(set) var step: Step = .reading
    /// The YubiKey being set up, once read.
    private(set) var yubiKey: YubiKeyInfo?

    @ObservationIgnored private let save: (SetupRecord) throws -> Void
    @ObservationIgnored private let finder: KeyFinder
    @ObservationIgnored private var findTask: Task<Void, Never>?

    /// Files bigger than this can't be a key file.
    private static let maxKeyFileBytes = 4 * 1024 * 1024

    init(finder: KeyFinder = .live, save: @escaping (SetupRecord) throws -> Void) {
        self.finder = finder
        self.save = save
    }

    /// While a sheet that makes a key or takes its recovery phrase is open (D11): a YubiKey
    /// plugged in or out meanwhile doesn't change the screen behind it.
    var isInSheet = false

    /// Follow the YubiKey as it is plugged in, unplugged or held by another app.
    func update(_ status: YubiKeyStatus) {
        if case .done = step { return }
        if isInSheet { return }
        switch status {
        case .checking:
            if yubiKey == nil { step = .reading }
        case .notPluggedIn:
            reset(to: .waiting)
        case .busy:
            // Once the YubiKey has been read, setup doesn't need it any more.
            if yubiKey == nil { step = .busy }
        case .several:
            reset(to: .several)
        case .notSetUpForEncryption:
            reset(to: .noKeys)
        case .failed(let detail):
            if yubiKey == nil { step = .failed(detail) }
        case .ready(_, let info), .different(let info):
            if info.ident == yubiKey?.ident, step != .reading, step != .waiting { return }
            yubiKey = info
            findKey()
        }
    }

    /// Look the key up on the network ("Try Again" too).
    func findKey() {
        guard let yubiKey else { return }
        findTask?.cancel()
        step = .finding
        findTask = Task {
            let outcome = await finder.find(for: yubiKey)
            guard !Task.isCancelled, self.yubiKey?.ident == yubiKey.ident else { return }
            switch outcome {
            case .found(let key, let source):
                finish(SetupRecord(yubiKey: yubiKey, key: key, source: .init(source)))
            case .notFound: step = .notFound
            case .offline: step = .offline
            case .serviceDown: step = .serviceDown
            }
        }
    }

    /// A key file the user dropped or chose.
    func useKeyFile(_ url: URL) {
        guard let yubiKey else { return }
        findTask?.cancel()
        let data = Self.read(url)
        do {
            let key = try matchOwnKey(data: data ?? Data(), cardFingerprints: yubiKey.keyFingerprints)
            finish(SetupRecord(yubiKey: yubiKey, key: key, source: .file))
        } catch OwnKeyError.NotThisYubiKey {
            step = .wrongKey
        } catch OwnKeyError.PrivateKey {
            step = .privateKey
        } catch OwnKeyError.NoCardKeys {
            step = .noKeys
        } catch {
            step = .notAKey
        }
    }

    /// What "Make Your Public Key" did (UX §2, D12).
    enum MakeKeyResult: Equatable {
        case done
        /// Wrong PIN: try again (or not: `attemptsLeft` may be 0).
        case wrongPin(attemptsLeft: UInt8)
        case problem(String)
    }

    /// Whether setup can make the key from this device: it has a signing key, and doesn't want
    /// the PIN before every signature (making a key takes several).
    var canMakeKey: Bool {
        guard let yubiKey else { return false }
        return yubiKey.signing.key != nil && !yubiKey.signingPinEveryTime && yubiKey.pinAttemptsLeft > 0
    }

    /// Make the public key on the device for "Name <email>": one PIN attempt, then setup is done
    /// with it. The key lasts as long as a renewal (2 years).
    func makeKey(name: String, email: String, pin: String, expiresAt: Date, onTouch: @escaping @Sendable () -> Void)
        async -> MakeKeyResult
    {
        guard let yubiKey else { return .problem("Plug your security key back in.") }
        let device = yubiKey.deviceName
        let name = name.trimmingCharacters(in: .whitespaces)
        let email = email.trimmingCharacters(in: .whitespaces)
        let userId = name.isEmpty ? "<\(email)>" : "\(name) <\(email)>"
        findTask?.cancel()
        do {
            let armored = try await YubiKeys.makeMyKey(
                ident: yubiKey.ident, pin: pin, userId: userId, expiresAt: expiresAt, onTouch: onTouch)
            let key = try matchOwnKey(data: Data(armored.utf8), cardFingerprints: yubiKey.keyFingerprints)
            finish(SetupRecord(yubiKey: yubiKey, key: key, source: .madeOnDevice))
            return .done
        } catch let error as OperationError {
            switch error {
            case .WrongPin(let left): return .wrongPin(attemptsLeft: left)
            case .PinLocked: return .wrongPin(attemptsLeft: 0)
            case .PinTooShort: return .problem("\(device.capitalized) PINs have at least 6 characters.")
            case .PinTooLong(let max): return .problem("That PIN is too long. Your \(device.name)'s PIN has at most \(max) characters.")
            case .Busy: return .problem(busyText(device))
            case .NotFound: return .problem("Your \(device.name) was unplugged. Plug it back in and try again.")
            case .TouchTimeout: return .problem(device.kind == .ledger ? "You didn't confirm on your Ledger in time." : "Your \(device.name) wasn't touched in time.")
            case .PinEverySignature: return .problem("Your \(device.name) asks for the PIN before every signature, so Lacre can't make your key on it.")
            case .KeyMismatch: return .problem("Your \(device.name) doesn't have a signing key.")
            case .Damaged(let detail), .Other(let detail): return .problem("Something went wrong. Nothing was changed. This detail helps: \(detail)")
            }
        } catch {
            return .problem("Something went wrong. Nothing was changed. This detail helps: \(error.localizedDescription)")
        }
    }

    /// A key from a recovery phrase is on this Mac or on the empty YubiKey (D10, D11).
    func useNewKey(_ record: SetupRecord) {
        findTask?.cancel()
        finish(record)
    }

    /// The steps where dropping or choosing a key file makes sense.
    var acceptsKeyFile: Bool {
        switch step {
        case .notFound, .offline, .serviceDown, .wrongKey, .privateKey, .notAKey: yubiKey != nil
        default: false
        }
    }

    private func finish(_ record: SetupRecord) {
        do {
            try save(record)
            step = .done(record)
        } catch {
            step = .failed(error.localizedDescription)
        }
    }

    private func reset(to step: Step) {
        findTask?.cancel()
        yubiKey = nil
        self.step = step
    }

    private static func read(_ url: URL) -> Data? {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize,
            size <= maxKeyFileBytes
        else { return nil }
        return try? Data(contentsOf: url)
    }
}
