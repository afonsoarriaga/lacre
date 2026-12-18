import Foundation

/// What Lacre remembers after setup: which YubiKey (or that the key is on this Mac), and the
/// user's public key. Nothing secret: the public key is meant to be shared.
public struct SetupRecord: Codable, Equatable, Sendable {
    public enum Source: String, Codable, Sendable {
        case yubiKeyLink, keysOpenpgpOrg, emailDomain, file
        /// Made from the keys on the device during setup (D12).
        case madeOnDevice
        /// Made by Lacre and put on an empty YubiKey (D8), from a recovery phrase (D11). In early
        /// test versions the copy was a file instead.
        case madeByLacre
        /// Made by Lacre on this Mac, or made again from the recovery phrase (D10).
        case madeOnThisMac
        /// Moved from this Mac to a YubiKey (D10). Its copy is the recovery phrase.
        case movedFromThisMac
    }

    /// Where the private keys are.
    public enum Place: String, Codable, Sendable {
        case yubiKey
        /// Locked by this Mac's Secure Enclave (D10); stored by `MacKeyStore`.
        case thisMac
    }

    /// Application identifier of the YubiKey, e.g. `0006:12345678`.
    public var yubiKeyIdent: String
    public var yubiKeySerial: UInt32
    /// Primary fingerprint of the user's key.
    public var fingerprint: String
    public var name: String?
    public var email: String?
    /// Armored public key.
    public var publicKey: String
    public var source: Source
    public var date: Date
    /// The YubiKey's key fingerprints. Optional: older setups don't have them;
    /// the app fills them in the next time it sees the YubiKey.
    public var signingFingerprint: String?
    public var decryptionFingerprint: String?
    /// `nil` in setups from before 0.3: a YubiKey.
    public var place: Place?
    /// Whether the key comes from a recovery phrase (D11), so it can be put on another YubiKey.
    /// `nil` in older setups.
    public var fromRecoveryPhrase: Bool?
    /// The device your keys were last seen on: the one from setup or a spare, a YubiKey or a
    /// Ledger. `nil` until Lacre sees one; then it's the one from setup.
    public var lastSeen: SeenDevice?

    public struct SeenDevice: Codable, Equatable, Sendable {
        /// "YubiKey 5", "Ledger", "Security Key".
        public var model: String
        public var serial: UInt32

        public init(model: String, serial: UInt32) {
            self.model = model
            self.serial = serial
        }

        /// The end of its serial number, as shown ("ending in 1234").
        public var serialSuffix: String { String(String(serial).suffix(4)) }
    }

    /// Whether the user has a recovery phrase for this key.
    public var hasRecoveryPhrase: Bool { isOnThisMac || fromRecoveryPhrase == true }

    /// Whether the private keys are on this Mac rather than a YubiKey.
    public var isOnThisMac: Bool { place == .thisMac }

    /// A key on this Mac, with its main key and encryption subkey `fingerprints` (D10).
    public init(onThisMac fingerprints: [String], key: OwnKeyInfo, source: Source, date: Date = .now) {
        yubiKeyIdent = ""
        yubiKeySerial = 0
        fingerprint = key.fingerprint
        name = key.name
        email = key.email
        publicKey = key.armored
        self.source = source
        self.date = date
        signingFingerprint = fingerprints.first
        decryptionFingerprint = fingerprints.last
        place = .thisMac
        fromRecoveryPhrase = true
    }

    /// A key on `yubiKey`. `fromRecoveryPhrase`: Lacre put it there from a recovery phrase.
    public init(
        yubiKey: YubiKeyInfo, key: OwnKeyInfo, source: Source, fromRecoveryPhrase: Bool = false, date: Date = .now
    ) {
        yubiKeyIdent = yubiKey.ident
        yubiKeySerial = yubiKey.serial
        fingerprint = key.fingerprint
        name = key.name
        email = key.email
        publicKey = key.armored
        self.source = source
        self.date = date
        signingFingerprint = yubiKey.signing.key?.fingerprint
        decryptionFingerprint = yubiKey.decryption.key?.fingerprint
        self.fromRecoveryPhrase = fromRecoveryPhrase ? true : nil
    }

    /// "Ana" from "Ana Silva", for "You're ready, Ana."
    public var firstName: String? {
        name?.split(separator: " ").first.map(String.init)
    }
}

extension SetupRecord.Source {
    public init(_ source: KeySource) {
        switch source {
        case .yubiKeyLink: self = .yubiKeyLink
        case .keysOpenpgpOrg: self = .keysOpenpgpOrg
        case .emailDomain: self = .emailDomain
        }
    }
}

/// Stores the `SetupRecord` as JSON in Application Support (inside the app's sandbox container).
public struct SetupStore: Sendable {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    /// Application Support/Lacre: in the folder the app shares with its Mail extension when there
    /// is one (D27), otherwise inside the app's sandbox container. Until the app has moved its data
    /// to the shared folder (`moveToSharedFolder`), it keeps using the old place.
    public static var directory: URL {
        guard let shared = sharedDirectory else { return ownDirectory }
        return exists(shared) || !hasFiles(ownDirectory) ? shared : ownDirectory
    }

    private static var ownDirectory: URL {
        URL.applicationSupportDirectory.appending(path: "Lacre", directoryHint: .isDirectory)
    }

    private static var sharedDirectory: URL? {
        guard MailLink.isShared,
            let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: MailLink.group)
        else { return nil }
        return group.appending(path: "Library/Application Support/Lacre", directoryHint: .isDirectory)
    }

    /// The first time the shared folder exists, the app moves its data there (D27). The files are
    /// copied to a new folder and checked; only then does that folder take the place of the
    /// shared one and are the old files removed. If anything fails, nothing changes and the app
    /// keeps using the old place. Call before loading anything.
    public static func moveToSharedFolder() throws {
        guard let shared = sharedDirectory, !exists(shared), hasFiles(ownDirectory) else { return }
        let fm = FileManager.default
        let old = ownDirectory
        let files = try fm.contentsOfDirectory(at: old, includingPropertiesForKeys: nil)
        let staging = shared.deletingLastPathComponent().appending(path: "Lacre (moving)", directoryHint: .isDirectory)
        try? fm.removeItem(at: staging)
        do {
            try fm.createDirectory(at: staging, withIntermediateDirectories: true)
            for file in files {
                let copy = staging.appending(path: file.lastPathComponent)
                try fm.copyItem(at: file, to: copy)
                guard fm.contentsEqual(atPath: file.path(percentEncoded: false), andPath: copy.path(percentEncoded: false))
                else { throw CocoaError(.fileWriteUnknown) }
            }
            try fm.moveItem(at: staging, to: shared)
        } catch {
            try? fm.removeItem(at: staging)
            throw error
        }
        for file in files {
            try? fm.removeItem(at: file)
        }
        try? fm.removeItem(at: old)
    }

    private static func exists(_ url: URL) -> Bool {
        FileManager.default.fileExists(atPath: url.path(percentEncoded: false))
    }

    private static func hasFiles(_ url: URL) -> Bool {
        !((try? FileManager.default.contentsOfDirectory(atPath: url.path(percentEncoded: false))) ?? []).isEmpty
    }

    public static var standard: SetupStore {
        SetupStore(url: directory.appending(path: "setup.json"))
    }

    public func load() -> SetupRecord? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder.lacre.decode(SetupRecord.self, from: data)
    }

    public func save(_ record: SetupRecord) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder.lacre.encode(record).write(to: url, options: .atomic)
    }

    public func delete() throws {
        if FileManager.default.fileExists(atPath: url.path(percentEncoded: false)) {
            try FileManager.default.removeItem(at: url)
        }
    }
}

extension JSONEncoder {
    static var lacre: JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return e
    }
}

extension JSONDecoder {
    static var lacre: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }
}
