import Foundation

/// What to call the device that holds the keys (UX §1): "YubiKey", "Ledger", or "security key"
/// for any other OpenPGP card. Known from the maker's code at the start of the card's identity
/// ("0006:…" is Yubico, "2C97:…" Ledger), or else from the reader's name.
public struct DeviceName: Equatable, Hashable, Sendable {
    public enum Kind: Sendable {
        case yubiKey, ledger, nitrokey, other
    }

    public let kind: Kind

    public init(kind: Kind) {
        self.kind = kind
    }

    /// Any other OpenPGP card.
    public static let generic = DeviceName(kind: .other)

    /// From a card identity such as `0006:12345678`.
    public init(ident: String) {
        let maker = ident.split(separator: ":").first.flatMap { UInt16($0, radix: 16) }
        switch maker {
        case 0x0006: kind = .yubiKey
        case 0x2C97: kind = .ledger
        case 0x000F: kind = .nitrokey
        default: kind = .other
        }
    }

    /// From a reader's name, for cards that can't be read yet (busy, or without OpenPGP).
    public init(reader: String) {
        let name = reader.lowercased()
        if name.contains("yubikey") || name.contains("yubico") {
            kind = .yubiKey
        } else if name.contains("ledger") {
            kind = .ledger
        } else if name.contains("nitrokey") {
            kind = .nitrokey
        } else {
            kind = .other
        }
    }

    /// In a sentence: "your YubiKey", "your Ledger", "your security key".
    public var name: String {
        switch kind {
        case .yubiKey: "YubiKey"
        case .ledger: "Ledger"
        case .nitrokey: "Nitrokey"
        case .other: "security key"
        }
    }

    /// In a title or label: "My Key", "My Security Key".
    public var title: String {
        kind == .other ? "Security Key" : name
    }

    /// At the start of a sentence: "Security key PINs have…".
    public var capitalized: String {
        kind == .other ? "Security key" : name
    }

    /// "YubiKeys", "Ledgers", "security keys".
    public var plural: String {
        name + "s"
    }

    /// The maker's app, where its PIN can be unlocked.
    public var setupApp: String? {
        switch kind {
        case .yubiKey: "YubiKey Manager"
        case .nitrokey: "Nitrokey App"
        case .ledger, .other: nil
        }
    }

    /// The hardware moment for touch (UX §5): YubiKeys and Nitrokeys are touched; a Ledger asks
    /// you to confirm on its screen.
    public var touchTitle: String {
        kind == .ledger ? "Confirm on your Ledger" : "Touch your \(name)"
    }
}

extension YubiKeyInfo {
    public var deviceName: DeviceName { DeviceName(ident: ident) }
}

extension SetupRecord {
    /// The device used at setup. A key on this Mac (D10) says "YubiKey" in the few sentences
    /// about plugging one in; the screens about the key itself say "this Mac".
    public var deviceName: DeviceName { isOnThisMac ? DeviceName(kind: .yubiKey) : DeviceName(ident: yubiKeyIdent) }
}

extension ReaderState {
    /// What's in this reader: from the card when it could be read, otherwise from the reader.
    public var deviceName: DeviceName {
        switch self {
        case .ready(_, let info): info.deviceName
        case .busy(let reader), .empty(let reader), .notOpenPgp(let reader), .failed(let reader, _):
            DeviceName(reader: reader)
        }
    }

    public var hasCard: Bool {
        if case .empty = self { false } else { true }
    }
}
