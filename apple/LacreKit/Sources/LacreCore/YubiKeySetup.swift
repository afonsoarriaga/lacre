import Foundation

/// Putting a key on an empty YubiKey (UX §6a, D8): checks before anything is sent, and async
/// wrappers for the calls that block on the YubiKey.

/// Which PIN of the YubiKey.
public enum PinKind: Sendable {
    /// The PIN you type to read and sign.
    case user
    /// The Admin PIN, needed to set up the YubiKey.
    case admin

    /// The OpenPGP card's minimum length.
    public var minLength: Int { self == .user ? 6 : 8 }
    public static let maxLength = 127
}

/// Why a new PIN can't be sent (checked locally, so it costs no attempt).
public enum NewPinProblem: Equatable, Sendable {
    /// The current or new PIN is too short or too long.
    case length(min: Int, max: Int)
    case mismatch
}

/// Check a PIN change before sending it: lengths and the repeated new PIN. Keeping the factory
/// PIN (123456, 12345678) is the user's choice.
public func checkNewPin(current: String, new: String, repeated: String, kind: PinKind) -> NewPinProblem? {
    let valid = kind.minLength...PinKind.maxLength
    guard valid.contains(current.count), valid.contains(new.count) else {
        return .length(min: kind.minLength, max: PinKind.maxLength)
    }
    guard new == repeated else { return .mismatch }
    return nil
}

extension YubiKeyInfo {
    /// An empty YubiKey 5 that Lacre can set up (D8).
    public var canBeSetUp: Bool { setUp == .possible }

    /// A YubiKey (not a Ledger or another card): Change Admin PIN is offered for these.
    public var isYubiKey: Bool { deviceName.kind == .yubiKey }

    /// Any OpenPGP key on it, in any slot.
    public var hasAnyKey: Bool { hasKeys || authentication.key != nil }
}

extension YubiKeys {
    /// Put `key` on the empty YubiKey `ident` and change its Admin PIN: one Admin PIN attempt.
    /// Throws `SetUpError`.
    public static func setUp(ident: String, key: NewKey, adminPin: String, newAdminPin: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            try setUpYubikey(ident: ident, key: key, adminPin: adminPin, newAdminPin: newAdminPin)
        }.value
    }

    /// Change the Admin PIN: exactly one attempt. Throws `SetUpError`.
    public static func changeAdminPin(ident: String, current: String, new: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.changeAdminPin(ident: ident, current: current, new: new)
        }.value
    }

    /// Unlock the locked PIN with the Admin PIN and set `newPin` (D9): exactly one Admin PIN
    /// attempt. Throws `SetUpError`.
    public static func unlockPin(ident: String, adminPin: String, newPin: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.unlockPin(ident: ident, adminPin: adminPin, newPin: newPin)
        }.value
    }

    /// Erase your own YubiKey so `key` (from the recovery phrase) can be put back on it (D9):
    /// only when it holds exactly `key` and its Admin PIN is locked. Throws `SetUpError`.
    public static func eraseToRestore(ident: String, key: NewKey) async throws {
        try await Task.detached(priority: .userInitiated) {
            try LacreCore.eraseToRestore(ident: ident, key: key)
        }.value
    }

    /// Erase the YubiKey's OpenPGP keys (D8): `adminPin` typed once, or `nil` when it is
    /// locked. `ownKey`: a YubiKey that can decrypt for it is refused. Throws `EraseError`.
    public static func erase(ident: String, adminPin: String?, ownKey: String?) async throws {
        try await Task.detached(priority: .userInitiated) {
            try eraseYubikey(ident: ident, adminPin: adminPin, ownKey: ownKey)
        }.value
    }
}
