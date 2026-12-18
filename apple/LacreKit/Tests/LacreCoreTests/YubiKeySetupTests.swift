import Foundation
import Testing

@testable import LacreCore

/// The YubiKey setup's local checks (D8). Never touches a YubiKey.
struct YubiKeySetupTests {
    @Test func newPinChecksHappenBeforeSending() {
        #expect(checkNewPin(current: "123456", new: "246813", repeated: "246813", kind: .user) == nil)
        #expect(checkNewPin(current: "12345", new: "246813", repeated: "246813", kind: .user) == .length(min: 6, max: 127))
        #expect(checkNewPin(current: "123456", new: "246813", repeated: "246831", kind: .user) == .mismatch)
        #expect(checkNewPin(current: "123456", new: "123456", repeated: "123456", kind: .user) == nil)

        #expect(checkNewPin(current: "12345678", new: "a long admin pin", repeated: "a long admin pin", kind: .admin) == nil)
        #expect(checkNewPin(current: "12345678", new: "246813", repeated: "246813", kind: .admin) == .length(min: 8, max: 127))
        #expect(checkNewPin(current: "12345678", new: "12345678", repeated: "12345678", kind: .admin) == nil)
    }

    @Test func onlyEmptyYubiKeysCanBeSetUp() {
        #expect(SetupTests.yubiKey(signing: nil).canBeSetUp)
        #expect(!SetupTests.yubiKey(signing: "AB").canBeSetUp)
        #expect(SetupTests.yubiKey(signing: nil).isYubiKey)
        #expect(!SetupTests.yubiKey(ident: "2C97:12345678", signing: nil).isYubiKey)
    }

    /// Every key comes from a recovery phrase (D11): the same key is ready for a YubiKey.
    @Test func keyForAYubiKeyComesFromTheRecoveryPhrase() throws {
        let later = Date.now.addingTimeInterval(2 * 365 * 86_400)
        let key = MacKey.generate()
        #expect(throws: NewKeyError.self) { try key.makePublicKey(userId: "Ana Silva", expiresAt: later) }
        let armored = try key.makePublicKey(userId: "Ana Silva <ana@example.org>", expiresAt: later)
        let forYubiKey = try key.forYubikey(ownKey: armored)
        let keys = publicKeys(data: Data(try forYubiKey.publicKey().utf8))
        #expect(keys.count == 1)
        #expect(keys.first?.emails == ["ana@example.org"])
        #expect(keys.first?.fingerprint == key.fingerprints()[0])
    }
}
