import CryptoKit
import Foundation
import Testing

@testable import LacreCore

/// A key on this Mac (D10). The Secure Enclave and Touch ID are never used here: the same HPKE
/// sealing is tested with a software P-256 key.
struct MacKeyTests {
    static let ana = "Ana Silva <ana@example.org>"
    static let inTwoYears = Date.now.addingTimeInterval(2 * 365 * 86_400)

    @Test func sealedSecretOpensOnlyWithItsKey() throws {
        let key = MacKey.generate()
        let lock = P256.KeyAgreement.PrivateKey()
        let locked = try MacKeyLock.seal(key, to: lock.publicKey, enclaveKey: Data("handle".utf8))
        #expect(locked.fingerprints == key.fingerprints())
        #expect(!locked.sealed.isEmpty)
        // Nothing of the secret or the phrase is stored in the clear.
        let stored = try JSONEncoder.lacre.encode(locked)
        #expect(stored.range(of: key.secret()) == nil)
        #expect(!String(decoding: stored, as: UTF8.self).contains(key.phrase()))

        let opened = try MacKeyLock.open(locked, with: lock)
        #expect(opened.fingerprints() == key.fingerprints())
        #expect(throws: (any Error).self) { try MacKeyLock.open(locked, with: P256.KeyAgreement.PrivateKey()) }
    }

    @Test func storeSavesLoadsAndDeletes() throws {
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = MacKeyStore(url: dir.appending(path: "mac-key.json"))
        #expect(store.load() == nil)
        let locked = try MacKeyLock.seal(
            MacKey.generate(), to: P256.KeyAgreement.PrivateKey().publicKey, enclaveKey: Data([1, 2, 3]))
        try store.save(locked)
        #expect(store.load() == locked)
        let mode = try FileManager.default.attributesOfItem(atPath: store.url.path(percentEncoded: false))[.posixPermissions]
        #expect((mode as? NSNumber)?.intValue == 0o600)
        try store.delete()
        #expect(store.load() == nil)
    }

    @Test func phraseGivesTheSameKeyBack() throws {
        let key = MacKey.generate()
        #expect(key.phrase().split(separator: " ").count == 24)
        let again = try MacKey.fromPhrase(phrase: key.phrase().uppercased())
        #expect(again.fingerprints() == key.fingerprints())
        #expect(throws: PhraseError.WordCount(count: 3)) { try MacKey.fromPhrase(phrase: "abandon ability able") }
    }

    @Test func setupRecordOnThisMac() throws {
        let key = MacKey.generate()
        let armored = try key.makePublicKey(userId: Self.ana, expiresAt: Self.inTwoYears)
        let own = try matchOwnKey(data: Data(armored.utf8), cardFingerprints: key.fingerprints())
        let record = SetupRecord(onThisMac: key.fingerprints(), key: own, source: .madeOnThisMac)
        #expect(record.isOnThisMac)
        #expect(record.fingerprint == key.fingerprints()[0])
        #expect(record.decryptionFingerprint == key.fingerprints()[1])
        #expect(record.email == "ana@example.org")
        #expect(record.hasRecoveryPhrase)

        // Saved and loaded; setups from before 0.3 (no place) are YubiKeys.
        let dir = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = SetupStore(url: dir.appending(path: "setup.json"))
        try store.save(record)
        #expect(store.load()?.isOnThisMac == true)
        var old = record
        old.place = nil
        try store.save(old)
        #expect(store.load()?.isOnThisMac == false)

        // On a YubiKey: a recovery phrase only if Lacre put it there from one (D11). Setups from
        // from early test versions have none.
        let yubiKey = SetupTests.yubiKey(signing: key.fingerprints()[0])
        #expect(SetupRecord(yubiKey: yubiKey, key: own, source: .madeByLacre, fromRecoveryPhrase: true).hasRecoveryPhrase)
        let brought = SetupRecord(yubiKey: yubiKey, key: own, source: .keysOpenpgpOrg)
        #expect(!brought.hasRecoveryPhrase)
        try store.save(brought)
        #expect(store.load()?.hasRecoveryPhrase == false)
    }

    @Test func decryptsAndWritesWithTheKey() async throws {
        let key = MacKey.generate()
        let ownKey = try key.makePublicKey(userId: Self.ana, expiresAt: Self.inTwoYears)
        let message = try encryptMessage(text: "hello", ownKey: ownKey, recipients: [])
        let opened = try await MacKeys.decrypt(key, input: Data(message.utf8), ownKey: ownKey, contacts: [])
        #expect(String(decoding: opened.text, as: UTF8.self).hasPrefix("hello"))
        let signed = try await MacKeys.write(key, text: "hi", ownKey: ownKey, recipients: [], encrypt: false)
        let checked = try checkSignedMessage(input: Data(signed.utf8), ownKey: ownKey, contacts: [])
        guard case .good(signer: .you, _, _) = checked.signature else {
            Issue.record("expected a good signature by you, got \(checked.signature)")
            return
        }
    }

    @Test func findsTheKeyByFingerprint() async throws {
        let fp = try SetupTests.fingerprint("cv25519")
        let finder = SetupTests.finder([
            "https://keys.openpgp.org/vks/v1/by-fingerprint/\(fp)": .success(
                (try DetectTests.fixture("cv25519/public.asc"), 200))
        ])
        guard case .found(let key, .keysOpenpgpOrg) = await finder.find(fingerprints: [fp]) else {
            Issue.record("expected the key on keys.openpgp.org")
            return
        }
        #expect(key.fingerprint == fp)
    }
}
