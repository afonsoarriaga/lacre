import Foundation
import Testing

@testable import LacreCore

/// Exercises the Rust core through the generated Swift bindings, with fixed GnuPG vectors.
/// These tests never touch a YubiKey (no calls to `scanYubikeys`).
struct DetectTests {
    /// testdata/gnupg at the repository root.
    static let fixtures = URL(filePath: #filePath)
        .deletingLastPathComponent()  // LacreCoreTests
        .deletingLastPathComponent()  // Tests
        .deletingLastPathComponent()  // LacreKit
        .deletingLastPathComponent()  // apple
        .deletingLastPathComponent()  // repo root
        .appending(path: "testdata/gnupg")

    static func fixture(_ path: String) throws -> Data {
        try Data(contentsOf: fixtures.appending(path: path))
    }

    @Test func coreIsLinked() {
        #expect(!coreVersion().isEmpty)
    }

    @Test func encryptedMessage() throws {
        let detected = detect(input: try Self.fixture("cv25519/encrypted.asc"))
        guard case .encrypted(let recipients, let passwordProtected, let armored) = detected else {
            Issue.record("expected .encrypted, got \(detected)")
            return
        }
        #expect(recipients.count == 1)
        #expect(!passwordProtected)
        #expect(armored)
    }

    /// Emails (testdata/email): seen through to what they carry; a signed one shows its contents.
    @Test func emails() throws {
        let email = { (name: String) in
            try Data(contentsOf: Self.fixtures.deletingLastPathComponent().appending(path: "email/\(name)"))
        }
        guard case .encrypted(_, _, armored: true) = detect(input: try email("encrypted.eml")) else {
            Issue.record("expected an encrypted email")
            return
        }
        guard case .signed = detect(input: try email("signed.eml")) else {
            Issue.record("expected a signed email")
            return
        }
        let me = try String(decoding: Self.fixture("cv25519/public.asc"), as: UTF8.self)
        let ana = try String(decoding: Self.fixture("rsa/public.asc"), as: UTF8.self)
        let opened = try checkSignedMessage(input: try email("signed.eml"), ownKey: me, contacts: [ana])
        guard case .good(signer: .contact(index: 0), _, _) = opened.signature else {
            Issue.record("expected a good signature by contact 0, got \(opened.signature)")
            return
        }
        #expect(opened.email?.subject == "Minutes")
        #expect(opened.email?.from.first?.email == "rsa@test.invalid")
        #expect(opened.email?.attachments.map(\.name) == ["minutes.bin"])
    }

    @Test func publicKey() throws {
        let detected = detect(input: try Self.fixture("cv25519/public.asc"))
        guard case .publicKeys(let keys) = detected, let key = keys.first else {
            Issue.record("expected .publicKeys, got \(detected)")
            return
        }
        let expected = try String(decoding: Self.fixture("cv25519/fingerprint.txt"), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        #expect(key.fingerprint == expected)
        #expect(key.name == "Lacre Test cv25519")
        #expect(key.email == "cv25519@test.invalid")
    }

    @Test func signaturesAndText() throws {
        guard case .signed(readable: true, _) = detect(input: try Self.fixture("cv25519/clearsigned.asc")) else {
            Issue.record("expected readable signed message")
            return
        }
        guard case .detachedSignature = detect(input: try Self.fixture("rsa/plain.txt.sig.asc")) else {
            Issue.record("expected detached signature")
            return
        }
        #expect(detect(input: Data("Hello Ana".utf8)) == .plainText)
        #expect(detect(input: Data()) == .unrecognized)
        #expect(detect(input: try Self.fixture("rsa/secret-TEST-ONLY.asc")) == .privateKey)
    }

    @Test func damaged() {
        let input = Data("-----BEGIN PGP MESSAGE-----\n\nnope\n-----END PGP MESSAGE-----\n".utf8)
        #expect(detect(input: input) == .damaged(kind: .message))
    }

    @Test func groupedFingerprintFormat() {
        #expect(
            groupedFingerprint(hex: "08E3887DEE4EE816B69B349521D120C04DEB4FA9")
                == "08E3 887D EE4E E816 B69B  3495 21D1 20C0 4DEB 4FA9")
    }
}
