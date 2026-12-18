import Foundation
import Testing

@testable import LacreCore

/// What Lacre tells Mail about a signed email (D27), with the fixed test keys.
struct MailResultTests {
    static func signedEmail(from: String? = nil) throws -> Data {
        let url = DetectTests.fixtures.deletingLastPathComponent().appending(path: "email/signed.eml")
        var text = String(decoding: try Data(contentsOf: url), as: UTF8.self)
        if let from {
            text = text.replacingOccurrences(of: "From: Lacre Test rsa <rsa@test.invalid>", with: "From: \(from)")
        }
        return Data(text.utf8)
    }

    static func result(_ email: Data) throws -> MailResult {
        let fp = try SetupTests.fingerprint("cv25519")
        let own = try matchOwnKey(data: try DetectTests.fixture("cv25519/public.asc"), cardFingerprints: [fp])
        let setup = SetupRecord(yubiKey: SetupTests.yubiKey(signing: fp), key: own, source: .file)
        var contacts: [Contact] = []
        _ = contacts.add([try ContactTests.key("rsa")], ownFingerprint: setup.fingerprint)
        let opened = try checkSignedMessage(input: email, ownKey: setup.publicKey, contacts: contacts.map(\.publicKey))
        return MailResult.make(opened, outer: email, setup: setup, contacts: contacts, encrypted: false)
    }

    /// Mail checks the From address against the signer's addresses itself: Lacre must give it
    /// the key's addresses, and a warning whenever Mail will find no match (Mail stops when it
    /// would warn without one).
    @Test func fromAddressAndSignerAgree() throws {
        let fine = try Self.result(try Self.signedEmail())
        #expect(fine.signers.count == 1)
        #expect(fine.signers[0].emails.contains("rsa@test.invalid"))
        #expect(fine.fromWarning == nil)
        #expect(fine.signers[0].senderOnKey && fine.signers[0].address == "rsa@test.invalid")

        let other = try Self.result(try Self.signedEmail(from: "Someone <someone@test.invalid>"))
        #expect(other.signers.count == 1)
        #expect(!other.signers[0].emails.contains("someone@test.invalid"))
        #expect(other.fromWarning?.contains("someone@test.invalid") == true)
        #expect(!other.signers[0].senderOnKey && other.signers[0].address == "rsa@test.invalid")
    }

    /// Mail hands over one email with CRLF one time and LF the next, and cuts what Lacre gives
    /// back where the copy's headers end: the rebuilt email is refitted to each copy.
    @Test func refitToAnotherCopy() throws {
        let lf = Data(String(decoding: try Self.signedEmail(), as: UTF8.self).replacingOccurrences(of: "\r\n", with: "\n").utf8)
        let crlf = Data(String(decoding: lf, as: UTF8.self).replacingOccurrences(of: "\n", with: "\r\n").utf8)
        func headerEnd(_ d: Data) -> Int? {
            (d.range(of: Data("\r\n\r\n".utf8)) ?? d.range(of: Data("\n\n".utf8))).map { $0.upperBound - d.startIndex }
        }
        let rebuilt = try Self.result(lf).email
        #expect(headerEnd(rebuilt) == headerEnd(lf))

        let refitted = RebuiltEmail.refit(rebuilt, to: crlf)
        #expect(headerEnd(refitted) == headerEnd(crlf))
        let text = String(decoding: refitted, as: UTF8.self)
        #expect(text.contains("Content-Type: multipart/mixed"))
        #expect(!text.replacingOccurrences(of: "\r\n", with: "").contains("\n"))
        // The text ends with a line break of its own, before the boundary's: files show below it.
        #expect(text.replacingOccurrences(of: "\r\n", with: "\n").contains("Please check the numbers.\n\n--lacre-"))

        let back = RebuiltEmail.refit(refitted, to: lf)
        #expect(headerEnd(back) == headerEnd(lf))
        #expect(!String(decoding: back, as: UTF8.self).contains("\r"))
    }

    /// A name can't pass for another address in the headers Mail gets (security review, 2026-12).
    @Test func namesAreQuoted() {
        #expect(RebuiltEmail.displayName("Alice <alice@bank.example>, x") == "\"Alice <alice@bank.example>, x\"")
        #expect(RebuiltEmail.displayName("Say \"hi\"") == "\"Say \\\"hi\\\"\"")
        #expect(RebuiltEmail.displayName("Olá").hasPrefix("=?utf-8?B?"))
    }
}
