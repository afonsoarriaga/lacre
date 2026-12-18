import Foundation
import Testing

@testable import LacreCore

struct LacreContactTests {
    /// A defaults suite of its own, emptied after the test.
    private func withDefaults(_ body: (UserDefaults) -> Void) {
        let name = "lacre-contact-tests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: name)!
        body(defaults)
        defaults.removePersistentDomain(forName: name)
    }

    /// Fails once the key expires (December 2028): ship a renewed copy before then.
    @Test func theKeyIsLacresAndCanBeEncryptedTo() throws {
        let key = try #require(publicKeys(data: Data(LacreContact.publicKey.utf8)).first)
        #expect(key.fingerprint == LacreContact.fingerprint)
        #expect(key.emails == ["support@lacre.cc"])
        #expect(Contact(key: key).canEncrypt)
    }

    @Test func addedOnceAndVerified() {
        withDefaults { defaults in
            var contacts: [Contact] = []
            #expect(LacreContact.addOnce(to: &contacts, ownFingerprint: nil, defaults: defaults))
            #expect(contacts.count == 1)
            #expect(contacts.first?.verified == true)
            #expect(contacts.first?.source == .lacre)
            // Deleted, it doesn't come back.
            contacts.removeAll()
            #expect(!LacreContact.addOnce(to: &contacts, ownFingerprint: nil, defaults: defaults))
            #expect(contacts.isEmpty)
            // Delete All Data: as if just installed.
            LacreContact.forget(defaults: defaults)
            #expect(LacreContact.addOnce(to: &contacts, ownFingerprint: nil, defaults: defaults))
        }
    }

    @Test func aContactAddedByHandIsLeftAsItIs() throws {
        let key = try #require(publicKeys(data: Data(LacreContact.publicKey.utf8)).first)
        withDefaults { defaults in
            var contacts = [Contact(key: key, source: .file)]
            #expect(!LacreContact.addOnce(to: &contacts, ownFingerprint: nil, defaults: defaults))
            #expect(contacts.count == 1)
            #expect(contacts.first?.verified == false)
            #expect(contacts.first?.source == .file)
        }
    }
}
