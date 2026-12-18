import Foundation
import Testing

@testable import LacreCore

/// The proofs on the channel between Mail's extension and the app (D27).
struct MailBridgeTests {
    @Test func proofsNeedTheSecretAndTheExactData() {
        let token = "secret", a = Data(repeating: 1, count: 32), b = Data(repeating: 2, count: 32)
        let code = MailBridge.mac(token, "lacre-app", a, b)
        #expect(MailBridge.validMAC(code, token, "lacre-app", a, b))
        #expect(!MailBridge.validMAC(code, "other", "lacre-app", a, b))
        #expect(!MailBridge.validMAC(code, token, "lacre-request", a, b))
        #expect(!MailBridge.validMAC(code, token, "lacre-app", b, a))
    }
}
