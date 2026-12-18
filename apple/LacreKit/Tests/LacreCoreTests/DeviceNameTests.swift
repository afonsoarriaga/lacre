import Testing

@testable import LacreCore

struct DeviceNameTests {
    @Test func fromTheMakersCode() {
        #expect(DeviceName(ident: "0006:12345678").kind == .yubiKey)
        #expect(DeviceName(ident: "2C97:12345678").kind == .ledger)
        #expect(DeviceName(ident: "2c97:12345678").kind == .ledger)
        #expect(DeviceName(ident: "000F:00001234").kind == .nitrokey)
        #expect(DeviceName(ident: "F517:00001234") == .generic)
        #expect(DeviceName(ident: "nonsense") == .generic)
    }

    @Test func fromTheReader() {
        #expect(DeviceName(reader: "Yubico YubiKey OTP+FIDO+CCID").kind == .yubiKey)
        #expect(DeviceName(reader: "Ledger Nano S").kind == .ledger)
        #expect(DeviceName(reader: "Gemalto PC Twin Reader") == .generic)
    }

    @Test func words() {
        let ledger = DeviceName(kind: .ledger)
        #expect("My \(ledger.title)" == "My Ledger")
        #expect(ledger.touchTitle == "Confirm on your Ledger")
        #expect(ledger.setupApp == nil)
        let other = DeviceName.generic
        #expect("My \(other.title)" == "My Security Key")
        #expect("Plug in your \(other.name)" == "Plug in your security key")
        #expect("\(other.capitalized) PINs" == "Security key PINs")
        #expect(other.plural == "security keys")
        #expect(other.touchTitle == "Touch your security key")
        let yubiKey = DeviceName(kind: .yubiKey)
        #expect(yubiKey.touchTitle == "Touch your YubiKey")
        #expect(yubiKey.setupApp == "YubiKey Manager")
    }
}
