import Foundation

/// What the app knows about "your YubiKey" after a scan (UX §5, §6).
public enum YubiKeyStatus: Equatable, Sendable {
    /// Nothing scanned yet.
    case checking
    case notPluggedIn
    /// Another app holds it.
    case busy
    case ready(reader: String, yubiKey: YubiKeyInfo)
    /// A YubiKey without OpenPGP keys (or with the OpenPGP application turned off).
    case notSetUpForEncryption
    /// More than one YubiKey and no way to tell which one to use.
    case several(Int)
    /// Lacre is set up, and this YubiKey doesn't hold your keys (UX decision H).
    case different(YubiKeyInfo)
    case failed(String)

    /// Decide the status from a scan.
    ///
    /// - Parameter isMine: once set up, whether a YubiKey holds your keys. Any YubiKey that does
    ///   is yours (a backup with the same keys works without setup) and wins over others.
    public init(readers: [ReaderState], scanError: ScanError?, isMine: ((YubiKeyInfo) -> Bool)?) {
        if let scanError {
            switch scanError {
            case .NoReaders: self = .notPluggedIn
            case .NoService: self = .failed("The smart card service isn't running.")
            case .Other(let detail): self = .failed(detail)
            }
            return
        }

        let cards = readers.compactMap { state -> (String, YubiKeyInfo)? in
            if case .ready(let reader, let info) = state { (reader, info) } else { nil }
        }
        if let isMine {
            if let (reader, info) = cards.first(where: { isMine($0.1) }) {
                self = .ready(reader: reader, yubiKey: info)
                return
            }
            if cards.count == 1 {
                self = .different(cards[0].1)
                return
            }
        }
        if cards.count == 1 {
            let (reader, info) = cards[0]
            self = info.hasKeys ? .ready(reader: reader, yubiKey: info) : .notSetUpForEncryption
            return
        }
        if cards.count > 1 {
            self = .several(cards.count)
            return
        }
        if readers.contains(where: { if case .busy = $0 { true } else { false } }) {
            self = .busy
        } else if readers.contains(where: { if case .notOpenPgp = $0 { true } else { false } }) {
            self = .notSetUpForEncryption
        } else if case .failed(_, let detail)? = readers.first(where: {
            if case .failed = $0 { true } else { false }
        }) {
            self = .failed(detail)
        } else {
            self = .notPluggedIn
        }
    }

    /// Matching by the YubiKey's identity only (tests, and callers without your key).
    public init(readers: [ReaderState], scanError: ScanError?, expectedIdent: String?) {
        self.init(readers: readers, scanError: scanError, isMine: expectedIdent.map { ident in { $0.ident == ident } })
    }

    /// Any reader is busy: worth scanning again soon (UX §5: "It retries automatically").
    public static func anyBusy(_ readers: [ReaderState]) -> Bool {
        readers.contains { if case .busy = $0 { true } else { false } }
    }
}
