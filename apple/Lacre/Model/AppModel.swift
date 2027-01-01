import AppKit
import LacreCore
import Foundation
import Observation

/// App-wide state: the four sections (UX §1), the YubiKey, setup, contacts and the current
/// YubiKey operation.
@Observable
final class AppModel {
    /// The sidebar (UX §1). The order is the ⌘1–⌘4 order.
    enum Section: Int, CaseIterable, Identifiable {
        case read = 1, compose, contacts, yubiKey
        var id: Int { rawValue }
    }

    /// What Read shows (UX §3).
    enum Content: Equatable {
        case empty
        case reading
        case detected(DetectedInput, fileName: String?)
        case notForYou(recipients: [String])
        case opened(Opened)
        /// A file over the size limit.
        case tooBig(fileName: String)
    }

    /// Keys that were dropped or pasted, waiting in Contacts for "Add to Contacts".
    struct DroppedKeys: Equatable {
        var keys: [ContactKey]
        var data: Data
    }

    /// A decrypted or checked message (UX §3.3). Cleared with the window (UX decision G).
    struct Opened: Equatable {
        enum Finding: Equatable {
            case idle, searching, notFound, offline, serviceDown
        }

        var text: String
        /// The exact bytes, for checking the signature again.
        var data: Data
        var signature: SignatureResult
        var signatures: [Data]
        var decrypted: Bool
        var finding = Finding.idle
        /// The contacts' fingerprints in the order the signature was checked against, so the
        /// result keeps pointing at the right person if contacts change meanwhile.
        var checkedAgainst: [String]
        /// Set for files: a decrypted file (saved only where you choose), or a file checked
        /// against its signature.
        var file: OpenedFile?
        /// Set for emails (UX §3.3a): `text` is the email's text, `data` what was signed.
        var email: EmailContent?
        /// Set for archives (several files, or a message with files; D18): `text` is the
        /// message in it, if any.
        var archive: ArchiveContent? = nil
    }

    struct OpenedFile: Equatable {
        /// The name to show and to suggest when saving.
        var name: String
        /// Checked against a separate signature (nothing was decrypted).
        var checkedSignature: Bool
    }

    /// Compose's result (UX §4 success).
    struct Written: Equatable {
        enum Output: Equatable {
            /// Armored text, already on the clipboard.
            case text(String)
            /// A `.gpg` or `.sig` to save.
            case file(Data, suggestedName: String)
        }

        var output: Output
        var signedOnly: Bool
        /// Where the file was saved, once it was.
        var savedTo: URL?
    }

    var section = Section.read
    /// Read's content.
    var content: Content = .empty
    var isChoosingFile = false
    var isChangingPin = false
    var isChangingAdminPin = false
    /// Renew… (UX §6), from the warning at the top of My Key or from its row.
    var isConfirmingRenew = false
    /// A newer version of Lacre, if there's one (UX §1, D28).
    var newerVersion: String?
    /// Unlock PIN… with the Admin PIN (D9).
    var isUnlockingPin = false
    /// The contact shown in Contacts.
    var selectedContact: String?
    /// Keys waiting in Contacts to be added.
    private(set) var droppedKeys: DroppedKeys?
    /// What the last "Add to Contacts" did, shown in Contacts until the next change.
    var contactsAdded: ContactsAdded?
    /// Set when an action opens Compose (Reply, Write Message, a paste or drop), so its first field
    /// takes the cursor. Choosing Compose in the sidebar leaves the cursor there, so the arrow
    /// keys keep moving between sections.
    var composeTakesFocus = false
    /// Compose's result ("Encrypted and copied"), shown instead of the editor.
    private(set) var written: Written?

    let monitor = YubiKeyMonitor()
    /// What setup remembered; `nil` until setup is done.
    private(set) var setup: SetupRecord?
    /// Non-nil while the setup screens are shown (first launch, or "Use This YubiKey Instead").
    private(set) var setupFlow: SetupModel?
    private(set) var contacts: [Contact]
    /// The YubiKey sheet for a decrypt or sign (UX §5).
    private(set) var operation: OperationModel? {
        didSet { answerMailIfDone() }
    }

    /// Decrypt from Mail (D27): the operation for it, and Mail's extension waiting for the answer.
    private struct MailRequest {
        let op: OperationModel
        var reply: MailBridge.Reply?
        let done: CheckedContinuation<MailBridge.Reply, Never>
    }
    @ObservationIgnored private var mailRequest: MailRequest?
    /// Compose's draft; made when first needed and on "New Message".
    private(set) var compose: ComposeModel?

    /// What was dropped or pasted, kept until it's cleared (to decrypt or add keys from it).
    @ObservationIgnored private var input: Data?
    /// The dropped file's name, and whether it's a binary file (decrypted to a file, not text).
    @ObservationIgnored private var inputFileName: String?
    /// What the input is, for the PIN sheet and Touch ID: "“Lunch”" (`about(subject:)`).
    @ObservationIgnored private var inputAbout: String?
    @ObservationIgnored private var inputIsFile = false
    /// The input shown in Read came from another app (D19).
    private(set) var inputFromOtherApp = false
    /// Text or a file another app sent while you were writing a message: added only if you say
    /// so (D19).
    var waitingForDraft: DraftAddition?
    /// Lacre ▸ Delete All Data… (D24): the confirmation alert.
    var isConfirmingDeleteAll = false
    /// A contacts backup that was opened or dropped (D23), waiting for "Restore Contacts".
    var backupToRestore: Backup?

    struct Backup {
        let fileName: String?
        let contacts: [Contact]
    }

    enum DraftAddition: Equatable {
        case text(String)
        case files([ComposeModel.File])
    }

    /// A signature dropped on its own, waiting for the file it belongs to (UX §3.2).
    @ObservationIgnored private var pendingSignature: Data?
    @ObservationIgnored private let store: SetupStore
    /// A key on this Mac (D10), locked by the Secure Enclave.
    @ObservationIgnored private let macKeyStore: MacKeyStore
    @ObservationIgnored private let contactStore: ContactStore
    @ObservationIgnored private let finder: KeyFinder

    /// Files are read into memory; bigger ones are refused (D14).
    nonisolated static let maxFileBytes = 256 * 1024 * 1024

    init(
        store: SetupStore = .standard, macKeyStore: MacKeyStore = .standard, contactStore: ContactStore = .standard,
        finder: KeyFinder = .live
    ) {
        self.store = store
        self.macKeyStore = macKeyStore
        self.contactStore = contactStore
        self.finder = finder
        setup = store.load()
        contacts = contactStore.load()
        if setup == nil {
            setupFlow = makeSetupFlow()
        }
    }

    var yubiKeyStatus: YubiKeyStatus {
        guard monitor.hasScanned else { return .checking }
        return YubiKeyStatus(
            readers: monitor.readers, scanError: monitor.scanError,
            isMine: setup.map { setup in { [weak self] info in self?.holdsYourKeys(info, setup) ?? false } })
    }

    /// Any YubiKey whose keys are part of your key is yours: the one from setup, or a backup
    /// with the same keys (UX decision H, revised 2026-11-10). Checked by the core; cached.
    private func holdsYourKeys(_ info: YubiKeyInfo, _ setup: SetupRecord) -> Bool {
        if info.ident == setup.yubiKeyIdent { return true }
        let cacheKey = ([info.ident] + info.keyFingerprints).joined(separator: ":")
        if let known = yourKeysCache[cacheKey] { return known }
        let mine = !info.keyFingerprints.isEmpty
            && (try? matchOwnKey(data: Data(setup.publicKey.utf8), cardFingerprints: info.keyFingerprints)) != nil
        yourKeysCache[cacheKey] = mine
        return mine
    }

    @ObservationIgnored private var yourKeysCache: [String: Bool] = [:]

    /// Whether this YubiKey holds your keys (the one from setup, or a backup).
    func isYours(_ info: YubiKeyInfo) -> Bool {
        guard let setup else { return false }
        return holdsYourKeys(info, setup)
    }

    /// The one empty YubiKey plugged in that Lacre can set up (UX §6a), if any.
    var emptyYubiKey: YubiKeyInfo? {
        let cards = monitor.readers.compactMap { if case .ready(_, let info) = $0 { info } else { nil } }
        guard cards.count == 1, cards[0].canBeSetUp else { return nil }
        return cards[0]
    }

    /// The one YubiKey plugged in that Lacre offers to erase (UX §6a, D8): it isn't yours, and
    /// it has keys or a locked PIN, so Lacre can't set it up as it is.
    var erasableYubiKey: YubiKeyInfo? {
        let cards = monitor.readers.compactMap { if case .ready(_, let info) = $0 { info } else { nil } }
        guard cards.count == 1, case let card = cards[0], card.isYubiKey, !isYours(card),
            card.hasAnyKey || card.pinAttemptsLeft == 0 || card.adminPinAttemptsLeft == 0
        else { return nil }
        return card
    }

    /// The YubiKey in the Erase sheet (D8), while it's open. Kept here, not in the button's
    /// view: that view goes away once the YubiKey is erased.
    var erasingYubiKey: YubiKeyInfo?

    /// The "Put on a YubiKey" sheet for the key on this Mac (UX §6b), while open.
    var movingToYubiKey: YubiKeySetupModel?
    /// My Key ▸ Put on Another YubiKey… (UX §6, D11): the recovery phrase sheet, while open.
    var isPuttingOnSpare = false
    /// Admin PIN locked ▸ Use Recovery Phrase… (D9): the YubiKey to erase and put your key
    /// back on, while the sheet is open.
    var puttingBackOn: YubiKeyInfo?

    /// My Key ▸ Put on Another YubiKey…: only for a key from a recovery phrase.
    func startSpareYubiKey() {
        guard setup?.hasRecoveryPhrase == true, !keyIsOnThisMac else { return }
        isPuttingOnSpare = true
    }

    /// Your YubiKey's Admin PIN is locked and your key comes from a recovery phrase: Lacre can
    /// erase it and put your key back (D9).
    var canPutBackYubiKey: Bool {
        guard setup?.hasRecoveryPhrase == true, !keyIsOnThisMac, let yubiKey = readyYubiKey else { return false }
        return yubiKey.isYubiKey && yubiKey.adminPinAttemptsLeft == 0
    }

    func startPutBack() {
        guard canPutBackYubiKey else { return }
        puttingBackOn = readyYubiKey
    }

    /// Use Recovery Phrase… in a PIN sheet (Admin PIN locked): start Put Back once that sheet
    /// has closed.
    var putBackWhenSheetCloses = false

    func pinSheetClosed() {
        guard putBackWhenSheetCloses else { return }
        putBackWhenSheetCloses = false
        startPutBack()
    }

    /// The user typed the recovery phrase of their key and confirmed: erase their YubiKey (its
    /// Admin PIN is locked), then put the same key back, from the PIN step (D9).
    func putBackSetup(_ key: MacKey, on yubiKey: YubiKeyInfo) async throws -> YubiKeySetupModel {
        guard let setup else { throw OperationError.KeyMismatch }
        let forYubiKey = try key.forYubikey(ownKey: setup.publicKey)
        try await YubiKeys.eraseToRestore(ident: yubiKey.ident, key: forYubiKey)
        monitor.refresh()
        let flow = YubiKeySetupModel(
            putting: forYubiKey, fingerprints: key.fingerprints(), on: yubiKey, purpose: .putBack, source: setup.source,
            done: { [weak self] record in self?.putBack(record) })
        flow.erased()
        return flow
    }

    /// Your key is back on your YubiKey: remember it (same key, same YubiKey).
    private func putBack(_ record: SetupRecord) {
        do {
            try store.save(record)
            setup = record
            yourKeysCache = [:]
        } catch {
            ownKeyNote = "Your key is back on your YubiKey, but Lacre couldn't save that. This detail helps: \(error.localizedDescription)"
        }
    }

    /// Your key, from its recovery phrase, ready for a spare YubiKey (D11). The phrase was
    /// checked against your key.
    func spareYubiKeySetup(_ key: MacKey) throws -> YubiKeySetupModel {
        guard let setup else { throw OperationError.KeyMismatch }
        return YubiKeySetupModel(
            putting: try key.forYubikey(ownKey: setup.publicKey), fingerprints: key.fingerprints(), purpose: .spare,
            isYours: { [weak self] in self?.isYours($0) ?? false })
    }

    /// First launch (D11): put `key`, a new one or from its recovery phrase, on the empty
    /// YubiKey `target`; setup is done once it's on.
    func firstKeySetup(_ key: MacKey, own: OwnKeyInfo, on target: YubiKeyInfo, source: SetupRecord.Source) throws
        -> YubiKeySetupModel
    {
        YubiKeySetupModel(
            putting: try key.forYubikey(ownKey: own.armored), fingerprints: key.fingerprints(), on: target,
            purpose: .firstKey, source: source, done: { [weak self] record in self?.setupFlow?.useNewKey(record) })
    }

    /// What to call your device (UX §1): the one from setup, else the one plugged in.
    var deviceName: DeviceName {
        setup?.deviceName ?? pluggedDeviceName ?? .generic
    }

    /// What to call the device plugged in now, if any (e.g. "This Ledger isn't set up…").
    var pluggedDeviceName: DeviceName? {
        monitor.readers.first(where: \.hasCard)?.deviceName
    }

    /// For a sentence about the device plugged in: it, or else yours.
    var thisDeviceName: DeviceName {
        pluggedDeviceName ?? deviceName
    }

    /// Your YubiKey, if one is plugged in and ready.
    private var readyYubiKey: YubiKeyInfo? {
        if case .ready(_, let info) = yubiKeyStatus { info } else { nil }
    }

    /// Called whenever the YubiKey status changes.
    func yubiKeyStatusChanged() {
        let status = yubiKeyStatus
        operation?.follow(status)
        // Older setups didn't record the YubiKey's key fingerprints; fill them in.
        if case .ready(_, let info) = status, var record = setup, record.decryptionFingerprint == nil {
            record.signingFingerprint = info.signing.key?.fingerprint
            record.decryptionFingerprint = info.decryption.key?.fingerprint
            try? store.save(record)
            setup = record
        }
        // Remember which device your keys were last seen on (a spare, a Ledger…).
        if case .ready(_, let info) = status, var record = setup, !record.isOnThisMac {
            let seen = SetupRecord.SeenDevice(model: info.modelName, serial: info.serial)
            if record.lastSeen != seen {
                record.lastSeen = seen
                try? store.save(record)
                setup = record
            }
        }
    }

    /// Whether a newer Lacre is out (D28). Not in the App Store version, which scripts/appstore.sh
    /// marks in its Info.plist.
    func checkForUpdate() async {
        #if DEBUG
            if ProcessInfo.processInfo.environment.keys.contains(where: { $0.hasPrefix("LACRE_") }) { return }
        #endif
        guard Bundle.main.object(forInfoDictionaryKey: "LacreChecksForUpdates") as? Bool == true,
            let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        else { return }
        newerVersion = await UpdateCheck.live.newerVersion(than: current, defaults: .standard)
    }

    // MARK: Setup

    /// Leave the "You're ready" screen.
    func finishSetup() {
        setupFlow = nil
    }

    /// "Use This YubiKey Instead…": forget the old YubiKey and run setup again. Never for a key
    /// on this Mac: forgetting the setup would leave its key stranded.
    func setUpAgain() {
        guard !keyIsOnThisMac else { return }
        operation = nil
        try? store.delete()
        setup = nil
        clear()
        setupFlow = makeSetupFlow()
    }

    /// My Key ▸ Danger zone ▸ Delete All Data… (D24): delete everything Lacre keeps (your
    /// setup, your contacts and a key on this Mac) and start again, as if Lacre were just
    /// installed. Keys on a YubiKey aren't touched.
    func deleteAllData() {
        windowClosed()
        do {
            try macKeyStore.delete()
            try contactStore.delete()
            try store.delete()
        } catch {
            ownKeyNote = "Lacre couldn't delete all its data. This detail helps: \(error.localizedDescription)"
            return
        }
        setup = nil
        contacts = []
        selectedContact = nil
        contactsAdded = nil
        waitingForDraft = nil
        inputFromOtherApp = false
        isChangingPin = false
        isChangingAdminPin = false
        isConfirmingRenew = false
        isUnlockingPin = false
        erasingYubiKey = nil
        movingToYubiKey = nil
        isPuttingOnSpare = false
        puttingBackOn = nil
        shownRecoveryPhrase = nil
        yourKeysCache = [:]
        ownKeyCache = nil
        ownKeySource = nil
        ownKeyServer = nil
        ownKeyChecked = nil
        ownKeyNote = nil
        backupToRestore = nil
        section = .read
        setupFlow = makeSetupFlow()
        LacreContact.forget(defaults: .standard)
        UpdateCheck.forget(defaults: .standard)
        newerVersion = nil
        addLacreContactOnce()
    }

    // MARK: A key on this Mac (D10)

    /// Whether your private key is on this Mac rather than on a YubiKey.
    var keyIsOnThisMac: Bool { setup?.isOnThisMac == true }

    /// Whether this Mac can keep a key: it has a Secure Enclave.
    var canKeepKeyOnThisMac: Bool { MacKeyLock.isAvailable }

    /// In a sentence: "on your YubiKey", "on this Mac".
    var whereYourKeyIs: String {
        keyIsOnThisMac ? "on this Mac" : "on your \(deviceName.name)"
    }

    /// In a sentence: "which your PIN unlocks", "which Touch ID unlocks".
    var whatUnlocksIt: String {
        keyIsOnThisMac ? "which \(MacKeyLock.unlockName) unlocks" : "which your PIN unlocks"
    }

    /// Lock `key` to this Mac and finish setup with it: a new key, or one from its recovery
    /// phrase. `own` is its public key.
    func keepOnThisMac(_ key: MacKey, own: OwnKeyInfo, source: SetupRecord.Source) throws {
        let locked = try MacKeyLock.lock(key)
        try macKeyStore.save(locked)
        setupFlow?.useNewKey(SetupRecord(onThisMac: key.fingerprints(), key: own, source: source))
    }

    /// Your public key for a recovery phrase, looked up by its fingerprints.
    func findKey(for key: MacKey) async -> KeyFinder.Outcome {
        await finder.find(fingerprints: key.fingerprints())
    }

    /// Unlock the key on this Mac (Touch ID) for something other than a message: showing the
    /// recovery phrase, or moving it to a YubiKey. `nil` if cancelled; `problem` says why not.
    private func unlockKey(reason: String) async -> MacKey? {
        guard let locked = macKeyStore.load() else {
            ownKeyNote = "Your key isn't on this Mac any more. Set Lacre up again with your recovery phrase."
            return nil
        }
        do throws(MacKeyLockError) {
            return try await MacKeyLock.unlock(locked, reason: reason)
        } catch {
            switch error {
            case .cancelled: break
            case .notAvailable: ownKeyNote = "This Mac can't unlock your key."
            case .failed(let detail): ownKeyNote = "Lacre couldn't unlock your key. This detail helps: \(detail)"
            }
            return nil
        }
    }

    /// My Key ▸ Recovery phrase ▸ Show…: after Touch ID, until the sheet closes.
    var shownRecoveryPhrase: RecoveryPhrase?

    struct RecoveryPhrase: Identifiable {
        let id = UUID()
        let words: [String]
    }

    func showRecoveryPhrase() {
        Task {
            guard let key = await unlockKey(reason: "show your recovery phrase") else { return }
            shownRecoveryPhrase = RecoveryPhrase(words: key.phrase().split(separator: " ").map(String.init))
        }
    }

    /// My Key ▸ Put on a YubiKey… (D10): Touch ID, then the YubiKey setup sheet puts this key
    /// on an empty YubiKey 5. Once it's on it, the key is removed from this Mac.
    func startMoveToYubiKey() {
        guard let setup, setup.isOnThisMac else { return }
        Task { [weak self] in
            guard let self, let key = await unlockKey(reason: "put your key on a YubiKey") else { return }
            do {
                movingToYubiKey = YubiKeySetupModel(
                    putting: try key.forYubikey(ownKey: setup.publicKey), fingerprints: key.fingerprints(),
                    purpose: .moveFromThisMac, done: { [weak self] record in self?.movedToYubiKey(record) })
            } catch {
                ownKeyNote = "Lacre couldn't get your key ready. This detail helps: \(error)"
            }
        }
    }

    /// The key is on the YubiKey now: remember the YubiKey, and remove the key from this Mac.
    private func movedToYubiKey(_ record: SetupRecord) {
        do {
            try store.save(record)
            setup = record
            try macKeyStore.delete()
            yourKeysCache = [:]
        } catch {
            ownKeyNote = "Your key is on your YubiKey, but Lacre couldn't save that. This detail helps: \(error.localizedDescription)"
        }
    }

    private func makeSetupFlow() -> SetupModel {
        SetupModel { [weak self] record in
            guard let self else { return }
            try self.store.save(record)
            self.setup = record
        }
    }

    // MARK: Read

    /// Forget the message shown in Read, including decrypted text (UX decision G).
    func clear() {
        content = .empty
        input = nil
        inputFileName = nil
        inputIsFile = false
        pendingSignature = nil
    }

    /// The window closed: forget messages and drafts.
    func windowClosed() {
        clear()
        compose = nil
        written = nil
        droppedKeys = nil
        operation = nil
    }

    /// `fromOtherApp`: sent by another app (Services, Open With, the Dock icon), not dropped
    /// or pasted by you. Then nothing is decrypted until you click Decrypt, and nothing is added
    /// to a message you're writing without asking (D19).
    func handle(text: String, fromOtherApp: Bool = false) {
        route(Data(text.utf8), fileName: nil, fromOtherApp: fromOtherApp)
    }

    /// An email's subject for the PIN sheet and Touch ID ("To decrypt “Lunch”."), quoted and
    /// cut at 40 characters: macOS's Touch ID window is narrow, and Lacre can't size it.
    static func about(subject: String) -> String {
        let short = subject.count > 40 ? subject.prefix(39).trimmingCharacters(in: .whitespaces) + "…" : subject
        return "“\(short)”"
    }

    /// An email dragged from Mail, or opened from Lacre's Mail extension; `nil` data: over the
    /// size limit.
    func handle(email data: Data?, name: String) {
        if let data {
            let subject = name.hasSuffix(".eml") ? String(name.dropLast(4)) : name
            route(data, fileName: name, about: Self.about(subject: subject))
        } else {
            tooBig(name)
        }
    }

    func handle(fileURL url: URL) {
        handle(fileURLs: [url])
    }

    /// Dropped or opened files. A file and its signature together are checked at once.
    func handle(fileURLs urls: [URL], fromOtherApp: Bool = false) {
        guard !urls.isEmpty else { return }
        let limit = Self.maxFileBytes
        Task {
            var files: [(name: String, data: Data?)] = []
            for url in urls.prefix(Self.maxFilesAtOnce) {
                let data = await Task.detached(priority: .userInitiated) { Self.read(url, limit: limit) }.value
                files.append((url.lastPathComponent, data))
            }
            if files.count == 2, let sigIndex = files.firstIndex(where: { f in
                f.data.map { if case .detachedSignature = detect(input: $0) { true } else { false } } ?? false
            }) {
                pendingSignature = files[sigIndex].data
                let other = files[1 - sigIndex]
                if let data = other.data {
                    route(data, fileName: other.name, fromOtherApp: fromOtherApp)
                } else {
                    tooBig(other.name)
                }
                return
            }
            // Several ordinary files: into Compose, to send together (D18). Encrypted messages,
            // keys and signatures among them are left out; open those on their own.
            if files.count > 1 {
                if let big = files.first(where: { $0.data == nil }) {
                    tooBig(big.name)
                    return
                }
                let inCompose = section == .compose
                let ordinary = files.compactMap { f in
                    f.data.flatMap {
                        Self.isOrdinaryFile($0, inCompose: inCompose) ? ComposeModel.File(name: f.name, data: $0) : nil
                    }
                }
                if !ordinary.isEmpty {
                    if fromOtherApp, draftInProgress {
                        waitingForDraft = .files(ordinary)
                    } else {
                        attachToDraft(ordinary)
                    }
                    return
                }
            }
            let first = files[0]
            if let data = first.data {
                route(data, fileName: first.name, fromOtherApp: fromOtherApp)
            } else {
                tooBig(first.name)
            }
        }
    }

    /// At most this many files dropped or chosen at once (an archive holds up to 1000).
    static let maxFilesAtOnce = 100

    /// A file that isn't OpenPGP: something to send. A contacts backup too, but only in Compose.
    private static func isOrdinaryFile(_ data: Data, inCompose: Bool) -> Bool {
        guard inCompose || ContactsBackup.read(data) == nil else { return false }
        switch detect(input: data) {
        case .plainText, .unrecognized: return true
        default: return false
        }
    }

    private func tooBig(_ name: String) {
        section = .read
        content = .tooBig(fileName: name)
    }

    /// ⌘V: text first, then a copied file.
    func pasteFromClipboard() {
        let pasteboard = NSPasteboard.general
        if let urls = pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true])
            as? [URL], let url = urls.first
        {
            handle(fileURL: url)
        } else if let text = pasteboard.string(forType: .string) {
            handle(text: text)
        }
    }

    /// Do the one obvious thing for what was dropped or pasted, in the right section (UX §3.2).
    private func route(_ data: Data, fileName: String?, fromOtherApp: Bool = false, about: String? = nil) {
        // A contacts backup is restored, except in Compose: there it's a file to send, like any
        // other (to keep an encrypted copy, for example).
        if section != .compose, let backup = ContactsBackup.read(data) {
            backupToRestore = Backup(fileName: fileName, contacts: backup)
            return
        }
        let detected = detect(input: data)
        inputFromOtherApp = fromOtherApp
        switch detected {
        case .plainText where fileName == nil:
            let text = String(decoding: data, as: UTF8.self)
            if fromOtherApp, draftInProgress {
                waitingForDraft = .text(text)
            } else {
                addToDraft(text)
            }
            return
        case .plainText, .unrecognized:
            // An ordinary file: check it against a waiting signature, or encrypt it in Compose.
            guard let fileName else { break }
            if let signature = pendingSignature {
                checkFile(data, name: fileName, signature: signature)
            } else if fromOtherApp, draftInProgress {
                waitingForDraft = .files([ComposeModel.File(name: fileName, data: data)])
            } else {
                attachToDraft([ComposeModel.File(name: fileName, data: data)])
            }
            return
        case .publicKeys:
            droppedKeys = DroppedKeys(keys: publicKeys(data: data), data: data)
            contactsAdded = nil
            selectedContact = nil
            section = .contacts
            return
        default:
            break
        }
        section = .read
        input = data
        inputFileName = fileName
        inputAbout = about
        inputIsFile = false
        switch detected {
        case .encrypted(let recipients, let passwordProtected, let armored)
        where !(passwordProtected && recipients.isEmpty):
            inputIsFile = fileName != nil && !armored
            content = .detected(detected, fileName: fileName)
            // UX decision A: start immediately; the PIN sheet confirms. Not for what another
            // app sent: that waits for Decrypt (D19).
            if !fromOtherApp { startDecrypt() }
        case .signed:
            openSigned(data, fileName: fileName)
        case .detachedSignature:
            pendingSignature = data
            content = .detected(detected, fileName: fileName)
        default:
            content = .detected(detected, fileName: fileName)
        }
    }

    /// A file and its separate signature (UX §3.2 "File + its signature").
    private func checkFile(_ data: Data, name: String, signature: Data) {
        guard let setup else { return }
        pendingSignature = nil
        section = .read
        input = nil
        let result = checkFileSignature(
            data: data, signature: signature, ownKey: setup.publicKey, contacts: contacts.map(\.publicKey))
        content = .opened(
            Opened(
                text: "", data: data, signature: result, signatures: [signature], decrypted: false,
                checkedAgainst: contacts.map(\.fingerprint),
                file: OpenedFile(name: name, checkedSignature: true)))
    }

    nonisolated private static func read(_ url: URL, limit: Int) -> Data? {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= limit else {
            return nil
        }
        return try? Data(contentsOf: url, options: .mappedIfSafe)
    }

    // MARK: Decrypt for Mail

    /// Decrypt in Mail (D27): Mail's extension sends the email here (MailBridge). The usual PIN
    /// sheet or Touch ID, naming the email; the decrypted email goes back to Mail, not to this
    /// window, and Lacre steps back so Mail is in front again.
    func decryptForMail(_ email: Data) async -> MailBridge.Reply {
        guard let setup, setupFlow == nil else {
            return .failed("🛠️ Set up Lacre first: open Lacre and follow the steps.")  // Left in front, to do so.
        }
        guard operation == nil, mailRequest == nil else {
            return .failed("⏳ Lacre is busy. Finish what it's doing, then click Decrypt again.")
        }
        let card = (setup.isOnThisMac ? setup.decryptionFingerprint : readyYubiKey?.decryption.key?.fingerprint) ?? ""
        switch checkRecipients(
            input: email, ownKey: setup.publicKey, cardDecryptionFingerprint: card, contacts: contacts.map(\.publicKey))
        {
        case .forYou:
            break
        case .notForYou(let recipients):
            var names = recipients.compactMap { $0.map { contacts[Int($0)].displayName } }
            if names.count < recipients.count || names.isEmpty { names.append("someone else") }
            NSApp.hide(nil)  // Mail's banner says why.
            return .failed("🚫 This email isn't for your key. It's for \(names.formatted(.list(type: .and))).")
        case .notEncrypted, .damaged:
            NSApp.hide(nil)
            return .failed("⚠️ Lacre can't read this email. It may be damaged.")
        }
        // The extension brought Lacre forward (your click in Mail).
        NSApp.windows.first { $0.canBecomeMain }?.makeKeyAndOrderFront(nil)
        let subject = EmailSubject.of(email) ?? "No subject"
        return await withCheckedContinuation { done in
            startOperation(.decrypt(email, fileName: nil, about: Self.about(subject: subject)))
            guard let op = operation else {
                done.resume(returning: .cancelled)
                return
            }
            mailRequest = MailRequest(op: op, done: done)
        }
    }

    /// Sending from Apple Mail with the seal on (D27): the PIN sheet or Touch ID, as for
    /// Write, then the signed (and, with `encryptTo`, encrypted) email back to Mail, which sends
    /// it. `encryptTo`: your contacts' fingerprints, all checked by the extension.
    func signForMail(_ email: Data, encryptTo: [String]?) async -> MailBridge.Reply {
        guard setup != nil, setupFlow == nil else {
            return .failed("Set up Lacre first: open Lacre and follow the steps.")
        }
        guard operation == nil, mailRequest == nil else {
            return .failed("Lacre is busy. Finish what it's doing, then send again.")
        }
        let fingerprints = encryptTo ?? []
        let recipients = fingerprints.compactMap { fp in contacts.first { $0.fingerprint == fp } }
        guard recipients.count == fingerprints.count, recipients.allSatisfy(\.canEncrypt) else {
            NSApp.hide(nil)
            return .failed("Lacre can't encrypt to everyone in this email any more. Check the recipients.")
        }
        NSApp.windows.first { $0.canBecomeMain }?.makeKeyAndOrderFront(nil)
        let about = Self.about(subject: EmailSubject.of(email) ?? "No subject")
        return await withCheckedContinuation { done in
            startOperation(.mail(email, about: about, recipients: recipients, encrypt: encryptTo != nil))
            guard let op = operation else {
                done.resume(returning: .cancelled)
                return
            }
            mailRequest = MailRequest(op: op, done: done)
        }
    }

    /// Once the operation for Mail is over: the answer, and back to Mail, where you clicked.
    private func answerMailIfDone() {
        guard let request = mailRequest, operation !== request.op else { return }
        mailRequest = nil
        request.done.resume(returning: request.reply ?? .cancelled)
        NSApp.hide(nil)
    }

    // MARK: Decrypt and check

    /// Check the message is for this YubiKey (no PIN), then open the PIN sheet.
    func startDecrypt() {
        guard let setup, let input else { return }
        let incoming = checkRecipients(
            input: input, ownKey: setup.publicKey,
            cardDecryptionFingerprint: (setup.isOnThisMac
                ? setup.decryptionFingerprint : readyYubiKey?.decryption.key?.fingerprint) ?? "",
            contacts: contacts.map(\.publicKey))
        switch incoming {
        case .forYou:
            startOperation(.decrypt(input, fileName: inputIsFile ? inputFileName : nil, about: inputAbout))
        case .notForYou(let recipients):
            var names = recipients.compactMap { $0.map { contacts[Int($0)].displayName } }
            if names.count < recipients.count || names.isEmpty {
                names.append("someone else")
            }
            content = .notForYou(recipients: names)
        case .notEncrypted, .damaged:
            content = .detected(.damaged(kind: .message), fileName: nil)
        }
    }

    private func openSigned(_ data: Data, fileName: String?) {
        guard let setup else { return }
        do {
            let opened = try checkSignedMessage(
                input: data, ownKey: setup.publicKey, contacts: contacts.map(\.publicKey))
            show(opened, decrypted: false, checkedAgainst: contacts.map(\.fingerprint))
        } catch {
            content = .detected(.damaged(kind: .signedMessage), fileName: fileName)
        }
    }

    private func show(_ opened: OpenedMessage, decrypted: Bool, checkedAgainst: [String]) {
        // A binary file, or something that isn't text, is a file to save rather than to show.
        let text = opened.archive.map { $0.text ?? "" } ?? opened.email?.text ?? String(data: opened.text, encoding: .utf8)
        var file: OpenedFile?
        if decrypted, opened.email == nil, opened.archive == nil, inputIsFile || text == nil {
            file = OpenedFile(name: opened.fileName ?? Self.decryptedName(inputFileName), checkedSignature: false)
        }
        content = .opened(
            Opened(
                text: file == nil ? (text ?? "") : "", data: opened.text,
                signature: opened.signature, signatures: opened.signatures, decrypted: decrypted,
                checkedAgainst: checkedAgainst, file: file, email: opened.email, archive: opened.archive))
    }

    /// "Report.pdf.gpg" → "Report.pdf".
    static func decryptedName(_ encrypted: String?) -> String {
        guard let encrypted else { return "Decrypted file" }
        for ext in [".gpg", ".pgp", ".asc"] where encrypted.lowercased().hasSuffix(ext) {
            let base = String(encrypted.dropLast(ext.count))
            return base.isEmpty ? "Decrypted file" : base
        }
        return encrypted + " (decrypted)"
    }

    /// "Save Decrypted File…" (UX §3.2): only where the user chooses, never automatically.
    func saveDecryptedFile() {
        guard case .opened(let opened) = content, let file = opened.file, !file.checkedSignature else { return }
        _ = saveData(opened.data, suggestedName: file.name)
    }

    /// An email's attachment (UX §3.3a): saved only where the user chooses.
    func saveAttachment(_ attachment: EmailAttachment) {
        _ = saveData(attachment.data, suggestedName: attachment.name)
    }

    /// Who a signature result refers to: "you", or a contact (as they are now).
    func signer(_ signer: Signer, in opened: Opened) -> (name: String, verified: Bool, contact: Contact?) {
        switch signer {
        case .you:
            return ("you", true, nil)
        case .contact(let index):
            guard Int(index) < opened.checkedAgainst.count,
                let contact = contacts.contact(withFingerprint: opened.checkedAgainst[Int(index)])
            else { return ("someone who isn't in your contacts any more", false, nil) }
            return (contact.displayName, contact.verified, contact)
        }
    }

    /// "Find Their Key" for a signer who isn't in your contacts (UX §7.5): look it up, add them
    /// as not verified yet, and check the signature again.
    func findSigner() {
        guard case .opened(var opened) = content,
            case .unknownSigner(let issuers, _) = opened.signature
        else { return }
        opened.finding = .searching
        content = .opened(opened)
        Task {
            let result = await finder.findSigner(issuers: issuers)
            guard case .opened(var current) = content, current.data == opened.data else { return }
            switch result {
            case .found(let key, _):
                addContacts([key], source: .signedMessage)
                current.signature = recheck(current)
                current.checkedAgainst = contacts.map(\.fingerprint)
                current.finding = .idle
            case .notFound: current.finding = .notFound
            case .offline: current.finding = .offline
            case .serviceDown: current.finding = .serviceDown
            }
            content = .opened(current)
        }
    }

    private func recheck(_ opened: Opened) -> SignatureResult {
        guard let setup else { return opened.signature }
        return recheckSignature(
            text: opened.data, signatures: opened.signatures, ownKey: setup.publicKey,
            contacts: contacts.map(\.publicKey))
    }

    // MARK: Contacts

    /// "Add to Contacts" / "Update" for dropped keys (UX §3.2).
    func addDroppedKeys() {
        guard let dropped = droppedKeys else { return }
        let result = addContacts(dropped.keys, source: .file)
        droppedKeys = nil
        contactsAdded = result
        selectedContact = (result.added.first ?? result.updated.first)?.fingerprint
    }

    func dismissDroppedKeys() {
        droppedKeys = nil
    }

    /// Show someone's page in Contacts (e.g. "Verify {name}…" from a message).
    func showContact(_ fingerprint: String) {
        droppedKeys = nil
        contactsAdded = nil
        selectedContact = fingerprint
        section = .contacts
    }

    /// "Restore Contacts" for an opened or dropped backup (D23).
    func restoreBackup() {
        guard let backup = backupToRestore else { return }
        backupToRestore = nil
        let result = contacts.restore(backup.contacts, ownFingerprint: setup?.fingerprint)
        saveContacts()
        droppedKeys = nil
        contactsAdded = result
        selectedContact = result.added.first?.fingerprint ?? contacts.first?.fingerprint
        section = .contacts
    }

    /// File ▸ Back Up Contacts… (D23): the file's contents.
    func contactsBackup() throws -> Data {
        try ContactsBackup.make(contacts)
    }

    @discardableResult
    func addContacts(_ keys: [ContactKey], source: Contact.Source? = nil) -> ContactsAdded {
        let result = contacts.add(keys, ownFingerprint: setup?.fingerprint, source: source)
        saveContacts()
        return result
    }

    /// Is the dropped single key a newer version of a contact's key? (UX §3.2 "[Update]")
    func isNewerVersion(of contact: Contact) -> Bool {
        guard let data = droppedKeys?.data else { return false }
        if case .updated = updateKey(current: contact.publicKey, incoming: data) { return true }
        return false
    }

    /// Lacre's own key as a contact, once (UX §7.1): at launch, and after Delete All Data.
    func addLacreContactOnce(defaults: UserDefaults = .standard) {
        if LacreContact.addOnce(to: &contacts, ownFingerprint: setup?.fingerprint, defaults: defaults) {
            saveContacts()
        }
    }

    /// "Mark as Verified" / "Mark as Not Verified" (UX §7.3).
    func setVerified(_ verified: Bool, for fingerprint: String) {
        guard let i = contacts.firstIndex(where: { $0.fingerprint == fingerprint }) else { return }
        contacts[i].verified = verified
        saveContacts()
    }

    /// Add Name and Email… (UX §7.3): only for a key with neither; `nil` removes it.
    func setAddedByYou(_ added: Contact.AddedByYou?, for fingerprint: String) {
        guard let i = contacts.firstIndex(where: { $0.fingerprint == fingerprint }), contacts[i].keyHasNoName
        else { return }
        contacts[i].addedByYou = added
        contacts.sortByName()
        saveContacts()
    }

    func removeContact(_ fingerprint: String) {
        contacts.removeAll { $0.fingerprint == fingerprint }
        if selectedContact == fingerprint { selectedContact = nil }
        saveContacts()
    }

    /// Refresh one contact's key (UX §7.3) and store what was found.
    func refreshContact(_ fingerprint: String) async -> KeyFinder.Refresh {
        guard let contact = contacts.contact(withFingerprint: fingerprint) else { return .notFound }
        let result = await finder.refresh(contact)
        guard let i = contacts.firstIndex(where: { $0.fingerprint == fingerprint }) else { return result }
        switch result {
        case .updated(let key), .replaced(let key):
            if contacts.contains(where: { $0.fingerprint == key.fingerprint && $0.fingerprint != fingerprint }) {
                contacts.remove(at: i)  // Their new key is already a contact.
            } else {
                contacts[i].replaceKey(with: key)
                contacts[i].lastChecked = .now
            }
            contacts.sortByName()
        case .upToDate, .notFound:
            contacts[i].lastChecked = .now
        case .offline, .serviceDown:
            break
        }
        saveContacts()
        return result
    }

    /// "{name}'s key expires on {date}. Lacre will look for a new one." (UX §7.3): once a
    /// day, look again for keys that expire within 30 days or have expired.
    func refreshExpiringContacts() async {
        let dayAgo = Date.now.addingTimeInterval(-24 * 3600)
        let due = contacts.filter { contact in
            switch contact.status() {
            case .expiresSoon, .expired: (contact.lastChecked ?? .distantPast) < dayAgo
            default: false
            }
        }
        for contact in due {
            _ = await refreshContact(contact.fingerprint)
        }
    }

    /// Add Contact (UX §7.2): someone's keys by email.
    func findKeys(email: String) async -> KeyFinder.Lookup<[ContactKey]> {
        await finder.findKeys(email: email)
    }

    /// Key files dropped onto Add Contact. Everyone added starts "Not verified yet".
    func addKeyFile(_ data: Data) -> ContactsAdded {
        addContacts(publicKeys(data: data), source: .file)
    }

    private func saveContacts() {
        try? contactStore.save(contacts)
    }

    /// Your public key, read from setup (for "My Key" in Contacts and the YubiKey page).
    var ownKey: ContactKey? {
        guard let setup else { return nil }
        if ownKeySource != setup.publicKey {
            ownKeySource = setup.publicKey
            ownKeyCache = publicKeys(data: Data(setup.publicKey.utf8)).first
        }
        return ownKeyCache
    }

    @ObservationIgnored private var ownKeyCache: ContactKey?
    @ObservationIgnored private var ownKeySource: String?

    // MARK: Your key online (My Key)

    /// keys.openpgp.org's view of your key, once checked.
    private(set) var ownKeyServer: KeyServer.Online?
    /// keys.openpgp.org's status for each of your emails.
    var ownKeyOnline: [String: KeyServer.EmailStatus]? { ownKeyServer?.emails }
    /// Whether keys.openpgp.org has your key at all; `nil` until checked.
    var ownKeyIsOnServer: Bool? {
        ownKeyServer.map { $0.serverKey != nil || $0.emails.values.contains { $0 == .published || $0 == .pending } }
    }
    /// Publish only does something when the server lacks part of your key.
    var canPublish: Bool {
        guard let setup else { return false }
        guard let server = ownKeyServer else { return true }
        return KeyServer.hasNews(setup.publicKey, comparedTo: server)
    }
    /// When your key was last fetched from keys.openpgp.org.
    private(set) var ownKeyChecked: Date?
    /// The last thing Get Latest, Publish or a change did, in words, if worth saying.
    var ownKeyNote: String?
    private(set) var isWorkingOnline = false
    @ObservationIgnored private let keyServer = KeyServer.live

    /// New key renewed until two years from today (no choice to make; UX §6 "no knobs").
    var renewalDate: Date {
        Calendar.current.date(byAdding: .year, value: 2, to: Calendar.current.startOfDay(for: .now)) ?? .now
    }

    /// Your key expires soon, or has (UX §6).
    var ownKeyExpiry: KeyExpiry? { KeyExpiry(expires: ownKey?.encryptionExpires) }

    /// Why Lacre can't change your key now, if it can't.
    var ownKeyEditProblem: String? {
        if keyIsOnThisMac { return nil }
        guard let yubiKey = readyYubiKey else { return "Plug in your \(deviceName.name) to update your OpenPGP certificate." }
        guard yubiKey.pinAttemptsLeft > 0 else { return "Your \(yubiKey.deviceName.name)'s PIN is locked." }
        guard let setup,
            canRenewOnYubikey(ownKey: setup.publicKey, cardSigningFingerprint: yubiKey.signing.key?.fingerprint ?? "")
        else { return "The private part of your main key isn't on this \(yubiKey.deviceName.name), so Lacre can't update your OpenPGP certificate with it." }
        if yubiKey.signingPinEveryTime {
            return "This \(yubiKey.deviceName.name) asks for the PIN before every signature, so Lacre can't update your OpenPGP certificate with it."
        }
        return nil
    }

    func checkOwnKeyOnline() async {
        guard let key = ownKey else { return }
        do throws(KeyServer.Problem) {
            ownKeyServer = try await keyServer.status(fingerprint: key.fingerprint, emails: key.emails)
            ownKeyChecked = .now
        } catch {
            ownKeyServer = nil
        }
    }

    /// Get Latest: a newer copy of your key (e.g. renewed in another app).
    func getLatestOwnKey() async {
        guard let key = ownKey else { return }
        isWorkingOnline = true
        defer { isWorkingOnline = false }
        ownKeyNote = nil
        switch await finder.refresh(Contact(key: key, verified: true)) {
        case .updated(let newer):
            updateOwnKey(newer.armored)
            ownKeyNote = "Updated your key from keys.openpgp.org."
            await checkOwnKeyOnline()
        case .upToDate, .replaced, .notFound:
            await checkOwnKeyOnline()  // "Fetched less than a minute ago."
        case .offline:
            ownKeyNote = "You're offline."
        case .serviceDown:
            ownKeyNote = "The key lookup service isn't answering. Try again in a few minutes."
        }
    }

    /// Publish: upload your key; keys.openpgp.org emails you to confirm each address.
    func publishOwnKey(after note: String? = nil) async {
        guard let setup else { return }
        isWorkingOnline = true
        defer { isWorkingOnline = false }
        do throws(KeyServer.Problem) {
            let status = try await keyServer.publish(armored: setup.publicKey)
            await checkOwnKeyOnline()
            if var server = ownKeyServer {
                server.emails.merge(status) { _, sent in sent }  // "pending" until confirmed.
                ownKeyServer = server
            }
            let published =
                status.values.contains(.pending)
                ? "Check your email: keys.openpgp.org sent a link to confirm each new address."
                : "Published on keys.openpgp.org."
            ownKeyNote = [note, published].compactMap { $0 }.joined(separator: " ")
        } catch {
            switch error {
            case .offline: ownKeyNote = "You're offline."
            case .serviceDown: ownKeyNote = "keys.openpgp.org isn't answering. Try again in a few minutes."
            case .rejected(let why): ownKeyNote = "keys.openpgp.org didn't accept your key: \(why)"
            }
        }
    }

    /// Renew…, Add Email…, Stop Using…: the PIN sheet, then the changed key replaces yours and
    /// is published if your key was published.
    func editOwnKey(_ edit: MyKeyEdit) {
        startOperation(.editKey(edit))
    }

    private func updateOwnKey(_ armored: String) {
        guard var record = setup, let key = publicKeys(data: Data(armored.utf8)).first,
            key.fingerprint == record.fingerprint
        else { return }
        record.publicKey = key.armored
        record.name = key.name
        record.email = key.email
        try? store.save(record)
        setup = record
    }

    func isOwnKey(_ fingerprint: String) -> Bool {
        fingerprint == setup?.fingerprint
    }

    func contact(withFingerprint fingerprint: String) -> Contact? {
        contacts.contact(withFingerprint: fingerprint)
    }

    // MARK: Compose

    /// The draft, made on first use.
    var draft: ComposeModel {
        if let compose { return compose }
        let new = makeCompose(text: "", to: [])
        compose = new
        return new
    }

    /// Reply, Write Message, or "New Message": a fresh draft in Compose (UX §4).
    func startCompose(to recipients: [Contact] = []) {
        written = nil
        compose = makeCompose(text: "", to: recipients)
        composeTakesFocus = true
        section = .compose
    }

    /// A dropped or chosen file is attached to the message in Compose (UX §4).
    func attachToDraft(_ files: [ComposeModel.File]) {
        written = nil
        draft.attach(files)
        composeTakesFocus = true
        section = .compose
    }

    /// A message is being written: it has text or a file.
    var draftInProgress: Bool {
        guard let compose else { return false }
        return compose.hasText || !compose.files.isEmpty
    }

    /// "Add to Message" for what another app sent while you were writing (D19).
    func addWaitingToDraft() {
        switch waitingForDraft {
        case .text(let text): addToDraft(text)
        case .files(let files): attachToDraft(files)
        case nil: break
        }
        waitingForDraft = nil
    }

    /// Pasted or dropped plain text goes into the draft (UX §4).
    private func addToDraft(_ text: String) {
        written = nil
        let draft = self.draft
        draft.text = draft.text.isEmpty ? text : draft.text + "\n\n" + text
        composeTakesFocus = true
        section = .compose
    }

    private func makeCompose(text: String, to recipients: [Contact]) -> ComposeModel {
        ComposeModel(
            text: text, recipients: recipients, ownFingerprint: setup?.fingerprint,
            ownEmails: ownKey?.emails ?? [setup?.email].compactMap { $0 }, finder: finder,
            refresh: { [weak self] fingerprint in
                guard let self else { return nil }
                _ = await self.refreshContact(fingerprint)
                return self.contacts.contact(withFingerprint: fingerprint)
            }
        ) { [weak self] keys, source in
            self?.addContacts(keys, source: source)
            return self?.contacts ?? []
        }
    }

    /// The Compose button (UX §4): Sign & Encrypt and Sign open the PIN sheet; Encrypt needs no
    /// YubiKey.
    func send() {
        guard let compose, compose.canSend, let setup else { return }
        // The contacts as they are now (a refresh may have updated a key meanwhile).
        let recipients = compose.recipients.map { contacts.contact(withFingerprint: $0.fingerprint) ?? $0 }
        let to = compose.mode.encrypts ? recipients : []
        let encrypt = compose.mode.encrypts
        // Text alone is copied; one file alone becomes "{file}.gpg" (or ".sig"); anything more
        // (text with files, several files) becomes one archive, "Message.tar.gpg" (D18).
        let text = compose.hasText ? compose.text : nil
        switch (text, compose.files.count) {
        case (nil, 0):
            return
        case (let text?, 0):
            if compose.mode == .encrypt {
                encryptUnsigned {
                    finishWriting(
                        try encryptMessage(text: text, ownKey: setup.publicKey, recipients: to.map(\.publicKey)),
                        signedOnly: false)
                }
            } else {
                startOperation(.write(text: text, recipients: to, encrypt: encrypt))
            }
        case (nil, 1):
            let file = compose.files[0]
            if compose.mode == .encrypt {
                encryptUnsigned {
                    let gpg = try encryptFile(
                        data: file.data, fileName: file.name, ownKey: setup.publicKey, recipients: to.map(\.publicKey))
                    finishWriting(file: gpg, suggestedName: file.name + ".gpg", signedOnly: false)
                }
            } else {
                startOperation(.file(file, recipients: to, encrypt: encrypt))
            }
        default:
            let archive: Data
            do {
                archive = try makeArchive(
                    text: text, files: compose.files.map { ArchiveFile(name: $0.name, data: $0.data) })
            } catch {
                compose.problem = Self.archiveProblem(error)
                return
            }
            if compose.mode == .encrypt {
                encryptUnsigned {
                    let gpg = try encryptFile(
                        data: archive, fileName: archiveName(), ownKey: setup.publicKey, recipients: to.map(\.publicKey))
                    finishWriting(file: gpg, suggestedName: archiveName() + ".gpg", signedOnly: false)
                }
            } else {
                startOperation(.archive(archive, withText: text != nil, recipients: to, encrypt: encrypt))
            }
        }
    }

    /// Encrypt (not signed) needs no key: done at once.
    private func encryptUnsigned(_ work: () throws -> Void) {
        do {
            try work()
        } catch {
            compose?.problem = "Something went wrong. Nothing was sent. This detail helps: \(error)"
        }
    }

    private static func archiveProblem(_ error: Error) -> String {
        if case OperationError.Other(let detail) = error { return detail + "." }
        return "Something went wrong. Nothing was sent. This detail helps: \(error)"
    }

    private func finishWriting(_ armored: String, signedOnly: Bool) {
        copyToPasteboard(armored)
        compose = nil
        written = Written(output: .text(armored), signedOnly: signedOnly)
    }

    /// A `.gpg` or `.sig`: ask where to save it straight away; the result offers Save again.
    private func finishWriting(file data: Data, suggestedName: String, signedOnly: Bool) {
        compose = nil
        written = Written(output: .file(data, suggestedName: suggestedName), signedOnly: signedOnly)
        saveWrittenFile()
    }

    func saveWrittenFile() {
        guard var result = written, case .file(let data, let name) = result.output else { return }
        if let url = saveData(data, suggestedName: name) {
            result.savedTo = url
            written = result
        }
    }

    /// Save panel; returns where it was saved.
    private func saveData(_ data: Data, suggestedName: String) -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedName
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        do {
            try data.write(to: url, options: .atomic)
            return url
        } catch {
            let alert = NSAlert()
            alert.messageText = "Couldn't save the file."
            alert.informativeText = "Try saving it somewhere else, like your Desktop."
            alert.runModal()
            return nil
        }
    }

    // MARK: YubiKey operations

    private func startOperation(_ work: OperationModel.Work) {
        let op = OperationModel(work: work, onThisMac: keyIsOnThisMac)
        operation = op
        if op.onThisMac {
            unlockAndRun(op)
        } else {
            op.follow(yubiKeyStatus)
        }
    }

    /// A key on this Mac (D10): Touch ID (macOS asks), then the work. Cancelling Touch ID
    /// cancels the operation; nothing is remembered for the next one.
    private func unlockAndRun(_ op: OperationModel) {
        guard let setup, let locked = macKeyStore.load() else {
            op.fail("Your key isn't on this Mac any more. Set Lacre up again with your recovery phrase.")
            return
        }
        Task {
            do throws(MacKeyLockError) {
                let key = try await MacKeyLock.unlock(locked, reason: op.unlockReason)
                guard operation === op else { return }
                op.begin()
                await perform(op, with: .thisMac(key), setup: setup)
            } catch {
                switch error {
                case .cancelled: if operation === op { operation = nil }
                case .notAvailable: op.fail("This Mac can't unlock your key.")
                case .failed(let detail): op.fail(detail)
                }
            }
        }
    }

    #if DEBUG
        /// For design snapshots only: shows the PIN sheet for a fake decrypt. Nothing is sent
        /// unless someone types a PIN and presses Continue.
        func debugShowPinSheet() {
            startOperation(.decrypt(Data(), fileName: nil))
        }

        func debugShowWritten(_ shown: Written) {
            compose = nil
            written = shown
        }

        func debugShowWritten() {
            compose = nil
            written = Written(output: .text("-----BEGIN PGP MESSAGE-----"), signedOnly: false)
        }
    #endif

    func cancelOperation() {
        operation = nil
    }

    /// The PIN from the sheet: one attempt (UX §5). The sheet clears its copy straight away.
    func submit(pin: String) {
        guard let op = operation, let setup, let ident = op.yubiKey?.ident else { return }
        // Only from the PIN step: a second Return while the first attempt runs sends nothing.
        guard op.step == .pin else { return }
        guard pin.count >= 6 else {
            op.problem = "\(op.deviceName.capitalized) PINs have at least 6 characters."
            return
        }
        op.begin()
        let onTouch: @Sendable () -> Void = { [weak op] in
            Task { @MainActor in op?.touchNeeded() }
        }
        Task {
            defer { monitor.refresh() }
            await perform(op, with: .yubiKey(ident: ident, pin: pin, onTouch: onTouch), setup: setup)
        }
    }

    /// What does the work: the YubiKey with a PIN typed once, or a key on this Mac just
    /// unlocked with Touch ID.
    private enum KeyHolder {
        case yubiKey(ident: String, pin: String, onTouch: @Sendable () -> Void)
        case thisMac(MacKey)
    }

    private func perform(_ op: OperationModel, with holder: KeyHolder, setup: SetupRecord) async {
        let contactKeys = contacts.map(\.publicKey)
        let contactFingerprints = contacts.map(\.fingerprint)
        do {
            switch op.work {
            case .decrypt(let data, _, _):
                let opened =
                    switch holder {
                    case .yubiKey(let ident, let pin, let onTouch):
                        try await YubiKeys.decrypt(
                            ident: ident, pin: pin, input: data, ownKey: setup.publicKey,
                            contacts: contactKeys, onTouch: onTouch)
                    case .thisMac(let key):
                        try await MacKeys.decrypt(key, input: data, ownKey: setup.publicKey, contacts: contactKeys)
                    }
                guard operation === op else { return }
                if mailRequest?.op === op {
                    mailRequest?.reply = .decrypted(
                        MailResult.make(opened, outer: data, setup: setup, contacts: contacts, encrypted: true))
                } else {
                    show(opened, decrypted: true, checkedAgainst: contactFingerprints)
                }
            case .write(let text, let recipients, let encrypt):
                let to = recipients.map(\.publicKey)
                let armored =
                    switch holder {
                    case .yubiKey(let ident, let pin, let onTouch):
                        try await YubiKeys.write(
                            ident: ident, pin: pin, text: text, ownKey: setup.publicKey, recipients: to,
                            encrypt: encrypt, onTouch: onTouch)
                    case .thisMac(let key):
                        try await MacKeys.write(
                            key, text: text, ownKey: setup.publicKey, recipients: to, encrypt: encrypt)
                    }
                guard operation === op else { return }
                finishWriting(armored, signedOnly: !encrypt)
            case .editKey(let edit):
                let armored =
                    switch holder {
                    case .yubiKey(let ident, let pin, let onTouch):
                        try await YubiKeys.editMyKey(
                            ident: ident, pin: pin, ownKey: setup.publicKey, edit: edit, onTouch: onTouch)
                    case .thisMac(let key):
                        try await MacKeys.editMyKey(key, ownKey: setup.publicKey, edit: edit)
                    }
                guard operation === op else { return }
                operation = nil
                let wasPublished = ownKeyOnline?.values.contains(.published) == true
                updateOwnKey(armored)
                switch edit {
                case .renew(let date):
                    ownKeyNote = "Renewed until \(date.formatted(date: .long, time: .omitted))."
                case .addEmail(let userId):
                    ownKeyNote = "Added \(userId)."
                case .stopUsingEmail(let email):
                    ownKeyNote = "\(email) is marked as no longer used."
                }
                if wasPublished {
                    await publishOwnKey(after: ownKeyNote)  // So people who look you up get it.
                } else {
                    await checkOwnKeyOnline()
                }
            case .mail(let email, _, let recipients, let encrypt):
                let to = recipients.map(\.publicKey)
                let signed =
                    switch holder {
                    case .yubiKey(let ident, let pin, let onTouch):
                        try await YubiKeys.signEmail(
                            ident: ident, pin: pin, email: email, ownKey: setup.publicKey, recipients: to,
                            encrypt: encrypt, onTouch: onTouch)
                    case .thisMac(let key):
                        try await MacKeys.signEmail(
                            key, email: email, ownKey: setup.publicKey, recipients: to, encrypt: encrypt)
                    }
                guard operation === op else { return }
                mailRequest?.reply = .signed(signed)
            case .file(let file, let recipients, let encrypt):
                let to = recipients.map(\.publicKey)
                let output =
                    switch holder {
                    case .yubiKey(let ident, let pin, let onTouch):
                        try await YubiKeys.signFile(
                            ident: ident, pin: pin, data: file.data, fileName: file.name,
                            ownKey: setup.publicKey, recipients: to, encrypt: encrypt, onTouch: onTouch)
                    case .thisMac(let key):
                        try await MacKeys.signFile(
                            key, data: file.data, fileName: file.name, ownKey: setup.publicKey, recipients: to,
                            encrypt: encrypt)
                    }
                guard operation === op else { return }
                operation = nil
                finishWriting(
                    file: output, suggestedName: file.name + (encrypt ? ".gpg" : ".sig"), signedOnly: !encrypt)
            case .archive(let archive, _, let recipients, let encrypt):
                let to = recipients.map(\.publicKey)
                let output =
                    switch holder {
                    case .yubiKey(let ident, let pin, let onTouch):
                        try await YubiKeys.signArchive(
                            ident: ident, pin: pin, archive: archive, ownKey: setup.publicKey, recipients: to,
                            encrypt: encrypt, onTouch: onTouch)
                    case .thisMac(let key):
                        try await MacKeys.signArchive(
                            key, archive: archive, ownKey: setup.publicKey, recipients: to, encrypt: encrypt)
                    }
                guard operation === op else { return }
                operation = nil
                finishWriting(file: output, suggestedName: archiveName() + ".gpg", signedOnly: !encrypt)
            }
            operation = nil
        } catch let error as OperationError {
            guard operation === op else { return }
            if case .Damaged = error, mailRequest?.op === op {
                mailRequest?.reply = .failed("⚠️ Lacre can't read this email. It may be damaged, or use something Lacre doesn't support.")
                operation = nil
            } else if case .Damaged = error {
                operation = nil
                content = .detected(.damaged(kind: .message), fileName: nil)
            } else {
                op.failed(error)
            }
        } catch {
            op.fail(String(describing: error))
        }
    }
}
