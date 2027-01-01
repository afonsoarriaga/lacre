#if DEBUG
    import AppKit
    import SwiftUI
    import LacreCore

    /// Debug builds only: `LACRE_SNAPSHOTS=1` makes the app photograph its own window in each
    /// section, light and dark, into its sandbox's tmp folder, then quit. Used to review the
    /// design without screen-recording permission. Reads nothing new and sends no PIN.
    enum DebugSnapshots {
        static func runIfRequested(model: AppModel) {
            if ProcessInfo.processInfo.environment["LACRE_LAYOUT_PROBE"] != nil {
                probe(model: model)
                return
            }
            if ProcessInfo.processInfo.environment["LACRE_SNAPSHOTS_SETUP"] != nil {
                setupSheets(model: model)
                return
            }
            if ProcessInfo.processInfo.environment["LACRE_SNAPSHOTS_MAC"] != nil {
                macKeyScreens()
                return
            }
            if ProcessInfo.processInfo.environment["LACRE_SNAPSHOTS_SITE"] != nil {
                siteScreens()
                return
            }
            guard ProcessInfo.processInfo.environment["LACRE_SNAPSHOTS"] != nil else { return }
            Task {
                try? await Task.sleep(for: .seconds(2))
                let dir = URL(filePath: NSTemporaryDirectory()).appending(path: "snapshots")
                try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                for (name, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                    NSApp.appearance = NSAppearance(named: appearance)
                    for section in AppModel.Section.allCases {
                        model.section = section
                        if section == .contacts {
                            model.selectedContact = model.contacts.first?.fingerprint
                        }
                        try? await Task.sleep(for: .milliseconds(900))
                        snapshot(to: dir.appending(path: "\(section.rawValue)-\(section)-\(name).png"))
                    }
                    // My Key in full: a tall window for a moment.
                    if let window = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }) {
                        let frame = window.frame
                        model.section = .yubiKey
                        window.setFrame(NSRect(x: frame.minX, y: frame.minY, width: frame.width, height: 2000), display: true)
                        try? await Task.sleep(for: .milliseconds(1200))
                        snapshot(to: dir.appending(path: "4b-yubiKey-full-\(name).png"))
                        if let scroll = scrollViews(in: window.contentView).max(by: { $0.frame.height < $1.frame.height }),
                            let document = scroll.documentView
                        {
                            document.scroll(NSPoint(x: 0, y: document.isFlipped ? document.bounds.maxY : 0))
                            try? await Task.sleep(for: .milliseconds(600))
                            snapshot(to: dir.appending(path: "4c-yubiKey-bottom-\(name).png"))
                        }
                        window.setFrame(frame, display: true)
                    }
                    model.section = .contacts
                    model.selectedContact = model.ownKey?.fingerprint
                    try? await Task.sleep(for: .milliseconds(900))
                    snapshot(to: dir.appending(path: "3b-contacts-me-\(name).png"))
                    model.section = .compose
                    model.draft.text = "Hi Ana,\n\nThe report is attached. See you on Thursday.\n"
                    if let first = model.contacts.first { model.draft.add(first) }
                    try? await Task.sleep(for: .milliseconds(900))
                    snapshot(to: dir.appending(path: "5-compose-filled-\(name).png"))
                    model.draft.files = [
                        ComposeModel.File(name: "Report Q3.pdf", data: Data(count: 1_240_000)),
                        ComposeModel.File(name: "Site photo.jpg", data: Data(count: 3_400_000)),
                    ]
                    try? await Task.sleep(for: .milliseconds(900))
                    snapshot(to: dir.appending(path: "5a-compose-with-files-\(name).png"))
                    model.startCompose()

                    model.section = .read
                    let note = "Hi Ana,\n\nHere are the report and the photo from the site visit.\n\nJoana\n"
                    model.content = .opened(
                        AppModel.Opened(
                            text: note, data: Data(),
                            signature: .good(
                                signer: model.contacts.first.map { _ in .contact(index: 0) } ?? .you,
                                keyFingerprint: model.contacts.first?.fingerprint ?? "", created: .now),
                            signatures: [], decrypted: true, checkedAgainst: model.contacts.map(\.fingerprint),
                            archive: ArchiveContent(
                                text: note,
                                files: [
                                    EmailAttachment(name: "Report Q3.pdf", data: Data(count: 1_240_000)),
                                    EmailAttachment(name: "Site photo.jpg", data: Data(count: 3_400_000)),
                                ])))
                    try? await Task.sleep(for: .milliseconds(900))
                    snapshot(to: dir.appending(path: "6a-read-archive-\(name).png"))
                    model.clear()

                    model.section = .read
                    let text = Data("Hi Sam,\n\nHere are the numbers we discussed. Talk soon!\n\nAna\n".utf8)
                    let fp = model.setup?.fingerprint ?? ""
                    let samples: [(String, SignatureResult)] = [
                        ("you", .good(signer: .you, keyFingerprint: fp, created: .now)),
                        ("unknown", .unknownSigner(issuers: ["1234567890ABCDEF"], created: .now)),
                        ("bad", .bad(signer: nil)),
                        ("rejected", .rejected(signer: .you, keyFingerprint: fp, created: .now, reason: .weak)),
                    ]
                    for (label, signature) in samples {
                        model.content = .opened(
                            AppModel.Opened(
                                text: String(decoding: text, as: UTF8.self), data: text, signature: signature,
                                signatures: [], decrypted: true, checkedAgainst: []))
                        try? await Task.sleep(for: .milliseconds(700))
                        snapshot(to: dir.appending(path: "6-read-\(label)-\(name).png"))
                    }
                    let email = EmailContent(
                        subject: "My test results",
                        from: [EmailAddress(name: model.setup?.name, email: model.ownKey?.email ?? "ana@example.org")],
                        to: [EmailAddress(name: "Sam", email: "sam@example.org"), EmailAddress(name: nil, email: "rui@example.org")],
                        cc: [], date: .now,
                        text: "Olá!\n\nShall we meet at the café at 12:30? The agenda is attached.\n\nAna",
                        attachments: [
                            EmailAttachment(name: "agenda.pdf", data: Data(count: 48_213)),
                            EmailAttachment(name: "map.png", data: Data(count: 210_400)),
                        ],
                        protectedHeaders: true, outsideAttachments: false)
                    model.content = .opened(
                        AppModel.Opened(
                            text: email.text, data: text, signature: samples[0].1, signatures: [], decrypted: true,
                            checkedAgainst: [], email: email))
                    try? await Task.sleep(for: .milliseconds(700))
                    snapshot(to: dir.appending(path: "6-read-email-\(name).png"))
                    let spoofed = EmailContent(
                        subject: email.subject, from: [EmailAddress(name: "Ana Silva", email: "ana@example.org")],
                        to: email.to, cc: [], date: email.date, text: email.text, attachments: email.attachments,
                        protectedHeaders: false, outsideAttachments: true)
                    model.content = .opened(
                        AppModel.Opened(
                            text: email.text, data: text, signature: samples[0].1, signatures: [], decrypted: true,
                            checkedAgainst: [], email: spoofed))
                    try? await Task.sleep(for: .milliseconds(700))
                    snapshot(to: dir.appending(path: "6-read-email-from-mismatch-\(name).png"))
                    model.clear()
                    model.debugShowPinSheet()
                    try? await Task.sleep(for: .milliseconds(1200))
                    snapshot(to: dir.appending(path: "7-pin-\(name).png"), sheet: true)
                    model.cancelOperation()
                    try? await Task.sleep(for: .milliseconds(500))
                    // The other sheets: Change PIN, Change Admin PIN.
                    model.section = .yubiKey
                    for (shot, open, close) in [
                        ("8-change-pin", { model.isChangingPin = true }, { model.isChangingPin = false }),
                        ("8b-change-admin-pin", { model.isChangingAdminPin = true }, { model.isChangingAdminPin = false }),
                    ] {
                        open()
                        try? await Task.sleep(for: .milliseconds(900))
                        snapshot(to: dir.appending(path: "\(shot)-\(name).png"), sheet: true)
                        close()
                        try? await Task.sleep(for: .milliseconds(600))
                    }
                    // Add Contact and Add Email, each in its own window: nothing is searched or sent.
                    var views: [(String, AnyView, CGSize)] = [
                        ("9-add-contact", AnyView(AddContactSheet { _ in }), CGSize(width: 480, height: 260)),
                        ("9b-add-email", AnyView(AddEmailSheet(name: "Ana Silva", published: true)), CGSize(width: 480, height: 260)),
                    ]
                    // A contact whose key was replaced: a copy, never saved.
                    if var changed = model.contacts.first {
                        changed.verified = false
                        changed.keyChanged = Contact.KeyChange(
                            date: .now.addingTimeInterval(-3 * 3600), previousFingerprint: String(repeating: "AB12", count: 10))
                        views.append(("9c-contact-key-changed", AnyView(ContactDetailView(contact: changed)), CGSize(width: 680, height: 820)))
                    }
                    for (shot, view, size) in views {
                        let window = NSWindow(
                            contentRect: NSRect(origin: CGPoint(x: 200, y: 200), size: size), styleMask: [.titled],
                            backing: .buffered, defer: false)
                        let host = NSHostingView(rootView: view.environment(model))
                        window.contentView = host
                        window.setContentSize(NSSize(width: size.width, height: max(size.height, host.fittingSize.height)))
                        window.makeKeyAndOrderFront(nil)
                        try? await Task.sleep(for: .milliseconds(900))
                        snapshot(of: window, to: dir.appending(path: "\(shot)-\(name).png"))
                        window.orderOut(nil)
                    }
                    // More screens, for checking every text (made-up data only with LACRE_SAMPLE_DATA).
                    if ProcessInfo.processInfo.environment["LACRE_SAMPLE_DATA"] != nil {
                        await moreScreens(model: model, dir: dir, name: name)
                    }
                    // About Lacre.
                    Brand.showAboutPanel()
                    try? await Task.sleep(for: .milliseconds(900))
                    if let about = NSApp.windows.first(where: { $0.isVisible && $0 is NSPanel }) {
                        snapshot(of: about, to: dir.appending(path: "10-about-\(name).png"))
                        about.orderOut(nil)
                    }
                }
                print("SNAPSHOTS \(dir.path)")
                NSApp.terminate(nil)
            }
        }

        /// The YubiKey setup sheet (UX §6a), step by step, with a made-up empty YubiKey. Nothing
        /// is sent to any card: the steps are only shown.
        static func setupSheets(model: AppModel) {
            Task {
                try? await Task.sleep(for: .seconds(2))
                let dir = URL(filePath: NSTemporaryDirectory()).appending(path: "snapshots")
                try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let slot = CardSlotInfo(key: nil, touch: .off)
                let empty = YubiKeyInfo(
                    ident: "0006:12345678", serial: 12_345_678, manufacturer: "Yubico", firmware: "5.7.1",
                    cardholderName: nil, url: nil, login: nil, signing: slot, decryption: slot,
                    authentication: slot, signaturesMade: 0, pinAttemptsLeft: 3, adminPinAttemptsLeft: 3,
                    signingPinEveryTime: false, setUp: .possible)
                let made = MacKey.generate()
                guard let armored = try? made.makePublicKey(userId: "Ana Silva <ana@example.org>", expiresAt: .now + 6e7),
                    let forYubiKey = try? made.forYubikey(ownKey: armored)
                else { return }
                let flow = YubiKeySetupModel(
                    putting: forYubiKey, fingerprints: made.fingerprints(), on: empty, purpose: .firstKey)
                let spare = YubiKeySetupModel(putting: forYubiKey, fingerprints: made.fingerprints(), purpose: .spare)
                model.section = .yubiKey
                let steps: [(String, YubiKeySetupModel, () -> Void)] = [
                    ("3-pin", flow, { flow.debugShow(.pin) }),
                    ("3b-pin-wrong", flow, { flow.debugShow(.pin, pinAttempts: 2, problem: wrongPinText(2)) }),
                    ("4-admin", flow, { flow.debugShow(.adminPin) }),
                    ("4b-admin-last", flow, { flow.debugShow(.adminPin, adminAttempts: 1) }),
                    ("5-working", flow, { flow.debugShow(.working) }),
                    ("8-spare-wait", spare, { spare.debugShow(.waitForYubiKey) }),
                    ("8b-spare-wait-has-keys", spare, { spare.debugShow(.waitForYubiKey, waitingProblem: YubiKeySetupModel.cantSetUp(.hasKeys)) }),
                    ("9-spare-pin", spare, { spare.debugShow(.pin, target: empty) }),
                    ("10-spare-ready", spare, { spare.debugShow(.ready) }),
                    ("11-partial", flow, { flow.debugShow(.partial) }),
                    ("12-pin-after-erase", flow, {
                        flow.debugShow(.pin, note: "This YubiKey is erased. Its PIN is 123456 and its Admin PIN is 12345678 again.")
                    }),
                    ("12b-admin-locked", flow, { flow.debugShow(.adminPin, adminAttempts: 0) }),
                ]
                // A YubiKey with someone else's key, for the Danger zone and the Erase sheet (D8).
                let other = CardSlotInfo(
                    key: CardKeyInfo(fingerprint: String(repeating: "AB12", count: 10), algorithm: "EdDSA (Ed25519)", created: nil),
                    touch: .off)
                func used(adminAttempts: UInt8) -> YubiKeyInfo {
                    YubiKeyInfo(
                        ident: "0006:12345678", serial: 12_345_678, manufacturer: "Yubico", firmware: "5.7.1",
                        cardholderName: nil, url: nil, login: nil, signing: other, decryption: other,
                        authentication: slot, signaturesMade: 0, pinAttemptsLeft: 3, adminPinAttemptsLeft: adminAttempts,
                        signingPinEveryTime: false, setUp: .hasKeys)
                }
                for (name, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                    NSApp.appearance = NSAppearance(named: appearance)
                    for (step, shown, show) in steps {
                        model.movingToYubiKey = shown
                        show()
                        try? await Task.sleep(for: .milliseconds(700))
                        snapshot(to: dir.appending(path: "setup-\(step)-\(name).png"), sheet: true)
                    }
                    model.movingToYubiKey = nil
                    model.monitor.debugShow([.ready(reader: "Yubico YubiKey", yubikey: used(adminAttempts: 3))])
                    try? await Task.sleep(for: .milliseconds(900))
                    if let window = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }),
                        let scroll = scrollViews(in: window.contentView).max(by: { $0.frame.height < $1.frame.height }),
                        let document = scroll.documentView
                    {
                        document.scroll(NSPoint(x: 0, y: document.isFlipped ? document.bounds.maxY : 0))
                        try? await Task.sleep(for: .milliseconds(600))
                        snapshot(to: dir.appending(path: "setup-13-danger-zone-\(name).png"))
                    }
                    for (shot, attempts) in [("14-erase", UInt8(3)), ("14b-erase-admin-locked", 0)] {
                        model.erasingYubiKey = used(adminAttempts: attempts)
                        try? await Task.sleep(for: .milliseconds(900))
                        snapshot(to: dir.appending(path: "setup-\(shot)-\(name).png"), sheet: true)
                        model.erasingYubiKey = nil
                        try? await Task.sleep(for: .milliseconds(700))
                    }
                    // First launch with this empty YubiKey (UX §2): a fresh model, in its own window.
                    let tmp = URL(filePath: NSTemporaryDirectory()).appending(path: "snapshot-first-launch")
                    let fresh = AppModel(
                        store: SetupStore(url: tmp.appending(path: "setup.json")),
                        contactStore: ContactStore(url: tmp.appending(path: "contacts.json")))
                    fresh.monitor.debugShow([.ready(reader: "Yubico YubiKey", yubikey: empty)])
                    if let setupFlow = fresh.setupFlow {
                        let window = NSWindow(
                            contentRect: NSRect(x: 200, y: 200, width: 760, height: 700), styleMask: [.titled],
                            backing: .buffered, defer: false)
                        window.contentView = NSHostingView(rootView: SetupView(flow: setupFlow).environment(fresh))
                        window.makeKeyAndOrderFront(nil)
                        try? await Task.sleep(for: .milliseconds(1200))
                        snapshot(of: window, to: dir.appending(path: "setup-0-empty-yubikey-\(name).png"))
                        window.orderOut(nil)
                    }
                    // A contact whose key has no name or email (UX §7.3), made up here.
                    if let someone = try? MacKey.generate().makePublicKey(userId: "<someone@example.org>", expiresAt: .now + 3e7),
                        let k = publicKeys(data: Data(someone.utf8)).first
                    {
                        let nameless = ContactKey(
                            fingerprint: k.fingerprint, name: nil, email: nil, userIds: [], created: k.created,
                            keyId: k.keyId, algorithms: k.algorithms, signingAlgorithm: k.signingAlgorithm,
                            encryptionAlgorithm: k.encryptionAlgorithm, retired: k.retired, canEncrypt: k.canEncrypt,
                            encryptionExpires: k.encryptionExpires, armored: k.armored)
                        var named = Contact(key: nameless)
                        named.addedByYou = .init(name: "Ana Silva", email: "ana@example.org")
                        let views: [(String, AnyView, CGSize)] = [
                            ("15-contact-unknown", AnyView(ContactDetailView(contact: Contact(key: nameless))), CGSize(width: 720, height: 660)),
                            ("15b-contact-name-sheet", AnyView(NameContactSheet(contact: Contact(key: nameless))), CGSize(width: 440, height: 300)),
                            ("15c-contact-named", AnyView(ContactDetailView(contact: named)), CGSize(width: 720, height: 660)),
                        ]
                        for (shot, view, size) in views {
                            let window = NSWindow(
                                contentRect: NSRect(origin: CGPoint(x: 200, y: 200), size: size), styleMask: [.titled],
                                backing: .buffered, defer: false)
                            window.contentView = NSHostingView(rootView: view.environment(fresh))
                            window.makeKeyAndOrderFront(nil)
                            try? await Task.sleep(for: .milliseconds(900))
                            snapshot(of: window, to: dir.appending(path: "setup-\(shot)-\(name).png"))
                            window.orderOut(nil)
                        }
                    }
                }
                print("SNAPSHOTS \(dir.path)")
                NSApp.terminate(nil)
            }
        }

        /// A key on this Mac (D10): the first-launch choice, setting it up, the recovery phrase,
        /// restoring, My Key and Put on a YubiKey. Made-up keys in a temporary folder; the
        /// Secure Enclave and Touch ID are never used.
        static func macKeyScreens() {
            Task {
                try? await Task.sleep(for: .seconds(2))
                let dir = URL(filePath: NSTemporaryDirectory()).appending(path: "snapshots")
                try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let tmp = URL(filePath: NSTemporaryDirectory()).appending(path: "snapshot-mac-key")
                try? FileManager.default.removeItem(at: tmp)
                let fresh = AppModel(
                    store: SetupStore(url: tmp.appending(path: "fresh/setup.json")),
                    macKeyStore: MacKeyStore(url: tmp.appending(path: "fresh/mac-key.json")),
                    contactStore: ContactStore(url: tmp.appending(path: "fresh/contacts.json")))
                fresh.monitor.debugShow([])
                // A made-up key on this Mac, set up.
                let key = MacKey.generate()
                guard let armored = try? key.makePublicKey(userId: "Ana Silva <ana@example.org>", expiresAt: .now + 6e7),
                    let own = try? matchOwnKey(data: Data(armored.utf8), cardFingerprints: key.fingerprints())
                else { return }
                let setUpStore = SetupStore(url: tmp.appending(path: "set-up/setup.json"))
                try? setUpStore.save(SetupRecord(onThisMac: key.fingerprints(), key: own, source: .madeOnThisMac))
                let setUp = AppModel(
                    store: setUpStore, macKeyStore: MacKeyStore(url: tmp.appending(path: "set-up/mac-key.json")),
                    contactStore: ContactStore(url: tmp.appending(path: "set-up/contacts.json")))
                setUp.monitor.debugShow([])
                let words = key.phrase().split(separator: " ").map(String.init)
                let moving = (try? key.forYubikey(ownKey: armored)).map {
                    YubiKeySetupModel(putting: $0, fingerprints: key.fingerprints(), purpose: .moveFromThisMac)
                }

                var shots: [(String, () -> AnyView, CGSize, AppModel)] = [
                    ("1-welcome", { AnyView(SetupView(flow: fresh.setupFlow!)) }, CGSize(width: 760, height: 720), fresh),
                    ("2-identity", { AnyView(CreateKeyView(place: .thisMac)) }, CGSize(width: 520, height: 300), fresh),
                    ("3-phrase", { AnyView(CreateKeyView(place: .thisMac, showingPhraseOf: key, own: own)) }, CGSize(width: 520, height: 520), fresh),
                    ("4-restore", { AnyView(RecoveryPhraseEntryView(purpose: .restore(.thisMac))) }, CGSize(width: 520, height: 290), fresh),
                    ("4b-restore-typo", {
                        AnyView(RecoveryPhraseEntryView(
                            purpose: .restore(.thisMac), debugTyped: words.prefix(4).joined(separator: " ") + " lacre " + words.dropFirst(5).joined(separator: " "),
                            debugProblem: "Word 5, “lacre”, isn't a recovery phrase word. Check its spelling."))
                    }, CGSize(width: 520, height: 330), fresh),
                    ("4c-restore-not-found", { AnyView(RecoveryPhraseEntryView(purpose: .restore(.thisMac), notFound: true)) }, CGSize(width: 520, height: 330), fresh),
                    ("5-my-key", { AnyView(MacKeyView()) }, CGSize(width: 720, height: 1400), setUp),
                    ("7-contacts-empty", { AnyView(ContactsSection()) }, CGSize(width: 900, height: 420), setUp),
                    ("10-main-read", { AnyView(MainView()) }, CGSize(width: 1000, height: 640), setUp),
                    ("10b-written", {
                        AnyView(
                            WrittenView(
                                written: AppModel.Written(
                                    output: .text("-----BEGIN PGP MESSAGE-----"), signedOnly: false)
                            )
                            .frame(width: 760, height: 520).pageBackground())
                    }, CGSize(width: 760, height: 520), setUp),
                    ("4d-spare-phrase", { AnyView(RecoveryPhraseEntryView(purpose: .spare)) }, CGSize(width: 520, height: 310), setUp),
                    ("6-phrase-again", { AnyView(RecoveryPhraseSheet(phrase: .init(words: words))) }, CGSize(width: 520, height: 420), setUp),
                ]
                // A YubiKey of yours whose Admin PIN is locked (D9), made up.
                let slot = CardSlotInfo(key: nil, touch: .off)
                let lockedAdmin = YubiKeyInfo(
                    ident: "0006:12345678", serial: 12_345_678, manufacturer: "Yubico", firmware: "5.7.1",
                    cardholderName: nil, url: nil, login: nil, signing: slot, decryption: slot,
                    authentication: slot, signaturesMade: 0, pinAttemptsLeft: 3, adminPinAttemptsLeft: 0,
                    signingPinEveryTime: false, setUp: .adminPinLocked)
                func padded(_ view: some View, width: CGFloat = 440) -> AnyView {
                    AnyView(VStack(alignment: .leading, spacing: 14) { view }.padding(24).frame(width: width, alignment: .leading))
                }
                shots += [
                    ("8-ready-publish", {
                        AnyView(
                            VStack(spacing: 14) {
                                DoneView(
                                    record: SetupRecord(onThisMac: key.fingerprints(), key: own, source: .madeOnThisMac),
                                    offersPublish: true, start: {})
                            }
                            .multilineTextAlignment(.center)
                            .padding(40)
                            .frame(width: 760))
                    }, CGSize(width: 760, height: 620), fresh),
                    ("9-pin-locked", { padded(PinLockedView(unlock: {})) }, CGSize(width: 440, height: 160), setUp),
                    ("9b-unlock-pin", { AnyView(ChangePinView(unlocking: true)) }, CGSize(width: 420, height: 320), setUp),
                    ("9c-admin-pin-locked", { padded(AdminPinLockedView(putBack: {})) }, CGSize(width: 440, height: 170), setUp),
                    ("9d-put-back-phrase", { AnyView(RecoveryPhraseEntryView(purpose: .putBack(lockedAdmin))) }, CGSize(width: 520, height: 330), setUp),
                ]
                if let putBack = (try? key.forYubikey(ownKey: armored)).map({
                    YubiKeySetupModel(putting: $0, fingerprints: key.fingerprints(), on: lockedAdmin, purpose: .putBack)
                }) {
                    shots.append(("9e-put-back-pin", {
                        putBack.erased()
                        return AnyView(YubiKeySetupView(flow: putBack))
                    }, CGSize(width: 480, height: 420), setUp))
                    shots.append(("9f-put-back-ready", {
                        putBack.debugShow(.ready)
                        return AnyView(YubiKeySetupView(flow: putBack))
                    }, CGSize(width: 480, height: 220), setUp))
                }
                if let moving {
                    for (shot, step) in [("7-move-wait", YubiKeySetupModel.Step.waitForYubiKey), ("7b-move-pin", .pin), ("7c-moved", .moved)] {
                        shots.append((shot, {
                            moving.debugShow(step)
                            return AnyView(YubiKeySetupView(flow: moving))
                        }, CGSize(width: 480, height: step == .pin ? 400 : 260), setUp))
                    }
                }
                for (name, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                    NSApp.appearance = NSAppearance(named: appearance)
                    for (shot, view, size, model) in shots {
                        let window = NSWindow(
                            contentRect: NSRect(origin: CGPoint(x: 200, y: 100), size: size), styleMask: [.titled],
                            backing: .buffered, defer: false)
                        window.contentView = NSHostingView(rootView: view().environment(model))
                        window.makeKeyAndOrderFront(nil)
                        try? await Task.sleep(for: .milliseconds(1100))
                        snapshot(of: window, to: dir.appending(path: "mac-\(shot)-\(name).png"))
                        window.orderOut(nil)
                    }
                }
                for (name, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                    NSApp.appearance = NSAppearance(named: appearance)
                    Brand.showAboutPanel()
                    try? await Task.sleep(for: .milliseconds(900))
                    if let about = NSApp.windows.first(where: { $0.isVisible && $0 is NSPanel }) {
                        snapshot(of: about, to: dir.appending(path: "mac-11-about-\(name).png"))
                        about.orderOut(nil)
                    }
                }
                print("SNAPSHOTS \(dir.path)")
                NSApp.terminate(nil)
            }
        }

        /// The screens the tour above doesn't reach: each rejected signature, results, dropped
        /// keys, the alerts, and your YubiKey in each state.
        static func moreScreens(model: AppModel, dir: URL, name: String) async {
            func shot(_ file: String, sheet: Bool = false) async {
                try? await Task.sleep(for: .milliseconds(900))
                snapshot(to: dir.appending(path: "\(file)-\(name).png"), sheet: sheet)
            }
            let text = "Hi Ana,\n\nHere are the numbers we discussed.\n\nJoana\n"
            let joana = model.contacts.first { $0.email == "joana@example.org" }
            let rui = model.contacts.first { $0.email == "rui@example.org" }
            model.section = .read
            func open(_ signature: SignatureResult, against: [String]) {
                model.content = .opened(
                    AppModel.Opened(
                        text: text, data: Data(text.utf8), signature: signature, signatures: [], decrypted: true,
                        checkedAgainst: against))
            }
            if let joana, let rui {
                open(.good(signer: .contact(index: 0), keyFingerprint: joana.fingerprint, created: .now), against: [joana.fingerprint])
                await shot("6b-read-contact-verified")
                open(.good(signer: .contact(index: 0), keyFingerprint: rui.fingerprint, created: .now), against: [rui.fingerprint])
                await shot("6c-read-contact-not-verified")
                for (label, reason) in [
                    ("not-on-a-message", SignatureProblem.notOnAMessage), ("weak", .weak), ("revoked", .revoked),
                    ("key-expired", .keyExpired), ("signature-expired", .signatureExpired), ("bad-date", .badDate),
                    ("ambiguous", .ambiguous),
                ] {
                    open(.rejected(signer: .contact(index: 0), keyFingerprint: joana.fingerprint, created: .now, reason: reason), against: [joana.fingerprint])
                    await shot("6d-read-rejected-\(label)")
                }
            }
            model.clear()
            await shot("1b-read-empty")
            // Keys dropped on Lacre: one, then several.
            if let key = try? MacKey.generate().makePublicKey(userId: "Marta Lopes <marta@example.org>", expiresAt: .now + 6e7),
                let other = try? MacKey.generate().makePublicKey(userId: "Tiago Neves <tiago@example.org>", expiresAt: .now + 6e7)
            {
                model.handle(text: key)
                await shot("3c-dropped-key")
                model.handle(text: key + "\n" + other)
                await shot("3d-dropped-keys")
                model.dismissDroppedKeys()
            }
            // Results in Compose.
            model.section = .compose
            for (label, written) in [
                ("5b-written-encrypted", AppModel.Written(output: .text("-----BEGIN PGP MESSAGE-----"), signedOnly: false)),
                ("5c-written-signed", AppModel.Written(output: .text("-----BEGIN PGP SIGNED MESSAGE-----"), signedOnly: true)),
                ("5d-written-file-not-saved", AppModel.Written(output: .file(Data(), suggestedName: "report.pdf.gpg"), signedOnly: false)),
                ("5e-written-file-saved", AppModel.Written(output: .file(Data(), suggestedName: "report.pdf.gpg"), signedOnly: false, savedTo: URL(filePath: "/tmp/report.pdf.gpg"))),
            ] {
                model.debugShowWritten(written)
                await shot(label)
            }
            model.startCompose()
            // The alerts.
            model.isConfirmingDeleteAll = true
            await shot("11-delete-all-data", sheet: true)
            model.isConfirmingDeleteAll = false
            try? await Task.sleep(for: .milliseconds(900))
            model.backupToRestore = AppModel.Backup(fileName: "Lacre Contacts 2026-11-24.json", contacts: model.contacts)
            await shot("11b-restore-contacts", sheet: true)
            model.backupToRestore = nil
            try? await Task.sleep(for: .milliseconds(900))
            model.draft.text = "Hi Sam,"
            model.handle(text: "Some text from another app", fromOtherApp: true)
            await shot("11c-add-to-message", sheet: true)
            model.waitingForDraft = nil
            model.startCompose()
            // Your YubiKey: unplugged, busy, PIN locked.
            model.section = .yubiKey
            let ready = model.monitor.readers
            model.monitor.debugShow([])
            await shot("12-my-key-unplugged")
            model.monitor.debugShow([.busy(reader: "Yubico YubiKey OTP+FIDO+CCID")])
            await shot("12b-my-key-busy")
            if case .ready(let reader, let info)? = ready.first {
                let locked = YubiKeyInfo(
                    ident: info.ident, serial: info.serial, manufacturer: info.manufacturer, firmware: info.firmware,
                    cardholderName: nil, url: nil, login: nil, signing: info.signing, decryption: info.decryption,
                    authentication: info.authentication, signaturesMade: info.signaturesMade, pinAttemptsLeft: 0,
                    adminPinAttemptsLeft: 3, signingPinEveryTime: false, setUp: .hasKeys)
                model.monitor.debugShow([.ready(reader: reader, yubikey: locked)])
                await shot("12c-my-key-pin-locked")
            }
            model.monitor.debugShow(ready)
            // A newer Lacre is out (UX §1), and your key is about to expire (UX §6).
            model.newerVersion = "2.10"
            await shot("13-newer-version")
            model.newerVersion = nil
            let tmp = URL(filePath: NSTemporaryDirectory()).appending(path: "snapshot-expiring")
            guard let expiring = makeSample(in: tmp, contacts: [], expires: .now + 40 * 86_400)?.model else { return }
            for label in ["13b-expiring", "13c-expiring-unplugged"] {
                expiring.section = .yubiKey
                if label.hasSuffix("unplugged") { expiring.monitor.debugShow([]) }
                let window = NSWindow(
                    contentRect: NSRect(x: 200, y: 200, width: 1000, height: 640), styleMask: [.titled],
                    backing: .buffered, defer: false)
                window.contentView = NSHostingView(rootView: MainView().environment(expiring))
                window.makeKeyAndOrderFront(nil)
                await pause()
                snapshot(of: window, to: dir.appending(path: "\(label)-\(name).png"))
                window.orderOut(nil)
            }
        }

        private static func pause() async { try? await Task.sleep(for: .milliseconds(1200)) }

        /// `LACRE_SAMPLE_DATA=1` (debug builds): the app runs on made-up people and keys in a
        /// temporary folder instead of your own, with a made-up YubiKey. Combine with the
        /// snapshot variables to photograph every window without showing anyone's data.
        static func sampleModel() -> AppModel? {
            guard ProcessInfo.processInfo.environment["LACRE_SAMPLE_DATA"] != nil else { return nil }
            let tmp = URL(filePath: NSTemporaryDirectory()).appending(path: "sample-data")
            try? FileManager.default.removeItem(at: tmp)
            return makeSample(in: tmp)?.model
        }

        /// Ana Silva, whose key is on a made-up YubiKey 5, with three contacts: Joana Reis and Sam
        /// Costa (verified) and Rui Almeida (not verified). The website passes its own people, and
        /// keys made `keysMade` (so they're older than the email it shows).
        static func makeSample(
            in tmp: URL, you: String = "Ana Silva <ana@example.org>",
            contacts: [(userId: String, verified: Bool)] = [
                ("Joana Reis <joana@example.org>", true), ("Rui Almeida <rui@example.org>", false),
                ("Sam Costa <sam@example.org>", true),
            ],
            keysMade: Date? = nil, expires: Date = .now + 6e7
        ) -> (model: AppModel, yubiKey: YubiKeyInfo)? {
            func makeKey(_ userId: String) -> (MacKey, String)? {
                var key = MacKey.generate()
                if let keysMade {
                    // The creation time is the secret's last 4 bytes (big-endian Unix seconds).
                    var secret = key.secret()
                    withUnsafeBytes(of: UInt32(keysMade.timeIntervalSince1970).bigEndian) {
                        secret.replaceSubrange(28..<32, with: $0)
                    }
                    guard let older = macKeyFromSecret(secret: secret) else { return nil }
                    key = older
                }
                guard let armored = try? key.makePublicKey(userId: userId, expiresAt: expires) else { return nil }
                return (key, armored)
            }
            guard let (ana, anaArmored) = makeKey(you),
                let own = try? matchOwnKey(data: Data(anaArmored.utf8), cardFingerprints: ana.fingerprints())
            else { return nil }
            let fingerprints = ana.fingerprints()
            let made = keysMade ?? Date.now.addingTimeInterval(-40 * 86_400)
            let yubiKey = YubiKeyInfo(
                ident: "0006:12345678", serial: 12_345_678, manufacturer: "Yubico", firmware: "5.7.1",
                cardholderName: nil, url: nil, login: nil,
                signing: CardSlotInfo(key: CardKeyInfo(fingerprint: fingerprints[0], algorithm: "EdDSA (Ed25519)", created: made), touch: .off),
                decryption: CardSlotInfo(key: CardKeyInfo(fingerprint: fingerprints[1], algorithm: "ECDH (Curve25519)", created: made), touch: .off),
                authentication: CardSlotInfo(key: nil, touch: .off), signaturesMade: 42, pinAttemptsLeft: 3,
                adminPinAttemptsLeft: 3, signingPinEveryTime: false, setUp: .hasKeys)
            let store = SetupStore(url: tmp.appending(path: "setup.json"))
            try? store.save(SetupRecord(yubiKey: yubiKey, key: own, source: .keysOpenpgpOrg))
            let model = AppModel(
                store: store, macKeyStore: MacKeyStore(url: tmp.appending(path: "mac-key.json")),
                contactStore: ContactStore(url: tmp.appending(path: "contacts.json")))
            model.monitor.debugShow([.ready(reader: "Yubico YubiKey OTP+FIDO+CCID", yubikey: yubiKey)])
            for (userId, verified) in contacts {
                guard let (_, armored) = makeKey(userId) else { return nil }
                let keys = publicKeys(data: Data(armored.utf8))
                model.addContacts(keys, source: .keysOpenpgpOrg)
                if verified, let key = keys.first { model.setVerified(true, for: key.fingerprint) }
            }
            return (model, yubiKey)
        }

        /// The website's screenshots (Read, Write, Contacts, Your key), light and dark: made-up
        /// people and keys in a temporary folder, a made-up YubiKey. Your own data isn't read.
        static let siteSubject = "The landing software"
        static let siteText = "Hi Neil,\n\nThe landing software is attached. If you see a 1202 alarm on the way down, don't worry: the computer is only busy, and it keeps landing.\n\nMargaret"
        /// The size of the made-up luminary-099.zip in the Mail fixture, so both pictures say the same.
        static let siteAttachmentSize = 74_531

        static func siteScreens() {
            Task {
                try? await Task.sleep(for: .seconds(2))
                let dir = URL(filePath: NSTemporaryDirectory()).appending(path: "snapshots-site")
                try? FileManager.default.removeItem(at: dir)
                try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let tmp = URL(filePath: NSTemporaryDirectory()).appending(path: "snapshot-site")
                try? FileManager.default.removeItem(at: tmp)
                // The same email as the Apple Mail screenshot (Desktop fixture made by hand), on the
                // same date, so the two pictures agree.
                let calendar = Calendar.current
                guard let sent = calendar.date(from: DateComponents(year: 2026, month: 11, day: 18, hour: 10, minute: 24)),
                    let keysMade = calendar.date(from: DateComponents(year: 2026, month: 3, day: 9, hour: 12))
                else { return }
                guard
                    let (model, _) = makeSample(
                        in: tmp, you: "Neil Armstrong <neil@example.org>",
                        contacts: [
                            ("Margaret Hamilton <margaret@example.org>", true), ("Michael Collins <michael@example.org>", false),
                            ("Katherine Johnson <katherine@example.org>", true),
                        ],
                        keysMade: keysMade)
                else { return }
                guard let margaret = model.contacts.first(where: { $0.email == "margaret@example.org" }) else { return }

                let window = TallWindow(
                    contentRect: NSRect(x: 120, y: 120, width: 1000, height: 580),
                    styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                    backing: .buffered, defer: false)
                window.contentView = NSHostingView(rootView: MainView().environment(model))
                window.makeKeyAndOrderFront(nil)
                NSApp.activate()
                let email = EmailContent(
                    subject: Self.siteSubject,
                    from: [EmailAddress(name: "Margaret Hamilton", email: "margaret@example.org")],
                    to: [EmailAddress(name: "Neil Armstrong", email: "neil@example.org")],
                    cc: [], date: sent,
                    text: Self.siteText,
                    attachments: [EmailAttachment(name: "luminary-099.zip", data: Data(count: Self.siteAttachmentSize))],
                    protectedHeaders: true, outsideAttachments: false)
                for (name, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
                    NSApp.appearance = NSAppearance(named: appearance)
                    model.section = .read
                    model.content = .opened(
                        AppModel.Opened(
                            text: email.text, data: Data(email.text.utf8),
                            signature: .good(signer: .contact(index: 0), keyFingerprint: margaret.fingerprint, created: email.date),
                            signatures: [], decrypted: true, checkedAgainst: [margaret.fingerprint], email: email))
                    try? await Task.sleep(for: .milliseconds(1200))
                    snapshot(of: window, to: dir.appending(path: "read-\(name).png"))
                    model.startCompose(to: [margaret])
                    model.draft.text = "Hi Margaret,\n\nThank you! Good to know about the 1202. See you after splashdown.\n\nNeil\n"
                    model.section = .compose
                    try? await Task.sleep(for: .milliseconds(1200))
                    snapshot(of: window, to: dir.appending(path: "compose-\(name).png"))
                    model.section = .contacts
                    model.selectedContact = margaret.fingerprint
                    // Inactive for this one: a snapshot can't draw the glass behind the prominent
                    // Write Message button, which would leave white text on white.
                    let other = NSWindow(
                        contentRect: NSRect(x: 0, y: 0, width: 10, height: 10), styleMask: [.titled],
                        backing: .buffered, defer: false)
                    other.isReleasedWhenClosed = false
                    other.makeKeyAndOrderFront(nil)
                    try? await Task.sleep(for: .milliseconds(1200))
                    snapshot(of: window, to: dir.appending(path: "contacts-\(name).png"))
                    other.close()
                    window.makeKeyAndOrderFront(nil)
                    model.section = .yubiKey
                    try? await Task.sleep(for: .milliseconds(1200))
                    // My Key in full: the window as tall as the page, for a moment.
                    let frame = window.frame
                    // Taller than the page; scripts/site-screenshots.sh trims the empty bottom.
                    window.setFrame(NSRect(x: frame.minX, y: frame.maxY - 1600, width: frame.width, height: 1600), display: true)
                    try? await Task.sleep(for: .milliseconds(1500))
                    snapshot(of: window, to: dir.appending(path: "key-\(name).png"))
                    window.setFrame(frame, display: true)
                }
                print("SNAPSHOTS \(dir.path)")
                NSApp.terminate(nil)
            }
        }

        /// A window that may be taller than the screen (My Key in full for the website).
        private final class TallWindow: NSWindow {
            override func constrainFrameRect(_ frameRect: NSRect, to screen: NSScreen?) -> NSRect { frameRect }
        }

        /// Replays steps that broke the layout and prints where the sidebar list sits.
        static func probe(model: AppModel) {
            Task {
                try? await Task.sleep(for: .seconds(2))
                @MainActor func step(_ name: String, _ action: () -> Void) async {
                    action()
                    try? await Task.sleep(for: .milliseconds(900))
                    print("PROBE \(name): \(sidebarFrame())"); fflush(stdout)
                }
                await step("start") {}
                await step("compose") { model.section = .compose }
                await step("written") { model.debugShowWritten() }
                await step("read") { model.section = .read }
                await step("pin sheet") { model.debugShowPinSheet() }
                await step("pin cancelled") { model.cancelOperation() }
                await step("compose again") { model.startCompose() }
                await step("contacts") { model.section = .contacts }
                await step("read opened") {
                    model.section = .read
                    let text = Data("Hello\n".utf8)
                    model.content = .opened(
                        AppModel.Opened(
                            text: "Hello", data: text,
                            signature: .good(signer: .you, keyFingerprint: model.setup?.fingerprint ?? "", created: .now),
                            signatures: [], decrypted: true, checkedAgainst: []))
                }
                NSApp.terminate(nil)
            }
        }

        private static func sidebarFrame() -> String {
            guard let window = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }),
                let root = window.contentView
            else { return "no window" }
            var found: [String] = []
            func walk(_ v: NSView) {
                if let scroll = v as? NSScrollView, scroll.documentView is NSTableView {
                    let f = scroll.convert(scroll.bounds, to: nil)
                    found.append("table y=\(Int(f.minY))..\(Int(f.maxY)) x=\(Int(f.minX)) inset.top=\(Int(scroll.contentInsets.top)) auto=\(scroll.automaticallyAdjustsContentInsets)")
                }
                v.subviews.forEach(walk)
            }
            walk(root)
            func splits(_ v: NSView) {
                if v is NSSplitView {
                    let f = v.convert(v.bounds, to: nil)
                    found.append("split y=\(Int(f.minY))..\(Int(f.maxY))")
                }
                v.subviews.forEach(splits)
            }
            splits(root)
            return "window h=\(Int(window.frame.height)) toolbar=\(window.toolbar?.isVisible ?? false) | " + found.joined(separator: " ; ")
        }

        private static func scrollViews(in view: NSView?) -> [NSScrollView] {
            guard let view else { return [] }
            return (view as? NSScrollView).map { [$0] } ?? view.subviews.flatMap { scrollViews(in: $0) }
        }

        private static func snapshot(of window: NSWindow, to url: URL) {
            guard let view = window.contentView?.superview ?? window.contentView,
                let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds)
            else { return }
            view.cacheDisplay(in: view.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: url)
        }

        private static func snapshot(to url: URL, sheet: Bool = false) {
            guard let main = NSApp.windows.first(where: { $0.isVisible && $0.canBecomeMain }),
                let window = sheet ? main.attachedSheet : main,
                let view = window.contentView?.superview ?? window.contentView,
                let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds)
            else { return }
            view.cacheDisplay(in: view.bounds, to: rep)
            try? rep.representation(using: .png, properties: [:])?.write(to: url)
        }
    }
#endif
