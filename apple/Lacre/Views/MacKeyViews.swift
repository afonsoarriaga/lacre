import AppKit
import LacreCore
import SwiftUI

// Every key comes from a recovery phrase (UX §2, §6b; D10, D11): making it, typing the phrase
// in, the phrase itself, and the page in My Key for a key on this Mac.

/// Where a key goes once it's made or typed in (D11).
enum KeyPlace: Identifiable {
    /// Locked by this Mac's Secure Enclave.
    case thisMac
    /// First launch: the empty YubiKey plugged in.
    case yubiKey(YubiKeyInfo)

    var id: String {
        switch self {
        case .thisMac: "this Mac"
        case .yubiKey(let info): info.ident
        }
    }

    var isThisMac: Bool {
        if case .thisMac = self { true } else { false }
    }
}

/// What the recovery phrase sheet is for.
enum PhrasePurpose: Identifiable {
    /// Use Recovery Phrase… at first launch: the key goes to `place`.
    case restore(KeyPlace)
    /// My Key ▸ Put on Another YubiKey…: your key on an empty YubiKey too.
    case spare
    /// My Key ▸ Admin PIN locked ▸ Use Recovery Phrase… (D9): erase your YubiKey and put the
    /// same key back on it.
    case putBack(YubiKeyInfo)

    var id: String {
        switch self {
        case .restore(let place): "restore \(place.id)"
        case .spare: "spare"
        case .putBack(let info): "put back \(info.ident)"
        }
    }
}

/// Create My Key… (UX §2): name and email, then the recovery phrase, then the key goes to its
/// place. Nothing is stored until the user says they saved the phrase.
struct CreateKeyView: View {
    @Environment(AppModel.self) private var app
    @Environment(\.dismiss) private var dismiss
    let place: KeyPlace

    private enum Step { case identity, phrase }

    @State private var step = Step.identity
    @State private var name = ""
    @State private var email = ""
    @State private var made: (key: MacKey, own: OwnKeyInfo)?
    @State private var saved = false
    @State private var problem: String?
    @State private var isWorking = false
    @State private var yubiKeySetup: YubiKeySetupModel?
    @FocusState private var focus: Field?

    private enum Field { case name, email }

    init(place: KeyPlace) {
        self.place = place
    }

    #if DEBUG
        /// Snapshots only: the recovery phrase step for `key`.
        init(place: KeyPlace, showingPhraseOf key: MacKey, own: OwnKeyInfo) {
            self.place = place
            _step = State(initialValue: .phrase)
            _made = State(initialValue: (key, own))
        }
    #endif

    var body: some View {
        if let yubiKeySetup {
            YubiKeySetupView(flow: yubiKeySetup)
        } else {
            VStack(alignment: .leading, spacing: 14) {
                switch step {
                case .identity: identity
                case .phrase: phrase
                }
            }
            .padding(24)
            .frame(width: 520)
            .interactiveDismissDisabled()
            .hiddenFromScreenSharing()
            .onAppear { focus = .name }
        }
    }

    private var identity: some View {
        Group {
            StepTitle("Your name and email")
            Paragraph("People see these with your key. They're public only if you publish your key.")
            Form {
                TextField("Name", text: $name, prompt: Text("Ana Silva")).focused($focus, equals: .name)
                TextField("Email", text: $email, prompt: Text("ana@example.org")).focused($focus, equals: .email)
                    .onSubmit(makeKey)
            }
            .disabled(isWorking)
            ProblemLabel(problem: problem)
            SheetFooter(isWorking: isWorking, cancel: { dismiss() }) {
                Button("Continue", action: makeKey)
                    .keyboardShortcut(.defaultAction)
                    .disabled(isWorking || !isEmailAddress(email))
            }
        }
    }

    private var phrase: some View {
        Group {
            StepTitle("Save your recovery phrase")
            Paragraph(
                "\(lossText) these 24 words are the only way back to your key and your messages. Anyone who has them can read your messages and sign as you, so keep them in your password manager, not in a note or an email."
            )
            if let made {
                RecoveryPhraseCard(words: made.key.phrase().split(separator: " ").map(String.init))
            }
            Toggle("I saved it in my password manager", isOn: $saved)
            ProblemLabel(problem: problem)
            SheetFooter(isWorking: isWorking, cancel: { dismiss() }) {
                Button("Continue", action: keep)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!saved || isWorking)
            }
        }
    }

    private var lossText: String {
        switch place {
        case .thisMac: "If this Mac is lost, wiped or repaired,"
        case .yubiKey: "If your YubiKey is lost or broken,"
        }
    }

    private func makeKey() {
        guard isEmailAddress(email), !isWorking else { return }
        problem = nil
        do {
            let key = MacKey.generate()
            let armored = try key.makePublicKey(userId: userId(name: name, email: email), expiresAt: app.renewalDate)
            let own = try matchOwnKey(data: Data(armored.utf8), cardFingerprints: key.fingerprints())
            made = (key, own)
            step = .phrase
        } catch NewKeyError.NotAnEmail {
            problem = "That isn't an email address."
        } catch {
            problem = "Lacre couldn't make your key. Nothing was changed. This detail helps: \(error)"
        }
    }

    private func keep() {
        guard let made, saved else { return }
        isWorking = true
        defer { isWorking = false }
        switch place {
        case .thisMac:
            do {
                try app.keepOnThisMac(made.key, own: made.own, source: .madeOnThisMac)
                dismiss()
            } catch {
                problem = "Lacre couldn't lock your key to this Mac. Nothing was saved. This detail helps: \(error)"
            }
        case .yubiKey(let target):
            do {
                yubiKeySetup = try app.firstKeySetup(made.key, own: made.own, on: target, source: .madeByLacre)
                self.made = nil
            } catch {
                problem = "Lacre couldn't get your key ready. Nothing was changed. This detail helps: \(error)"
            }
        }
    }
}

/// Use Recovery Phrase… (UX §2) and Put on Another YubiKey… (§6): the 24 words, then for a
/// restore the public key (looked up, or made again from name and email), then the key goes
/// to its place.
struct RecoveryPhraseEntryView: View {
    @Environment(AppModel.self) private var app
    @Environment(\.dismiss) private var dismiss
    let purpose: PhrasePurpose

    private enum Step { case phrase, finding, identity }

    @State private var step = Step.phrase
    // Only while the sheet is open.
    @State private var typed = ""
    @State private var key: MacKey?
    @State private var name = ""
    @State private var email = ""
    @State private var lookupNote: String?
    @State private var problem: String?
    @State private var yubiKeySetup: YubiKeySetupModel?
    /// Put back (D9): the key from the phrase, while the confirmation is shown.
    @State private var puttingBack: MacKey?
    @State private var isWorking = false

    init(purpose: PhrasePurpose) {
        self.purpose = purpose
    }

    #if DEBUG
        /// Snapshots only: a step with made-up state.
        init(purpose: PhrasePurpose, debugTyped: String = "", debugProblem: String? = nil, notFound: Bool = false) {
            self.purpose = purpose
            _typed = State(initialValue: debugTyped)
            _problem = State(initialValue: debugProblem)
            if notFound {
                _step = State(initialValue: .identity)
                _lookupNote = State(initialValue: "You're offline.")
            }
        }
    #endif

    var body: some View {
        if let yubiKeySetup {
            YubiKeySetupView(flow: yubiKeySetup)
        } else {
            VStack(alignment: .leading, spacing: 14) {
                page
            }
            .padding(24)
            .frame(width: 520)
            .interactiveDismissDisabled()
            .hiddenFromScreenSharing()
            .alert(
                "Erase your YubiKey and put your key back?",
                isPresented: Binding(get: { puttingBack != nil }, set: { if !$0 { puttingBack = nil } })
            ) {
                Button("Cancel", role: .cancel) { puttingBack = nil }
                // Take the key now: closing the alert clears `puttingBack` before a task runs.
                Button("Erase and Put Back", role: .destructive) {
                    if let key = puttingBack { Task { await putBack(key) } }
                }
            } message: {
                if case .putBack(let yubiKey) = purpose {
                    Text(
                        "Lacre erases the OpenPGP keys on the YubiKey ending in \(yubiKey.serialSuffix) and puts the same key back from your recovery phrase. Your fingerprint stays the same, so nothing changes for the people who write to you. Its other uses, like passkeys, aren't touched."
                    )
                }
            }
            .onDisappear {
                typed = ""
                key = nil
            }
        }
    }

    private var title: String {
        switch purpose {
        case .restore: "Use your recovery phrase"
        case .spare: "Put your key on another YubiKey"
        case .putBack: "Put your key back on your YubiKey"
        }
    }

    private var intro: String {
        switch purpose {
        case .restore(.thisMac):
            "Type or paste the 24 words you saved when you set up your key. Lacre then locks your key to this Mac."
        case .restore(.yubiKey):
            "Type or paste the 24 words you saved when you set up your key. Lacre then puts your key on this YubiKey."
        case .spare:
            "Type or paste the 24 words you saved when you set up your key. Lacre puts your key on a spare YubiKey, so you can still read your messages if you lose this one."
        case .putBack:
            "Your YubiKey's Admin PIN is locked, and only erasing the YubiKey unlocks it. Type or paste the 24 words you saved when you set up your key: Lacre erases the YubiKey and puts the same key back. Then you choose a new PIN and Admin PIN."
        }
    }

    @ViewBuilder
    private var page: some View {
        switch step {
        case .phrase:
            StepTitle(title)
            Paragraph(intro)
            TextEditor(text: $typed)
                .font(.body.monospaced())
                .autocorrectionDisabled()
                .scrollContentBackground(.hidden)
                .padding(6)
                .frame(height: 110)
                .background(.background, in: RoundedRectangle(cornerRadius: 6))
                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(.separator))
            ProblemLabel(problem: problem)
            SheetFooter(isWorking: isWorking, cancel: { dismiss() }) {
                Button("Continue", action: readPhrase)
                    .keyboardShortcut(.defaultAction)
                    .disabled(isWorking || typed.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        case .finding:
            HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text("Finding your public key…").font(.title3).fontWeight(.semibold)
            }
            .frame(maxWidth: .infinity, minHeight: 120)
        case .identity:
            StepTitle("Your name and email")
            Paragraph(
                "\(lookupNote ?? "Lacre couldn't find your public key online.") Lacre can make your public key again: type the name and email you used. Your fingerprint stays the same."
            )
            Form {
                TextField("Name", text: $name, prompt: Text("Ana Silva"))
                TextField("Email", text: $email, prompt: Text("ana@example.org")).onSubmit(makeAgain)
            }
            ProblemLabel(problem: problem)
            SheetFooter(isWorking: false, cancel: { dismiss() }) {
                Button("Continue", action: makeAgain)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isEmailAddress(email))
            }
        }
    }

    private func readPhrase() {
        problem = nil
        do {
            let key = try MacKey.fromPhrase(phrase: typed)
            switch purpose {
            case .spare:
                guard let setup = app.setup, key.fingerprints().first == setup.fingerprint else {
                    problem = "These words are for a different key. Check that they're the ones you saved for this key."
                    return
                }
                typed = ""
                yubiKeySetup = try app.spareYubiKeySetup(key)
            case .putBack:
                guard let setup = app.setup, key.fingerprints().first == setup.fingerprint else {
                    problem = "These words are for a different key. Check that they're the ones you saved for this key."
                    return
                }
                typed = ""
                puttingBack = key
            case .restore:
                self.key = key
                typed = ""
                step = .finding
                Task { await find(key) }
            }
        } catch PhraseError.WordCount(let count) {
            problem = "A recovery phrase has 24 words. This has \(count)."
        } catch PhraseError.UnknownWord(let position, let word) {
            problem = "Word \(position), “\(word)”, isn't a recovery phrase word. Check its spelling."
        } catch is PhraseError {
            problem = "These words don't fit together. Check that each word is right and in the right order."
        } catch {
            problem = "Lacre couldn't get your key ready. This detail helps: \(error)"
        }
    }

    /// The user confirmed: erase the YubiKey, then put the key back, from its PIN (D9).
    private func putBack(_ key: MacKey) async {
        guard case .putBack(let yubiKey) = purpose else { return }
        puttingBack = nil
        isWorking = true
        defer { isWorking = false }
        do {
            yubiKeySetup = try await app.putBackSetup(key, on: yubiKey)
        } catch let error as SetUpError {
            problem =
                switch error {
                case .Busy: YubiKeySetupModel.busy
                case .NotFound: YubiKeySetupModel.unplugged
                case .Unfinished(let detail):
                    "Erasing didn't finish. Unplug your YubiKey, plug it back in and try again. This detail helps: \(detail)"
                default: failedText(error.localizedDescription, nothing: "Nothing was erased.")
                }
        } catch {
            problem = failedText(error.localizedDescription, nothing: "Nothing was erased.")
        }
    }

    private func find(_ key: MacKey) async {
        switch await app.findKey(for: key) {
        case .found(let own, let source):
            keep(key, own: own, source: SetupRecord.Source(source))
        case .notFound:
            step = .identity
        case .offline:
            lookupNote = "You're offline."
            step = .identity
        case .serviceDown:
            lookupNote = "The key lookup service isn't answering."
            step = .identity
        }
    }

    private func makeAgain() {
        guard let key, isEmailAddress(email), case .restore(let place) = purpose else { return }
        do {
            let armored = try key.makePublicKey(userId: userId(name: name, email: email), expiresAt: app.renewalDate)
            let own = try matchOwnKey(data: Data(armored.utf8), cardFingerprints: key.fingerprints())
            keep(key, own: own, source: place.isThisMac ? .madeOnThisMac : .madeByLacre)
        } catch {
            problem = "Lacre couldn't make your public key. This detail helps: \(error)"
        }
    }

    private func keep(_ key: MacKey, own: OwnKeyInfo, source: SetupRecord.Source) {
        guard case .restore(let place) = purpose else { return }
        do {
            switch place {
            case .thisMac:
                try app.keepOnThisMac(key, own: own, source: source)
                dismiss()
            case .yubiKey(let target):
                yubiKeySetup = try app.firstKeySetup(key, own: own, on: target, source: source)
                self.key = nil
            }
        } catch {
            problem = "Lacre couldn't get your key ready. Nothing was saved. This detail helps: \(error)"
            step = .identity
        }
    }
}

/// "Ana Silva <ana@example.org>", or "<ana@example.org>" without a name.
private func userId(name: String, email: String) -> String {
    let name = name.trimmingCharacters(in: .whitespaces)
    let email = email.trimmingCharacters(in: .whitespaces)
    return name.isEmpty ? "<\(email)>" : "\(name) <\(email)>"
}

/// The 24 words, numbered, with Copy (the clipboard is cleared after two minutes).
struct RecoveryPhraseCard: View {
    let words: [String]
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 6) {
                ForEach(0..<6, id: \.self) { row in
                    GridRow {
                        ForEach(0..<4, id: \.self) { column in
                            let i = column * 6 + row
                            if i < words.count {
                                HStack(spacing: 6) {
                                    Text("\(i + 1)")
                                        .foregroundStyle(.tertiary)
                                        .frame(width: 18, alignment: .trailing)
                                    Text(words[i])
                                }
                            }
                        }
                    }
                }
            }
            .font(.body.monospaced())
            .textSelection(.enabled)
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.background, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator))
            HStack(spacing: 10) {
                Button("Copy") {
                    copySecretToPasteboard(words.joined(separator: " "))
                    copied = true
                }
                if copied {
                    Text("Copied to this Mac only. Lacre clears it in 2 minutes.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

/// My Key ▸ Recovery phrase ▸ Show… (after Touch ID).
struct RecoveryPhraseSheet: View {
    @Environment(\.dismiss) private var dismiss
    let phrase: AppModel.RecoveryPhrase

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            StepTitle("Your recovery phrase")
            Paragraph(
                "These 24 words bring your key back on another Mac or a YubiKey. Anyone who has them can read your messages and sign as you, so keep them in your password manager."
            )
            RecoveryPhraseCard(words: phrase.words)
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .controlSize(.large)
        }
        .padding(24)
        .frame(width: 520)
        .hiddenFromScreenSharing()
    }
}

/// My Key for a key on this Mac (UX §6b): locked here, Touch ID, the recovery phrase, your key,
/// changing it, and Put on a YubiKey.
struct MacKeyView: View {
    @Environment(AppModel.self) private var app

    var body: some View {
        Form {
            KeyExpirySection()
            Section {
                HStack(spacing: 16) {
                    HeroIcon(symbol: "lock.laptopcomputer", size: 64)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(app.setup?.name ?? app.setup?.email ?? "Your key").font(.title2).fontWeight(.semibold)
                        Text("Your OpenPGP keys live on this Mac, locked by its Secure Enclave.").foregroundStyle(.secondary)
                    }
                    Spacer()
                    Pill(text: "Ready", tint: .green, symbol: "checkmark")
                }
                .padding(.vertical, 6)
            }
            Section {
                LabeledContent("Unlock", value: "\(MacKeyLock.unlockName.capitalizedFirst), each time you read or sign")
                LabeledContent {
                    Button("Show…", action: app.showRecoveryPhrase)
                } label: {
                    Text("Recovery phrase")
                    Text("The 24 words that bring your key back. Lacre asks for \(MacKeyLock.unlockName) first.")
                }
            }
            if let key = app.ownKey {
                MyKeySection(key: key)
                ChangeKeySection(key: key)
            }
            Section {
                LabeledContent {
                    Button("Put on a YubiKey…", action: app.startMoveToYubiKey)
                } label: {
                    Text("YubiKey")
                    Text("Move your key to an empty YubiKey 5. Then it never enters this Mac's memory when you read or sign. Your recovery phrase still works.")
                }
            }
        }
        .formStyle(.grouped)
        .readableWidth(680)
    }
}

extension View {
    /// Ask macOS to leave this window out of screenshots and screen sharing (the recovery
    /// phrase). Apps that capture the screen may still ignore it.
    func hiddenFromScreenSharing() -> some View {
        background(WindowSharingNone())
    }
}

private struct WindowSharingNone: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Probe() }
    func updateNSView(_ view: NSView, context: Context) {}

    private final class Probe: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            window?.sharingType = .none
        }
    }
}

// MARK: Pieces

/// Copy a secret: marked concealed (clipboard managers skip it) and cleared after two minutes
/// unless something else was copied meanwhile.
func copySecretToPasteboard(_ secret: String) {
    let pasteboard = NSPasteboard.general
    // This Mac only: never to the iPhone or another Mac through Universal Clipboard.
    pasteboard.prepareForNewContents(with: .currentHostOnly)
    pasteboard.setString(secret, forType: .string)
    pasteboard.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
    let count = pasteboard.changeCount
    Task { @MainActor in
        try? await Task.sleep(for: .seconds(120))
        if NSPasteboard.general.changeCount == count {
            NSPasteboard.general.clearContents()
        }
    }
}

func isEmailAddress(_ text: String) -> Bool {
    let e = text.trimmingCharacters(in: .whitespaces)
    return e.contains("@") && !e.contains(" ") && !e.hasPrefix("@") && !e.hasSuffix("@")
}

extension String {
    /// "Touch ID", "Your Mac's password".
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}

private struct StepTitle: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.title3).fontWeight(.semibold).accessibilityAddTraits(.isHeader)
    }
}

private struct Paragraph: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
}

private struct ProblemLabel: View {
    let problem: String?
    var body: some View {
        if let problem {
            Label(problem, systemImage: "exclamationmark.circle")
                .foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct SheetFooter<Content: View>: View {
    let isWorking: Bool
    let cancel: () -> Void
    @ViewBuilder let content: Content

    var body: some View {
        HStack {
            if isWorking { ProgressView().controlSize(.small) }
            Spacer()
            Button("Cancel", action: cancel)
                .keyboardShortcut(.cancelAction)
                .disabled(isWorking)
            content
        }
        .controlSize(.large)
        .padding(.top, 4)
    }
}
