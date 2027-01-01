import LacreCore
import SwiftUI

/// First launch (UX §2): one step at a time; each step continues by itself when it can.
struct SetupView: View {
    @Environment(AppModel.self) private var model
    let flow: SetupModel
    @State private var isTargeted = false
    @State private var isMakingKey = false
    /// Create My Key… and Use Recovery Phrase…, while open.
    @State private var creating: KeyPlace?
    @State private var restoring: KeyPlace?

    var body: some View {
        @Bindable var model = model

        VStack(spacing: 14) {
            page
        }
        .multilineTextAlignment(.center)
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .frame(minWidth: 520, minHeight: 380)
        .background(Brand.page)
        .background {
            if isTargeted {
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(Color.accentColor, lineWidth: 2)
                    .padding(20)
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard flow.acceptsKeyFile, let url = urls.first else { return false }
            flow.useKeyFile(url)
            return true
        } isTargeted: { isTargeted = $0 && flow.acceptsKeyFile }
        .fileImporter(isPresented: $model.isChoosingFile, allowedContentTypes: [.item]) { result in
            if flow.acceptsKeyFile, case .success(let url) = result { flow.useKeyFile(url) }
        }
        .onChange(of: model.yubiKeyStatus, initial: true) { _, status in
            flow.update(status)
        }
        .animation(.default, value: flow.step)
        .sheet(isPresented: $isMakingKey) {
            MakeKeySheet(flow: flow, renewalDate: model.renewalDate)
        }
        .sheet(item: $creating, onDismiss: resumeFollowing) { place in
            CreateKeyView(place: place).environment(model)
        }
        .sheet(item: $restoring, onDismiss: resumeFollowing) { place in
            RecoveryPhraseEntryView(purpose: .restore(place)).environment(model)
        }
        .eraseYubiKeySheet(model)
    }

    @ViewBuilder
    private var page: some View {
        switch flow.step {
        case .waiting where model.canKeepKeyOnThisMac:
            SealedEnvelope(width: 176)
                .padding(.bottom, 10)
            Text("Welcome to Lacre")
                .font(Brand.title(.largeTitle))
                .accessibilityAddTraits(.isHeader)
            Message(
                "Lacre makes your private key and locks it to this Mac. \(MacKeyLock.unlockName.capitalizedFirst) unlocks it each time you read or sign a message."
            )
            KeyStart(create: { create(.thisMac) }, restore: { restore(.thisMac) })
            Text("Have a YubiKey? Just plug it in and you're ready to go.")
                .font(.callout)
                .foregroundStyle(.secondary)
        case .waiting:
            Header(symbol: "key.horizontal", title: "Plug in your \(model.thisDeviceName.name)")
            Message(
                "Lacre keeps your private key on your \(model.thisDeviceName.name). Plug in one with OpenPGP keys, or an empty YubiKey 5 for Lacre to set up.")
        case .reading:
            ProgressView()
            Text("Reading your \(model.thisDeviceName.name)…").font(.title2).fontWeight(.semibold)
        case .finding:
            ProgressView()
            Text("Finding your key…").font(.title2).fontWeight(.semibold)
            Message("Looking it up from your \(model.thisDeviceName.name)'s details.")
        case .done(let record):
            DoneView(record: record, offersPublish: model.ownKeyIsOnServer != true, start: model.finishSetup)
        case .notFound:
            Header(symbol: "magnifyingglass", title: "Lacre couldn't find your public key")
            Message("Drop your public key file here, or choose it.")
            Buttons {
                chooseFileButton("Choose File…", isDefault: true)
                Button("Try Again", action: flow.findKey)
            }
            if flow.canMakeKey {
                HStack(spacing: 4) {
                    Text("No key file?").foregroundStyle(.secondary)
                    Button("Get Your Public Key from Your \(model.thisDeviceName.title)…") { isMakingKey = true }
                        .buttonStyle(.link)
                }
                .padding(.top, 4)
            }
        case .offline:
            Header(symbol: "wifi.slash", title: "You're offline")
            Message("Lacre needs the internet to find your public key.")
            Buttons {
                Button("Try Again", action: flow.findKey).keyboardShortcut(.defaultAction)
                chooseFileButton("Choose File…")
            }
        case .serviceDown:
            Header(symbol: "exclamationmark.icloud", title: "The key lookup service isn't answering")
            Message("Try again in a few minutes.")
            Buttons {
                Button("Try Again", action: flow.findKey).keyboardShortcut(.defaultAction)
                chooseFileButton("Choose File…")
            }
        case .wrongKey:
            Header(symbol: "xmark.circle", title: "This key doesn't belong to this \(model.thisDeviceName.name)", isProblem: true)
            Message("Make sure it's your own key, from the same setup as this \(model.thisDeviceName.name).")
            Buttons { chooseFileButton("Choose Another File…", isDefault: true) }
        case .privateKey:
            Header(symbol: "key.fill", title: "This is a private key", isProblem: true)
            Message(
                "Lacre uses the private key on your \(model.thisDeviceName.name), so it doesn't need this file. Keep it somewhere safe, and choose your public key instead: the one you share with others."
            )
            Buttons { chooseFileButton("Choose Another File…", isDefault: true) }
        case .notAKey:
            Header(symbol: "questionmark.circle", title: "This isn't a key file", isProblem: true)
            Message("Drop your public key file here, or choose it.")
            Buttons { chooseFileButton("Choose Another File…", isDefault: true) }
        case .noKeys:
            if let empty = model.emptyYubiKey {
                Header(symbol: "key.horizontal", title: "Your YubiKey is empty")
                Message("The YubiKey ending in \(empty.serialSuffix) has no keys yet. Lacre can make your key and put it on this YubiKey.")
                KeyStart(create: { create(.yubiKey(empty)) }, restore: { restore(.yubiKey(empty)) })
            } else {
                Header(symbol: "key.horizontal", title: model.thisDeviceName.notSetUpTitle, isProblem: true)
                Message(
                    model.thisDeviceName.notSetUpMessage
                )
                Buttons { Button("Try Again", action: model.monitor.refresh).keyboardShortcut(.defaultAction) }
                if model.thisDeviceName.kind == .yubiKey {
                    YubiKeyGuideLink().font(.callout)
                }
                if let erasable = model.erasableYubiKey {
                    Button("Erase This YubiKey…", role: .destructive) { model.erasingYubiKey = erasable }
                        .tint(.red)
                        .padding(.top, 8)
                }
            }
        case .busy:
            BusyView(device: model.thisDeviceName, tryAgain: model.monitor.refresh)
                .multilineTextAlignment(.leading)
                .frame(maxWidth: 420)
        case .several:
            Header(symbol: "key.horizontal", title: "More than one \(model.thisDeviceName.name) is plugged in")
            Message("Unplug the ones you don't want to use.")
        case .failed(let detail):
            Header(symbol: "exclamationmark.triangle", title: "Something went wrong", isProblem: true)
            Message("Nothing was changed. Try again.\nIf it keeps happening, this detail helps: \(detail)")
                .textSelection(.enabled)
            Buttons { Button("Try Again", action: model.monitor.refresh).keyboardShortcut(.defaultAction) }
        }
    }

    /// Create My Key… and Use Recovery Phrase…: the screen behind stays as it is meanwhile.
    private func create(_ place: KeyPlace) {
        flow.isInSheet = true
        creating = place
    }

    private func restore(_ place: KeyPlace) {
        flow.isInSheet = true
        restoring = place
    }

    /// The sheet closed: follow the YubiKeys again (unless it finished setup).
    private func resumeFollowing() {
        flow.isInSheet = false
        flow.update(model.yubiKeyStatus)
    }

    private func chooseFileButton(_ title: String, isDefault: Bool = false) -> some View {
        Button(title) { model.isChoosingFile = true }
            .keyboardShortcut(isDefault ? .defaultAction : nil)
    }
}

private struct Header: View {
    let symbol: String
    let title: String
    var isProblem = false

    var body: some View {
        HeroIcon(symbol: symbol, tint: isProblem ? .orange : .accentColor, size: 88)
            .padding(.bottom, 6)
        Text(title)
            .font(Brand.title(.title2))
            .accessibilityAddTraits(.isHeader)
    }
}

private struct Message: View {
    let text: String

    init(_ text: String) {
        self.text = text
    }

    var body: some View {
        Text(text)
            .foregroundStyle(.secondary)
            .frame(maxWidth: 440)
            .fixedSize(horizontal: false, vertical: true)
    }
}

private struct Buttons<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        HStack(spacing: 12) { content }
            .controlSize(.large)
            .padding(.top, 6)
    }
}

struct DoneView: View {
    let record: SetupRecord
    /// The key isn't on keys.openpgp.org (as far as Lacre knows).
    let offersPublish: Bool
    let start: () -> Void
    @State private var isConfirmingPublish = false

    /// A key just made (or made again) isn't online: nobody can find it yet (UX §2).
    private var asksToPublish: Bool {
        guard offersPublish else { return false }
        switch record.source {
        case .madeByLacre, .madeOnThisMac, .madeOnDevice, .movedFromThisMac: return true
        case .yubiKeyLink, .keysOpenpgpOrg, .emailDomain, .file: return false
        }
    }

    var body: some View {
        WaxSeal(size: 92, stamps: true)
            .padding(.bottom, 8)
        Text(record.firstName.map { "You're ready, \($0)." } ?? "You're ready.")
            .font(Brand.title(.largeTitle))
        Message(doneText)
        if asksToPublish {
            Message(publishQuestion)
            HStack(spacing: 12) {
                Button("Not Now", action: start)
                Button("Publish…") { isConfirmingPublish = true }
                    .keyboardShortcut(.defaultAction)
            }
            .controlSize(.large)
            .padding(.top, 6)
            .publishKeyAlert(isPresented: $isConfirmingPublish, then: start)
        } else {
            Button("Start", action: start)
                .keyboardShortcut(.defaultAction)
                .controlSize(.large)
                .padding(.top, 6)
        }
        if AppleMail.isLacreOn != true {
            VStack(spacing: 6) {
                Message("Use Apple Mail? Lacre can encrypt, decrypt and sign emails, and check signatures, directly in Mail.\nIn Mail ▸ Settings ▸ Extensions, tick Lacre.")
                Button("Open Apple Mail", action: AppleMail.open)
            }
            .padding(.top, 14)
        }
        DisclosureGroup("Details") {
            VStack(alignment: .leading, spacing: 4) {
                Text(sourceText)
                Text(groupedFingerprint(hex: record.fingerprint)).monospaced().speechSpellsOutCharacters()
            }
            .font(.caption)
            .foregroundStyle(.secondary)
            .textSelection(.enabled)
            .multilineTextAlignment(.leading)
            .padding(.top, 4)
        }
        .frame(maxWidth: 440)
        .padding(.top, 8)
    }

    private var doneText: String {
        if record.isOnThisMac {
            let lock = record.email.map { "Your key for \($0) is locked to this Mac." }
                ?? "Your key is locked to this Mac."
            return lock + " Have a YubiKey? You can move your key there later, under My Key."
        }
        return record.email.map { "Your \(record.deviceName.name) is set up for \($0)." }
            ?? "Your \(record.deviceName.name) is set up."
    }

    private var sourceText: String {
        switch record.source {
        case .yubiKeyLink: "Found through the link on your \(record.deviceName.name)."
        case .madeOnDevice: "Read from your \(record.deviceName.name) and signed during setup."
        case .madeByLacre: "Made by Lacre during setup."
        case .madeOnThisMac: "Made by Lacre on this Mac."
        case .movedFromThisMac: "Moved from this Mac to your YubiKey."
        case .keysOpenpgpOrg: "Looked up on keys.openpgp.org."
        case .emailDomain: "Found on your email provider's key directory."
        case .file: "From the file you chose."
        }
    }
}

/// "Get Your Public Key from Your YubiKey" (UX §2, D12): for someone whose key can't be found anywhere. The
/// device signs their name and email, with one PIN attempt per click.
private struct MakeKeySheet: View {
    @Environment(\.dismiss) private var dismiss
    let flow: SetupModel
    let renewalDate: Date

    @State private var name = ""
    @State private var email = ""
    // Only while the field is on screen; cleared after each attempt and when the sheet closes.
    @State private var pin = ""
    @State private var working = false
    @State private var touching = false
    @State private var problem: String?
    @State private var attemptsLeft: UInt8 = 3
    @FocusState private var focus: Field?

    private enum Field {
        case name, email, pin
    }

    private var device: DeviceName { flow.yubiKey?.deviceName ?? .generic }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if touching {
                TouchPrompt(device: device).frame(maxWidth: .infinity)
            } else if attemptsLeft == 0 {
                PinLockedView(device: device)
                footer { Button("OK") { dismiss() }.keyboardShortcut(.defaultAction) }
            } else {
                form
            }
        }
        .padding(24)
        .frame(width: 440)
        .onAppear {
            name = flow.yubiKey?.cardholderDisplayName ?? ""
            email = flow.yubiKey?.loginEmail ?? ""
            attemptsLeft = flow.yubiKey?.pinAttemptsLeft ?? 3
            focus = name.isEmpty ? .name : email.isEmpty ? .email : .pin
        }
        .onDisappear { pin = "" }
    }

    private var form: some View {
        Group {
            Text("Get your public key from your \(device.name)").font(.title3).fontWeight(.semibold)
            Text(
                "Lacre reads your public key from your \(device.name). Then your \(device.name) signs your name and email with your private key, which your PIN unlocks, so people know the key is yours."
            )
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            Form {
                TextField("Name", text: $name, prompt: Text("Ana Silva"))
                    .focused($focus, equals: .name)
                TextField("Email", text: $email, prompt: Text("ana@example.org"))
                    .focused($focus, equals: .email)
                SecureField("PIN", text: $pin)
                    .focused($focus, equals: .pin)
                    .onSubmit(make)
            }
            .disabled(working)
            if let problem {
                Label(problem, systemImage: "exclamationmark.circle")
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if problem == nil { PinAttemptsWarning(attemptsLeft: attemptsLeft, device: device) }
            Text("Already have your public key in a file? Choose it instead.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            footer {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(working)
                if working {
                    ProgressView().controlSize(.small)
                }
                Button("Sign", action: make)
                    .keyboardShortcut(.defaultAction)
                    .disabled(working || !isEmail || pin.isEmpty)
            }
        }
    }

    private var isEmail: Bool {
        let e = email.trimmingCharacters(in: .whitespaces)
        return e.contains("@") && !e.contains(" ") && !e.hasPrefix("@") && !e.hasSuffix("@")
    }

    private func make() {
        guard !working, isEmail, !pin.isEmpty else { return }
        guard pin.count >= 6 else {
            problem = "\(device.capitalized) PINs have at least 6 characters."
            return
        }
        let attempt = pin
        pin = ""
        problem = nil
        working = true
        Task {
            let result = await flow.makeKey(
                name: name, email: email, pin: attempt, expiresAt: renewalDate,
                onTouch: { Task { @MainActor in touching = true } })
            working = false
            touching = false
            switch result {
            case .done:
                dismiss()
            case .wrongPin(let left):
                attemptsLeft = left
                problem = left == 0 ? nil : wrongPinText(left, device: device)
                focus = .pin
            case .problem(let text):
                problem = text
            }
        }
    }

    private func footer(@ViewBuilder _ content: () -> some View) -> some View {
        HStack {
            Spacer()
            content()
        }
        .controlSize(.large)
    }
}

/// UX §2: Create My Key… (the default), and a link for a key you already have.
private struct KeyStart: View {
    let create: () -> Void
    let restore: () -> Void

    var body: some View {
        Button("Create My Key…", action: create)
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .padding(.top, 6)
        HStack(spacing: 4) {
            Text("Made a key with Lacre before?").foregroundStyle(.secondary)
            Button("Use Recovery Phrase…", action: restore).buttonStyle(.link)
        }
        .font(.callout)
        .padding(.top, 4)
    }
}
