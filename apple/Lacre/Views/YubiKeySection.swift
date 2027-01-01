import AppKit
import LacreCore
import SwiftUI

/// My Key (UX §6): where your key lives, the YubiKey's status and PINs, your key. A key on this Mac has
/// its own page (``MacKeyView``, UX §6b).
struct YubiKeySection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Group {
            if model.keyIsOnThisMac {
                MacKeyView()
            } else if case .ready(_, let info) = model.yubiKeyStatus {
                ReadyView(info: info, setup: model.setup) { model.isChangingPin = true }
            } else {
                // Your key and its online copy don't need the YubiKey: always shown.
                Form {
                    KeyExpirySection()
                    Section { notReady }
                    if let key = model.ownKey {
                        MyKeySection(key: key)
                        ChangeKeySection(key: key)
                    }
                    if model.setup?.deviceName.kind == .yubiKey { SpareYubiKeySection() }
                    if let erasable = model.erasableYubiKey {
                        DangerZoneSection(yubiKey: erasable)
                    }
                }
                .formStyle(.grouped)
                .readableWidth(680)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .renewKeyAlert()
        // Fresh PIN counter each time it's shown. Read-only.
        .onAppear { model.monitor.refresh() }
    }

    @ViewBuilder
    private var notReady: some View {
        switch model.yubiKeyStatus {
        case .checking, .ready:
            HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text("Reading your \(model.thisDeviceName.name)…")
            }
        case .busy:
            BusyView(device: model.thisDeviceName, tryAgain: model.monitor.refresh).padding(.vertical, 4)
        case .notPluggedIn:
            StatusBanner(
                tone: .neutral, title: "Plug in your \(model.deviceName.name)",
                message: [
                    model.setup.map { setup in
                        let seen = setup.lastSeen
                        return "Your OpenPGP keys live on your \(seen?.model ?? setup.deviceName.name) ending in \(seen?.serialSuffix ?? String(String(setup.yubiKeySerial).suffix(4)))."
                    },
                    "Plug it in to see its status, change its PIN or update your OpenPGP certificate.",
                ].compactMap { $0 }.joined(separator: " "),
                symbol: "key.horizontal")
        case .notSetUpForEncryption:
            StatusBanner(
                tone: .warning, title: model.thisDeviceName.notSetUpTitle,
                message: model.thisDeviceName.notSetUpMessage
            ) {
                HStack(spacing: 16) {
                    Button("Try Again", action: model.monitor.refresh)
                    if model.thisDeviceName.kind == .yubiKey {
                        YubiKeyGuideLink()
                    }
                }
                .padding(.top, 4)
            }
        case .several:
            StatusBanner(
                tone: .warning, title: "More than one \(model.thisDeviceName.name) is plugged in",
                message: "Unplug the ones you don't want to use.")
        case .different:
            StatusBanner(
                tone: .warning, title: "This isn't your \(model.thisDeviceName.name)",
                message: model.setup.map {
                    "It doesn't hold your private key. Plug in the \($0.deviceName.name) ending in \(String(String($0.yubiKeySerial).suffix(4))), or a spare with the same key."
                }
            ) {
                Button("Use This \(model.thisDeviceName.title) Instead…") { model.setUpAgain() }.padding(.top, 4)
            }
        case .failed(let detail):
            StatusBanner(
                tone: .problem, title: "Something went wrong",
                message: "Nothing was changed. Try again.\nIf it keeps happening, this detail helps: \(detail)"
            ) {
                Button("Try Again", action: model.monitor.refresh).padding(.top, 4)
            }
        }
    }
}

private struct ReadyView: View {
    let info: YubiKeyInfo
    let setup: SetupRecord?
    let changePin: () -> Void

    @Environment(AppModel.self) private var app

    var body: some View {
        Form {
            KeyExpirySection()
            Section {
                HStack(spacing: 16) {
                    HeroIcon(symbol: "key.horizontal.fill", size: 64)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(title).font(.title2).fontWeight(.semibold)
                        Text("Your OpenPGP keys live on this \(info.modelName) ending in \(info.serialSuffix).")
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if info.pinAttemptsLeft > 0 {
                        Pill(text: "Ready", tint: .green, symbol: "checkmark")
                    } else {
                        Pill(text: "PIN locked", tint: .orange, symbol: "lock.fill")
                    }
                }
                .padding(.vertical, 6)
            }
            Section {
                LabeledContent("Decrypting") { ready(info.decryption.key != nil) }
                LabeledContent("Signing") { ready(info.signing.key != nil) }
                // Touch is a setting of each YubiKey (changing it needs the admin PIN, which
                // Lacre never uses). Only shown when this one needs a touch.
                if let touchText {
                    LabeledContent("Touch", value: touchText)
                }
                LabeledContent("PIN") {
                    HStack(spacing: 12) {
                        Text(pinText)
                            .foregroundStyle(info.pinAttemptsLeft == 0 ? .orange : .secondary)
                        if info.pinAttemptsLeft == 0, info.isYubiKey, info.adminPinAttemptsLeft > 0 {
                            // D9: the Admin PIN unlocks it.
                            Button("Unlock PIN…") { app.isUnlockingPin = true }
                        } else {
                            Button("Change PIN…", action: changePin)
                                .disabled(info.pinAttemptsLeft == 0)
                        }
                    }
                }
                // YubiKeys only (UX §6a): Ledgers and other cards are set up elsewhere.
                if info.isYubiKey {
                    LabeledContent("Admin PIN") {
                        HStack(spacing: 12) {
                            Text(attemptsText(info.adminPinAttemptsLeft))
                                .foregroundStyle(info.adminPinAttemptsLeft == 0 ? .orange : .secondary)
                            if app.canPutBackYubiKey {
                                // D9: erase it and put your key back, from the recovery phrase.
                                Button("Use Recovery Phrase…", action: app.startPutBack)
                            } else {
                                Button("Change Admin PIN…") { app.isChangingAdminPin = true }
                                    .disabled(info.adminPinAttemptsLeft == 0)
                            }
                        }
                    }
                }
            } footer: {
                Text("Serial \(String(info.serial))\(info.firmware.map { " · Firmware \($0)" } ?? "")")
            }
            if let key = app.ownKey {
                MyKeySection(key: key)
                ChangeKeySection(key: key)
            }
            if info.isYubiKey { SpareYubiKeySection() }
        }
        .formStyle(.grouped)
        .readableWidth(680)
    }

    private func attemptsText(_ n: UInt8) -> String {
        switch n {
        case 0: "Locked"
        case 1: "1 attempt left"
        default: "\(n) attempts left"
        }
    }

    private func ready(_ ok: Bool) -> some View {
        Label(ok ? "Ready" : "No key", systemImage: ok ? "checkmark.circle.fill" : "xmark.circle")
            .foregroundStyle(ok ? .green : .secondary)
    }

    /// Your name from your key (the YubiKey itself usually has no name).
    private var title: String {
        setup?.name ?? info.cardholderName ?? setup?.email ?? "Your \(info.deviceName.name)"
    }

    private var pinText: String {
        switch info.pinAttemptsLeft {
        case 0: "Locked"
        case 1: "1 attempt left"
        case let n: "\(n) attempts left"
        }
    }

    /// `nil` when no touch is needed.
    private var touchText: String? {
        let policies = [info.signing.touch, info.decryption.touch]
        if policies.contains(.everyUse) { return "Needed for each use" }
        if policies.contains(.cached) { return "Needed, then remembered briefly" }
        return nil
    }
}

/// Share My Key → Copy / Save as File…, on "not for you" results (UX §3.2). To send it some other way, copy or save it first.
struct ShareMyKeyMenu: View {
    let setup: SetupRecord

    var body: some View {
        Menu("Share My Key") {
            Button("Copy") { copyToPasteboard(setup.shareableKey) }
            Button("Save as File…") { saveMyKey(setup) }
        }
        .fixedSize()
    }
}

extension SetupRecord {
    /// Your public key as you share it: retired emails left out, like keys.openpgp.org (D13).
    /// Publish sends the full key, so keys.openpgp.org learns about retirements.
    var shareableKey: String { shareablePublicKey(armored: publicKey) }
}

/// Save your public key where you choose.
func saveMyKey(_ setup: SetupRecord) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "\(setup.name ?? setup.email ?? "My Key").asc"
    panel.allowedContentTypes = [.init(filenameExtension: "asc") ?? .plainText]
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
        try Data(setup.shareableKey.utf8).write(to: url, options: .atomic)
    } catch {
        let alert = NSAlert()
        alert.messageText = "Couldn't save your key."
        alert.informativeText = "Try saving it somewhere else, like your Desktop."
        alert.runModal()
    }
}

/// Your key: the emails people write to, its fingerprint, when it expires, Copy and Save.
/// Read-only; changing it is in ``ChangeKeySection``.
struct MyKeySection: View {
    @Environment(AppModel.self) private var model
    let key: ContactKey
    @State private var isConfirmingPublish = false

    var body: some View {
        Section {
            // One row for all addresses, each with its status on keys.openpgp.org (separate rows
            // per address confuse the grouped form).
            VStack(alignment: .leading, spacing: 10) {
                ForEach(key.emails, id: \.self) { email in
                    HStack {
                        Text(email).textSelection(.enabled)
                        Spacer()
                        OnlineStatus(status: model.ownKeyOnline?[email])
                    }
                }
            }
            .padding(.vertical, 4)
            LabeledContent("Fingerprint") {
                VStack(alignment: .trailing, spacing: 2) {
                    ForEach(groupedFingerprint(hex: key.fingerprint).components(separatedBy: "  "), id: \.self) {
                        Text($0).speechSpellsOutCharacters()
                    }
                }
                .monospaced()
                .textSelection(.enabled)
            }
            LabeledContent("Expires") {
                Text(key.encryptionExpires.map { $0.formatted(date: .long, time: .omitted) } ?? "Never")
                    .foregroundStyle(KeyExpiry(expires: key.encryptionExpires) == nil ? Color.secondary : .orange)
            }
            if let setup = model.setup {
                LabeledContent("Public key") {
                    HStack {
                        Button("Copy") { copyToPasteboard(setup.shareableKey) }
                        Button("Save as File…") { saveMyKey(setup) }
                    }
                }
            }
            online
        } header: {
            Text("Your key")
        } footer: {
            Text(model.ownKeyNote ?? "\(publicKeyText) \(privateKeyText)")
        }
        .task { await model.checkOwnKeyOnline() }
        .publishKeyAlert(isPresented: $isConfirmingPublish)
    }

    private var publicKeyText: String {
        model.ownKeyIsOnServer == false
            ? "People need your public key to write to you. Publish it so they can find it by your email, or copy it and send it."
            : "People use your public key to write to you, and find it on keys.openpgp.org by your email."
    }

    private var privateKeyText: String {
        model.keyIsOnThisMac
            ? "Your private key stays on this Mac, locked by its Secure Enclave."
            : "Your private key can't be copied off your \(model.deviceName.name)."
    }

    /// Where your key was last fetched from keys.openpgp.org, Refresh, and Publish… when the
    /// server lacks something (changes publish themselves once your key is published).
    private var online: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("keys.openpgp.org")
                TimelineView(.everyMinute) { _ in
                    Text(fetchedText).font(.callout).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if model.isWorkingOnline {
                ProgressView().controlSize(.small)
            }
            if model.ownKeyChecked != nil, model.canPublish {
                Button("Publish…") { isConfirmingPublish = true }
                    .help("Publish your public key on keys.openpgp.org")
            }
            Button("Refresh") { Task { await model.getLatestOwnKey() } }
                .help("Get the latest copy of your key from keys.openpgp.org")
        }
        .disabled(model.isWorkingOnline)
    }

    private var fetchedText: String {
        if model.isWorkingOnline { return "Talking to keys.openpgp.org…" }
        guard let checked = model.ownKeyChecked else { return "Not checked yet." }
        if model.ownKeyIsOnServer == false { return "Your key isn't on keys.openpgp.org yet." }
        let when =
            Date.now.timeIntervalSince(checked) < 60
            ? "less than a minute ago"
            : checked.formatted(.relative(presentation: .named, unitsStyle: .wide))
        return model.canPublish
            ? "Checked \(when). It has an older version of your key."
            : "Checked \(when). It has your latest key."
    }
}

/// Add Email, Stop Using, Renew: each signs a new version of your key with the YubiKey and, when
/// your key is published, publishes it. Kept apart and marked, like GitHub's "Danger Zone".
struct ChangeKeySection: View {
    @Environment(AppModel.self) private var model
    let key: ContactKey
    @State private var isAddingEmail = false
    @State private var retiring: String?

    var body: some View {
        Section {
            VStack(alignment: .leading, spacing: 0) {
                Label {
                    Text(warning).foregroundStyle(.secondary)
                } icon: {
                    Image(systemName: model.ownKeyIsPublished ? "globe" : "signature").foregroundStyle(.secondary)
                }
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.bottom, 12)
                Divider()
                row(
                    "Add an email", detail: "People can then find you and write to you at a new address.",
                    button: Button("Add Email…") { isAddingEmail = true })
                Divider()
                // One button per address (people have a handful at most), not a menu.
                VStack(alignment: .leading, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Stop using an email").fontWeight(.medium)
                        Text(
                            key.emails.count > 1
                                ? "Your key will say the address is no longer yours."
                                : "Your key needs at least one email."
                        )
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    }
                    ForEach(key.emails, id: \.self) { email in
                        HStack {
                            Text(email)
                            Spacer()
                            Button("Stop Using…") { retiring = email }
                                .disabled(key.emails.count < 2)
                        }
                    }
                }
                .padding(.vertical, 10)
                Divider()
                row(
                    "Renew",
                    detail: "Move the expiry date to \(model.renewalDate.formatted(date: .long, time: .omitted)).",
                    button: Button("Renew…") { model.isConfirmingRenew = true })
            }
            .disabled(model.ownKeyEditProblem != nil)
            .padding(.vertical, 6)
        } header: {
            Text("Update your OpenPGP certificate")
        } footer: {
            if let problem = model.ownKeyEditProblem { Text(problem) }
        }
        .alert(
            "Stop using \(retiring ?? "")?", isPresented: Binding(get: { retiring != nil }, set: { if !$0 { retiring = nil } })
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Stop Using", role: .destructive) {
                if let email = retiring { model.editOwnKey(.stopUsingEmail(email: email)) }
            }
        } message: {
            Text(
                "Your key will say this address is no longer yours, signed with your private key, \(model.whatUnlocksIt). People see this once they get your updated key; older copies still show the address. You can add it again later.\(model.publishNote)"
            )
        }
        .sheet(isPresented: $isAddingEmail) {
            AddEmailSheet(name: key.name, published: model.ownKeyIsPublished).environment(model)
        }
    }

    private func row(_ title: String, detail: String, button: some View) -> some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium)
                Text(detail).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            button
        }
        .padding(.vertical, 10)
    }

    private var warning: String {
        model.ownKeyIsPublished
            ? "Each change is signed\(signedBy) with your private key, \(model.whatUnlocksIt), then published to keys.openpgp.org, where anyone can see it."
            : "Each change is signed\(signedBy) with your private key, \(model.whatUnlocksIt). Publish your key afterwards so people see it."
    }

    private var signedBy: String {
        model.keyIsOnThisMac ? "" : " by your \(model.deviceName.name)"
    }
}

extension AppModel {
    /// Changes are published straight away once your key is on keys.openpgp.org.
    fileprivate var ownKeyIsPublished: Bool {
        ownKeyOnline?.values.contains { $0 == .published || $0 == .pending } ?? false
    }

    fileprivate var publishNote: String {
        ownKeyIsPublished ? " The change is then published to keys.openpgp.org." : ""
    }

    /// Who signs a change to your key: "Your YubiKey", or "Lacre" for a key on this Mac.
    fileprivate var ownKeySigner: String {
        keyIsOnThisMac ? "Lacre" : "Your \(deviceName.name)"
    }
}

/// At the top of My Key (UX §6): your key expires soon, or has.
struct KeyExpirySection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let expiry = model.ownKeyExpiry {
            Section {
                StatusBanner(tone: .warning, title: title(expiry), message: message(expiry)) {
                    if let problem = model.ownKeyEditProblem {
                        Text(problem).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Button("Renew…") { model.isConfirmingRenew = true }.padding(.top, 4)
                    }
                }
            }
        }
    }

    private func title(_ expiry: KeyExpiry) -> String {
        switch expiry {
        case .soon(let date): "Your key expires on \(date.formatted(date: .long, time: .omitted))"
        case .passed(let date): "Your key expired on \(date.formatted(date: .long, time: .omitted))"
        }
    }

    private func message(_ expiry: KeyExpiry) -> String {
        switch expiry {
        case .soon: "After that, people can't send you encrypted messages until you renew it."
        case .passed: "People can't send you encrypted messages until you renew it. You can still read the ones you have."
        }
    }
}

extension View {
    /// Renew…, from the row in My Key or the warning at its top.
    func renewKeyAlert() -> some View { modifier(RenewKeyAlert()) }
}

private struct RenewKeyAlert: ViewModifier {
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View {
        @Bindable var model = model
        content.alert(
            "Renew your key until \(model.renewalDate.formatted(date: .long, time: .omitted))?",
            isPresented: $model.isConfirmingRenew
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Renew") { model.editOwnKey(.renew(expiresAt: model.renewalDate)) }
        } message: {
            Text(
                "\(model.ownKeySigner) signs the new date with your private key, \(model.whatUnlocksIt). Your fingerprint stays the same, so people who verified you stay verified. People see the new date once they get your updated key.\(model.publishNote)"
            )
        }
    }
}

/// Add Email…: a new address for your key, under your name.
struct AddEmailSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let name: String?
    let published: Bool
    @State private var email = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 14) {
                HeroIcon(symbol: "envelope.badge.fill", size: 52)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Add an email to your key").font(.title3).fontWeight(.semibold)
                    Text("People can then find you and write to you at this address.")
                        .foregroundStyle(.secondary)
                }
            }
            TextField("Email address", text: $email)
                .textFieldStyle(.roundedBorder)
                .controlSize(.large)
                .onSubmit(add)
            Text(
                published
                    ? "\(signer) signs it with your private key, \(model.whatUnlocksIt). Your key is then published to keys.openpgp.org, which emails the address a link to confirm it."
                    : "\(signer) signs it with your private key, \(model.whatUnlocksIt).")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Add", action: add)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isEmail)
            }
        }
        .padding(24)
        .frame(width: 440)
    }

    private var signer: String {
        model.keyIsOnThisMac ? "Lacre" : "Your \(model.deviceName.name)"
    }

    private var address: String { email.trimmingCharacters(in: .whitespaces) }

    private var isEmail: Bool {
        guard let at = address.firstIndex(of: "@") else { return false }
        return address[address.index(after: at)...].contains(".") && !address.contains(" ")
    }

    private func add() {
        guard isEmail else { return }
        let userId = name.map { "\($0) <\(address)>" } ?? "<\(address)>"
        dismiss()
        model.editOwnKey(.addEmail(userId: userId))
    }
}

/// Asked when a key is made (UX §2) and by My Key ▸ Publish… (UX §6).
let publishQuestion = "Publish your public key on keys.openpgp.org?"
let publishExplanation =
    "Your name and email are listed only after you click the link keys.openpgp.org emails you. Your private key is never sent."

extension View {
    /// Publish… (UX §6): what becomes public, then publish your key on keys.openpgp.org.
    func publishKeyAlert(isPresented: Binding<Bool>, then: @escaping () -> Void = {}) -> some View {
        modifier(PublishKeyAlert(isPresented: isPresented, then: then))
    }
}

private struct PublishKeyAlert: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var isPresented: Bool
    /// After publishing.
    let then: () -> Void

    func body(content: Content) -> some View {
        content.alert(publishQuestion, isPresented: $isPresented) {
            Button("Publish now") {
                Task { await model.publishOwnKey() }
                then()
            }
            Button("Maybe later", role: .cancel) {}
                .keyboardShortcut(.defaultAction)
        } message: {
            Text(publishExplanation)
        }
    }
}

/// An email's status on keys.openpgp.org.
private struct OnlineStatus: View {
    let status: KeyServer.EmailStatus?

    var body: some View {
        switch status {
        case .published?:
            Label("Published", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        case .pending?:
            Label("Confirm by email", systemImage: "envelope.badge").foregroundStyle(.orange)
        case .unpublished?, .revoked?:
            Text("Not published").foregroundStyle(.secondary)
        case nil:
            EmptyView()
        }
    }
}

/// My Key ▸ Spare YubiKey (UX §6, D11): your key on an empty YubiKey too, from its recovery
/// phrase. Only for a key from a recovery phrase; the YubiKey needn't be plugged in.
private struct SpareYubiKeySection: View {
    @Environment(AppModel.self) private var app

    var body: some View {
        if app.setup?.hasRecoveryPhrase == true {
            Section {
                LabeledContent {
                    Button("Put on Another YubiKey…", action: app.startSpareYubiKey)
                } label: {
                    Text("Spare YubiKey")
                    Text("Put your key on an empty YubiKey too, with your recovery phrase. If you lose this one, the spare still works.")
                }
            }
        }
    }
}
