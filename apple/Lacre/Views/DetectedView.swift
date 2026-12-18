import AppKit
import LacreCore
import SwiftUI

/// What Lacre found in the dropped or pasted input, and the one obvious action (UX §3.2).
struct DetectedView: View {
    @Environment(AppModel.self) private var model
    let detected: DetectedInput
    let fileName: String?

    var body: some View {
        let presentation = Presentation(detected: detected, fileName: fileName, model: model)
        MessageCard(
            symbol: presentation.symbol, title: presentation.title, message: presentation.message,
            isProblem: presentation.isProblem
        ) {
            if let action = presentation.action {
                Button(action.title, action: action.perform)
                    .keyboardShortcut(.defaultAction)
            }
            Button("Clear", action: model.clear)
        }
    }
}

/// UX copy for each detected kind. Kept in one place so it can be checked against docs/UX.md.
struct Presentation {
    struct Action {
        var title: String
        var perform: () -> Void = {}
    }

    var symbol: String
    var title: String
    var message: String?
    var action: Action?
    var isProblem = false

    @MainActor
    init(detected: DetectedInput, fileName: String?, model: AppModel) {
        switch detected {
        case .encrypted(let recipients, let passwordProtected, _) where passwordProtected && recipients.isEmpty:
            symbol = "lock.fill"
            title = "This message is protected with a password"
            message = "Lacre can't open messages protected with a password, only messages encrypted for your key."
            isProblem = true
        case .encrypted:
            symbol = "lock.fill"
            title = fileName.map { "\"\($0)\" is encrypted" } ?? "This message is encrypted"
            message = model.inputFromOtherApp ? "Another app sent it to Lacre. Decrypt it only if you expected it." : nil
            action = Action(title: "Decrypt", perform: model.startDecrypt)
        case .signed:
            symbol = "signature"
            title = "This message is signed"
            message = nil
        case .detachedSignature:
            symbol = "signature"
            title = "This is a signature"
            message = "Drop the file it belongs to, to check it."
        case .publicKeys(let keys) where keys.count == 1:
            let key = keys[0]
            let name = key.name ?? key.email ?? "someone"
            symbol = "person.crop.circle.badge.plus"
            if model.isOwnKey(key.fingerprint) {
                title = "This is your own key"
                message = nil
            } else if let contact = model.contact(withFingerprint: key.fingerprint) {
                if model.isNewerVersion(of: contact) {
                    title = "This is a newer version of \(name)'s key"
                    message = nil
                    action = Action(title: "Update", perform: model.addDroppedKeys)
                } else {
                    title = "\(name) is already in your contacts"
                    message = nil
                }
            } else {
                title = "This is \(name)'s key"
                message = key.name != nil ? key.email : nil
                action = Action(title: "Add to Contacts", perform: model.addDroppedKeys)
            }
        case .publicKeys(let keys):
            symbol = "person.2.badge.plus"
            title = "\(keys.count) keys"
            message = "Add them to your contacts?"
            action = Action(title: "Add \(keys.count) Contacts", perform: model.addDroppedKeys)
        case .privateKey:
            symbol = "key.fill"
            title = "This is a private key"
            message =
                "Lacre only uses the private key \(model.whereYourKeyIs), so it doesn't need this. Keep it somewhere safe, and don't share it."
            isProblem = true
        case .damaged:
            symbol = "exclamationmark.triangle"
            title = "Part of this message is missing or changed"
            message = "Make sure you copied all of it, including the first and last lines."
            isProblem = true
        case .plainText, .unrecognized:
            // Text and other files go to Compose (AppModel.route); this is only for what's left.
            symbol = "questionmark.circle"
            title = "Lacre doesn't recognise this"
            message =
                "It isn't an encrypted message, a signature or a key. If someone sent it to you, ask them to send it again."
            isProblem = true
        }
    }
}

/// The centred icon, title, message and buttons used by the simple results.
struct MessageCard<Buttons: View>: View {
    let symbol: String
    let title: String
    var message: String?
    var isProblem = false
    var symbolColor: Color?
    /// Something was just sealed (encrypted or signed): the wax seal instead of a symbol.
    var sealed = false
    @ViewBuilder let buttons: Buttons

    var body: some View {
        VStack(spacing: 14) {
            if sealed {
                WaxSeal(size: 84, stamps: true).padding(.bottom, 6)
            } else {
                HeroIcon(symbol: symbol, tint: symbolColor ?? (isProblem ? .orange : .accentColor))
                    .padding(.bottom, 4)
            }
            Text(title)
                .font(Brand.title(.title2))
                .multilineTextAlignment(.center)
            if let message {
                Text(message)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 10) { buttons }
                .controlSize(.large)
                .padding(.top, 8)
        }
        .frame(maxWidth: 440)
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .contain)
    }
}

/// UX §3.2 "Encrypted message, not for you".
struct NotForYouView: View {
    @Environment(AppModel.self) private var model
    let recipients: [String]

    var body: some View {
        MessageCard(
            symbol: "lock.slash", title: "This message wasn't encrypted for your key",
            message:
                "It was encrypted for \(recipients.formatted(.list(type: .and))). Ask the sender to encrypt it to you.",
            isProblem: true
        ) {
            if let setup = model.setup {
                ShareMyKeyMenu(setup: setup)
            }
            Button("Clear", action: model.clear)
        }
    }
}

/// What Compose made (UX §4), laid out like Read: the result in the middle, Clear on the left of
/// the bottom bar (back to an empty message), the main action on the right.
struct WrittenView: View {
    @Environment(AppModel.self) private var model
    let written: AppModel.Written

    var body: some View {
        VStack(spacing: 0) {
            result
                .pageBackground()
            Divider()
            HStack(spacing: 10) {
                Button("Clear") { model.startCompose() }
                    .help("Start a new message")
                Spacer()
                actions
            }
            .controlSize(.large)
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
    }

    @ViewBuilder
    private var result: some View {
        switch written.output {
        case .text(let armored):
            MessageCard(
                symbol: "checkmark.circle.fill",
                title: written.signedOnly ? "Signed and copied" : "Encrypted and copied",
                message: "Paste it into your email or chat.", sealed: true
            ) { EmptyView() }
            // Drag the encrypted (or signed) text out, into Mail or a chat (UX §10).
            .draggable(armored)
            .help("Drag to your email or chat, or paste it.")
        case .file(_, let name):
            if let url = written.savedTo {
                MessageCard(
                    symbol: "checkmark.circle.fill",
                    title: written.signedOnly ? "Signature saved" : "Encrypted file saved",
                    message: "\"\(url.lastPathComponent)\" is ready to send.", sealed: true
                ) { EmptyView() }
            } else {
                MessageCard(
                    symbol: "doc.badge.ellipsis", title: "\"\(name)\" isn't saved yet",
                    message: "Choose where to save it."
                ) { EmptyView() }
            }
        }
    }

    @ViewBuilder
    private var actions: some View {
        switch written.output {
        case .text(let armored):
            Button("Save as File…") { saveText(armored, suggestedName: "Message.asc") }
            Button("Copy Again") { copyToPasteboard(armored) }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
        case .file:
            if let url = written.savedTo {
                Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([url]) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            } else {
                Button("Save…", action: model.saveWrittenFile)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
    }
}

extension ContactsAdded {
    /// The words for what adding or importing keys did (UX §3.2, §7.2, §7.6).
    var summary: (title: String, message: String?) {
        let title: String =
            switch (added.count, updated.count) {
            case (0, 1): "Updated \(updated[0].displayName)'s key"
            case (0, 0): "No new contacts"
            case (0, let n): "Updated \(n) keys"
            case (1, _): "Added \(added[0].displayName) to your contacts"
            case (let n, _): "Added \(n) contacts"
            }
        var lines: [String] = []
        if added.count == 1, !added[0].verified {
            lines.append("Verify \(added[0].displayName) when you can.")
        }
        if added.count > 0, !updated.isEmpty {
            lines.append("Updated \(updated.count) \(updated.count == 1 ? "key" : "keys").")
        }
        if alreadyThere > 0 {
            lines.append("\(alreadyThere) \(alreadyThere == 1 ? "was" : "were") already there.")
        }
        if unusable > 0 {
            lines.append("\(unusable) couldn't be used (expired or damaged).")
        }
        if includedOwnKey {
            lines.append("Your own key isn't added.")
        }
        return (title, lines.isEmpty ? nil : lines.joined(separator: " "))
    }
}
