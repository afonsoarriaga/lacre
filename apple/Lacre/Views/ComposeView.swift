import AppKit
import LacreCore
import SwiftUI
import UniformTypeIdentifiers

/// Compose (UX §4): the draft, or the result once it has been written.
struct ComposeSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let written = model.written {
            WrittenView(written: written)
        } else {
            ComposeView(compose: model.draft)
        }
    }
}

/// Writing a message (UX §4): Sign & Encrypt, Encrypt or Sign, chosen at the top.
struct ComposeView: View {
    @Environment(AppModel.self) private var model
    @Bindable var compose: ComposeModel

    private enum Field {
        case to, text
    }

    @FocusState private var focus: Field?

    var body: some View {
        VStack(spacing: 0) {
            Picker("Send as", selection: $compose.mode) {
                ForEach(ComposeModel.Mode.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .padding(.top, 14)
            .padding(.bottom, 12)
            // The message on a sheet of paper, at a comfortable width.
            VStack(spacing: 0) {
                if compose.mode.encrypts {
                    toField
                        .padding(.horizontal, 18)
                        .padding(.vertical, 12)
                    suggestions
                    Divider()
                }
                message
            }
            .paper()
            .frame(maxWidth: 760)
            .padding(.horizontal, 20)
            .padding(.bottom, 16)
            VStack(alignment: .leading, spacing: 8) {
                ForEach(compose.mode.encrypts ? compose.blocked : []) { contact in
                    BlockedRecipient(contact: contact, refreshing: compose.refreshing.contains(contact.fingerprint)) {
                        compose.refresh(contact)
                    }
                }
                if let problem = compose.problem {
                    StatusBanner(tone: .problem, title: problem)
                }
            }
            .padding(.horizontal, 20)
            .padding(.bottom, compose.problem == nil && (compose.blocked.isEmpty || !compose.mode.encrypts) ? 0 : 14)
            .frame(maxWidth: 800)
            Divider()
            HStack(alignment: .center, spacing: 10) {
                Label(footerText, systemImage: footerSymbol)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                Spacer()
                Button("Clear") { model.startCompose() }
                    .disabled(compose.text.isEmpty && compose.recipients.isEmpty && compose.files.isEmpty)
                Button(compose.mode.title, action: model.send)
                    .buttonStyle(.borderedProminent)
                    // ⌘↩ sends, as in Messages; Return alone types a new line.
                    .keyboardShortcut(.return, modifiers: .command)
                    .help("\(compose.mode.title) (⌘↩)")
                    .disabled(!compose.canSend)
            }
            .controlSize(.large)
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
        .pageBackground()
        // Opened by an action: a new draft starts in To:; Write Message and Reply start in the
        // text. Opened from the sidebar: the cursor stays in the sidebar.
        .onAppear(perform: takeFocusIfAsked)
        .onChange(of: model.composeTakesFocus) { takeFocusIfAsked() }
    }

    private func takeFocusIfAsked() {
        guard model.composeTakesFocus else { return }
        model.composeTakesFocus = false
        focus = compose.recipients.isEmpty && compose.mode.encrypts ? .to : .text
    }

    /// The text, then the file sent with it (UX §4), like an email and its attachment.
    private var message: some View {
        VStack(spacing: 0) {
            ZStack(alignment: .topLeading) {
                TextEditor(text: $compose.text)
                    .font(.system(size: 14))
                    .scrollContentBackground(.hidden)
                    .focused($focus, equals: .text)
                    .accessibilityLabel("Message")
                    .background(TextOnlyDrops(text: compose.text))
                if compose.text.isEmpty {
                    Text("Write your message…")
                        .font(.system(size: 14))
                        .foregroundStyle(.tertiary)
                        .padding(.leading, 5)
                        .allowsHitTesting(false)
                }
            }
            .padding(.horizontal, 13)
            .padding(.vertical, 14)
            attachment
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
        }
    }

    /// Files: dropped anywhere on the window or chosen. With text or another file, everything
    /// is sent as one archive (D18).
    private var attachment: some View {
        VStack(spacing: 6) {
            ForEach(Array(compose.files.enumerated()), id: \.offset) { index, file in
                FileRow(file: file) { compose.files.remove(at: index) }
            }
            HStack(spacing: 6) {
                Image(systemName: "paperclip")
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                Text(compose.files.isEmpty ? "Drop files here to send them too, or" : "Drop more files here, or")
                    .foregroundStyle(.secondary)
                Button("Choose Files…") { model.isChoosingFile = true }
                    .buttonStyle(.link)
            }
            .font(.callout)
            .frame(maxWidth: .infinity)
            .padding(.vertical, compose.files.isEmpty ? 12 : 8)
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Brand.fold, style: StrokeStyle(lineWidth: 1.5, dash: [5, 4])))
        }
    }

    private var footerSymbol: String {
        switch compose.mode {
        case .signAndEncrypt: "lock.fill"
        case .encrypt: "lock"
        case .sign: "signature"
        }
    }

    // MARK: To:

    private var toField: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text("To:").foregroundStyle(.secondary)
            ForEach(compose.recipients) { contact in
                RecipientToken(contact: contact) { compose.remove(contact) }
            }
            TextField("Name or email", text: $compose.query)
                .textFieldStyle(.plain)
                .focused($focus, equals: .to)
                .onSubmit(chooseFirst)
                .onChange(of: compose.query) { compose.queryChanged() }
                .onKeyPress(.delete) {
                    guard compose.query.isEmpty, let last = compose.recipients.last else { return .ignored }
                    compose.remove(last)
                    return .handled
                }
        }
    }

    @ViewBuilder
    private var suggestions: some View {
        let matches = compose.suggestions(from: model.contacts)
        let email = compose.emailToFind(in: model.contacts)
        if !matches.isEmpty || email != nil || compose.finding != .idle || compose.queryIsYou {
            VStack(alignment: .leading, spacing: 6) {
                ForEach(matches) { contact in
                    Button {
                        compose.add(contact)
                        focus = .to
                    } label: {
                        HStack {
                            Text(contact.displayName)
                            if let email = contact.email, contact.name != nil {
                                Text(email).foregroundStyle(.secondary)
                            }
                            TrustBadge(verified: contact.verified)
                        }
                    }
                    .buttonStyle(.plain)
                }
                findRow(email: email)
            }
            .padding(.horizontal, 20)
            .padding(.bottom, 10)
        }
    }

    @ViewBuilder
    private func findRow(email: String?) -> some View {
        switch compose.finding {
        case .searching(let address):
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("Finding a key for \(address)…").foregroundStyle(.secondary)
            }
        case .notFound(let address):
            VStack(alignment: .leading, spacing: 2) {
                Text("No key found for \(address).").fontWeight(.medium)
                Text("Ask them to send you their key, then drop it here.").foregroundStyle(.secondary)
            }
        case .yourself:
            Text("That's you. Your messages are always encrypted to you too.")
                .foregroundStyle(.secondary)
        case .idle where compose.queryIsYou:
            Text("That's you. Your messages are always encrypted to you too.")
                .foregroundStyle(.secondary)
        case .offline:
            Text("You're offline.").foregroundStyle(.secondary)
        case .serviceDown:
            Text("The key lookup service isn't answering. Try again in a few minutes.")
                .foregroundStyle(.secondary)
        case .idle:
            if let email {
                Button("Find Key for \(email)") { compose.findKey(for: email) }
                    .buttonStyle(.link)
            }
        }
    }

    private func chooseFirst() {
        if let first = compose.suggestions(from: model.contacts).first {
            compose.add(first)
        } else if let email = compose.emailToFind(in: model.contacts) {
            compose.findKey(for: email)
        } else if compose.query.isEmpty {
            focus = .text
        }
    }

    /// What will be sent, in words (UX §4).
    private var footerText: String {
        // Text with files, or several files: one archive (D18).
        let bundled = compose.files.count > 1 || (compose.hasText && !compose.files.isEmpty)
        let sent = bundled ? " Sent as one file, \(archiveName()).gpg." : ""
        if compose.mode == .sign {
            if !bundled, !compose.hasText, let file = compose.files.first {
                return "A separate signature file (\(file.name).sig) that anyone can check."
            }
            return "Signed by you, not encrypted: anyone can read it." + sent
        }
        let who =
            compose.recipients.isEmpty
            ? "you only"
            : "\(compose.recipients.map(\.displayName).formatted(.list(type: .and))) and you"
        return compose.mode == .signAndEncrypt
            ? "Encrypted for \(who), and signed by you." + sent
            : "Encrypted for \(who). Not signed\(compose.recipients.isEmpty ? "" : ": they can't be sure it's from you")." + sent
    }

}

private struct RecipientToken: View {
    let contact: Contact
    let remove: () -> Void

    var body: some View {
        HStack(spacing: 4) {
            Text(contact.displayName)
            if contact.canEncrypt {
                Image(systemName: contact.verified ? "checkmark.seal.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(contact.verified ? .green : .orange)
                    .accessibilityLabel(contact.verified ? "Verified by you" : "Not verified yet")
            }
            Button(action: remove) {
                Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Remove \(contact.displayName)")
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 2)
        .background(
            Capsule().fill(contact.canEncrypt ? Color.accentColor.opacity(0.15) : Color.red.opacity(0.2)))
    }
}

/// A recipient that can't be encrypted to, with the reason and Refresh (UX §4).
private struct BlockedRecipient: View {
    let contact: Contact
    let refreshing: Bool
    let refresh: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: "xmark.octagon.fill").foregroundStyle(.red)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium)
                if let message {
                    Text(message).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if refreshing {
                ProgressView().controlSize(.small)
            } else {
                Button("Refresh", action: refresh)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private var name: String { contact.displayName }

    private var title: String {
        switch contact.status() {
        case .expired: "\(name)'s key has expired."
        case .retired: "\(name) no longer uses this key."
        default: "\(name)'s key can't be used to encrypt."
        }
    }

    private var message: String? {
        if case .expired = contact.status() { return "Ask \(name) for a new one." }
        return nil
    }
}

/// A file in Compose or Read: icon, name and size, with an optional remove button.
/// A file attached in Compose: icon, name, size and ✕.
private struct FileRow: View {
    let file: ComposeModel.File
    let remove: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(nsImage: NSWorkspace.shared.icon(for: UTType(filenameExtension: (file.name as NSString).pathExtension) ?? .data))
                .resizable()
                .frame(width: 28, height: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                Text(file.name).lineLimit(1).truncationMode(.middle)
                Text(Int64(file.data.count).formatted(.byteCount(style: .file)))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Remove \(file.name)", systemImage: "xmark.circle.fill", action: remove)
                .labelStyle(.iconOnly)
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
                .help("Remove File")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .accessibilityElement(children: .combine)
    }
}

struct FileCard: View {
    let name: String
    let size: Int
    var remove: (() -> Void)?

    var body: some View {
        VStack(spacing: 10) {
            Image(nsImage: NSWorkspace.shared.icon(for: UTType(filenameExtension: (name as NSString).pathExtension) ?? .data))
                .resizable()
                .frame(width: 64, height: 64)
                .accessibilityHidden(true)
            Text(name).font(.headline).multilineTextAlignment(.center)
            Text(Int64(size).formatted(.byteCount(style: .file))).foregroundStyle(.secondary)
            if let remove {
                Button("Remove File", action: remove).buttonStyle(.link)
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
        .accessibilityElement(children: .combine)
    }
}

/// A TextEditor is an NSTextView, which takes a dropped file itself and types its path. Keep it
/// to text, so a file dropped on the message reaches the window's drop handler and is attached.
/// Applied on every change too, since NSTextView registers again when its settings change.
private struct TextOnlyDrops: NSViewRepresentable {
    var text: String

    func makeNSView(context: Context) -> Marker { Marker() }
    func updateNSView(_ view: Marker, context: Context) { view.apply() }

    final class Marker: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            // The text view may only be set up after this view is: look again shortly after.
            for delay in [0, 0.2, 0.6] {
                DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in self?.apply() }
            }
        }

        func apply() {
            DispatchQueue.main.async { [weak self] in
                guard let root = self?.window?.contentView else { return }
                for textView in Self.textViews(in: root) where !textView.isFieldEditor {
                    guard textView.registeredDraggedTypes != [.string] else { continue }
                    textView.unregisterDraggedTypes()
                    textView.registerForDraggedTypes([.string])
                }
            }
        }

        private static func textViews(in view: NSView) -> [NSTextView] {
            (view as? NSTextView).map { [$0] } ?? view.subviews.flatMap { textViews(in: $0) }
        }
    }
}
