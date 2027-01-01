import LacreCore
import SwiftUI
import UniformTypeIdentifiers

/// A decrypted or checked message (UX §3.3): the outcome on top, the text, actions at the bottom.
struct OpenedView: View {
    @Environment(AppModel.self) private var model
    let opened: AppModel.Opened
    @State private var refreshing = false
    @State private var refreshNote: String?
    @State private var showDetails = ProcessInfo.processInfo.environment["LACRE_EXPAND_DETAILS"] != nil

    var body: some View {
        VStack(spacing: 0) {
            // One scroll view for the page, so long messages and Details never overflow.
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    outcome
                    if let fromWarning {
                        StatusBanner(
                            tone: .warning, title: "The From address isn't on the signer's key", message: fromWarning,
                            symbol: "envelope.badge.shield.half.filled")
                    }
                    if let file = opened.file {
                        FileCard(name: file.name, size: opened.data.count)
                    } else if let archive = opened.archive {
                        ArchiveCard(archive: archive)
                    } else if let email = opened.email {
                        EmailCard(email: email, signed: isSigned)
                    } else {
                        Text(opened.text)
                            .font(.system(size: 14))
                            .lineSpacing(3)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(22)
                            .paper()
                            .accessibilityLabel("Message")
                    }
                    details
                }
                .padding(20)
            }
            .readableWidth()
            .pageBackground()
            Divider()
            HStack {
                Button("Clear", action: model.clear)
                Spacer()
                if let contact = replyTo {
                    Button("Reply") { model.startCompose(to: [contact]) }
                }
                if let file = opened.file {
                    if !file.checkedSignature {
                        Button("Save Decrypted File…", action: model.saveDecryptedFile)
                            .buttonStyle(.borderedProminent)
                    }
                } else if opened.archive != nil, opened.text.isEmpty {
                    // Files only: each has its own Save button.
                } else if signatureFailed {
                    // Not prominent: don't nudge people to pass on text whose signature failed.
                    Button("Copy Text") { copyToPasteboardOnThisMac(opened.text) }
                } else {
                    Button("Copy Text") { copyToPasteboardOnThisMac(opened.text) }
                        .buttonStyle(.borderedProminent)
                }
            }
            .controlSize(.large)
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
        }
    }

    // MARK: Outcome banner

    @ViewBuilder
    private var outcome: some View {
        let prefix =
            switch (opened.decrypted, opened.file) {
            case (true, let file?): "Decrypted \"\(file.name)\". "
            case (true, nil): "Decrypted. "
            default: ""
            }
        switch opened.signature {
        case .good(let signer, _, let created):
            let who = model.signer(signer, in: opened)
            let date = created.map { "Signed on \($0.formatted(.dateTime.day().month(.wide).year()))." }
            if let contact = who.contact, contact.keyNoLongerValid {
                noLongerValid(contact, prefix: prefix)
            } else if who.verified {
                StatusBanner(
                    tone: .good, title: signedBy(who.name, prefix: prefix),
                    message: [date, who.contact == nil ? nil : "Verified by you."].compactMap { $0 }.joined(separator: " "))
            } else {
                let changed = who.contact?.keyChanged.map {
                    "\(who.name)'s key changed on \($0.date.formatted(date: .long, time: .shortened))."
                }
                StatusBanner(
                    tone: .neutral, title: signedBy(who.name, prefix: prefix),
                    message: [date, changed].compactMap { $0 }.joined(separator: " ").nonEmpty, symbol: "signature"
                ) {
                    HStack(spacing: 10) {
                        TrustBadge(verified: false)
                        if let contact = who.contact {
                            Button("Verify \(contact.displayName)…") { model.showContact(contact.fingerprint) }
                                .buttonStyle(.link)
                        }
                    }
                    .padding(.top, 4)
                }
            }
        case .rejected(let signer, _, _, let reason):
            StatusBanner(tone: .problem, title: badTitle, message: "\(rejection(reason, signer: signer)) Don't trust it.")
        case .bad:
            StatusBanner(
                tone: .problem, title: badTitle,
                message: opened.file != nil
                    ? "The file was changed after it was signed, or the signature is damaged. Don't trust it."
                    : "The message was changed after it was signed, or the signature is damaged. Don't trust it.")
        case .unknownSigner:
            StatusBanner(
                tone: .warning, title: "\(prefix)Lacre can't check the signature yet",
                message: "It was made with a key that isn't in your contacts.",
                symbol: "questionmark.circle.fill"
            ) {
                findTheirKey.padding(.top, 4)
            }
        case .notSigned:
            StatusBanner(
                tone: .neutral,
                title: opened.file != nil ? "\(prefix)It wasn't signed" : "\(prefix)This message wasn't signed",
                message: opened.file != nil
                    ? "Anyone with your public key could have encrypted it."
                    : "Anyone with your public key could have written it.",
                symbol: "envelope.open.fill")
        }
    }

    /// "Signed by Ana", "Decrypted. Signed by Ana", or for a checked file "\"x.pdf\" is signed
    /// by Ana" (UX §3.3).
    private func signedBy(_ name: String, prefix: String) -> String {
        if let file = opened.file, file.checkedSignature {
            return "\"\(file.name)\" is signed by \(name)"
        }
        return "\(prefix)Signed by \(name)"
    }

    /// The signature failed: changed, or not accepted (D16).
    private var signatureFailed: Bool {
        switch opened.signature {
        case .bad, .rejected: true
        default: false
        }
    }

    /// Why a signature that checks out isn't accepted (D16), in one sentence.
    private func rejection(_ reason: SignatureProblem, signer: Signer) -> String {
        let who = model.signer(signer, in: opened)
        let whose = if case .you = signer { "your key" } else { "\(who.name)'s key" }
        return switch reason {
        case .notOnAMessage:
            "It isn't a signature on a message or file. It's another kind of OpenPGP signature, such as one that certifies a key."
        case .weak:
            "It was made with an algorithm that's no longer safe (MD5, SHA-1 or RIPEMD-160, or RSA under 2048 bits), so it could be forged."
        case .revoked:
            "It was made with a key that \(signer == .you ? "you" : who.name) revoked."
        case .keyExpired:
            "It's dated after \(whose) expired."
        case .signatureExpired:
            "The signature itself has expired."
        case .badDate:
            "Its date can't be right: it's in the future, or before \(whose) was made."
        case .ambiguous:
            "More than one key you have contains the key that made it, so Lacre can't tell who signed it."
        }
    }

    private var badTitle: String {
        if let file = opened.file, file.checkedSignature {
            return "The signature for \"\(file.name)\" isn't valid"
        }
        return opened.decrypted ? "Decrypted, but the signature isn't valid" : "The signature isn't valid"
    }

    /// UX §3.3 "Signed with an expired or retired key".
    private func noLongerValid(_ contact: Contact, prefix: String) -> some View {
        StatusBanner(
            tone: .warning, title: "\(signedBy(contact.displayName, prefix: prefix)), with a key that's no longer valid",
            message: "Ask \(contact.displayName) if they have a new key."
        ) {
            HStack {
                if refreshing {
                    ProgressView().controlSize(.small)
                } else {
                    Button("Refresh \(contact.displayName)'s Key") {
                        refreshing = true
                        Task {
                            let result = await model.refreshContact(contact.fingerprint)
                            refreshing = false
                            refreshNote = RefreshText(result, name: contact.displayName).text
                        }
                    }
                }
                if let refreshNote {
                    Text(refreshNote).foregroundStyle(.secondary)
                }
            }
            .padding(.top, 4)
        }
    }

    @ViewBuilder
    private var findTheirKey: some View {
        switch opened.finding {
        case .idle:
            Button("Find Their Key", action: model.findSigner)
        case .searching:
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("Finding their key…").foregroundStyle(.secondary)
            }
        case .notFound:
            Text("Couldn't find the key that signed this. Ask the sender for their key.")
                .foregroundStyle(.secondary)
        case .offline:
            HStack {
                Text("You're offline.").foregroundStyle(.secondary)
                Button("Try Again", action: model.findSigner)
            }
        case .serviceDown:
            HStack {
                Text("The key lookup service isn't answering. Try again in a few minutes.")
                    .foregroundStyle(.secondary)
                Button("Try Again", action: model.findSigner)
            }
        }
    }

    // MARK: Details

    @ViewBuilder
    private var details: some View {
        if let (fingerprint, created) = signingKey {
            DisclosureGroup("Details", isExpanded: $showDetails) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Signing key: \(Text(groupedFingerprint(hex: fingerprint)).speechSpellsOutCharacters())").monospaced()
                    if let created {
                        Text("Signed \(created.formatted(date: .complete, time: .standard)) (the time on the signer's computer)")
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    /// The key that made a signature that checks out, and when it says it was made.
    private var signingKey: (String, Date?)? {
        switch opened.signature {
        case .good(_, let fingerprint, let created), .rejected(_, let fingerprint, let created, _):
            (fingerprint, created)
        default: nil
        }
    }

    /// An email whose From address isn't on the key that signed it (UX §3.3a): the outer
    /// headers aren't covered by the signature, so the From line could be anyone's.
    private var fromWarning: String? {
        guard let email = opened.email, case .good(let signer, _, _) = opened.signature else { return nil }
        let from = email.from.compactMap(\.email)
        guard let address = from.first else { return nil }
        let who = model.signer(signer, in: opened)
        let keyEmails: [String]
        if case .you = signer {
            keyEmails = model.ownKey?.emails ?? []
        } else if let contact = who.contact {
            keyEmails = contact.key.emails
        } else {
            return nil
        }
        let listed = from.allSatisfy { address in
            keyEmails.contains { $0.caseInsensitiveCompare(address) == .orderedSame }
        }
        guard !listed else { return nil }
        let whose = if case .you = signer { "your key" } else { "\(who.name)'s key" }
        return "This email says it's from \(address), but \(whose) doesn't list that address. Don't rely on the From line."
    }

    /// Whether there is a signature to speak of (for the email's "not covered" notes).
    private var isSigned: Bool {
        if case .notSigned = opened.signature { false } else { true }
    }

    /// Reply goes to the contact who signed (UX §3.3).
    private var replyTo: Contact? {
        guard case .good(.contact, _, _) = opened.signature,
            case .good(let signer, _, _) = opened.signature
        else { return nil }
        return model.signer(signer, in: opened).contact
    }
}

/// An email (UX §3.3a): its headers, its text (never HTML), its attachments.
private struct EmailCard: View {
    @Environment(AppModel.self) private var model
    let email: EmailContent
    /// Signed (whatever the result): say which parts the signature doesn't cover (D17).
    var signed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 8) {
                Text(email.subject.flatMap { $0.isEmpty ? nil : $0 } ?? "No subject")
                    .font(.title3)
                    .fontWeight(.semibold)
                    .foregroundStyle(email.subject?.isEmpty == false ? .primary : .secondary)
                    .textSelection(.enabled)
                Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 10, verticalSpacing: 3) {
                    row("From", email.from)
                    row("To", email.to)
                    row("Cc", email.cc)
                    if let date = email.date {
                        GridRow {
                            label("Date")
                            Text(date.formatted(date: .long, time: .shortened))
                        }
                    }
                }
                .font(.callout)
                if signed, !email.protectedHeaders {
                    Text("The subject, addresses and date aren't part of the signature.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Divider()
            Text(email.text)
                .font(.system(size: 14))
                .lineSpacing(3)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityLabel("Message")
            if !email.attachments.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 8) {
                    if signed, email.outsideAttachments {
                        Text(email.attachments.count == 1
                            ? "This attachment isn't part of the signature."
                            : "These attachments aren't part of the signature.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(Array(email.attachments.enumerated()), id: \.offset) { _, attachment in
                        AttachmentRow(attachment: attachment) { model.saveAttachment(attachment) }
                    }
                }
            }
        }
        .padding(22)
        .paper()
    }

    @ViewBuilder
    private func row(_ title: String, _ addresses: [EmailAddress]) -> some View {
        if !addresses.isEmpty {
            GridRow {
                label(title)
                addresses.enumerated().reduce(Text("")) { list, item in
                    item.offset == 0 ? Self.text(item.element) : Text("\(list), \(Self.text(item.element))")
                }
                .textSelection(.enabled)
            }
        }
    }

    private func label(_ title: String) -> some View {
        Text(title)
            .foregroundStyle(.secondary)
            .gridColumnAlignment(.trailing)
    }

    /// "Ana Silva <ana@example.org>", with the address in grey.
    private static func text(_ address: EmailAddress) -> Text {
        switch (address.name, address.email) {
        case (let name?, let email?): Text("\(name) ") + Text("<\(email)>").foregroundStyle(.secondary)
        case (let name?, nil): Text(name)
        case (nil, let email?): Text(email)
        case (nil, nil): Text("")
        }
    }
}

/// An archive (D18): its message, then its files, each saved only where the user chooses.
private struct ArchiveCard: View {
    @Environment(AppModel.self) private var model
    let archive: ArchiveContent

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let text = archive.text {
                Text(text)
                    .font(.system(size: 14))
                    .lineSpacing(3)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityLabel("Message")
                if !archive.files.isEmpty { Divider() }
            }
            VStack(alignment: .leading, spacing: 8) {
                ForEach(Array(archive.files.enumerated()), id: \.offset) { _, file in
                    AttachmentRow(attachment: file) { model.saveAttachment(file) }
                }
            }
        }
        .padding(22)
        .paper()
    }
}

private struct AttachmentRow: View {
    let attachment: EmailAttachment
    let save: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            HStack(spacing: 10) {
                Image(nsImage: NSWorkspace.shared.icon(for: type))
                    .resizable()
                    .frame(width: 28, height: 28)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 1) {
                    Text(attachment.name).lineLimit(1).truncationMode(.middle)
                    Text(Int64(attachment.data.count).formatted(.byteCount(style: .file)))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 0)
            }
            .contentShape(Rectangle())
            .overlay { FileDragSource(name: attachment.name, type: type, data: attachment.data) }
            Button("Save…", action: save)
                .accessibilityLabel("Save \(attachment.name)")
        }
    }

    private var type: UTType {
        UTType(filenameExtension: (attachment.name as NSString).pathExtension) ?? .data
    }
}

/// ✅ "Verified by you" / ⚠️ "Not verified yet" (UX principle 4). VoiceOver reads the words.
struct TrustBadge: View {
    let verified: Bool

    var body: some View {
        if verified {
            Image(systemName: "checkmark.seal.fill")
                .foregroundStyle(.green)
                .accessibilityLabel("Verified by you")
        } else {
            Pill(text: "Not verified yet", tint: .orange, symbol: "exclamationmark.triangle.fill")
        }
    }
}

extension Contact {
    /// Expired or retired: signatures by it get the "no longer valid" line (UX §3.3).
    var keyNoLongerValid: Bool {
        switch status() {
        case .expired, .retired: true
        default: false
        }
    }
}

/// What a Refresh found, in words (UX §7.3).
struct RefreshText {
    let text: String

    init(_ result: KeyFinder.Refresh, name: String) {
        text =
            switch result {
            case .upToDate: "\(name)'s key is up to date."
            case .updated: "Updated \(name)'s key."
            case .replaced: "\(name) has a new key. Compare its fingerprint with \(name) before you mark them as verified."
            case .notFound: "Couldn't find a newer key for \(name)."
            case .offline: "You're offline."
            case .serviceDown: "The key lookup service isn't answering. Try again in a few minutes."
            }
    }
}

extension String {
    /// `nil` for an empty string.
    var nonEmpty: String? { isEmpty ? nil : self }
}
