import AppKit
import LacreCore
import SwiftUI
import UniformTypeIdentifiers

/// Contacts (UX §7): the list on the left, the person (or keys you dropped) on the right.
struct ContactsSection: View {
    @Environment(AppModel.self) private var model
    @State private var search = ""
    @State private var isAdding = false
    /// Remove from Contacts… from the right-click menu or the Delete key.
    @State private var removing: Contact?

    var body: some View {
        @Bindable var model = model

        HStack(spacing: 0) {
            VStack(spacing: 0) {
                List(selection: $model.selectedContact) {
                    // You, at the top, like "My Card" in Contacts.
                    if let own = model.ownKey, search.isEmpty || own.matches(search) {
                        MyRow(key: own).tag(own.fingerprint)
                    }
                    ForEach(filtered) { contact in
                        ContactRow(contact: contact).tag(contact.fingerprint)
                    }
                }
                .listStyle(.inset)
                .contextMenu(forSelectionType: String.self) { selection in
                    if let fingerprint = selection.first, let contact = model.contact(withFingerprint: fingerprint) {
                        Button("Write Message") { model.startCompose(to: [contact]) }
                            .disabled(!contact.canEncrypt)
                        Button("Refresh Key") { Task { _ = await model.refreshContact(fingerprint) } }
                        Divider()
                        Button("Remove from Contacts…") { removing = contact }
                    }
                }
                .onDeleteCommand {
                    if let selected = model.selectedContact, let contact = model.contact(withFingerprint: selected) {
                        removing = contact
                    }
                }
                Divider()
                HStack {
                    Button { isAdding = true } label: { Label("Add Contact", systemImage: "plus") }
                        .buttonStyle(.borderless)
                    Spacer()
                    Menu {
                        Button("Back Up Contacts…") { backUpContacts(model) }
                            .disabled(model.contacts.isEmpty)
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                    .menuStyle(.borderlessButton)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .help("More")
                }
                .padding(8)
            }
            .frame(width: 230)
            Divider()
            detail
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .searchable(text: $search, placement: .toolbar, prompt: "Search Contacts")
        .onChange(of: model.selectedContact) { if model.selectedContact != nil { model.dismissDroppedKeys() } }
        .removeContactDialog($removing)
        .sheet(isPresented: $isAdding) {
            AddContactSheet { added in model.showContact(added.fingerprint) }
                .environment(model)
        }
    }

    @ViewBuilder
    private var detail: some View {
        if let dropped = model.droppedKeys {
            DroppedKeysView(dropped: dropped)
        } else if let own = model.ownKey, model.selectedContact == own.fingerprint {
            ContactDetailView(contact: Contact(key: own, verified: true), isMine: true).id(own.fingerprint)
        } else if let selected = model.selectedContact, let contact = model.contact(withFingerprint: selected) {
            VStack(spacing: 0) {
                if let added = model.contactsAdded {
                    AddedBanner(added: added) { model.contactsAdded = nil }
                }
                ContactDetailView(contact: contact).id(contact.fingerprint)
            }
        } else if model.contacts.isEmpty {
            ContentUnavailableView {
                Label("No contacts yet", systemImage: "person.2")
            } description: {
                Text("Add someone by their email, or drop a key they sent you.")
            } actions: {
                Button("Add Contact") { isAdding = true }
            }
        } else {
            ContentUnavailableView("Select a contact", systemImage: "person.crop.circle")
        }
    }

    private var filtered: [Contact] {
        search.isEmpty ? model.contacts : model.contacts.filter { $0.matches(search) }
    }
}

private struct MyRow: View {
    @Environment(AppModel.self) private var model
    let key: ContactKey

    var body: some View {
        HStack(spacing: 10) {
            Monogram(name: key.name ?? key.email ?? "Me", size: 30)
            VStack(alignment: .leading, spacing: 1) {
                Text(key.name ?? key.email ?? "Me").lineLimit(1)
                Text("My Key").foregroundStyle(.secondary).font(.caption)
            }
            Spacer(minLength: 4)
            Image(systemName: "person.badge.key.fill")
                .foregroundStyle(.blue)
                .help("Your own key")
                .accessibilityLabel("Your own key")
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}

private struct ContactRow: View {
    let contact: Contact

    var body: some View {
        HStack(spacing: 10) {
            Monogram(name: contact.displayName, size: 30)
            VStack(alignment: .leading, spacing: 1) {
                Text(contact.displayName).lineLimit(1)
                if let change = contact.keyChanged, !contact.verified {
                    Text("Key changed on \(change.date.formatted(date: .abbreviated, time: .omitted))")
                        .foregroundStyle(.orange).font(.caption).lineLimit(1)
                } else if let email = contact.email, contact.name != nil {
                    Text(email).foregroundStyle(.secondary).font(.caption).lineLimit(1)
                }
            }
            Spacer(minLength: 4)
            if contact.keyNoLongerValid {
                Image(systemName: "xmark.octagon.fill")
                    .foregroundStyle(.red)
                    .help("This key can't be used any more")
                    .accessibilityLabel("Key no longer valid")
            } else if contact.verified {
                Image(systemName: "checkmark.seal.fill")
                    .foregroundStyle(.green)
                    .help("Verified by you")
                    .accessibilityLabel("Verified by you")
            } else {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .help("Not verified yet")
                    .accessibilityLabel("Not verified yet")
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}

/// What the last "Add to Contacts" did.
private struct AddedBanner: View {
    let added: ContactsAdded
    let dismiss: () -> Void

    var body: some View {
        let summary = added.summary
        StatusBanner(tone: .good, title: summary.title, message: summary.message, symbol: "checkmark.circle.fill") {
            Button("OK", action: dismiss).padding(.top, 4)
        }
        .padding([.horizontal, .top], 20)
    }
}

/// Keys that were dropped or pasted (UX §3.2), waiting to be added.
private struct DroppedKeysView: View {
    @Environment(AppModel.self) private var model
    let dropped: AppModel.DroppedKeys

    var body: some View {
        if dropped.keys.count == 1 {
            single(dropped.keys[0])
        } else if dropped.keys.isEmpty {
            MessageCard(
                symbol: "exclamationmark.triangle", title: "These keys can't be used",
                message: "They're damaged or incomplete. Ask the person to send their key again.",
                isProblem: true
            ) {
                Button("OK", action: model.dismissDroppedKeys).keyboardShortcut(.defaultAction)
            }
        } else {
            MessageCard(
                symbol: "person.2.badge.plus", title: "\(dropped.keys.count) keys",
                message: "Add them to your contacts?"
            ) {
                Button("Cancel", action: model.dismissDroppedKeys)
                Button("Add \(dropped.keys.count) Contacts", action: model.addDroppedKeys)
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    @ViewBuilder
    private func single(_ key: ContactKey) -> some View {
        let name = key.name ?? key.email ?? "someone"
        let candidate = Contact(key: key)
        if model.isOwnKey(key.fingerprint) {
            MessageCard(symbol: "person.crop.circle", title: "This is your own key") {
                Button("OK", action: model.dismissDroppedKeys).keyboardShortcut(.defaultAction)
            }
        } else if let contact = model.contact(withFingerprint: key.fingerprint) {
            if model.isNewerVersion(of: contact) {
                MessageCard(symbol: "arrow.triangle.2.circlepath", title: "This is a newer version of \(name)'s key") {
                    Button("Cancel", action: model.dismissDroppedKeys)
                    Button("Update", action: model.addDroppedKeys).keyboardShortcut(.defaultAction)
                }
            } else {
                MessageCard(symbol: "person.crop.circle.badge.checkmark", title: "\(name) is already in your contacts") {
                    Button("Show \(name)") { model.showContact(contact.fingerprint) }
                        .keyboardShortcut(.defaultAction)
                }
            }
        } else if !candidate.canEncrypt {
            MessageCard(
                symbol: "xmark.octagon", title: unusableTitle(candidate, name: name),
                message: "Ask \(name) for a new one.", isProblem: true
            ) {
                Button("OK", action: model.dismissDroppedKeys).keyboardShortcut(.defaultAction)
            }
        } else {
            MessageCard(
                symbol: "person.crop.circle.badge.plus", title: "This is \(name)'s key",
                message: key.name != nil ? key.email : nil
            ) {
                Button("Cancel", action: model.dismissDroppedKeys)
                Button("Add to Contacts", action: model.addDroppedKeys).keyboardShortcut(.defaultAction)
            }
        }
    }

    private func unusableTitle(_ contact: Contact, name: String) -> String {
        switch contact.status() {
        case .expired: "\(name)'s key has expired"
        case .retired: "\(name) no longer uses this key"
        default: "\(name)'s key can't be used to encrypt"
        }
    }
}

/// A person's page (UX §7.3): who they are, whether you've verified them, their key.
struct ContactDetailView: View {
    @Environment(AppModel.self) private var model
    let contact: Contact
    /// Your own key ("My Key"): the same page, with a badge instead of verification.
    var isMine = false

    @State private var isRefreshing = false
    @State private var refreshNote: String?
    @State private var isConfirmingRemove = false
    @State private var isNaming = false

    private var name: String { contact.displayName }

    /// Their key says no name or email, and you haven't added one.
    private var isUnknown: Bool { !isMine && contact.keyHasNoName && contact.namedByYou == nil }

    var body: some View {
        Form {
            Section {
                HStack(spacing: 14) {
                    Monogram(name: isUnknown ? "?" : name, size: 56)
                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 8) {
                            Text(isUnknown ? "Unknown person" : name).font(.title2).fontWeight(.semibold).lineLimit(2)
                            if isMine {
                                Pill(text: "My Key", tint: .blue, symbol: "person.badge.key.fill")
                            } else if contact.namedByYou != nil {
                                Pill(text: "Added by you", tint: .gray, symbol: "pencil")
                            }
                        }
                        ForEach(contact.emails, id: \.self) { email in
                            Text(email).foregroundStyle(.secondary)
                        }
                    }
                }
                .padding(.vertical, 6)
                if !isMine, contact.keyHasNoName {
                    HStack(spacing: 12) {
                        Text(
                            contact.namedByYou == nil
                                ? "Their key doesn't say who it belongs to."
                                : "Their key doesn't say who it belongs to. Only you see the name you added."
                        )
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Button(contact.namedByYou == nil ? "Add Name and Email…" : "Edit…") { isNaming = true }
                    }
                }
                validity
                if !isMine, let change = contact.keyChanged, !contact.verified {
                    StatusBanner(
                        tone: .warning, title: "\(name)'s key changed on \(change.date.formatted(date: .long, time: .shortened))",
                        message: "Their old key could no longer be used, so Lacre replaced it with a new one for the same address. Compare the new fingerprint with \(name) before you mark them as verified.",
                        symbol: "key.fill")
                }
            }
            if isMine {
                Section {
                    fingerprint
                } header: {
                    Text("Fingerprint")
                } footer: {
                    Text("People compare this fingerprint with you when they verify you.")
                }
            } else {
                verificationSection
            }
            Section {
                details
            } header: {
                Text("Key")
            } footer: {
                if let refreshNote {
                    Text(refreshNote)
                }
            }
        }
        .formStyle(.grouped)
        .readableWidth(680)
        .toolbar {
            ToolbarItemGroup {
                // The same buttons on every page; you can't remove yourself.
                Button {
                    isConfirmingRemove = true
                } label: {
                    Label("Remove from Contacts…", systemImage: "trash")
                }
                .help(isMine ? "This is you" : "Remove from Contacts…")
                .disabled(isMine)
                Button(action: refresh) {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .help(isMine ? "Get the latest copy of your key" : "Look for a newer copy of \(name)'s key")
                .disabled(isRefreshing)
                Button("Write Message") { model.startCompose(to: isMine ? [] : [contact]) }
                    .buttonStyle(.borderedProminent)
                    .disabled(!contact.canEncrypt)
            }
        }
        .sheet(isPresented: $isNaming) {
            NameContactSheet(contact: contact).environment(model)
        }
        .removeContactDialog(Binding(get: { isConfirmingRemove ? contact : nil }, set: { if $0 == nil { isConfirmingRemove = false } }))
    }

    private var fingerprint: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(groupedFingerprint(hex: contact.fingerprint).components(separatedBy: "  "), id: \.self) {
                Text($0)
            }
        }
        .font(.system(.title3, design: .monospaced))
        .frame(maxWidth: .infinity)
        .padding(.vertical, 6)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("Fingerprint ") + Text(groupedFingerprint(hex: contact.fingerprint)).speechSpellsOutCharacters())
    }

    /// Lacre's own key, verified because it came inside the app (UX §7.1).
    private var cameWithLacre: Bool { contact.source == .lacre }

    private var verificationSection: some View {
            Section {
                LabeledContent("Status") {
                    if contact.verified {
                        Label(cameWithLacre ? "Verified" : "Verified by you", systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                    } else {
                        TrustBadge(verified: false)
                    }
                }
                fingerprint
                VStack(alignment: .leading, spacing: 10) {
                    Text(
                        contact.verified
                            ? cameWithLacre
                                ? "This key came with Lacre, so you don't need to compare it."
                                : "You compared this fingerprint with \(isUnknown ? "them" : name)."
                            : "Compare this fingerprint with the one \(isUnknown ? "the person who sent you this key" : name) gives you, in person or through a channel you trust, before you mark them as verified."
                    )
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Spacer()
                        if contact.verified {
                            Button("Mark as Not Verified") { model.setVerified(false, for: contact.fingerprint) }
                        } else {
                            Button("Mark as Verified") { model.setVerified(true, for: contact.fingerprint) }
                                .buttonStyle(.borderedProminent)
                        }
                    }
                }
                .padding(.vertical, 4)
            } header: {
                Text("Verification")
            }
    }

    @ViewBuilder
    private var validity: some View {
        if isMine {
            switch contact.status() {
            case .expiresSoon(let date):
                StatusBanner(
                    tone: .warning, title: "Your key expires on \(date.formatted(date: .long, time: .omitted))",
                    message: "Renew it in My Key.")
            case .expired:
                StatusBanner(tone: .problem, title: "Your key has expired", message: "Renew it in My Key.")
            default:
                EmptyView()
            }
        } else {
            contactValidity
        }
    }

    @ViewBuilder
    private var contactValidity: some View {
        switch contact.status() {
        case .valid:
            EmptyView()
        case .expiresSoon(let date):
            StatusBanner(
                tone: .neutral,
                title: "\(name)'s key expires on \(date.formatted(date: .long, time: .omitted))",
                message: "Lacre will look for a new one.")
        case .expired:
            StatusBanner(
                tone: .problem, title: "\(name)'s key has expired",
                message: "You can't send \(name) encrypted messages until there's a new one. Try Refresh.")
        case .retired:
            StatusBanner(tone: .problem, title: "\(name) no longer uses this key", message: "Try Refresh.")
        case .cannotEncrypt:
            StatusBanner(tone: .problem, title: "\(name)'s key can't be used to encrypt")
        }
    }

    @ViewBuilder
    private var details: some View {
        LabeledContent("Created", value: contact.key.created.formatted(date: .long, time: .omitted))
        if let expires = contact.key.encryptionExpires {
            LabeledContent(expires < .now ? "Expired" : "Expires", value: expires.formatted(date: .long, time: .omitted))
        } else {
            LabeledContent("Expires", value: "Never")
        }
        if let signing = contact.key.signingAlgorithm {
            LabeledContent("Signing", value: signing)
        }
        if let encryption = contact.key.encryptionAlgorithm {
            LabeledContent("Encryption", value: encryption)
        }
        if let source = contact.source {
            LabeledContent("Source", value: sourceText(source))
        }
        if !isMine, let change = contact.keyChanged {
            LabeledContent("Key changed", value: change.date.formatted(date: .long, time: .shortened))
            LabeledContent("Previous key") {
                Text(groupedFingerprint(hex: change.previousFingerprint))
                    .monospaced()
                    .multilineTextAlignment(.trailing)
                    .textSelection(.enabled)
                    .speechSpellsOutCharacters()
            }
        }
    }

    private func sourceText(_ source: Contact.Source) -> String {
        switch source {
        case .file: "Added from a key file"
        case .keysOpenpgpOrg: "Found on keys.openpgp.org"
        case .emailDomain: "Found on their email provider's key directory"
        case .signedMessage: "Added from a message they signed"
        case .imported: "Imported"
        case .lacre: "Came with Lacre"
        }
    }

    private func refresh() {
        isRefreshing = true
        refreshNote = nil
        let fingerprint = contact.fingerprint
        Task {
            if isMine {
                await model.getLatestOwnKey()
                isRefreshing = false
                refreshNote = model.ownKeyNote ?? "Fetched your key from keys.openpgp.org just now."
                return
            }
            let result = await model.refreshContact(fingerprint)
            isRefreshing = false
            refreshNote = RefreshText(result, name: name).text
        }
    }
}

/// Add Contact (UX §7.2): by email, or drop a key file. Everyone added starts not verified.
struct AddContactSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let added: (Contact) -> Void

    private enum Step: Equatable {
        case entering
        case searching
        case found([ContactKey])
        case notFound(String)
        case yourself
        case offline
        case serviceDown
        case dropped(ContactsAdded)
    }

    @State private var email = ""
    @State private var step = Step.entering
    @State private var source = Contact.Source.keysOpenpgpOrg
    @State private var isTargeted = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add Contact").font(.headline)
            if case .dropped(let result) = step {
                Text(result.summary.title).fontWeight(.medium)
                if let message = result.summary.message {
                    Text(message).foregroundStyle(.secondary)
                }
                footer { Button("Done") { dismiss() }.keyboardShortcut(.defaultAction) }
            } else {
                entry
            }
        }
        .padding(20)
        .frame(width: 440)
        .overlay {
            if isTargeted {
                RoundedRectangle(cornerRadius: 10).strokeBorder(Color.accentColor, lineWidth: 2)
            }
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first, let data = readFile(url) else { return false }
            let result = model.addKeyFile(data)
            if result.added.count == 1, result.updated.isEmpty {
                added(result.added[0])
                dismiss()
            } else {
                step = .dropped(result)
            }
            return true
        } isTargeted: { isTargeted = $0 }
    }

    @ViewBuilder
    private var entry: some View {
        HStack {
            TextField("Email address", text: $email)
                .textContentType(.emailAddress)
                .onSubmit(find)
                .onChange(of: email) { if step != .searching { step = .entering } }
            Button("Find Key", action: find)
                .disabled(!email.contains("@") || step == .searching)
        }
        switch step {
        case .searching:
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("Finding a key for \(email)…").foregroundStyle(.secondary)
            }
        case .found(let keys):
            if keys.count > 1 {
                Text("Several keys use this address. Pick the one \(email) told you about.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(keys, id: \.fingerprint) { key in
                HStack {
                    VStack(alignment: .leading) {
                        Text(key.name ?? key.email ?? email).fontWeight(.medium)
                        if let address = key.email { Text(address).foregroundStyle(.secondary) }
                        if keys.count > 1 {
                            Text("Created \(key.created.formatted(date: .long, time: .omitted))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button("Add") { add(key) }
                        .keyboardShortcut(keys.count == 1 ? .defaultAction : nil)
                }
            }
        case .notFound(let address):
            Text("No key found for \(address).").fontWeight(.medium)
            Text("Ask them to send you their key, then drop it here.").foregroundStyle(.secondary)
        case .yourself:
            Text("That's you. Your own key is already set up.").foregroundStyle(.secondary)
        case .offline:
            HStack {
                Text("You're offline.").fontWeight(.medium)
                Button("Try Again", action: find)
            }
        case .serviceDown:
            HStack {
                Text("The key lookup service isn't answering. Try again in a few minutes.")
                    .foregroundStyle(.secondary)
                Button("Try Again", action: find)
            }
        default:
            EmptyView()
        }
        Text("Or drop a key file here.").font(.callout).foregroundStyle(.secondary)
        Text("Lacre looks the address up on keys.openpgp.org and on the person's email provider, which can see which address you looked up.")
            .font(.callout)
            .foregroundStyle(.tertiary)
            .fixedSize(horizontal: false, vertical: true)
        footer { Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction) }
    }

    private func footer<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        HStack {
            Spacer()
            content()
        }
    }

    private func find() {
        let address = email.trimmingCharacters(in: .whitespaces)
        guard address.contains("@") else { return }
        step = .searching
        Task {
            let result = await model.findKeys(email: address)
            guard step == .searching else { return }
            switch result {
            case .found(let keys, _) where keys.contains { model.isOwnKey($0.fingerprint) }:
                step = .yourself
            case .found(let keys, let found):
                source = Contact.Source(found)
                step = .found(keys)
            case .notFound: step = .notFound(address)
            case .offline: step = .offline
            case .serviceDown: step = .serviceDown
            }
        }
    }

    private func add(_ key: ContactKey) {
        let result = model.addContacts([key], source: source)
        if let contact = result.added.first ?? result.updated.first ?? model.contact(withFingerprint: key.fingerprint) {
            added(contact)
            dismiss()
        } else {
            step = .dropped(result)
        }
    }
}

extension View {
    /// "Remove Ana?" for the contact in `removing`, while it's set.
    func removeContactDialog(_ removing: Binding<Contact?>) -> some View {
        modifier(RemoveContactDialog(removing: removing))
    }
}

private struct RemoveContactDialog: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var removing: Contact?

    func body(content: Content) -> some View {
        let name = removing?.displayName ?? ""
        content.confirmationDialog(
            "Remove \(name)?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })
        ) {
            Button("Remove", role: .destructive) {
                if let contact = removing { model.removeContact(contact.fingerprint) }
                removing = nil
            }
            Button("Cancel", role: .cancel) { removing = nil }
        } message: {
            Text("You won't be able to write to \(name) until you add them again, and you'll need to verify them again.")
        }
    }
}

/// Read a user-chosen or dropped file (security-scoped), up to 16 MB.
func readFile(_ url: URL) -> Data? {
    let scoped = url.startAccessingSecurityScopedResource()
    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
    guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= 16 * 1024 * 1024
    else { return nil }
    return try? Data(contentsOf: url)
}

/// File ▸ Back Up Contacts… (D23): a plain JSON file where the user chooses. Opening or dropping
/// it restores the contacts.
@MainActor
func backUpContacts(_ model: AppModel) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = "Lacre Contacts \(Date.now.formatted(.iso8601.year().month().day())).json"
    panel.allowedContentTypes = [.json]
    panel.message = "Your contacts and who you verified, in a file that isn't encrypted."
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
        try model.contactsBackup().write(to: url, options: .atomic)
    } catch {
        let alert = NSAlert()
        alert.messageText = "Couldn't save the backup."
        alert.informativeText = "Try saving it somewhere else, like your Desktop."
        alert.runModal()
    }
}

/// Save text where the user chooses (Save panel).
func saveText(_ text: String, suggestedName: String) {
    let panel = NSSavePanel()
    panel.nameFieldStringValue = suggestedName
    panel.allowedContentTypes = [UTType(filenameExtension: "asc") ?? .plainText]
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
        try Data(text.utf8).write(to: url, options: .atomic)
    } catch {
        let alert = NSAlert()
        alert.messageText = "Couldn't save the file."
        alert.informativeText = "Try saving it somewhere else, like your Desktop."
        alert.runModal()
    }
}

/// Add Name and Email… (UX §7.3): for a key that says neither. Kept on this Mac only.
struct NameContactSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let contact: Contact
    @State private var name = ""
    @State private var email = ""
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Who is this?").font(.title3).fontWeight(.semibold)
            Text(
                "Their key doesn't include a name or email. Add them so you recognise this person. Only you see them: they aren't added to their key."
            )
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            Form {
                TextField("Name", text: $name, prompt: Text("Ana Silva"))
                TextField("Email", text: $email, prompt: Text("Optional"))
                    .onSubmit(save)
            }
            if let problem {
                Label(problem, systemImage: "exclamationmark.circle").foregroundStyle(.red)
            }
            HStack {
                if contact.namedByYou != nil {
                    Button("Remove Name", role: .destructive) {
                        model.setAddedByYou(nil, for: contact.fingerprint)
                        dismiss()
                    }
                }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(trimmedName.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 440)
        .onAppear {
            name = contact.namedByYou?.name ?? ""
            email = contact.namedByYou?.email ?? ""
        }
    }

    private var trimmedName: String { name.trimmingCharacters(in: .whitespaces) }

    private func save() {
        guard !trimmedName.isEmpty else { return }
        let address = email.trimmingCharacters(in: .whitespaces)
        if !address.isEmpty {
            guard let at = address.firstIndex(of: "@"), address[address.index(after: at)...].contains("."),
                !address.contains(" ")
            else {
                problem = "That isn't an email address."
                return
            }
        }
        model.setAddedByYou(
            Contact.AddedByYou(name: trimmedName, email: address.isEmpty ? nil : address), for: contact.fingerprint)
        dismiss()
    }
}
