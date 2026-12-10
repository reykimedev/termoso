import SwiftUI
import LabtermCore

enum HostEditorTarget: Identifiable, Hashable {
    case new(groupId: String?)
    case edit(id: String)

    var id: String {
        switch self {
        case let .new(groupId): "new:\(groupId ?? "")"
        case let .edit(id): "edit:\(id)"
        }
    }
}

/// New / edit host form over `HostDraft`. Fields the sheet does not expose
/// (proxy, jump chain, colour scheme…) are preserved by the core on save.
struct HostEditorView: View {
    @Bindable var model: VaultsModel
    let target: HostEditorTarget

    @Environment(\.dismiss) private var dismiss
    @State private var draft: HostDraft?
    @State private var password = ""
    @State private var clearPassword = false
    @State private var editPassword = false
    @State private var editTelnetPassword = false
    @State private var telnetEnabled = false
    @State private var telnet = TelnetDraft(port: nil, username: "", password: nil, identityId: nil, hasPassword: false)
    @State private var telnetPassword = ""
    @State private var newTag = ""
    @State private var error: String?
    @State private var confirmDelete = false
    @State private var pins: [HostKeyPinItem] = []
    @State private var pastedKey = ""
    @State private var showPaste = false

    var body: some View {
        NavigationStack {
            Group {
                if let draft {
                    form(draft)
                } else if let error {
                    ContentUnavailableView(error, systemImage: "exclamationmark.triangle")
                } else {
                    ProgressView()
                }
            }
            .navigationTitle(isNew ? "New host" : "Edit host")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .accessibilityIdentifier("hostEditor.cancel")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }
                        .disabled(!canSave)
                        .accessibilityIdentifier("hostEditor.save")
                }
            }
            .alert("Couldn't save", isPresented: Binding(get: { error != nil && draft != nil }, set: { if !$0 { error = nil } })) {
                Button("OK", role: .cancel) { error = nil }
            } message: {
                Text(error ?? "")
            }
            .confirmationDialog("Delete this host?", isPresented: $confirmDelete, titleVisibility: .visible) {
                Button("Delete host", role: .destructive) {
                    if case let .edit(id) = target {
                        model.deleteHost(id: id)
                        dismiss()
                    }
                }
            }
        }
        .task { load() }
        .interactiveDismissDisabled(isDirty)
    }

    private var isNew: Bool {
        if case .new = target { return true }
        return false
    }

    private var canSave: Bool {
        guard let draft else { return false }
        let hasAddress = !draft.address.trimmingCharacters(in: .whitespaces).isEmpty
        // A host may have no section yet; SSH or Telnet can be added later.
        return hasAddress
    }

    @State private var initialSnapshot: String?
    private var isDirty: Bool {
        guard let draft, let initialSnapshot else { return false }
        return snapshot(draft) != initialSnapshot || !password.isEmpty || !telnetPassword.isEmpty
    }

    private func snapshot(_ draft: HostDraft) -> String {
        "\(draft)|\(telnetEnabled)|\(telnet)"
    }

    // MARK: Form

    /// Most other addresses a host can have (`labterm_core::net::MAX_EXTRA_ADDRESSES`).
    private static let maxExtraAddresses = 8

    /// The host's other addresses, raced with the main one on connect. The host key is still
    /// checked against the main address's pins, whichever address answers.
    @ViewBuilder
    private func extraAddressRows(_ binding: Binding<HostDraft>) -> some View {
        ForEach(binding.wrappedValue.extraAddresses.indices, id: \.self) { i in
            HStack {
                TextField("Other IP or hostname", text: Binding(
                    get: { i < binding.wrappedValue.extraAddresses.count ? binding.wrappedValue.extraAddresses[i] : "" },
                    set: { v in
                        if i < binding.wrappedValue.extraAddresses.count { binding.wrappedValue.extraAddresses[i] = v }
                    }
                ))
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                Button {
                    binding.wrappedValue.extraAddresses.remove(at: i)
                } label: {
                    Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Remove address")
            }
        }
        if binding.wrappedValue.extraAddresses.count < Self.maxExtraAddresses {
            Button("Add address") { binding.wrappedValue.extraAddresses.append("") }
                .accessibilityIdentifier("hostEditor.addAddress")
        }
    }

    @ViewBuilder
    private func form(_ current: HostDraft) -> some View {
        let binding = Binding(get: { self.draft ?? current }, set: { self.draft = $0 })
        Form {
            Section("Address") {
                TextField("Label", text: binding.label)
                    .accessibilityIdentifier("hostEditor.label")
                TextField("Hostname or IP", text: binding.address)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .accessibilityIdentifier("hostEditor.address")
                extraAddressRows(binding)
                Picker("IP version", selection: binding.ipVersion) {
                    Text("Auto (IPv6 first, IPv4 fallback)").tag("auto")
                    Text("Prefer IPv4").tag("prefer4")
                    Text("Prefer IPv6").tag("prefer6")
                    Text("IPv4 only").tag("4")
                    Text("IPv6 only").tag("6")
                }
                if current.id == nil { vaultPicker(binding) }
                if (draft ?? current).vaultId == model.selectedVaultId { groupPicker(binding) }
                NavigationLink {
                    IconColorPicker(
                        icon: binding.icon,
                        color: binding.color,
                        automaticLabel: "Automatic (detected OS)",
                        preview: { icon, color in
                            AnyView(HostAvatar(icon: icon, osName: current.osName, color: color, size: 64))
                        }
                    )
                } label: {
                    HStack {
                        HostAvatar(icon: current.icon, osName: current.osName, color: current.color, size: 32)
                        Text("Icon and colour")
                    }
                }
                .accessibilityIdentifier("hostEditor.icon")
            }

            Section {
                Toggle("SSH", isOn: binding.ssh)
                    .accessibilityIdentifier("hostEditor.ssh")
                if current.ssh {
                    OptionalNumberField("Port", value: binding.port, placeholder: "22")
                        .accessibilityIdentifier("hostEditor.port")
                    TextField("Username", text: binding.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .textContentType(.username)
                        .accessibilityIdentifier("hostEditor.username")
                    passwordField(
                        hasStored: current.hasPassword,
                        text: $password,
                        editing: $editPassword,
                        clear: $clearPassword,
                        identifier: "hostEditor.password"
                    )
                    Toggle("Agent forwarding", isOn: binding.agentForwarding)
                    Toggle("X11 forwarding (desktop only)", isOn: binding.forwardX11)
                    Toggle("Use Mosh", isOn: binding.useMosh)
                    if current.useMosh {
                        TextField("mosh-server command", text: Binding(
                            get: { current.moshServerCommand ?? "" },
                            set: { draft?.moshServerCommand = $0.isEmpty ? nil : $0 }
                        ))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    }
                }
            } header: {
                Text("SSH")
            } footer: {
                if current.ssh {
                    Text("Keys, saved credentials and SSH ID arrive with the Keychain milestone; password auth works now.")
                }
            }

            Section {
                Toggle("Telnet", isOn: $telnetEnabled)
                    .accessibilityIdentifier("hostEditor.telnet")
                if telnetEnabled {
                    OptionalNumberField("Port", value: $telnet.port, placeholder: "23")
                    TextField("Username", text: $telnet.username)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    passwordField(
                        hasStored: telnet.hasPassword,
                        text: $telnetPassword,
                        editing: $editTelnetPassword,
                        clear: Binding(
                            get: { telnet.password == "" },
                            set: { telnet.password = $0 ? "" : nil }
                        ),
                        identifier: "hostEditor.telnetPassword"
                    )
                }
            } header: {
                Text("Telnet")
            }

            if current.ssh { dockerSection(binding) }

            rdpSection(binding)

            tagsSection(binding)

            serverKeySection(current)

            Section("Advanced") {
                OptionalNumberField("Keep-alive (s)", value: binding.keepAliveInterval, placeholder: "off")
                OptionalNumberField("Timeout (s)", value: binding.timeout, placeholder: "default")
                TextField("Notes", text: binding.notes, axis: .vertical)
                    .lineLimit(2 ... 6)
            }

            if !isNew {
                Section {
                    Button("Delete host", role: .destructive) { confirmDelete = true }
                        .frame(maxWidth: .infinity)
                        .accessibilityIdentifier("hostEditor.delete")
                }
            }
        }
    }

    private func groupPicker(_ binding: Binding<HostDraft>) -> some View {
        Picker("Group", selection: binding.groupId) {
            Text("None").tag(String?.none)
            ForEach(groupPaths(), id: \.id) { entry in
                Text(entry.path).tag(Optional(entry.id))
            }
        }
        .accessibilityIdentifier("hostEditor.group")
    }

    private func groupPaths() -> [(id: String, path: String)] {
        func path(of group: GroupItem) -> String {
            var parts = [group.label]
            var parent = group.parentId
            var guardCount = 0
            while let id = parent, let g = model.group(id), guardCount < 32 {
                parts.insert(g.label, at: 0)
                parent = g.parentId
                guardCount += 1
            }
            return parts.joined(separator: " / ")
        }
        return model.groups.map { (id: $0.id, path: path(of: $0)) }
            .sorted { $0.path.localizedCaseInsensitiveCompare($1.path) == .orderedAscending }
    }

    @ViewBuilder
    private func passwordField(
        hasStored: Bool,
        text: Binding<String>,
        editing: Binding<Bool>,
        clear: Binding<Bool>,
        identifier: String
    ) -> some View {
        if hasStored, !clear.wrappedValue, !editing.wrappedValue {
            HStack {
                Label("Password saved", systemImage: "lock.fill")
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Change") { editing.wrappedValue = true }
                    .font(.footnote)
                Button("Remove", role: .destructive) { clear.wrappedValue = true }
                    .font(.footnote)
            }
            .buttonStyle(.borderless)
        } else {
            SecureField(clear.wrappedValue ? "Password removed on save" : "Password", text: text)
                .textContentType(.password)
                .accessibilityIdentifier(identifier)
        }
    }

    /// The read-only Docker dashboard's section; it reads through the SSH section.
    @ViewBuilder
    private func dockerSection(_ binding: Binding<HostDraft>) -> some View {
        let enabled = Binding(
            get: { binding.wrappedValue.docker != nil },
            set: { on in
                binding.wrappedValue.docker = on ? DockerDraft(source: "api", socket: nil, sudo: false, project: nil) : nil
            }
        )
        let docker = binding.wrappedValue.docker
        Section {
            Toggle("Docker dashboard", isOn: enabled)
                .accessibilityIdentifier("hostEditor.docker")
            if let docker {
                Picker("Read through", selection: Binding(
                    get: { docker.source == "cli" ? "cli" : "api" },
                    set: { binding.wrappedValue.docker?.source = $0 }
                )) {
                    Text("Engine API (socket over SSH)").tag("api")
                    Text("docker CLI on the host").tag("cli")
                }
                if docker.source == "cli" {
                    Toggle("Run with sudo", isOn: Binding(
                        get: { docker.sudo },
                        set: { binding.wrappedValue.docker?.sudo = $0 }
                    ))
                } else {
                    TextField("Socket", text: Binding(
                        get: { docker.socket ?? "" },
                        set: { v in
                            let t = v.trimmingCharacters(in: .whitespaces)
                            binding.wrappedValue.docker?.socket = t.isEmpty ? nil : t
                        }
                    ), prompt: Text("/var/run/docker.sock"))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                }
                TextField("Compose project", text: Binding(
                    get: { docker.project ?? "" },
                    set: { v in
                        let t = v.trimmingCharacters(in: .whitespaces).lowercased()
                        binding.wrappedValue.docker?.project = t.isEmpty ? nil : t
                    }
                ), prompt: Text("All containers"))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            }
        } header: {
            Text("Docker")
        } footer: {
            if docker != nil {
                Text("Read-only: containers, Compose stacks and disk use, read through this host's SSH section.")
            }
        }
    }

    /// The remote desktop (RDP) section. Edited here; the viewer is on the desktop app for now.
    @ViewBuilder
    private func rdpSection(_ binding: Binding<HostDraft>) -> some View {
        let enabled = Binding(
            get: { binding.wrappedValue.rdp != nil },
            set: { on in
                binding.wrappedValue.rdp = on
                    ? RdpDraft(
                        port: nil, username: "", password: nil, domain: nil, identityId: nil,
                        hasPassword: false, transportId: nil, viaHostId: nil, viaSsh: false,
                        security: "", width: nil, height: nil, certPins: []
                    )
                    : nil
            }
        )
        let rdp = binding.wrappedValue.rdp
        Section {
            Toggle("RDP", isOn: enabled)
                .accessibilityIdentifier("hostEditor.rdp")
            if let rdp {
                OptionalNumberField("Port", value: Binding(
                    get: { rdp.port },
                    set: { binding.wrappedValue.rdp?.port = $0 }
                ), placeholder: "3389")
                TextField("Username", text: Binding(
                    get: { rdp.username },
                    set: { binding.wrappedValue.rdp?.username = $0 }
                ))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                SecureField(rdp.hasPassword ? "Password saved; type to replace" : "Password", text: Binding(
                    get: { rdp.password ?? "" },
                    // Empty keeps the stored password.
                    set: { binding.wrappedValue.rdp?.password = $0.isEmpty ? nil : $0 }
                ))
                .textContentType(.password)
                TextField("Domain", text: Binding(
                    get: { rdp.domain ?? "" },
                    set: { binding.wrappedValue.rdp?.domain = $0 }
                ), prompt: Text("None"))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                Picker("Security", selection: Binding(
                    get: { rdp.security },
                    set: { binding.wrappedValue.rdp?.security = $0 }
                )) {
                    Text("Automatic").tag("")
                    Text("NLA").tag("nla")
                    Text("TLS only").tag("tls")
                }
                OptionalNumberField("Width", value: Binding(
                    get: { rdp.width },
                    set: { binding.wrappedValue.rdp?.width = $0 }
                ), placeholder: "fit")
                OptionalNumberField("Height", value: Binding(
                    get: { rdp.height },
                    set: { binding.wrappedValue.rdp?.height = $0 }
                ), placeholder: "fit")
                if binding.wrappedValue.ssh {
                    Toggle("Through this host's SSH", isOn: Binding(
                        get: { rdp.viaSsh },
                        set: { on in
                            binding.wrappedValue.rdp?.viaSsh = on
                            if on { binding.wrappedValue.rdp?.viaHostId = nil }
                        }
                    ))
                }
            }
        } header: {
            Text("RDP")
        } footer: {
            if rdp != nil {
                Text("Remote desktops open in Labterm on your computer for now. The first connection there asks to confirm the server's certificate.")
            }
        }
    }

    private func tagsSection(_ binding: Binding<HostDraft>) -> some View {
        Section("Tags") {
            ForEach(model.tags, id: \.id) { tag in
                let selected = binding.wrappedValue.tagIds.contains(tag.id)
                Button {
                    if selected {
                        draft?.tagIds.removeAll { $0 == tag.id }
                    } else {
                        draft?.tagIds.append(tag.id)
                    }
                } label: {
                    HStack {
                        Text(tag.label).foregroundStyle(.primary)
                        Spacer()
                        if selected {
                            Image(systemName: "checkmark").foregroundStyle(Color.accentColor)
                        }
                    }
                }
                .accessibilityIdentifier("hostEditor.tag.\(tag.label)")
            }
            HStack {
                TextField("New tag", text: $newTag)
                    .textInputAutocapitalization(.never)
                    .onSubmit(addTag)
                    .accessibilityIdentifier("hostEditor.newTag")
                Button("Add", action: addTag)
                    .disabled(newTag.trimmingCharacters(in: .whitespaces).isEmpty)
                    .accessibilityIdentifier("hostEditor.addTag")
            }
        }
    }

    /// Server keys pinned for `address:port`, grouped by the vault holding them.
    /// Team-vault pins sync to every member, so an admin can hand out the
    /// trusted fingerprint before anyone connects; a contradicting key is refused.
    @ViewBuilder
    private func serverKeySection(_ current: HostDraft) -> some View {
        let host = current.address.trimmingCharacters(in: .whitespaces)
        let port = current.port ?? 22
        let vault = model.vaults.first { $0.id == current.vaultId }
        let isTeam = vault?.kind == .team
        let canWrite = vault?.access != .view
        let here = pins.filter { $0.vaultId == current.vaultId }
        let elsewhere = pins.filter { $0.vaultId != current.vaultId }
        Section {
            if host.isEmpty {
                Text("Enter the address first.").foregroundStyle(.secondary)
            } else if pins.isEmpty {
                Text("Not pinned yet: the fingerprint is confirmed on first connection.").foregroundStyle(.secondary)
            }
            ForEach(here, id: \.id) { pin in
                pinRow(pin, where: isTeam ? "team" : nil, removable: canWrite)
            }
            ForEach(elsewhere, id: \.id) { pin in
                let other = model.vaults.first { $0.id == pin.vaultId }
                pinRow(pin, where: other.map { $0.kind == .local ? "this device" : $0.name } ?? "another vault", removable: false)
            }
            if canWrite, !host.isEmpty {
                if !elsewhere.isEmpty {
                    Button(isTeam ? "Pin for the team" : "Pin in this vault") {
                        pinHostKey(host: host, port: port, publicKey: nil, vaultId: current.vaultId)
                    }
                }
                Button(showPaste ? "Cancel" : "Paste public key") { showPaste.toggle() }
                if showPaste {
                    TextField("ssh-ed25519 AAAA… (ssh-keyscan line)", text: $pastedKey, axis: .vertical)
                        .font(.system(.footnote, design: .monospaced))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .lineLimit(2 ... 4)
                    Button("Pin") {
                        pinHostKey(host: host, port: port, publicKey: pastedKey, vaultId: current.vaultId)
                        pastedKey = ""
                        showPaste = false
                    }
                    .disabled(pastedKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        } header: {
            Text("Server key")
        } footer: {
            if !host.isEmpty, !pins.isEmpty {
                Text(isTeam
                    ? "Pinned keys sync to every team member: they connect without a fingerprint prompt, and a different key is refused."
                    : "Keys accepted on first connection are pinned here; a different key is refused.")
            }
        }
        .task(id: "\(host):\(port)") { loadPins(host: host, port: port) }
    }

    @ViewBuilder
    private func pinRow(_ pin: HostKeyPinItem, where: String?, removable: Bool) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(pin.fingerprint)
                    .font(.system(.footnote, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text([pin.keyType, `where`].compactMap { $0 }.joined(separator: " · "))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if removable {
                Button(role: .destructive) {
                    do {
                        try model.unpinHostKey(id: pin.id)
                        pins.removeAll { $0.id == pin.id }
                    } catch {
                        self.error = userMessage(for: error)
                    }
                } label: {
                    Image(systemName: "trash")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Unpin")
            }
        }
    }

    private func loadPins(host: String, port: UInt16) {
        guard !host.isEmpty else {
            pins = []
            return
        }
        pins = (try? model.hostKeyPins(host: host, port: port)) ?? []
    }

    private func pinHostKey(host: String, port: UInt16, publicKey: String?, vaultId: String) {
        do {
            pins = try model.pinHostKey(vaultId: vaultId, host: host, port: port, publicKey: publicKey)
        } catch {
            self.error = userMessage(for: error)
        }
    }

    /// New hosts go into any vault you can write to; the active one is preselected.
    /// Groups and tags belong to a vault, so switching clears them.
    @ViewBuilder
    private func vaultPicker(_ binding: Binding<HostDraft>) -> some View {
        let writable = model.vaults.filter { !$0.locked && ($0.access != .view || $0.id == binding.wrappedValue.vaultId) }
        if writable.count > 1 {
            Picker("Vault", selection: Binding(
                get: { binding.wrappedValue.vaultId },
                set: { id in
                    binding.wrappedValue.vaultId = id
                    binding.wrappedValue.groupId = nil
                    binding.wrappedValue.tagIds = []
                }
            )) {
                ForEach(writable, id: \.id) { v in Text(v.name).tag(v.id) }
            }
        }
    }

    // MARK: Actions

    private func load() {
        do {
            let loaded: HostDraft
            switch target {
            case let .new(groupId):
                // A new host starts without sections: SSH is switched on like Telnet.
                var fresh = try model.newHostDraft(groupId: groupId)
                fresh.ssh = false
                loaded = fresh
            case let .edit(id):
                loaded = try model.hostDraft(id: id)
            }
            if let t = loaded.telnet {
                telnetEnabled = true
                telnet = t
            }
            draft = loaded
            initialSnapshot = snapshot(loaded)
        } catch {
            self.error = userMessage(for: error)
        }
    }

    private func addTag() {
        let label = newTag.trimmingCharacters(in: .whitespaces)
        guard !label.isEmpty else { return }
        do {
            let tag = try model.createTag(label: label)
            if draft?.tagIds.contains(tag.id) == false {
                draft?.tagIds.append(tag.id)
            }
            newTag = ""
        } catch {
            self.error = userMessage(for: error)
        }
    }

    private func save() {
        guard var out = draft else { return }
        out.label = out.label.trimmingCharacters(in: .whitespaces)
        out.address = out.address.trimmingCharacters(in: .whitespaces)
        out.username = out.username.trimmingCharacters(in: .whitespaces)
        if clearPassword {
            out.password = ""
        } else if !password.isEmpty {
            out.password = password
        } else {
            out.password = nil
        }
        if telnetEnabled {
            var t = telnet
            t.username = t.username.trimmingCharacters(in: .whitespaces)
            if !telnetPassword.isEmpty {
                t.password = telnetPassword
            }
            out.telnet = t
        } else {
            out.telnet = nil
        }
        // The Docker section reads through SSH; it goes with it.
        if !out.ssh { out.docker = nil }
        // Through its own SSH needs the SSH section.
        if !out.ssh { out.rdp?.viaSsh = false }
        do {
            try model.saveHost(out)
            dismiss()
        } catch {
            self.error = userMessage(for: error)
        }
    }
}

/// Text field bound to an optional integer; empty = nil.
struct OptionalNumberField<Value: FixedWidthInteger>: View {
    let title: String
    @Binding var value: Value?
    let placeholder: String

    init(_ title: String, value: Binding<Value?>, placeholder: String) {
        self.title = title
        _value = value
        self.placeholder = placeholder
    }

    var body: some View {
        HStack {
            Text(title)
            Spacer()
            TextField(placeholder, text: Binding(
                get: { value.map { String($0) } ?? "" },
                set: { text in
                    let digits = text.filter(\.isNumber)
                    value = digits.isEmpty ? nil : Value(digits)
                }
            ))
            .keyboardType(.numberPad)
            .multilineTextAlignment(.trailing)
            .frame(maxWidth: 120)
        }
    }
}
