import SwiftUI
import LabtermCore

/// "kubectl on cp-1", "API through jump", "API".
func clusterWay(_ c: ClusterItem) -> String {
    if c.source == "kubectl" { return "kubectl on \(c.hostLabel ?? "?")" }
    if let h = c.hostLabel { return "API through \(h)" }
    return "API"
}

func dashColor(_ s: DashState) -> Color {
    switch s {
    case .ok: .green
    case .unknown: .secondary
    case .warning: .orange
    case .failing: .red
    }
}

/// The selected vault's Kubernetes clusters. A tap opens the read-only
/// dashboard; the context menu edits or deletes.
struct ClustersView: View {
    @Bindable var model: VaultsModel

    @State private var clusters: [ClusterItem] = []
    @State private var search = ""
    @State private var editor: ClusterEditorTarget?
    @State private var importing = false
    @State private var deleting: ClusterItem?
    @State private var alert: String?

    private var shown: [ClusterItem] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return clusters }
        return clusters.filter {
            [$0.label, $0.server, $0.hostLabel ?? "", $0.context ?? ""].joined(separator: " ").lowercased().contains(q)
        }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SearchField(prompt: "Search clusters", text: $search, identifier: "clusters.search")
                CardSection(search.isEmpty ? "Clusters" : "Results") {
                    if shown.isEmpty {
                        VStack(spacing: 8) {
                            Image(systemName: "point.3.connected.trianglepath.dotted")
                                .font(.largeTitle)
                                .foregroundStyle(.secondary)
                            Text(search.isEmpty ? "No clusters yet" : "No cluster matches")
                                .font(.headline)
                            if search.isEmpty {
                                Text("Add a Kubernetes cluster to see its nodes, workloads, pods and events.")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                            }
                        }
                        .padding(24)
                        .frame(maxWidth: .infinity)
                    } else {
                        ForEach(Array(shown.enumerated()), id: \.element.id) { index, c in
                            if index > 0 { RowDivider() }
                            NavigationLink {
                                ClusterDashboardView(model: model, clusterId: c.id)
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: "point.3.connected.trianglepath.dotted")
                                        .frame(width: 36, height: 36)
                                        .background(Color.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 9))
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(c.label).font(.body)
                                        Text(([clusterWay(c)] + (c.namespaces.isEmpty ? [] : [c.namespaces.joined(separator: ", ")])).joined(separator: " · "))
                                            .font(.footnote)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                    Spacer()
                                    Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                                }
                                .padding(.horizontal, 14)
                                .padding(.vertical, 10)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("clusters.cluster.\(c.label)")
                            .contextMenu {
                                Button("Edit", systemImage: "pencil") { editor = .edit(c.id) }
                                Button("Delete", systemImage: "trash", role: .destructive) { deleting = c }
                            }
                        }
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .pageBackground()
        .navigationTitle("Clusters")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    Button("New cluster", systemImage: "plus") { editor = .new }
                    Button("Import kubeconfig", systemImage: "square.and.arrow.down") { importing = true }
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityIdentifier("clusters.add")
            }
        }
        .task(id: model.selectedVaultId) { reload() }
        .sheet(item: $editor, onDismiss: reload) { target in
            ClusterEditorView(model: model, target: target)
        }
        .sheet(isPresented: $importing, onDismiss: reload) {
            KubeconfigImportSheet(model: model)
        }
        .confirmationDialog(
            "Delete \(deleting?.label ?? "")?",
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
            titleVisibility: .visible,
            presenting: deleting
        ) { c in
            Button("Delete", role: .destructive) {
                do { try model.repository.app.clusterDelete(id: c.id) } catch { alert = userMessage(for: error) }
                reload()
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("The cluster and its stored sign-in leave this vault. The cluster itself is not touched.")
        }
        .alert("Error", isPresented: Binding(get: { alert != nil }, set: { if !$0 { alert = nil } })) {
            Button("OK", role: .cancel) { alert = nil }
        } message: {
            Text(alert ?? "")
        }
    }

    private func reload() {
        guard let v = model.selectedVaultId else { return }
        do { clusters = try model.repository.app.clusters(vaultId: v) } catch { alert = userMessage(for: error) }
    }
}

enum ClusterEditorTarget: Identifiable {
    case new
    case edit(String)

    var id: String {
        switch self {
        case .new: "new"
        case let .edit(id): id
        }
    }
}

/// New or existing cluster. Stored secrets are never shown: an empty field
/// keeps the token, key or CA that is saved.
struct ClusterEditorView: View {
    @Bindable var model: VaultsModel
    let target: ClusterEditorTarget

    @Environment(\.dismiss) private var dismiss
    @State private var loaded: ClusterItem?
    @State private var hosts: [HostItem] = []
    @State private var label = ""
    @State private var source = "kubectl"
    @State private var hostId: String?
    @State private var context = ""
    @State private var namespaces = ""
    @State private var server = ""
    @State private var tlsName = ""
    @State private var ca = ""
    @State private var auth = "token"
    @State private var token = ""
    @State private var cert = ""
    @State private var key = ""
    @State private var notes = ""
    @State private var alertmanager = ""
    @State private var victorialogs = ""
    @State private var alert: String?

    private var api: Bool { source == "api" }
    private var canSave: Bool {
        !label.trimmingCharacters(in: .whitespaces).isEmpty && (api ? !server.isEmpty : hostId != nil)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("Label", text: $label)
                    Picker("Read through", selection: $source) {
                        Text("kubectl on an SSH host").tag("kubectl")
                        Text("Kubernetes API").tag("api")
                    }
                    Picker(api ? "Through SSH host" : "SSH host", selection: $hostId) {
                        if api { Text("None (direct)").tag(String?.none) }
                        ForEach(hosts, id: \.id) { h in
                            Text(h.label.isEmpty ? h.address : h.label).tag(Optional(h.id))
                        }
                    }
                    TextField("Namespaces (comma separated; empty = all)", text: $namespaces)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    if !api {
                        TextField("Context (empty = the host's current)", text: $context)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }
                }
                if api {
                    Section {
                        TextField("https://192.0.2.10:6443", text: $server)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("TLS server name (optional)", text: $tlsName)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } header: {
                        Text("API server")
                    }
                    Section {
                        TextEditor(text: $ca)
                            .font(.system(.footnote, design: .monospaced))
                            .frame(minHeight: 90)
                    } header: {
                        Text("Cluster CA (PEM)")
                    } footer: {
                        Text(loaded?.hasCa == true
                            ? "A CA is pinned. Paste another to replace it."
                            : "Labterm only trusts this CA for the API server. Without one it does not connect.")
                    }
                    Section {
                        Picker("Sign-in", selection: $auth) {
                            Text("Bearer token").tag("token")
                            Text("Client certificate").tag("client_cert")
                        }
                        .pickerStyle(.segmented)
                        if auth == "token" {
                            SecureField(loaded?.hasToken == true ? "Stored. Leave empty to keep it." : "Token", text: $token)
                        } else {
                            if loaded?.hasClientCert == true {
                                Text("Stored. Leave empty to keep it.").font(.footnote).foregroundStyle(.secondary)
                            }
                            TextEditor(text: $cert)
                                .font(.system(.footnote, design: .monospaced))
                                .frame(minHeight: 80)
                            TextEditor(text: $key)
                                .font(.system(.footnote, design: .monospaced))
                                .frame(minHeight: 80)
                        }
                    } header: {
                        Text("Sign-in")
                    }
                }
                Section {
                    TextField("Alertmanager", text: $alertmanager, prompt: Text("Found by name"))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("VictoriaLogs", text: $victorialogs, prompt: Text("Found by name"))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    Text("Monitoring")
                } footer: {
                    Text("namespace/service:port, like monitoring/alertmanager:9093, or off. Read through the API server's service proxy. Grafana is set in Labterm on desktop or Android.")
                }
                Section("Notes") {
                    TextField("Notes", text: $notes, axis: .vertical)
                }
            }
            .navigationTitle(loaded == nil ? "New cluster" : "Edit cluster")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }.disabled(!canSave)
                }
            }
            .task { load() }
            .alert("Error", isPresented: Binding(get: { alert != nil }, set: { if !$0 { alert = nil } })) {
                Button("OK", role: .cancel) { alert = nil }
            } message: {
                Text(alert ?? "")
            }
        }
    }

    private func load() {
        do {
            let app = model.repository.app
            var vault = model.selectedVaultId
            if case let .edit(id) = target {
                let c = try app.cluster(id: id)
                loaded = c
                vault = c.vaultId
                label = c.label
                source = c.source
                hostId = c.hostId
                context = c.context ?? ""
                namespaces = c.namespaces.joined(separator: ", ")
                server = c.server
                tlsName = c.tlsServerName ?? ""
                auth = c.auth.isEmpty ? "token" : c.auth
                notes = c.notes
                alertmanager = c.alertmanager
                victorialogs = c.victorialogs
            }
            hosts = try app.hosts(vaultId: vault).filter { $0.protocol == "ssh" }
        } catch {
            alert = userMessage(for: error)
        }
    }

    private func save() {
        func opt(_ s: String) -> String? {
            let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
            return t.isEmpty ? nil : t
        }
        let c = loaded
        let draft = ClusterDraft(
            id: c?.id,
            vaultId: c?.vaultId ?? model.selectedVaultId,
            label: label.trimmingCharacters(in: .whitespaces),
            source: source,
            server: server.trimmingCharacters(in: .whitespaces),
            tlsServerName: opt(tlsName),
            caPem: opt(ca),
            auth: api ? auth : (c?.auth ?? ""),
            token: opt(token),
            clientCertPem: opt(cert),
            clientKeyPem: opt(key),
            hostId: hostId,
            transportId: c?.transportId,
            context: opt(context),
            namespaces: namespaces.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" }).map(String.init),
            groupId: c?.groupId,
            icon: c?.icon,
            color: c?.color,
            notes: notes,
            alertmanager: alertmanager.trimmingCharacters(in: .whitespaces),
            victorialogs: victorialogs.trimmingCharacters(in: .whitespaces),
            // Grafana is not edited here: send back what the cluster has.
            grafanaWebLinkId: c?.grafanaWebLinkId,
            grafanaHostId: c?.grafanaHostId,
            grafanaScheme: c?.grafanaScheme ?? "",
            grafanaPort: c?.grafanaPort ?? 0
        )
        do {
            _ = try model.repository.app.clusterSave(draft: draft)
            dismiss()
        } catch {
            alert = userMessage(for: error)
        }
    }
}

/// Paste a kubeconfig, pick contexts, save them as clusters. The text goes
/// to the core twice (list, then import), so credentials stay out of Swift
/// models.
struct KubeconfigImportSheet: View {
    @Bindable var model: VaultsModel

    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var contexts: [KubeContextItem]?
    @State private var picked: Set<String> = []
    @State private var alert: String?

    var body: some View {
        NavigationStack {
            Form {
                if let contexts {
                    Section("Contexts to import") {
                        ForEach(contexts, id: \.context) { c in
                            Button {
                                if picked.contains(c.context) { picked.remove(c.context) } else { picked.insert(c.context) }
                            } label: {
                                HStack(alignment: .top) {
                                    Image(systemName: picked.contains(c.context) ? "checkmark.circle.fill" : "circle")
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(c.context + (c.current ? " (current)" : ""))
                                        Text(notes(c)).font(.footnote).foregroundStyle(.secondary)
                                    }
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                } else {
                    Section {
                        TextEditor(text: $text)
                            .font(.system(.footnote, design: .monospaced))
                            .frame(minHeight: 200)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } footer: {
                        Text("Paste a kubeconfig. Labterm keeps only the contexts you pick, never the file.")
                    }
                }
            }
            .navigationTitle("Import kubeconfig")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    if contexts == nil {
                        Button("Read contexts") { readContexts() }.disabled(text.isEmpty)
                    } else {
                        Button("Import \(picked.count)") { doImport() }.disabled(picked.isEmpty)
                    }
                }
            }
            .alert("Error", isPresented: Binding(get: { alert != nil }, set: { if !$0 { alert = nil } })) {
                Button("OK", role: .cancel) { alert = nil }
            } message: {
                Text(alert ?? "")
            }
        }
    }

    private func notes(_ c: KubeContextItem) -> String {
        var lines = [c.server]
        if let r = c.unsupportedReason { lines.append("Sign-in not supported yet: \(r)") }
        if !c.hasCa { lines.append("No CA in the file: pin one before connecting") }
        lines.append(contentsOf: c.warnings)
        return lines.joined(separator: "\n")
    }

    private func readContexts() {
        do {
            let list = try model.repository.app.clusterImportParse(text: text)
            contexts = list
            picked = Set(list.filter { $0.current || list.count == 1 }.map(\.context))
        } catch {
            alert = userMessage(for: error)
        }
    }

    private func doImport() {
        do {
            _ = try model.repository.app.clusterImport(
                vaultId: model.selectedVaultId, groupId: nil, text: text, contexts: Array(picked)
            )
            dismiss()
        } catch {
            alert = userMessage(for: error)
        }
    }
}
