import SwiftUI
import LabtermCore

// Claude Code projects (docs/CLAUDE_CODE.md): folders on hosts where Claude Code runs in
// tmux. A project's page lists its sessions; New session and Open start a normal terminal
// session on the host and type the tmux or `claude attach` command once it is connected.

/// A session's state in a few words, and whether it waits for the user.
func claudeSessionStatus(_ s: ClaudeSessionItem) -> (String, Bool) {
    if !s.claude && s.kind == "tmux" { return ("Claude Code ended", false) }
    if s.needsYou {
        switch s.waitingFor {
        case "permission prompt": return ("Needs approval", true)
        case "input needed": return ("Needs an answer", true)
        default: return ("Waiting for you", true)
        }
    }
    if s.status == "busy" || s.state == "working" { return ("Working", false) }
    switch s.state {
    case "done": return ("Done", false)
    case "failed": return ("Failed", false)
    case "stopped": return ("Stopped", false)
    default: break
    }
    if s.status == "idle" { return ("Idle", false) }
    return ("Running", false)
}

/// The selected vault's Claude Code projects. A tap opens the project's
/// sessions; the context menu edits or removes.
struct ClaudeProjectsView: View {
    @Bindable var model: VaultsModel

    @State private var projects: [ProjectItem] = []
    @State private var search = ""
    @State private var editor: ProjectEditorTarget?
    @State private var deleting: ProjectItem?
    @State private var alert: String?

    private var shown: [ProjectItem] {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        guard !q.isEmpty else { return projects }
        return projects.filter { [$0.label, $0.path, $0.hostLabel ?? ""].joined(separator: " ").lowercased().contains(q) }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                SearchField(prompt: "Search projects", text: $search, identifier: "projects.search")
                CardSection(search.isEmpty ? "Projects" : "Results") {
                    if shown.isEmpty {
                        VStack(spacing: 8) {
                            Image(systemName: "apple.terminal").font(.largeTitle).foregroundStyle(.secondary)
                            Text(search.isEmpty ? "No projects yet" : "No project matches").font(.headline)
                            if search.isEmpty {
                                Text("A project is a folder on a host where you run Claude Code. Its sessions keep running in tmux when you close the app.")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                            }
                        }
                        .padding(24)
                        .frame(maxWidth: .infinity)
                    } else {
                        ForEach(Array(shown.enumerated()), id: \.element.id) { index, p in
                            if index > 0 { RowDivider() }
                            NavigationLink {
                                ProjectSessionsView(model: model, projectId: p.id)
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: "apple.terminal")
                                        .frame(width: 36, height: 36)
                                        .background(Color.accentColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 9))
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(p.label).font(.body)
                                        Text("\(p.hostLabel ?? "Host missing") · \(p.path)")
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
                            .accessibilityIdentifier("projects.project.\(p.label)")
                            .contextMenu {
                                Button("Edit", systemImage: "pencil") { editor = .edit(p) }
                                Button("Remove", systemImage: "trash", role: .destructive) { deleting = p }
                            }
                        }
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .pageBackground()
        .navigationTitle("Projects")
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("New project", systemImage: "plus") { editor = .new }
                    .accessibilityIdentifier("projects.add")
            }
        }
        .task(id: model.selectedVaultId) { reload() }
        .sheet(item: $editor, onDismiss: reload) { target in
            ProjectEditorView(model: model, target: target)
        }
        .confirmationDialog(
            "Remove \(deleting?.label ?? "")?",
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
            titleVisibility: .visible,
            presenting: deleting
        ) { p in
            Button("Remove", role: .destructive) {
                do { try model.repository.app.projectDelete(id: p.id) } catch { alert = userMessage(for: error) }
                reload()
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("The project leaves this vault. The folder and any running sessions on the host are not touched.")
        }
        .alert("Error", isPresented: Binding(get: { alert != nil }, set: { if !$0 { alert = nil } })) {
            Button("OK", role: .cancel) { alert = nil }
        } message: {
            Text(alert ?? "")
        }
    }

    private func reload() {
        guard let v = model.selectedVaultId else { return }
        do { projects = try model.repository.app.projects(vaultId: v) } catch { alert = userMessage(for: error) }
    }
}

enum ProjectEditorTarget: Identifiable {
    case new
    case edit(ProjectItem)

    var id: String {
        switch self {
        case .new: "new"
        case let .edit(p): p.id
        }
    }
}

/// Add or edit a project: host, folder, name.
struct ProjectEditorView: View {
    @Bindable var model: VaultsModel
    let target: ProjectEditorTarget

    @Environment(\.dismiss) private var dismiss
    @State private var hosts: [HostItem] = []
    @State private var hostId: String?
    @State private var path = ""
    @State private var label = ""
    @State private var alert: String?

    private var existing: ProjectItem? {
        if case let .edit(p) = target { return p }
        return nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("Host", selection: $hostId) {
                        Text("Pick a host").tag(String?.none)
                        ForEach(hosts, id: \.id) { h in
                            Text(h.label.isEmpty ? h.address : h.label).tag(Optional(h.id))
                        }
                    }
                    TextField("Folder, e.g. ~/src/app", text: $path)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    TextField("Name (optional)", text: $label)
                } footer: {
                    Text("Claude Code starts in this folder. A path starting with ~/ is in your home folder on the host.")
                }
            }
            .navigationTitle(existing == nil ? "New project" : "Edit project")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }
                        .disabled(hostId == nil || path.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .alert("Error", isPresented: Binding(get: { alert != nil }, set: { if !$0 { alert = nil } })) {
                Button("OK", role: .cancel) { alert = nil }
            } message: {
                Text(alert ?? "")
            }
        }
        .task { load() }
    }

    private func load() {
        let vault = existing?.vaultId ?? model.selectedVaultId
        if let vault {
            hosts = ((try? model.repository.app.hosts(vaultId: vault)) ?? []).filter { $0.protocol == "ssh" }
        }
        if let p = existing {
            hostId = p.hostId
            path = p.path
            label = p.label
        }
    }

    private func save() {
        guard let hostId else { return }
        let draft = ProjectDraft(id: existing?.id, label: label, hostId: hostId, path: path, notes: existing?.notes ?? "")
        do {
            _ = try model.repository.app.projectSave(draft: draft)
            dismiss()
        } catch {
            alert = userMessage(for: error)
        }
    }
}

/// Reader state for one project's page (main thread only).
@Observable
final class ProjectSessionsModel {
    var data: ProjectSessionsItem?
    var error: String?
    var connecting: String?
    var prompt: TerminalSession.PendingPrompt?
    var reading = false
    var view: ProjectsView?
}

/// `ProjectsViewListener` for one page; hands every callback to the main actor.
final class ProjectsBridge: ProjectsViewListener, @unchecked Sendable {
    private weak var model: ProjectSessionsModel?

    @MainActor
    init(model: ProjectSessionsModel) {
        self.model = model
    }

    private func onMain(_ body: @escaping @MainActor (ProjectSessionsModel) -> Void) {
        DispatchQueue.main.async { [weak model] in
            MainActor.assumeIsolated {
                guard let model else { return }
                body(model)
            }
        }
    }

    func onConnecting(detail: String) {
        onMain { $0.connecting = detail }
    }

    func onPrompt(promptId: UInt64, request: PromptRequest) {
        onMain { $0.prompt = TerminalSession.PendingPrompt(id: promptId, request: request) }
    }
}

/// One project's Claude Code sessions. Reads every 10 seconds only while on
/// screen and the app is active, keeps one SSH connection while open.
struct ProjectSessionsView: View {
    @Bindable var model: VaultsModel
    let projectId: String

    @Environment(SessionStore.self) private var sessions
    @Environment(\.scenePhase) private var scenePhase
    @State private var page = ProjectSessionsModel()
    @State private var project: ProjectItem?
    @State private var bridge: ProjectsBridge?
    @State private var refresh = 0
    @State private var editing = false
    @State private var alert: String?

    private static let pollSeconds = 10.0

    private var missing: String? {
        guard let d = page.data else { return nil }
        if d.tmux == nil { return "tmux is not installed on this host. Install it to keep sessions running." }
        if d.claude == nil { return "Claude Code is not installed for this user on the host." }
        return nil
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("Claude Code runs on the host in tmux and keeps running when you leave. Approvals are answered in the terminal.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                if let e = page.error { Text(e).font(.footnote).foregroundStyle(.red) }
                if let m = missing { Text(m).font(.footnote).foregroundStyle(.secondary) }
                Button {
                    run { try model.repository.app.projectStartCommand(id: projectId) }
                } label: {
                    Label("New session", systemImage: "play.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(page.data == nil || missing != nil)
                if let d = page.data {
                    if d.sessions.isEmpty {
                        if missing == nil { Text("No Claude Code sessions in this folder.").foregroundStyle(.secondary) }
                    } else {
                        CardSection("Sessions") {
                            ForEach(Array(d.sessions.enumerated()), id: \.element.id) { index, s in
                                if index > 0 { RowDivider() }
                                sessionRow(s)
                            }
                        }
                    }
                } else if page.error == nil {
                    Text(page.connecting ?? "Reading the host…")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                        .padding(.top, 40)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .pageBackground()
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                VStack(spacing: 0) {
                    Text(project?.label ?? "").font(.headline)
                    Text([project?.hostLabel, project?.path].compactMap { $0 }.joined(separator: " · "))
                        .font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            ToolbarItemGroup(placement: .primaryAction) {
                if page.reading { ProgressView() }
                Button("Refresh", systemImage: "arrow.clockwise") { refresh += 1 }.disabled(page.reading)
                Button("Edit", systemImage: "pencil") { editing = true }
            }
        }
        .sheet(isPresented: $editing, onDismiss: loadProject) {
            if let p = project { ProjectEditorView(model: model, target: .edit(p)) }
        }
        .sheet(item: Binding(get: { page.prompt }, set: { page.prompt = $0 })) { prompt in
            PromptSheet(prompt: prompt) { p, answer in
                if page.prompt?.id == p.id { page.prompt = nil }
                if let v = page.view {
                    Task.detached { _ = v.answer(promptId: p.id, answer: answer) }
                }
            }
        }
        .alert("Error", isPresented: Binding(get: { alert != nil }, set: { if !$0 { alert = nil } })) {
            Button("OK", role: .cancel) { alert = nil }
        } message: {
            Text(alert ?? "")
        }
        .task { openView() }
        .task(id: PollKey(active: scenePhase == .active, refresh: refresh, open: page.view != nil)) { await poll() }
        .onDisappear {
            if let v = page.view {
                page.view = nil
                Task.detached { v.stop() }
            }
        }
    }

    private struct PollKey: Equatable {
        let active: Bool
        let refresh: Int
        let open: Bool
    }

    @ViewBuilder
    private func sessionRow(_ s: ClaudeSessionItem) -> some View {
        let (status, needsYou) = claudeSessionStatus(s)
        let canOpen = s.kind != "other"
        Button {
            run { try claudeSessionAttachCommand(session: s) }
        } label: {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(s.name ?? (s.kind == "other" ? "Claude Code in another terminal" : s.id)).font(.body)
                    let sub = [
                        s.attached > 0 ? "open in \(s.attached) terminal(s)" : nil,
                        s.kind == "background" ? "background" : nil,
                    ].compactMap { $0 }.joined(separator: " · ")
                    if !sub.isEmpty { Text(sub).font(.footnote).foregroundStyle(.secondary) }
                }
                Spacer()
                Text(status)
                    .font(.footnote)
                    .foregroundStyle(needsYou ? Color.orange : Color.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!canOpen)
    }

    private func loadProject() {
        guard let v = model.selectedVaultId else { return }
        project = (try? model.repository.app.projects(vaultId: v))?.first { $0.id == projectId }
    }

    private func openView() {
        loadProject()
        guard page.view == nil else { return }
        let b = ProjectsBridge(model: page)
        bridge = b
        do {
            page.view = try model.repository.app.projectsOpen(listener: b)
        } catch {
            page.error = userMessage(for: error)
        }
    }

    private func poll() async {
        guard scenePhase == .active, let v = page.view else { return }
        let id = projectId
        while !Task.isCancelled {
            page.reading = true
            let r: Result<ProjectSessionsItem, Error> = await Task.detached { Result { try v.sessions(projectId: id) } }.value
            page.reading = false
            switch r {
            case let .success(d): page.data = d; page.error = nil
            case let .failure(e): page.error = userMessage(for: e)
            }
            try? await Task.sleep(for: .seconds(Self.pollSeconds))
        }
    }

    /// Open a new terminal on the project's host and type `command` once the
    /// shell is up. A host key prompt is answered in the terminal first.
    private func run(_ command: () throws -> String) {
        guard let p = project else { return }
        let cmd: String
        let host: HostItem
        do {
            cmd = try command()
            host = try model.repository.app.host(id: p.hostId)
        } catch {
            alert = userMessage(for: error)
            return
        }
        let session = sessions.open(host: host, newSession: true)
        Task { @MainActor in
            for _ in 0 ..< 480 {
                switch session.state {
                case .connected:
                    // Let the login shell print its prompt before typing.
                    try? await Task.sleep(for: .milliseconds(1500))
                    session.run(command: cmd)
                    return
                case .connecting:
                    try? await Task.sleep(for: .milliseconds(250))
                default:
                    return
                }
            }
        }
    }
}
