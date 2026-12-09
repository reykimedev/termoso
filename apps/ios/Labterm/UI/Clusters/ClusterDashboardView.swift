import SwiftUI
import LabtermCore

/// Dashboard state, fed by the core's callbacks and by reads (main thread only).
@Observable
final class ClusterDashModel {
    var dash: DashboardItem?
    var error: String?
    var connecting: String?
    var prompt: TerminalSession.PendingPrompt?
    var reading = false
    var view: ClusterView?
}

/// `ClusterViewListener` for one dashboard. The core calls it from worker
/// threads; everything is handed to the main actor.
final class ClusterBridge: ClusterViewListener, @unchecked Sendable {
    private weak var model: ClusterDashModel?

    @MainActor
    init(model: ClusterDashModel) {
        self.model = model
    }

    private func onMain(_ body: @escaping @MainActor (ClusterDashModel) -> Void) {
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

/// A cluster's read-only dashboard. Reads every 5 seconds only while it is
/// on screen and the app is active, keeps one SSH connection while open, and
/// closes it when it leaves.
struct ClusterDashboardView: View {
    @Bindable var model: VaultsModel
    let clusterId: String

    @Environment(\.scenePhase) private var scenePhase
    @State private var dash = ClusterDashModel()
    @State private var cluster: ClusterItem?
    @State private var paused = false
    @State private var refresh = 0
    @State private var bridge: ClusterBridge?
    @State private var editing = false
    /// overview, resources, alerts or logs
    @State private var mode = "overview"
    @State private var tools: [ClusterToolItem] = []
    private var resources: Bool { mode != "overview" }
    private var alertmanager: ClusterToolItem? { tools.first { $0.kind == "alertmanager" } }
    private var victorialogs: ClusterToolItem? { tools.first { $0.kind == "victorialogs" } }

    private static let pollSeconds = 5.0

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Picker("View", selection: $mode) {
                    Text("Overview").tag("overview")
                    Text("Resources").tag("resources")
                    Text("Policies").tag("policies")
                    if alertmanager != nil { Text("Alerts").tag("alerts") }
                    if victorialogs != nil { Text("Logs").tag("logs") }
                }
                .pickerStyle(.segmented)
                if mode == "resources", let v = dash.view {
                    ClusterResourcesView(view: v, refresh: refresh)
                } else if mode == "policies", let v = dash.view {
                    ClusterPoliciesView(view: v, refresh: refresh)
                } else if mode == "alerts", let v = dash.view, let t = alertmanager {
                    ClusterAlertsView(view: v, tool: t, refresh: refresh, paused: paused)
                } else if mode == "logs", let v = dash.view, let t = victorialogs {
                    ClusterLogsView(view: v, tool: t, refresh: refresh)
                } else if let d = dash.dash {
                    if let e = dash.error {
                        Text(e).font(.footnote).foregroundStyle(.red)
                    }
                    DashboardContent(dash: d)
                } else if let e = dash.error {
                    VStack(spacing: 12) {
                        Text(e).foregroundStyle(.red)
                        Button("Try again") { refresh += 1 }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.top, 60)
                } else {
                    Text(dash.connecting ?? "Reading the cluster…")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                        .padding(.top, 60)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .pageBackground()
        .navigationTitle(cluster?.label ?? "")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                VStack(spacing: 0) {
                    Text(cluster?.label ?? "").font(.headline)
                    Text(subtitle).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            ToolbarItemGroup(placement: .primaryAction) {
                if dash.reading { ProgressView() }
                if mode == "overview" || mode == "alerts" {
                    Button(paused ? "Resume" : "Pause", systemImage: paused ? "play.fill" : "pause.fill") { paused.toggle() }
                }
                Button("Refresh", systemImage: "arrow.clockwise") { refresh += 1 }
                    .disabled(dash.reading)
                Button("Edit", systemImage: "pencil") { editing = true }
            }
        }
        .sheet(isPresented: $editing, onDismiss: loadCluster) {
            ClusterEditorView(model: model, target: .edit(clusterId))
        }
        .sheet(item: Binding(get: { dash.prompt }, set: { dash.prompt = $0 })) { prompt in
            PromptSheet(prompt: prompt) { p, answer in
                if dash.prompt?.id == p.id { dash.prompt = nil }
                if let v = dash.view {
                    Task.detached { _ = v.answer(promptId: p.id, answer: answer) }
                }
            }
        }
        .task { openView() }
        .task(id: dash.dash != nil) { await loadTools() }
        .task(id: PollKey(active: scenePhase == .active, paused: paused, refresh: refresh, open: dash.view != nil, resources: resources)) {
            await poll()
        }
        .onDisappear {
            if let v = dash.view {
                dash.view = nil
                Task.detached { v.stop() }
            }
        }
    }

    private struct PollKey: Equatable {
        let active: Bool
        let paused: Bool
        let refresh: Int
        let open: Bool
        let resources: Bool
    }

    private var subtitle: String {
        var parts: [String] = []
        if let s = dash.dash?.source ?? cluster.map(clusterWay) { parts.append(s) }
        if paused { parts.append("Paused") }
        if let d = dash.dash {
            let at = Date(timeIntervalSince1970: Double(d.readAt) / 1000)
            parts.append("Read " + at.formatted(date: .omitted, time: .standard))
        }
        return parts.joined(separator: " · ")
    }

    private func loadCluster() {
        cluster = try? model.repository.app.cluster(id: clusterId)
    }

    private func openView() {
        loadCluster()
        guard dash.view == nil else { return }
        let b = ClusterBridge(model: dash)
        bridge = b
        do {
            dash.view = try model.repository.app.clusterOpen(id: clusterId, listener: b)
        } catch {
            dash.error = userMessage(for: error)
        }
    }

    /// Which tools the cluster has: once, after the first read connected it.
    private func loadTools() async {
        guard dash.dash != nil, tools.isEmpty, let v = dash.view else { return }
        let r: Result<ClusterToolsItem, Error> = await Task.detached { Result { try v.tools() } }.value
        if case let .success(t) = r { tools = t.tools }
    }

    private func poll() async {
        // Only the overview polls; the resources browser reads when asked.
        guard let v = dash.view, scenePhase == .active, !resources else { return }
        // Paused: only the refresh button reads.
        if paused && refresh == 0 { return }
        while !Task.isCancelled {
            dash.reading = true
            let result: Result<DashboardItem, Error> = await Task.detached {
                Result { try v.read() }
            }.value
            dash.reading = false
            dash.connecting = nil
            switch result {
            case let .success(d):
                dash.dash = d
                dash.error = nil
            case let .failure(e):
                dash.error = userMessage(for: e)
            }
            if paused { return }
            try? await Task.sleep(for: .seconds(Self.pollSeconds))
        }
    }
}

/// A dashboard's cards, notes and tables (one at a time, with a namespace
/// filter); rows with details open on tap.
struct DashboardContent: View {
    let dash: DashboardItem
    @State private var table = 0
    @State private var filter: String?
    @State private var open: Set<String> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if !dash.cards.isEmpty { cards(dash) }
            ForEach(dash.notes, id: \.self) { n in
                Text(n).font(.footnote).foregroundStyle(.secondary)
            }
            tables(dash)
        }
    }

    @ViewBuilder
    private func cards(_ d: DashboardItem) -> some View {
        LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
            ForEach(d.cards, id: \.id) { c in
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Circle().fill(dashColor(c.state)).frame(width: 8, height: 8)
                        Text(c.label).font(.caption).lineLimit(1)
                    }
                    Text(c.value).font(.title2.weight(.semibold))
                    if let detail = c.detail {
                        Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
                .card()
            }
        }
    }

    @ViewBuilder
    private func tables(_ d: DashboardItem) -> some View {
        if !d.tables.isEmpty {
            let index = min(table, d.tables.count - 1)
            let t = d.tables[index]
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    ForEach(Array(d.tables.enumerated()), id: \.element.id) { i, tab in
                        let bad = tab.rows.filter { $0.state == .warning || $0.state == .failing }.count
                        Button {
                            table = i
                            filter = nil
                        } label: {
                            Text("\(tab.title) \(tab.rows.count)" + (bad > 0 ? " · \(bad)" : ""))
                                .font(.subheadline.weight(i == index ? .semibold : .regular))
                                .padding(.horizontal, 12)
                                .padding(.vertical, 6)
                                .background(i == index ? Color.accentColor.opacity(0.18) : Color.clear, in: Capsule())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            let filterCol = t.filter.flatMap { f in t.columns.firstIndex { $0.id == f } }
            if let fc = filterCol {
                let values = Array(Set(t.rows.compactMap { fc < $0.cells.count ? $0.cells[fc].text : nil })).sorted()
                Picker(t.columns[fc].label, selection: $filter) {
                    Text("All namespaces").tag(String?.none)
                    ForEach(values, id: \.self) { Text($0).tag(Optional($0)) }
                }
                .pickerStyle(.menu)
            }
            let rows = t.rows.filter { r in
                guard let f = filter, let fc = filterCol, fc < r.cells.count else { return true }
                return r.cells[fc].text == f
            }
            CardSection(nil) {
                if rows.isEmpty {
                    Text("Nothing here").foregroundStyle(.secondary).padding(16)
                } else {
                    ForEach(Array(rows.enumerated()), id: \.element.id) { i, r in
                        if i > 0 { RowDivider(inset: 16) }
                        row(t, r, hideCol: filter != nil ? filterCol : nil)
                    }
                }
            }
        }
    }

    private func row(_ t: DashTableItem, _ r: DashRowItem, hideCol: Int?) -> some View {
        let expanded = open.contains(r.id)
        return DashRowView(table: t, row: r, hideCol: hideCol, expanded: expanded)
            .onTapGesture {
                guard !r.details.isEmpty else { return }
                if expanded { open.remove(r.id) } else { open.insert(r.id) }
            }
    }
}

/// One row: the name, the first state cell as a chip, the other cells as
/// "Label value", and the details when expanded.
struct DashRowView: View {
    let table: DashTableItem
    let row: DashRowItem
    let hideCol: Int?
    let expanded: Bool

    var body: some View {
        let t = table
        let r = row
        let nameCol = t.columns.firstIndex { $0.id == "name" || $0.id == "object" } ?? 0
        let stateCol = r.cells.firstIndex { $0.state != nil }.flatMap { $0 == nameCol ? nil : $0 }
        let rest = r.cells.enumerated()
            .filter { i, c in i != nameCol && i != stateCol && i != hideCol && !c.text.isEmpty }
            .map { i, c in ((i < t.columns.count ? t.columns[i].label + " " : "") + c.text) }
            .joined(separator: " · ")
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 8) {
                Circle().fill(dashColor(r.state)).frame(width: 8, height: 8)
                Text(nameCol < r.cells.count ? r.cells[nameCol].text : r.id).lineLimit(1)
                Spacer()
                if let sc = stateCol {
                    let cell = r.cells[sc]
                    Text(cell.text)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(dashColor(cell.state ?? .unknown))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .overlay(RoundedRectangle(cornerRadius: 6).stroke(dashColor(cell.state ?? .unknown).opacity(0.5)))
                }
            }
            if !rest.isEmpty {
                Text(rest)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(expanded ? nil : 2)
                    .padding(.leading, 16)
            }
            if expanded {
                ForEach(Array(r.details.enumerated()), id: \.offset) { _, det in
                    HStack(alignment: .top) {
                        Text(det.label).font(.caption).foregroundStyle(.secondary).frame(width: 100, alignment: .leading)
                        Text(det.value).font(.caption)
                    }
                    .padding(.leading, 16)
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .contentShape(Rectangle())
    }
}
