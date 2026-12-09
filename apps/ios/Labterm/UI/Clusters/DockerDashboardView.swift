import SwiftUI
import LabtermCore

/// A host's read-only Docker dashboard (containers, Compose stacks, disk).
/// Reads every 15 seconds only while it is on screen and the app is active,
/// keeps one SSH connection while open, and closes it when it leaves.
struct DockerDashboardView: View {
    @Bindable var model: VaultsModel
    let host: HostItem

    @Environment(\.scenePhase) private var scenePhase
    /// Shared with the cluster dashboard for the core's callbacks; `view` stays unused.
    @State private var dash = ClusterDashModel()
    @State private var docker: DockerView?
    @State private var paused = false
    @State private var refresh = 0
    @State private var bridge: ClusterBridge?

    private static let pollSeconds = 15.0

    private var title: String {
        "Docker on " + (host.label.isEmpty ? host.address : host.label)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                if let d = dash.dash {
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
                    Text(dash.connecting ?? "Loading Docker…")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                        .padding(.top, 60)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
        .pageBackground()
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .principal) {
                VStack(spacing: 0) {
                    Text(title).font(.headline)
                    Text(subtitle).font(.caption2).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            ToolbarItemGroup(placement: .primaryAction) {
                if dash.reading { ProgressView() }
                Button(paused ? "Resume live updates" : "Pause live updates", systemImage: paused ? "play.fill" : "pause.fill") { paused.toggle() }
                Button("Refresh", systemImage: "arrow.clockwise") { refresh += 1 }
                    .disabled(dash.reading)
            }
        }
        .sheet(item: Binding(get: { dash.prompt }, set: { dash.prompt = $0 })) { prompt in
            PromptSheet(prompt: prompt) { p, answer in
                if dash.prompt?.id == p.id { dash.prompt = nil }
                if let v = docker {
                    Task.detached { _ = v.answer(promptId: p.id, answer: answer) }
                }
            }
        }
        .task { openView() }
        .task(id: PollKey(active: scenePhase == .active, paused: paused, refresh: refresh, open: docker != nil)) {
            await poll()
        }
        .onDisappear {
            if let v = docker {
                docker = nil
                Task.detached { v.stop() }
            }
        }
    }

    private struct PollKey: Equatable {
        let active: Bool
        let paused: Bool
        let refresh: Int
        let open: Bool
    }

    private var subtitle: String {
        var parts: [String] = []
        if let s = dash.dash?.source { parts.append(s) }
        if paused { parts.append("Live updates paused") }
        if let d = dash.dash {
            let at = Date(timeIntervalSince1970: Double(d.readAt) / 1000)
            parts.append("Updated " + at.formatted(date: .omitted, time: .standard))
        }
        return parts.joined(separator: " · ")
    }

    private func openView() {
        guard docker == nil else { return }
        let b = ClusterBridge(model: dash)
        bridge = b
        do {
            docker = try model.repository.app.dockerOpen(hostId: host.id, listener: b)
        } catch {
            dash.error = userMessage(for: error)
        }
    }

    private func poll() async {
        guard let v = docker, scenePhase == .active else { return }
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
