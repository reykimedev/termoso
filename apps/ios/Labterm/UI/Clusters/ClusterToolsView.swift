import SwiftUI
import LabtermCore

/// Firing alerts from the cluster's Alertmanager, read through the API
/// server's service proxy every 30 seconds while on screen.
struct ClusterAlertsView: View {
    let view: ClusterView
    let tool: ClusterToolItem
    let refresh: Int
    let paused: Bool

    @Environment(\.scenePhase) private var scenePhase
    @State private var dash: DashboardItem?
    @State private var error: String?
    @State private var retry = 0

    private static let pollSeconds = 30.0

    var body: some View {
        ToolResultView(dash: dash, error: error) { retry += 1 }
            .task(id: Key(refresh: refresh, retry: retry, paused: paused, active: scenePhase == .active)) {
                guard scenePhase == .active else { return }
                while !Task.isCancelled {
                    let v = view
                    let t = tool
                    let r: Result<DashboardItem, Error> = await Task.detached { Result { try v.alerts(tool: t) } }.value
                    switch r {
                    case let .success(d):
                        dash = d
                        error = nil
                    case let .failure(e):
                        error = userMessage(for: e)
                    }
                    if paused { return }
                    try? await Task.sleep(for: .seconds(Self.pollSeconds))
                }
            }
    }

    private struct Key: Equatable {
        let refresh: Int
        let retry: Int
        let paused: Bool
        let active: Bool
    }
}

/// Network policies (what each pod may reach) and Kyverno policies and
/// reports. Read when shown and on refresh; no polling.
struct ClusterPoliciesView: View {
    let view: ClusterView
    let refresh: Int

    @State private var dash: DashboardItem?
    @State private var error: String?
    @State private var retry = 0

    var body: some View {
        ToolResultView(dash: dash, error: error) { retry += 1 }
            .task(id: refresh * 1000 + retry) {
                let v = view
                let r: Result<DashboardItem, Error> = await Task.detached { Result { try v.policies() } }.value
                switch r {
                case let .success(d):
                    dash = d
                    error = nil
                case let .failure(e):
                    error = userMessage(for: e)
                }
            }
    }
}

/// A LogsQL query on the cluster's VictoriaLogs, newest lines first; runs
/// when asked.
struct ClusterLogsView: View {
    let view: ClusterView
    let tool: ClusterToolItem
    let refresh: Int

    @State private var query = ""
    @State private var range = "15m"
    @State private var asked = Asked(query: "", range: "15m", run: 0)
    @State private var dash: DashboardItem?
    @State private var error: String?
    @State private var reading = false

    private static let ranges = ["5m", "15m", "1h", "6h", "24h", "7d"]

    private struct Asked: Equatable {
        var query: String
        var range: String
        var run: Int
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            TextField("LogsQL, e.g. kubernetes.pod_name:\"web-1\" error", text: $query)
                .font(.system(.body, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.search)
                .onSubmit(run)
                .padding(10)
                .card()
            HStack {
                Picker("Last", selection: $range) {
                    ForEach(Self.ranges, id: \.self) { Text("last \($0)").tag($0) }
                }
                .pickerStyle(.menu)
                Spacer()
                if reading { ProgressView() }
                Button("Run", action: run).buttonStyle(.borderedProminent)
            }
            ToolResultView(dash: dash, error: error) { run() }
        }
        .task(id: TaskKey(asked: asked, refresh: refresh)) {
            let v = view
            let t = tool
            let a = asked
            reading = true
            let r: Result<DashboardItem, Error> = await Task.detached {
                Result { try v.logs(tool: t, query: a.query, range: a.range) }
            }.value
            reading = false
            switch r {
            case let .success(d):
                dash = d
                error = nil
            case let .failure(e):
                error = userMessage(for: e)
            }
        }
    }

    private struct TaskKey: Equatable {
        let asked: Asked
        let refresh: Int
    }

    private func run() {
        asked = Asked(query: query, range: range, run: asked.run + 1)
    }
}

private struct ToolResultView: View {
    let dash: DashboardItem?
    let error: String?
    let onRetry: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let e = error {
                Text(e).font(.footnote).foregroundStyle(.red)
                Button("Try again", action: onRetry)
            }
            if let d = dash {
                Text(d.source).font(.caption).foregroundStyle(.secondary)
                DashboardContent(dash: d)
            } else if error == nil {
                Text("Loading…")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.top, 40)
            }
        }
    }
}
