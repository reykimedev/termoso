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
/// reports. Read when shown and on refresh; no polling. "Explore reach"
/// works out what one source may reach from that read.
struct ClusterPoliciesView: View {
    let view: ClusterView
    let refresh: Int

    @State private var dash: DashboardItem?
    @State private var error: String?
    @State private var retry = 0
    @State private var reads = 0
    @State private var explore = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Picker("View", selection: $explore) {
                Text("All policies").tag(false)
                Text("Explore reach").tag(true)
            }
            .pickerStyle(.segmented)
            if explore && reads > 0 {
                PolicyExplorerView(view: view, reads: reads)
            } else {
                ToolResultView(dash: dash, error: error) { retry += 1 }
            }
        }
        .task(id: refresh * 1000 + retry) {
            let v = view
            let r: Result<DashboardItem, Error> = await Task.detached { Result { try v.policies() } }.value
            switch r {
            case let .success(d):
                dash = d
                error = nil
                reads += 1
            case let .failure(e):
                error = userMessage(for: e)
            }
        }
    }
}

private struct PolicyExplorerView: View {
    let view: ClusterView
    let reads: Int

    enum Kind: String, CaseIterable { case labels = "Labels", namespace = "Namespace", pod = "Pod" }

    @State private var options: PolicySourcesItem?
    @State private var kind = Kind.labels
    @State private var selector = ""
    @State private var namespace: String?
    @State private var pod: String?
    @State private var outgoing = true
    @State private var dash: DashboardItem?
    @State private var error: String?
    @State private var runs = 0

    private var source: PolicySourceItem? {
        switch kind {
        case .labels:
            let s = selector.trimmingCharacters(in: .whitespaces)
            return s.isEmpty ? nil : .selector(namespace: namespace, selector: s)
        case .namespace:
            return namespace.map { .namespace(namespace: $0) }
        case .pod:
            guard let p = pod else { return nil }
            let parts = p.split(separator: "/", maxSplits: 1).map(String.init)
            return parts.count == 2 ? .pod(namespace: parts[0], name: parts[1]) : nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Picker("Source", selection: $kind) {
                ForEach(Kind.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            switch kind {
            case .labels:
                TextField("Label selector, e.g. app=web,tier!=db", text: $selector)
                    .font(.system(.body, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .padding(10)
                    .card()
                HStack {
                    if let labels = options?.labels, !labels.isEmpty {
                        Menu("Add a label") {
                            ForEach(labels, id: \.self) { l in
                                Button(l) {
                                    let s = selector.trimmingCharacters(in: .whitespaces)
                                    selector = s.isEmpty ? l : s + "," + l
                                }
                            }
                        }
                    }
                    Spacer()
                    Picker("In namespace", selection: $namespace) {
                        Text("All namespaces").tag(String?.none)
                        ForEach(options?.namespaces ?? [], id: \.self) { Text($0).tag(String?.some($0)) }
                    }
                    .pickerStyle(.menu)
                }
            case .namespace:
                Picker("Namespace", selection: $namespace) {
                    Text("Pick a namespace").tag(String?.none)
                    ForEach(options?.namespaces ?? [], id: \.self) { Text($0).tag(String?.some($0)) }
                }
                .pickerStyle(.menu)
            case .pod:
                Picker("Pod", selection: $pod) {
                    Text("Pick a pod").tag(String?.none)
                    ForEach(options?.pods ?? [], id: \.self) { Text($0).tag(String?.some($0)) }
                }
                .pickerStyle(.menu)
            }
            Picker("Direction", selection: $outgoing) {
                Text("What it can reach").tag(true)
                Text("Who can reach it").tag(false)
            }
            .pickerStyle(.segmented)
            if source == nil && error == nil {
                Text("Pick a source to see what it can reach.")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity)
                    .padding(.top, 40)
            } else {
                ToolResultView(dash: dash, error: error) { runs += 1 }
            }
        }
        .task(id: reads) {
            let v = view
            let r: Result<PolicySourcesItem, Error> = await Task.detached { Result { try v.policySources() } }.value
            switch r {
            case let .success(o): options = o
            case let .failure(e): error = userMessage(for: e)
            }
        }
        .task(id: Key(reads: reads, kind: kind, selector: selector, namespace: namespace, pod: pod, outgoing: outgoing, runs: runs)) {
            guard let s = source else {
                dash = nil
                error = nil
                return
            }
            // Wait for typing to settle before working out a label selector.
            if kind == .labels {
                try? await Task.sleep(for: .milliseconds(300))
                if Task.isCancelled { return }
            }
            let v = view
            let out = outgoing
            let r: Result<DashboardItem, Error> = await Task.detached { Result { try v.policyReach(source: s, outgoing: out) } }.value
            switch r {
            case let .success(d):
                dash = d
                error = nil
            case let .failure(e):
                error = userMessage(for: e)
            }
        }
    }

    private struct Key: Equatable {
        let reads: Int
        let kind: Kind
        let selector: String
        let namespace: String?
        let pod: String?
        let outgoing: Bool
        let runs: Int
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
