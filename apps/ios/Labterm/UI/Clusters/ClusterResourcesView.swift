import SwiftUI
import UIKit
import LabtermCore

/// Kinds most people look for first; the rest follow by API group.
private let commonKinds = [
    "pods", "deployments.apps", "statefulsets.apps", "daemonsets.apps", "services",
    "ingresses.networking.k8s.io", "configmaps", "secrets", "persistentvolumeclaims",
    "jobs.batch", "cronjobs.batch", "nodes", "namespaces", "events", "resourcequotas", "limitranges",
]

extension KubeKindItem {
    var fullName: String { group.isEmpty ? name : "\(name).\(group)" }
    var key: String { "\(fullName)/\(version)" }
}

private func ordered(_ kinds: [KubeKindItem]) -> [KubeKindItem] {
    let common = commonKinds.compactMap { id in kinds.first { $0.fullName == id } }
    let commonKeys = Set(common.map(\.key))
    let rest = kinds.filter { !commonKeys.contains($0.key) }.sorted {
        if $0.group.isEmpty != $1.group.isEmpty { return $0.group.isEmpty }
        if $0.group != $1.group { return $0.group < $1.group }
        return $0.kind < $1.kind
    }
    return common + rest
}

/// One object to show as YAML.
struct OpenObject: Identifiable {
    let kind: KubeKindItem
    let namespace: String?
    let name: String
    var id: String { "\(kind.key) \(namespace ?? "") \(name)" }
}

/// The resources browser: any kind the cluster lists (CRDs included), its
/// objects with kubectl's columns, and one object's YAML. Reads only when
/// asked; calls on the view block, so they run off the main thread.
struct ClusterResourcesView: View {
    let view: ClusterView
    let refresh: Int

    @State private var kinds: [KubeKindItem]?
    @State private var kindKey: String?
    @State private var list: ResourceListItem?
    @State private var error: String?
    @State private var reading = false
    @State private var filter: String?
    @State private var picking = false
    @State private var openObject: OpenObject?
    @State private var retry = 0

    private var kind: KubeKindItem? { kinds?.first { $0.key == kindKey } }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Button {
                picking = true
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(kind?.kind ?? "Reading the API…").font(.headline)
                        if let k = kind {
                            Text("\(k.fullName) · \(k.version)").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    if reading { ProgressView() }
                    Image(systemName: "chevron.up.chevron.down").foregroundStyle(.secondary)
                }
                .padding(12)
                .card()
            }
            .buttonStyle(.plain)
            .disabled(kinds == nil)

            if let e = error {
                Text(e).font(.footnote).foregroundStyle(.red)
                Button("Try again") { retry += 1 }
            }
            ForEach(list?.notes ?? [], id: \.self) { n in
                Text(n).font(.footnote).foregroundStyle(.secondary)
            }
            if let t = list?.table, let k = kind {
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
                            DashRowView(table: t, row: r, hideCol: filter != nil ? filterCol : nil, expanded: false)
                                .onTapGesture { openObject = object(k, r.id) }
                        }
                    }
                }
            }
        }
        .task(id: retry) { await loadKinds() }
        .task(id: ListKey(kind: kindKey, refresh: refresh, retry: retry, ready: kinds != nil)) { await loadList() }
        .sheet(isPresented: $picking) {
            KindPickerSheet(kinds: kinds ?? []) { k in
                kindKey = k.key
                filter = nil
                list = nil
                picking = false
            }
        }
        .sheet(item: $openObject) { o in
            ObjectYamlSheet(view: view, object: o)
        }
    }

    private struct ListKey: Equatable {
        let kind: String?
        let refresh: Int
        let retry: Int
        let ready: Bool
    }

    private func object(_ k: KubeKindItem, _ id: String) -> OpenObject {
        if let slash = id.firstIndex(of: "/") {
            return OpenObject(kind: k, namespace: String(id[..<slash]), name: String(id[id.index(after: slash)...]))
        }
        return OpenObject(kind: k, namespace: nil, name: id)
    }

    private func loadKinds() async {
        guard kinds == nil else { return }
        let v = view
        reading = true
        let r: Result<[KubeKindItem], Error> = await Task.detached { Result { try v.kinds() } }.value
        reading = false
        switch r {
        case let .success(k):
            kinds = ordered(k)
            error = nil
            if !k.contains(where: { $0.key == kindKey }) {
                kindKey = (k.first { $0.name == "pods" && $0.group.isEmpty } ?? k.first)?.key
            }
        case let .failure(e):
            error = userMessage(for: e)
        }
    }

    private func loadList() async {
        guard let k = kind else { return }
        let v = view
        reading = true
        let r: Result<ResourceListItem, Error> = await Task.detached { Result { try v.listObjects(kind: k) } }.value
        reading = false
        if Task.isCancelled { return }
        switch r {
        case let .success(l):
            list = l
            error = nil
        case let .failure(e):
            list = nil
            error = userMessage(for: e)
        }
    }
}

/// Searchable list of every kind.
private struct KindPickerSheet: View {
    let kinds: [KubeKindItem]
    let onPick: (KubeKindItem) -> Void
    @State private var query = ""
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        let shown = kinds.filter {
            q.isEmpty || $0.kind.lowercased().contains(q) || $0.name.contains(q) || $0.group.contains(q) || $0.shortNames.contains(q)
        }
        NavigationStack {
            List(shown, id: \.key) { k in
                Button {
                    onPick(k)
                } label: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(k.kind)
                        Text("\(k.fullName) · \(k.version)").font(.caption).foregroundStyle(.secondary)
                    }
                }
                .foregroundStyle(.primary)
            }
            .searchable(text: $query, prompt: "Find a kind")
            .navigationTitle("Kind")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }
}

/// YAML of one object. A Secret's values stay "(hidden)" until "Show values".
private struct ObjectYamlSheet: View {
    let view: ClusterView
    let object: OpenObject
    @State private var reveal = false
    @State private var yaml: String?
    @State private var error: String?
    @Environment(\.dismiss) private var dismiss

    private var isSecret: Bool { object.kind.kind == "Secret" && object.kind.group.isEmpty }

    var body: some View {
        NavigationStack {
            Group {
                if let e = error {
                    Text(e).foregroundStyle(.red).padding()
                } else if let y = yaml {
                    ScrollView([.vertical, .horizontal]) {
                        Text(y)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(12)
                    }
                } else {
                    ProgressView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .navigationTitle([object.namespace, object.name].compactMap { $0 }.joined(separator: "/"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Close") { dismiss() } }
                ToolbarItemGroup(placement: .primaryAction) {
                    if isSecret {
                        Button(reveal ? "Hide values" : "Show values") { reveal.toggle() }
                    }
                    Button("Copy", systemImage: "doc.on.doc") {
                        if let y = yaml { UIPasteboard.general.string = y }
                    }
                    .disabled(yaml == nil)
                }
            }
        }
        .task(id: reveal) {
            yaml = nil
            error = nil
            let v = view
            let o = object
            let show = reveal
            let r: Result<String, Error> = await Task.detached {
                Result { try v.objectYaml(kind: o.kind, namespace: o.namespace, name: o.name, reveal: show) }
            }.value
            switch r {
            case let .success(y): yaml = y
            case let .failure(e): error = userMessage(for: e)
            }
        }
    }
}
