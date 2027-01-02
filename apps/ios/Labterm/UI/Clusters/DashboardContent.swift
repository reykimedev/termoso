import LabtermCore
import SwiftUI

/// A dashboard: cards, warnings and one table at a time. A tap on a card opens
/// its table, a tap on an object its page (facts, problems and everything that
/// belongs to it). Everything comes from the last read.
struct DashboardContent: View {
    let dash: DashboardItem
    /// Shows an object's YAML, where the source can read it.
    var onYaml: ((DashObjectRef) -> Void)?

    @State private var tab: String?
    /// One filter text for all tables; the rest is kept per table.
    @State private var query = ""
    @State private var filters: [String: DashTableFilter] = [:]
    /// Objects opened one from the other; the last one is shown.
    @State private var path: [String] = []

    var body: some View {
        if let object = path.last {
            DashObjectPage(
                dash: dash,
                object: object,
                onBack: { path.removeLast() },
                onOpen: { o in
                    // An object already on the path: go back to it instead of looping.
                    if let at = path.firstIndex(of: o) { path = Array(path.prefix(at + 1)) } else { path.append(o) }
                },
                onYaml: onYaml
            )
            .id(object)
        } else {
            overview
        }
    }

    private var overview: some View {
        VStack(alignment: .leading, spacing: 16) {
            if !dash.cards.isEmpty { cards }
            ForEach(dash.warnings, id: \.self) { w in
                Label(w, systemImage: "exclamationmark.triangle")
                    .font(.footnote)
                    .foregroundStyle(dashColor(.warning))
                    .textSelection(.enabled)
            }
            ForEach(dash.notes, id: \.self) { n in
                Text(n).font(.footnote).foregroundStyle(.secondary).textSelection(.enabled)
            }
            DashTables(tables: dash.tables, tab: $tab, query: $query, filters: $filters) { path = [$0] }
        }
    }

    private var cards: some View {
        LazyVGrid(columns: [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)], spacing: 8) {
            ForEach(dash.cards, id: \.id) { c in
                let target = dash.tables.first { $0.id == c.table }
                Button {
                    if let target { open(c, target) }
                } label: {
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
                .buttonStyle(.plain)
                .allowsHitTesting(target != nil)
            }
        }
    }

    /// A card opens its table, with "Problems only" on when the card is not fine.
    private func open(_ c: DashCardItem, _ t: DashTableItem) {
        tab = t.id
        var f = filters[t.id] ?? DashTableFilter()
        f.page = 0
        f.problems = t.id != "problems" && c.state != .ok && t.rows.contains(where: \.isProblem)
        filters[t.id] = f
    }
}

/// Tabs for the tables (rows that match the filter, problems among them) and the picked table.
private struct DashTables: View {
    let tables: [DashTableItem]
    @Binding var tab: String?
    @Binding var query: String
    @Binding var filters: [String: DashTableFilter]
    let onOpen: (String) -> Void

    var body: some View {
        if let t = tables.first(where: { $0.id == tab }) ?? tables.first {
            if tables.count > 1 {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(tables, id: \.id) { item in
                            Button {
                                tab = item.id
                            } label: {
                                Text(title(item))
                                    .font(.subheadline.weight(item.id == t.id ? .semibold : .regular))
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 6)
                                    .background(item.id == t.id ? Color.accentColor.opacity(0.18) : Color.clear, in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            } else {
                Text(t.title).font(.headline)
            }
            DashTableSection(
                table: t,
                query: $query,
                filter: Binding(get: { filters[t.id] ?? DashTableFilter() }, set: { filters[t.id] = $0 }),
                onOpenObject: onOpen
            )
            .id(t.id)
        }
    }

    private func title(_ t: DashTableItem) -> String {
        let rows = DashFilter.rows(t, filterCol: nil, query: query, values: [], problems: false)
        let bad = ["events", "problems"].contains(t.id) ? 0 : rows.filter(\.isProblem).count
        return "\(t.title) \(rows.count)" + (bad > 0 ? " · \(bad) \(bad == 1 ? "problem" : "problems")" : "")
    }
}

/// One object and the rows of every table that belong to it.
private struct DashObjectPage: View {
    let dash: DashboardItem
    let object: String
    let onBack: () -> Void
    let onOpen: (String) -> Void
    let onYaml: ((DashObjectRef) -> Void)?

    @State private var tab: String?
    @State private var query = ""
    @State private var filters: [String: DashTableFilter] = [:]

    /// Problems written out above the facts; more than this are a table.
    private static let maxSpelledOut = 3

    var body: some View {
        let ref = DashObjectRef(object)
        let found = own
        let related = relatedTables
        let problemTable = related.first { $0.id == "problems" }
        let problems = (problemTable?.rows.count ?? 0) <= Self.maxSpelledOut ? problemTable?.rows ?? [] : []
        let tables = related.filter { $0.id != "problems" || problems.isEmpty }
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 12) {
                Button("Back", systemImage: "chevron.left", action: onBack).labelStyle(.iconOnly)
                VStack(alignment: .leading, spacing: 2) {
                    Text(ref.name).font(.headline).textSelection(.enabled)
                    HStack(spacing: 6) {
                        if let r = found?.row { Circle().fill(dashColor(r.state)).frame(width: 8, height: 8) }
                        Text(ref.namespace.map { "\(ref.kind) in \($0)" } ?? ref.kind).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if let onYaml, kubeBuiltinKind(kind: ref.kind) != nil {
                    Button("YAML") { onYaml(ref) }
                }
            }
            if let parents = found?.row.related, !parents.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(parents, id: \.self) { p in
                            Button(DashObjectRef(p).label) { onOpen(p) }.buttonStyle(.bordered).font(.caption)
                        }
                    }
                }
            }
            ForEach(problems, id: \.id) { p in problem(p, problemTable) }
            if let found {
                facts(found.table, found.row)
            } else {
                Text(tables.isEmpty
                    ? "The cluster no longer has this object."
                    : "The overview does not read this object itself. This is what mentions it.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            DashTables(tables: tables, tab: $tab, query: $query, filters: $filters, onOpen: onOpen)
        }
    }

    /// The row that is the object, if the dashboard has it.
    private var own: (table: DashTableItem, row: DashRowItem)? {
        for t in dash.tables {
            if let r = t.rows.first(where: { $0.object == object && !$0.isAbout }) { return (t, r) }
        }
        return nil
    }

    /// The tables with only the rows that belong to the object; empty ones are left out.
    private var relatedTables: [DashTableItem] {
        dash.tables.compactMap { t in
            var t = t
            t.rows = t.rows.filter { $0.related.contains(object) }
            return t.rows.isEmpty ? nil : t
        }
    }

    private func problem(_ p: DashRowItem, _ table: DashTableItem?) -> some View {
        let col = table?.columns.firstIndex { $0.id == "problem" } ?? 0
        return VStack(alignment: .leading, spacing: 4) {
            Text(col < p.cells.count ? p.cells[col].text : p.id).font(.subheadline.weight(.semibold)).foregroundStyle(dashColor(p.state))
            ForEach(Array(p.details.enumerated()), id: \.offset) { i, d in
                Text(i == 0 ? d.value : "\(d.label): \(d.value)").font(.caption).textSelection(.enabled)
            }
            if let o = p.object, o != object {
                Button("Open \(DashObjectRef(o).label)") { onOpen(o) }.font(.caption)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .card()
    }

    private func facts(_ t: DashTableItem, _ r: DashRowItem) -> some View {
        let cells = zip(t.columns, r.cells)
            .filter { c, cell in c.id != "name" && c.id != "namespace" && !cell.text.isEmpty }
            .map { c, cell in (label: c.label, value: cell.text) }
        let all = cells + r.details.map { (label: $0.label, value: $0.value) }
        return VStack(alignment: .leading, spacing: 4) {
            ForEach(Array(all.enumerated()), id: \.offset) { _, f in
                HStack(alignment: .top) {
                    Text(f.label).font(.caption).foregroundStyle(.secondary).frame(width: 110, alignment: .leading)
                    Text(f.value).font(.caption).textSelection(.enabled)
                }
            }
        }
    }
}
