import SwiftUI
import UIKit
import LabtermCore

// Row filtering for dashboard tables; the same rules as the desktop's tableFilter.ts.
//
// The filter text is split on spaces; every term must match:
//   nginx            any cell contains "nginx"
//   ns:kube-system   the column whose id or label starts with "ns" contains "kube-system"
//   -completed       no cell contains "completed"
//   "two words"      quotes keep spaces inside one term
//   ns:app|web       one of several values
//   restarts:>5      a number column compared: > >= < <=, with units (age:>2h, memory:>500Mi)
//   state:failing    rows in that state (ok, unknown, warning, failing)
// A plain word also finds rows by their details (an image, an exit code, an IP).

struct DashFilterTerm: Equatable {
    let column: String?
    let value: String
    let negate: Bool
}

enum DashFilter {
    /// A constant pattern; `nil` only if it were invalid, and then nothing filters.
    private static let term = try? NSRegularExpression(pattern: #"(-?)(?:([\w.-]+):)?(?:"([^"]*)"|(\S+))"#)

    static func parse(_ query: String) -> [DashFilterTerm] {
        guard let term else { return [] }
        let ns = query as NSString
        return term.matches(in: query, range: NSRange(location: 0, length: ns.length)).compactMap { m in
            func group(_ i: Int) -> String? {
                let r = m.range(at: i)
                return r.location == NSNotFound ? nil : ns.substring(with: r)
            }
            let value = (group(3) ?? group(4) ?? "").lowercased()
            let column = group(2)?.lowercased()
            if value.isEmpty && column == nil { return nil }
            return DashFilterTerm(column: column, value: value, negate: group(1) == "-")
        }
    }

    static func columnIndex(_ columns: [DashColumnItem], _ name: String) -> Int? {
        let n = name.lowercased() == "ns" ? "namespace" : name.lowercased()
        return columns.firstIndex { $0.id.lowercased() == n || $0.label.lowercased() == n }
            ?? columns.firstIndex { $0.id.lowercased().hasPrefix(n) || $0.label.lowercased().hasPrefix(n) }
    }

    private static let units: [String: Double] = [
        "": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604_800, "k": 1000,
        "ki": 1024, "mi": 1_048_576, "gi": 1_073_741_824, "ti": 1_099_511_627_776, "%": 1,
    ]

    /// `5`, `2h`, `500Mi` as the number cells sort by (seconds, bytes, cores), else nil.
    static func amount(_ text: String, column: String) -> Double? {
        let t = text.lowercased()
        let digits = t.prefix { $0.isNumber || $0 == "." }
        guard let n = Double(digits) else { return nil }
        let unit = String(t.dropFirst(digits.count))
        // Kubernetes writes CPU in millicores: 250m.
        if unit == "m" && column == "cpu" { return n * 0.001 }
        return units[unit].map { n * $0 }
    }

    private static func cellMatches(_ column: DashColumnItem, _ row: DashRowItem, _ i: Int, _ value: String) -> Bool {
        guard i < row.cells.count else { return false }
        if column.numeric, let op = [">=", "<=", ">", "<"].first(where: { value.hasPrefix($0) }), value.count > op.count {
            guard let want = amount(String(value.dropFirst(op.count)), column: column.id), let have = row.cells[i].sort else {
                return false
            }
            switch op {
            case ">": return have > want
            case ">=": return have >= want
            case "<": return have < want
            default: return have <= want
            }
        }
        return row.cells[i].text.lowercased().contains(value)
    }

    private static func stateName(_ s: DashState) -> String {
        switch s {
        case .ok: "ok"
        case .unknown: "unknown"
        case .warning: "warning"
        case .failing: "failing"
        }
    }

    static func matches(_ columns: [DashColumnItem], _ row: DashRowItem, _ terms: [DashFilterTerm]) -> Bool {
        terms.allSatisfy { t in
            let parts = t.value.split(separator: "|").map(String.init)
            // "name:" alone, still being typed: every row that has the column.
            if parts.isEmpty { return t.column.map { columnIndex(columns, $0) != nil } ?? true }
            let hit = parts.contains { value in
                if let c = t.column {
                    if let i = columnIndex(columns, c) { return cellMatches(columns[i], row, i, value) }
                    // An unknown column matches nothing, so a typo shows "No rows match" instead of everything.
                    return c == "state" && stateName(row.state).hasPrefix(value)
                }
                return row.cells.contains { $0.text.lowercased().contains(value) }
                    || row.id.lowercased().contains(value)
                    // Not for `-word`: leaving rows out because of text nobody sees would be a surprise.
                    || (!t.negate && row.details.contains { $0.value.lowercased().contains(value) })
            }
            return t.negate ? !hit : hit
        }
    }

    static func rows(
        _ t: DashTableItem, filterCol: Int?, query: String, values: Set<String>, problems: Bool
    ) -> [DashRowItem] {
        let terms = parse(query)
        return t.rows.filter { r in
            (values.isEmpty || filterCol.map { $0 < r.cells.count && values.contains(r.cells[$0].text) } ?? true)
                && (!problems || r.isProblem)
                && matches(t.columns, r, terms)
        }
    }

    static func tsv(_ columns: [DashColumnItem], _ rows: [DashRowItem]) -> String {
        func clean(_ s: String) -> String {
            s.replacingOccurrences(of: #"[\t\r\n]+"#, with: " ", options: .regularExpression)
        }
        var lines = [columns.map { clean($0.label) }.joined(separator: "\t")]
        for r in rows {
            lines.append(columns.indices.map { clean($0 < r.cells.count ? r.cells[$0].text : "") }.joined(separator: "\t"))
        }
        return lines.joined(separator: "\n") + "\n"
    }

    static func text(_ columns: [DashColumnItem], _ row: DashRowItem) -> String {
        var lines = columns.enumerated().map { i, c in "\(c.label): \(i < row.cells.count ? row.cells[i].text : "")" }
        lines += row.details.map { "\($0.label): \($0.value)" }
        return lines.joined(separator: "\n") + "\n"
    }
}

extension DashRowItem {
    var isProblem: Bool { state == .warning || state == .failing }
    /// The row is a problem or an event about its object, not the object itself.
    var isAbout: Bool { object.map { related.contains($0) } ?? false }
}

/// Rows with the same value in the grouped column, and the worst state among them.
struct DashRowGroup {
    let value: String
    let state: DashState
    let rows: [DashRowItem]
}

/// What a page of a table draws: rows, and a header above each group's rows.
enum DashEntry: Identifiable {
    case header(DashRowGroup)
    case row(DashRowItem)

    var id: String {
        switch self {
        case let .header(g): "group:" + g.value
        case let .row(r): "row:" + r.id
        }
    }

    var isHeader: Bool { if case .header = self { true } else { false } }
}

enum DashGrouping {
    static func severity(_ s: DashState) -> Int {
        switch s {
        case .ok: 0
        case .unknown: 1
        case .warning: 2
        case .failing: 3
        }
    }

    /// Rows by the value of one column: groups with the worst rows first, then by name.
    static func groups(_ rows: [DashRowItem], by col: Int) -> [DashRowGroup] {
        Dictionary(grouping: rows) { col < $0.cells.count ? $0.cells[col].text : "" }
            .map { value, list in
                let worst = list.map(\.state).max { severity($0) < severity($1) } ?? .ok
                return DashRowGroup(value: value, state: worst, rows: list)
            }
            .sorted {
                let (a, b) = (severity($0.state), severity($1.state))
                return a != b ? a > b : $0.value.localizedStandardCompare($1.value) == .orderedAscending
            }
    }

    /// Headers and the rows of open groups, in order.
    static func entries(_ groups: [DashRowGroup], closed: Set<String>) -> [DashEntry] {
        groups.flatMap { g -> [DashEntry] in
            [.header(g)] + (closed.contains(g.value) ? [] : g.rows.map { .row($0) })
        }
    }

    /// One page. A page that starts inside a group repeats its header.
    static func page(_ all: [DashEntry], _ page: Int, size: Int) -> [DashEntry] {
        let from = page * size
        let part = Array(all.dropFirst(from).prefix(size))
        guard let first = part.first, !first.isHeader, let header = all.prefix(from).last(where: \.isHeader) else { return part }
        return [header] + part
    }
}

/// `Deployment/app/web` in parts; `namespace` is nil for a cluster-wide object.
struct DashObjectRef {
    let kind: String
    let namespace: String?
    let name: String

    init(_ ref: String) {
        let parts = ref.split(separator: "/", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        kind = parts.first ?? ""
        namespace = parts.count == 3 ? parts[1] : nil
        name = parts.count > 1 ? parts[parts.count - 1] : ""
    }

    var label: String { "\(kind) \(name)" }
}

/// What a table shows: kept outside the table so it survives a visit to an object's page.
struct DashTableFilter {
    var values: Set<String> = []
    var problems = false
    var page = 0
    /// Column id the rows are grouped by.
    var groupBy: String?
    var closed: Set<String> = []
    /// Rows whose details are shown.
    var open: Set<String> = []
}

/// One dashboard table: filter field, "Group by", "Problems only", a multi-pick of the
/// table's filter column, a row count with "Copy rows", one page of rows and a
/// pager. Rows with details open on tap (their text can be selected); with
/// `onOpen`, a tap opens the row instead, and with `onOpenObject` a row that is
/// an object opens that object's page.
struct DashTableSection: View {
    let table: DashTableItem
    @Binding var query: String
    @Binding var filter: DashTableFilter
    var onOpen: ((DashRowItem) -> Void)?
    var onOpenObject: ((String) -> Void)?

    static let pageSize = 50

    var body: some View {
        let t = table
        let filterCol = t.filter.flatMap { f in t.columns.firstIndex { $0.id == f } }
        let filtered = DashFilter.rows(t, filterCol: filterCol, query: query, values: filter.values, problems: filter.problems)
        let groupIds = t.groups.isEmpty ? [t.filter].compactMap { $0 } : t.groups
        let groupCols = groupIds.compactMap { id in t.columns.first { $0.id == id } }
        let groupCol = groupCols.contains { $0.id == filter.groupBy } ? t.columns.firstIndex { $0.id == filter.groupBy } : nil
        let groups = groupCol.map { DashGrouping.groups(filtered, by: $0) } ?? []
        let all = groupCol == nil ? filtered.map { DashEntry.row($0) } : DashGrouping.entries(groups, closed: filter.closed)
        let pages = max(1, (all.count + Self.pageSize - 1) / Self.pageSize)
        // A filter or a smaller live update can leave the page past the end: show the last one.
        let shown = min(filter.page, pages - 1)
        let entries = DashGrouping.page(all, shown, size: Self.pageSize)
        let filtering = !query.trimmingCharacters(in: .whitespaces).isEmpty || !filter.values.isEmpty || filter.problems
        let problemCount = t.rows.filter(\.isProblem).count

        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Filter: web, ns:default, restarts:>5", text: $query)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onChange(of: query) { _, _ in filter.page = 0 }
                if !query.isEmpty {
                    Button("Clear filter text", systemImage: "xmark.circle.fill") { query = "" }
                        .labelStyle(.iconOnly)
                        .foregroundStyle(.secondary)
                }
            }
            .padding(10)
            .card()

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    if !groupCols.isEmpty && t.rows.count > 1 {
                        Menu {
                            Button("Nothing") { group(by: nil) }
                            ForEach(groupCols, id: \.id) { c in
                                Button(c.label) { group(by: c.id) }
                            }
                        } label: {
                            chipLabel(groupCol.map { "Grouped by \(t.columns[$0].label)" } ?? "Group by", on: groupCol != nil)
                        }
                    }
                    if groups.count > 1 {
                        let allClosed = groups.allSatisfy { filter.closed.contains($0.value) }
                        chip(allClosed ? "Expand all" : "Collapse all", on: false) {
                            filter.closed = allClosed ? [] : Set(groups.map(\.value))
                            filter.page = 0
                        }
                    }
                    if problemCount > 0 && t.id != "problems" {
                        chip("Problems only (\(problemCount))", on: filter.problems) {
                            filter.problems.toggle()
                            filter.page = 0
                        }
                    }
                    if let fc = filterCol {
                        let all = Array(Set(t.rows.map { fc < $0.cells.count ? $0.cells[fc].text : "" })).sorted()
                        if all.count > 1 {
                            Menu {
                                Button("All") {
                                    filter.values = []
                                    filter.page = 0
                                }
                                ForEach(all, id: \.self) { v in
                                    Button {
                                        if filter.values.contains(v) { filter.values.remove(v) } else { filter.values.insert(v) }
                                        filter.page = 0
                                    } label: {
                                        if filter.values.contains(v) {
                                            Label(v.isEmpty ? "(none)" : v, systemImage: "checkmark")
                                        } else {
                                            Text(v.isEmpty ? "(none)" : v)
                                        }
                                    }
                                }
                            } label: {
                                chipLabel(
                                    "\(fc < t.columns.count ? t.columns[fc].label : ""): "
                                        + (filter.values.isEmpty ? "All" : filter.values.count == 1 ? (filter.values.first ?? "") : "\(filter.values.count) picked"),
                                    on: !filter.values.isEmpty
                                )
                            }
                        }
                    }
                }
            }

            HStack {
                Text(filtering ? "\(filtered.count) of \(t.rows.count) rows" : "\(t.rows.count) \(t.rows.count == 1 ? "row" : "rows")")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                if filtering {
                    Button("Clear filters") {
                        query = ""
                        filter.values = []
                        filter.problems = false
                        filter.page = 0
                    }
                    .font(.caption)
                }
                Button("Copy rows", systemImage: "doc.on.doc") {
                    UIPasteboard.general.string = DashFilter.tsv(t.columns, filtered)
                }
                .labelStyle(.iconOnly)
                .disabled(filtered.isEmpty)
            }

            CardSection(nil) {
                if filtered.isEmpty {
                    Text(filtering ? "No rows match the filter." : t.id == "problems" ? "No problems found." : "No rows.").foregroundStyle(.secondary).padding(16)
                } else {
                    ForEach(Array(entries.enumerated()), id: \.element.id) { i, e in
                        if i > 0 { RowDivider(inset: 16) }
                        switch e {
                        case let .header(g): groupHeader(g)
                        case let .row(r):
                            row(t, r, hideCol: groupCol ?? (filter.values.count == 1 ? filterCol : nil))
                        }
                    }
                }
            }

            if pages > 1 {
                HStack {
                    Button("Previous") { filter.page = shown - 1 }.disabled(shown == 0)
                    Spacer()
                    Text("\(shown * Self.pageSize + 1)–\(min((shown + 1) * Self.pageSize, all.count)) of \(all.count)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Next") { filter.page = shown + 1 }.disabled(shown >= pages - 1)
                }
            }
        }
    }

    private func group(by id: String?) {
        filter.groupBy = id
        filter.closed = []
        filter.page = 0
    }

    /// A group's name, worst state and count; a tap folds its rows away.
    private func groupHeader(_ g: DashRowGroup) -> some View {
        let closed = filter.closed.contains(g.value)
        return Button {
            if closed { filter.closed.remove(g.value) } else { filter.closed.insert(g.value) }
        } label: {
            HStack(spacing: 8) {
                Circle().fill(dashColor(g.state)).frame(width: 8, height: 8)
                Text(g.value.isEmpty ? "(none)" : g.value).font(.subheadline.weight(.semibold)).lineLimit(1)
                Spacer()
                Text("\(g.rows.count) \(g.rows.count == 1 ? "row" : "rows")").font(.caption).foregroundStyle(.secondary)
                Image(systemName: closed ? "chevron.down" : "chevron.up").foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint(closed ? "Expand group" : "Collapse group")
    }

    @ViewBuilder
    private func row(_ t: DashTableItem, _ r: DashRowItem, hideCol: Int?) -> some View {
        let expanded = filter.open.contains(r.id)
        VStack(alignment: .leading, spacing: 0) {
            DashRowView(table: t, row: r, hideCol: hideCol, expanded: expanded)
                .onTapGesture {
                    if let onOpen {
                        onOpen(r)
                    } else if let onOpenObject, let object = r.object, !r.isAbout {
                        // A problem or an event opens its details first; the object is one more tap.
                        onOpenObject(object)
                    } else if !r.details.isEmpty {
                        if expanded { filter.open.remove(r.id) } else { filter.open.insert(r.id) }
                    }
                }
            if expanded {
                if let onOpenObject, let object = r.object {
                    Button("Open \(DashObjectRef(object).label)", systemImage: "arrow.right.circle") { onOpenObject(object) }
                        .font(.caption)
                        .padding(.leading, 30)
                        .padding(.bottom, 10)
                }
                Button("Copy row", systemImage: "doc.on.doc") {
                    UIPasteboard.general.string = DashFilter.text(t.columns, r)
                }
                .font(.caption)
                .padding(.leading, 30)
                .padding(.bottom, 10)
            }
        }
    }

    private func chip(_ title: String, on: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) { chipLabel(title, on: on) }.buttonStyle(.plain)
    }

    private func chipLabel(_ title: String, on: Bool) -> some View {
        Text(title)
            .font(.subheadline)
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(on ? Color.accentColor.opacity(0.18) : Color.clear, in: Capsule())
            .overlay(Capsule().stroke(Color.secondary.opacity(0.4)))
    }
}
