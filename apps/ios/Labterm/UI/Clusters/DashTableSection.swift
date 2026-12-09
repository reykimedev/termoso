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

    static func matches(_ columns: [DashColumnItem], _ row: DashRowItem, _ terms: [DashFilterTerm]) -> Bool {
        terms.allSatisfy { t in
            let hit: Bool
            if let c = t.column {
                // An unknown column matches nothing, so a typo shows "No rows match" instead of everything.
                if let i = columnIndex(columns, c), i < row.cells.count {
                    hit = row.cells[i].text.lowercased().contains(t.value)
                } else {
                    hit = false
                }
            } else {
                hit = row.cells.contains { $0.text.lowercased().contains(t.value) } || row.id.lowercased().contains(t.value)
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
}

/// One dashboard table: filter field, "Problems only", a multi-pick of the
/// table's filter column, a row count with "Copy rows", one page of rows and a
/// pager. Rows with details open on tap (their text can be selected); with
/// `onOpen`, a tap opens the row instead. Give it `.id(table.id)` so another
/// table starts unfiltered.
struct DashTableSection: View {
    let table: DashTableItem
    var onOpen: ((DashRowItem) -> Void)?

    @State private var query = ""
    @State private var values: Set<String> = []
    @State private var problems = false
    @State private var page = 0
    @State private var open: Set<String> = []

    static let pageSize = 50

    var body: some View {
        let t = table
        let filterCol = t.filter.flatMap { f in t.columns.firstIndex { $0.id == f } }
        let filtered = DashFilter.rows(t, filterCol: filterCol, query: query, values: values, problems: problems)
        let pages = max(1, (filtered.count + Self.pageSize - 1) / Self.pageSize)
        // A filter or a smaller live update can leave the page past the end: show the last one.
        let shown = min(page, pages - 1)
        let rows = Array(filtered.dropFirst(shown * Self.pageSize).prefix(Self.pageSize))
        let filtering = !query.trimmingCharacters(in: .whitespaces).isEmpty || !values.isEmpty || problems
        let problemCount = t.rows.filter(\.isProblem).count

        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Filter rows: web, ns:default, -completed", text: $query)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onChange(of: query) { _, _ in page = 0 }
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
                    if problemCount > 0 {
                        chip("Problems only (\(problemCount))", on: problems) {
                            problems.toggle()
                            page = 0
                        }
                    }
                    if let fc = filterCol {
                        let all = Array(Set(t.rows.map { fc < $0.cells.count ? $0.cells[fc].text : "" })).sorted()
                        if all.count > 1 {
                            Menu {
                                Button("All") {
                                    values = []
                                    page = 0
                                }
                                ForEach(all, id: \.self) { v in
                                    Button {
                                        if values.contains(v) { values.remove(v) } else { values.insert(v) }
                                        page = 0
                                    } label: {
                                        if values.contains(v) {
                                            Label(v.isEmpty ? "(none)" : v, systemImage: "checkmark")
                                        } else {
                                            Text(v.isEmpty ? "(none)" : v)
                                        }
                                    }
                                }
                            } label: {
                                chipLabel(
                                    "\(fc < t.columns.count ? t.columns[fc].label : ""): "
                                        + (values.isEmpty ? "All" : values.count == 1 ? (values.first ?? "") : "\(values.count) picked"),
                                    on: !values.isEmpty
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
                        values = []
                        problems = false
                        page = 0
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
                    Text(filtering ? "No rows match the filter." : "No rows.").foregroundStyle(.secondary).padding(16)
                } else {
                    ForEach(Array(rows.enumerated()), id: \.element.id) { i, r in
                        if i > 0 { RowDivider(inset: 16) }
                        row(t, r, hideCol: values.count == 1 ? filterCol : nil)
                    }
                }
            }

            if pages > 1 {
                HStack {
                    Button("Previous") { page = shown - 1 }.disabled(shown == 0)
                    Spacer()
                    Text("\(shown * Self.pageSize + 1)–\(shown * Self.pageSize + rows.count) of \(filtered.count)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Next") { page = shown + 1 }.disabled(shown >= pages - 1)
                }
            }
        }
    }

    @ViewBuilder
    private func row(_ t: DashTableItem, _ r: DashRowItem, hideCol: Int?) -> some View {
        let expanded = open.contains(r.id)
        VStack(alignment: .leading, spacing: 0) {
            DashRowView(table: t, row: r, hideCol: hideCol, expanded: expanded)
                .onTapGesture {
                    if let onOpen {
                        onOpen(r)
                    } else if !r.details.isEmpty {
                        if expanded { open.remove(r.id) } else { open.insert(r.id) }
                    }
                }
            if expanded {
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
