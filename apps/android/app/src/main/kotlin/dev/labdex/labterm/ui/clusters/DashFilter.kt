package dev.labdex.labterm.ui.clusters

import dev.labdex.labterm.core.DashColumnItem
import dev.labdex.labterm.core.DashRowItem
import dev.labdex.labterm.core.DashState

// Row filtering for dashboard tables; the same rules as the desktop's tableFilter.ts.
//
// The filter text is split on spaces; every term must match:
//   nginx            any cell contains "nginx"
//   ns:kube-system   the column whose id or label starts with "ns" contains "kube-system"
//   -completed       no cell contains "completed"
//   "two words"      quotes keep spaces inside one term

internal data class FilterTerm(val column: String?, val value: String, val negate: Boolean)

private val TERM = Regex("""(-?)(?:([\w.-]+):)?(?:"([^"]*)"|(\S+))""")

internal fun parseQuery(query: String): List<FilterTerm> =
    TERM.findAll(query).mapNotNull { m ->
        val value = (m.groups[3]?.value ?: m.groups[4]?.value ?: "").lowercase()
        val column = m.groups[2]?.value?.lowercase()
        if (value.isEmpty() && column == null) null else FilterTerm(column, value, m.groupValues[1] == "-")
    }.toList()

internal fun columnIndex(columns: List<DashColumnItem>, name: String): Int {
    val n = name.lowercase().let { if (it == "ns") "namespace" else it }
    val exact = columns.indexOfFirst { it.id.lowercase() == n || it.label.lowercase() == n }
    if (exact >= 0) return exact
    return columns.indexOfFirst { it.id.lowercase().startsWith(n) || it.label.lowercase().startsWith(n) }
}

internal fun matchesTerms(columns: List<DashColumnItem>, row: DashRowItem, terms: List<FilterTerm>): Boolean =
    terms.all { t ->
        val hit = if (t.column != null) {
            val i = columnIndex(columns, t.column)
            // An unknown column matches nothing, so a typo shows "No rows match" instead of everything.
            i >= 0 && (row.cells.getOrNull(i)?.text ?: "").lowercase().contains(t.value)
        } else {
            row.cells.any { it.text.lowercase().contains(t.value) } || row.id.lowercase().contains(t.value)
        }
        if (t.negate) !hit else hit
    }

internal fun DashRowItem.isProblem() = state == DashState.WARNING || state == DashState.FAILING

internal fun filterRows(
    columns: List<DashColumnItem>,
    rows: List<DashRowItem>,
    filterCol: Int?,
    query: String,
    values: Set<String>,
    problems: Boolean,
): List<DashRowItem> {
    val terms = parseQuery(query)
    return rows.filter { r ->
        (values.isEmpty() || filterCol == null || (r.cells.getOrNull(filterCol)?.text ?: "") in values) &&
            (!problems || r.isProblem()) &&
            matchesTerms(columns, r, terms)
    }
}

/** Rows as tab-separated text with a header line. */
internal fun rowsAsTsv(columns: List<DashColumnItem>, rows: List<DashRowItem>): String {
    fun clean(s: String) = s.replace(Regex("[\t\r\n]+"), " ")
    return buildString {
        appendLine(columns.joinToString("\t") { clean(it.label) })
        rows.forEach { r -> appendLine(columns.indices.joinToString("\t") { clean(r.cells.getOrNull(it)?.text ?: "") }) }
    }
}

/** One row's cells and details as "Label: value" lines. */
internal fun rowAsText(columns: List<DashColumnItem>, row: DashRowItem): String = buildString {
    columns.forEachIndexed { i, c -> appendLine("${c.label}: ${row.cells.getOrNull(i)?.text ?: ""}") }
    row.details.forEach { appendLine("${it.label}: ${it.value}") }
}
