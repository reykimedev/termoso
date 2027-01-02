package dev.labdex.labterm.ui.clusters

import dev.labdex.labterm.core.DashColumnItem
import dev.labdex.labterm.core.DashRowItem
import dev.labdex.labterm.core.DashState
import dev.labdex.labterm.core.DashTableItem
import dev.labdex.labterm.core.DashboardItem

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

private val UNITS = mapOf(
    "" to 1.0, "s" to 1.0, "m" to 60.0, "h" to 3600.0, "d" to 86400.0, "w" to 604800.0, "k" to 1e3,
    "ki" to 1024.0, "mi" to 1048576.0, "gi" to 1073741824.0, "ti" to 1099511627776.0, "%" to 1.0,
)
private val AMOUNT = Regex("""^(\d+(?:\.\d+)?)([a-z%]*)$""")
private val COMPARE = Regex("""^(>=|<=|>|<)(.+)$""")

/** `5`, `2h`, `500Mi` as the number cells sort by (seconds, bytes, cores), else null. */
internal fun parseAmount(text: String, column: String): Double? {
    val m = AMOUNT.find(text.lowercase()) ?: return null
    val unit = m.groupValues[2]
    // Kubernetes writes CPU in millicores: 250m.
    val factor = if (unit == "m" && column == "cpu") 0.001 else UNITS[unit]
    return factor?.let { m.groupValues[1].toDouble() * it }
}

private fun matchesCell(column: DashColumnItem, row: DashRowItem, i: Int, value: String): Boolean {
    val cell = row.cells.getOrNull(i)
    val cmp = if (column.numeric) COMPARE.find(value) else null
    if (cmp != null) {
        val want = parseAmount(cmp.groupValues[2], column.id) ?: return false
        val have = cell?.sort ?: return false
        return when (cmp.groupValues[1]) {
            ">" -> have > want
            ">=" -> have >= want
            "<" -> have < want
            else -> have <= want
        }
    }
    return (cell?.text ?: "").lowercase().contains(value)
}

internal fun matchesTerms(columns: List<DashColumnItem>, row: DashRowItem, terms: List<FilterTerm>): Boolean =
    terms.all { t ->
        val hit = t.value.split("|").filter { it.isNotEmpty() }.ifEmpty { listOf("") }.any { value ->
            if (t.column != null) {
                val i = columnIndex(columns, t.column)
                if (i >= 0) {
                    matchesCell(columns[i], row, i, value)
                } else {
                    // An unknown column matches nothing, so a typo shows "No rows match" instead of everything.
                    t.column == "state" && row.state.name.lowercase().startsWith(value)
                }
            } else {
                row.cells.any { it.text.lowercase().contains(value) } ||
                    row.id.lowercase().contains(value) ||
                    // Not for `-word`: leaving rows out because of text nobody sees would be a surprise.
                    (!t.negate && row.details.any { it.value.lowercase().contains(value) })
            }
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

/** Rows with the same value in the grouped column, and the worst state among them. */
internal data class RowGroup(val value: String, val state: DashState, val rows: List<DashRowItem>)

/** Rows by the value of one column: groups with the worst rows first, then by name. */
internal fun groupRows(rows: List<DashRowItem>, col: Int): List<RowGroup> =
    rows.groupBy { it.cells.getOrNull(col)?.text ?: "" }
        .map { (value, list) -> RowGroup(value, list.maxOf { it.state }, list) }
        .sortedWith(compareByDescending<RowGroup> { it.state }.thenBy { it.value })

/** What a page of a table draws: rows, and a header above each group's rows. */
internal sealed interface DashEntry {
    data class Header(val group: RowGroup) : DashEntry

    data class Item(val row: DashRowItem) : DashEntry
}

/** Headers and the rows of open groups, in order. */
internal fun groupedEntries(groups: List<RowGroup>, closed: Set<String>): List<DashEntry> =
    groups.flatMap { g ->
        buildList<DashEntry> {
            add(DashEntry.Header(g))
            if (g.value !in closed) g.rows.forEach { add(DashEntry.Item(it)) }
        }
    }

/** One page of [all]. A page that starts inside a group repeats its header. */
internal fun entriesPage(all: List<DashEntry>, page: Int, size: Int): List<DashEntry> {
    val from = page * size
    val part = all.drop(from).take(size)
    if (part.firstOrNull() !is DashEntry.Item) return part
    val header = all.take(from).lastOrNull { it is DashEntry.Header } ?: return part
    return listOf(header) + part
}

// Objects and the rows that belong to them (labterm_dash::relations).

/** `Deployment/app/web` in parts; [namespace] is null for a cluster-wide object. */
internal data class ObjectRef(val kind: String, val namespace: String?, val name: String) {
    val label get() = "$kind $name"
}

internal fun parseObject(ref: String): ObjectRef {
    val parts = ref.split("/", limit = 3)
    return if (parts.size == 3) {
        ObjectRef(parts[0], parts[1], parts[2])
    } else {
        ObjectRef(parts[0], null, parts.getOrElse(1) { "" })
    }
}

/** Whether the row is a problem or an event about its object, not the object itself. */
internal fun DashRowItem.isAbout(): Boolean = `object`?.let { it in related } ?: false

/** The row that is the object, with its table, if the dashboard has it. */
internal fun objectRow(d: DashboardItem, ref: String): Pair<DashTableItem, DashRowItem>? =
    d.tables.firstNotNullOfOrNull { t -> t.rows.firstOrNull { it.`object` == ref && !it.isAbout() }?.let { t to it } }

/** The tables with only the rows that belong to the object; empty ones are left out. */
internal fun relatedTables(d: DashboardItem, ref: String): List<DashTableItem> =
    d.tables.map { t -> t.copy(rows = t.rows.filter { ref in it.related }) }.filter { it.rows.isNotEmpty() }
