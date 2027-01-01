package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.MutableState
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.DashColumnItem
import dev.labdex.labterm.core.DashRowItem
import dev.labdex.labterm.core.DashTableItem
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.groupRow
import dev.labdex.labterm.ui.keychain.copyText

/** Rows per page on phones and tablets. */
internal const val DASH_PAGE_SIZE = 50

/** Filter text, picked filter-column values, "Problems only", grouping and the page of one table. */
@Stable
internal class DashTableState(
    /** Several tables can share one filter text. */
    text: MutableState<String> = mutableStateOf(""),
) {
    var query by text
    var values by mutableStateOf(emptySet<String>())
    var problems by mutableStateOf(false)
    var page by mutableIntStateOf(0)

    /** Column id the rows are grouped by. */
    var groupBy by mutableStateOf<String?>(null)
    var closed by mutableStateOf(emptySet<String>())

    /** Rows whose details are shown. */
    var open by mutableStateOf(emptySet<String>())

    fun clear() {
        query = ""
        values = emptySet()
        problems = false
        page = 0
    }
}

@Composable
internal fun rememberDashTableState(key: Any?): DashTableState = remember(key) { DashTableState() }

/**
 * One dashboard table as lazy-list items: filter field, filter chips, a row count
 * with "Copy rows", one page of rows and a pager. Rows with details open on tap
 * (their text can be selected); with [onClick], a tap opens the row instead, and with
 * [onOpenObject] a row that is an object opens that object's page.
 */
internal fun LazyListScope.dashTable(
    table: DashTableItem,
    s: DashTableState,
    onClick: ((DashRowItem) -> Unit)? = null,
    onOpenObject: ((String) -> Unit)? = null,
) {
    val filterCol = table.filter?.let { f -> table.columns.indexOfFirst { it.id == f } }?.takeIf { it >= 0 }
    val filtered = filterRows(table.columns, table.rows, filterCol, s.query, s.values, s.problems)
    val groupCols = table.groups.ifEmpty { listOfNotNull(table.filter) }
        .mapNotNull { id -> table.columns.firstOrNull { it.id == id } }
    val groupCol = s.groupBy?.takeIf { g -> groupCols.any { it.id == g } }
        ?.let { g -> table.columns.indexOfFirst { it.id == g } }
    val groups = groupCol?.let { groupRows(filtered, it) }.orEmpty()
    val all: List<DashEntry> = if (groupCol != null) groupedEntries(groups, s.closed) else filtered.map { DashEntry.Item(it) }
    val pages = maxOf(1, (all.size + DASH_PAGE_SIZE - 1) / DASH_PAGE_SIZE)
    // A filter or a smaller live update can leave the page past the end: show the last one.
    val page = s.page.coerceIn(0, pages - 1)
    val entries = entriesPage(all, page, DASH_PAGE_SIZE)
    val filtering = s.query.isNotBlank() || s.values.isNotEmpty() || s.problems
    val problemCount = table.rows.count { it.isProblem() }

    item(key = "controls:${table.id}") {
        val context = LocalContext.current
        val copyLabel = stringResource(R.string.dash_copy_rows)
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            OutlinedTextField(
                value = s.query,
                onValueChange = { s.query = it; s.page = 0 },
                placeholder = { Text(stringResource(R.string.dash_filter_hint)) },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                trailingIcon = if (s.query.isNotEmpty()) {
                    {
                        IconButton(onClick = { s.query = ""; s.page = 0 }) {
                            Icon(Icons.Filled.Clear, contentDescription = stringResource(R.string.dash_clear_filter))
                        }
                    }
                } else {
                    null
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            val values = filterCol?.let { c -> table.rows.map { it.cells.getOrNull(c)?.text ?: "" }.distinct().sorted() }.orEmpty()
            if (problemCount > 0 || values.size > 1 || (groupCols.isNotEmpty() && table.rows.size > 1)) {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (groupCols.isNotEmpty() && table.rows.size > 1) GroupByChip(groupCols, s)
                    if (groups.size > 1) {
                        val allClosed = groups.all { it.value in s.closed }
                        FilterChip(
                            selected = false,
                            onClick = { s.closed = if (allClosed) emptySet() else groups.map { it.value }.toSet(); s.page = 0 },
                            label = { Text(stringResource(if (allClosed) R.string.dash_expand_all else R.string.dash_collapse_all)) },
                        )
                    }
                    if (problemCount > 0 && table.id != "problems") {
                        FilterChip(
                            selected = s.problems,
                            onClick = { s.problems = !s.problems; s.page = 0 },
                            label = { Text(stringResource(R.string.dash_problems_only, problemCount)) },
                            leadingIcon = if (s.problems) {
                                { Icon(Icons.Filled.Check, contentDescription = null) }
                            } else {
                                null
                            },
                        )
                    }
                    if (values.size > 1) {
                        values.forEach { v ->
                            val on = v in s.values
                            FilterChip(
                                selected = on,
                                onClick = { s.values = if (on) s.values - v else s.values + v; s.page = 0 },
                                label = { Text(v.ifEmpty { stringResource(R.string.dash_none_value) }) },
                            )
                        }
                    }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (filtering) {
                        stringResource(R.string.dash_rows_of, filtered.size, table.rows.size)
                    } else {
                        pluralStringResource(R.plurals.dash_rows, table.rows.size, table.rows.size)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                if (filtering) {
                    TextButton(onClick = { s.clear() }) { Text(stringResource(R.string.dash_clear_filters)) }
                }
                IconButton(onClick = { copyText(context, copyLabel, rowsAsTsv(table.columns, filtered)) }, enabled = filtered.isNotEmpty()) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = copyLabel)
                }
            }
        }
    }
    if (filtered.isEmpty()) {
        item(key = "empty:${table.id}") {
            Text(
                stringResource(
                    when {
                        filtering -> R.string.dash_no_match
                        table.id == "problems" -> R.string.dash_no_problems
                        else -> R.string.dash_no_rows
                    },
                ),
                modifier = Modifier.padding(24.dp),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }
    itemsIndexed(
        entries,
        key = { _, e ->
            when (e) {
                is DashEntry.Header -> "group:${table.id}:${e.group.value}"
                is DashEntry.Item -> "row:${table.id}:${e.row.id}"
            }
        },
    ) { i, e ->
        when (e) {
            is DashEntry.Header -> GroupHeader(e.group, closed = e.group.value in s.closed) {
                val v = e.group.value
                s.closed = if (v in s.closed) s.closed - v else s.closed + v
            }
            is DashEntry.Item -> {
                val r = e.row
                val top = entries.getOrNull(i - 1) !is DashEntry.Item
                val target = r.`object`
                val openTarget: (() -> Unit)? =
                    if (onOpenObject != null && target != null) ({ onOpenObject(target) }) else null
                val click: (() -> Unit)? = when {
                    onClick != null -> ({ onClick(r) })
                    // A problem or an event opens its details first; the object is one more tap.
                    !r.isAbout() -> openTarget
                    else -> null
                }
                Column(
                    Modifier.padding(horizontal = 16.dp).groupRow(top = top, bottom = entries.getOrNull(i + 1) !is DashEntry.Item),
                ) {
                    if (!top) RowDivider()
                    DashRow(
                        table,
                        r,
                        hideCol = groupCol ?: if (s.values.size == 1) filterCol else null,
                        expanded = r.id in s.open,
                        onToggle = { s.open = if (r.id in s.open) s.open - r.id else s.open + r.id },
                        onClick = click,
                        onOpenObject = openTarget,
                    )
                }
            }
        }
    }
    if (pages > 1) {
        item(key = "pager:${table.id}") {
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TextButton(onClick = { s.page = page - 1 }, enabled = page > 0) { Text(stringResource(R.string.dash_previous)) }
                Text(
                    stringResource(
                        R.string.dash_page_rows,
                        page * DASH_PAGE_SIZE + 1,
                        minOf((page + 1) * DASH_PAGE_SIZE, all.size),
                        all.size,
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f),
                )
                TextButton(onClick = { s.page = page + 1 }, enabled = page < pages - 1) { Text(stringResource(R.string.dash_next)) }
            }
        }
    }
}

/** "Group by: Namespace", with the columns to pick from. */
@Composable
private fun GroupByChip(cols: List<DashColumnItem>, s: DashTableState) {
    var menu by remember { mutableStateOf(false) }
    val current = cols.firstOrNull { it.id == s.groupBy }
    fun pick(id: String?) {
        s.groupBy = id
        s.closed = emptySet()
        s.page = 0
        menu = false
    }
    Box {
        FilterChip(
            selected = current != null,
            onClick = { menu = true },
            label = {
                Text(current?.let { stringResource(R.string.dash_grouped_by, it.label) } ?: stringResource(R.string.dash_group_by))
            },
            trailingIcon = { Icon(Icons.Filled.ArrowDropDown, contentDescription = null) },
        )
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            DropdownMenuItem(text = { Text(stringResource(R.string.dash_group_none)) }, onClick = { pick(null) })
            cols.forEach { c -> DropdownMenuItem(text = { Text(c.label) }, onClick = { pick(c.id) }) }
        }
    }
}

/** A group's name, worst state and count; a tap folds its rows away. */
@Composable
private fun GroupHeader(g: RowGroup, closed: Boolean, onToggle: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onToggle).padding(horizontal = 24.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(Modifier.size(8.dp).background(stateColor(g.state), CircleShape))
        Text(
            g.value.ifEmpty { stringResource(R.string.dash_none_value) },
            style = MaterialTheme.typography.titleSmall,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Text(
            pluralStringResource(R.plurals.dash_rows, g.rows.size, g.rows.size),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Icon(
            if (closed) Icons.Filled.ExpandMore else Icons.Filled.ExpandLess,
            contentDescription = stringResource(if (closed) R.string.dash_expand_group else R.string.dash_collapse_group),
        )
    }
}
