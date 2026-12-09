package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.DashRowItem
import dev.labdex.labterm.core.DashTableItem
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.groupRow
import dev.labdex.labterm.ui.keychain.copyText

/** Rows per page on phones and tablets. */
internal const val DASH_PAGE_SIZE = 50

/** Filter text, picked filter-column values, "Problems only" and the page of one table. */
@Stable
internal class DashTableState {
    var query by mutableStateOf("")
    var values by mutableStateOf(emptySet<String>())
    var problems by mutableStateOf(false)
    var page by mutableIntStateOf(0)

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
 * (their text can be selected); with [onClick], a tap opens the row instead.
 */
internal fun LazyListScope.dashTable(
    table: DashTableItem,
    s: DashTableState,
    open: Set<String>,
    onToggle: (String) -> Unit,
    onClick: ((DashRowItem) -> Unit)? = null,
) {
    val filterCol = table.filter?.let { f -> table.columns.indexOfFirst { it.id == f } }?.takeIf { it >= 0 }
    val filtered = filterRows(table.columns, table.rows, filterCol, s.query, s.values, s.problems)
    val pages = maxOf(1, (filtered.size + DASH_PAGE_SIZE - 1) / DASH_PAGE_SIZE)
    // A filter or a smaller live update can leave the page past the end: show the last one.
    val page = s.page.coerceIn(0, pages - 1)
    val rows = filtered.drop(page * DASH_PAGE_SIZE).take(DASH_PAGE_SIZE)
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
            if (problemCount > 0 || values.size > 1) {
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (problemCount > 0) {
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
                stringResource(if (filtering) R.string.dash_no_match else R.string.dash_no_rows),
                modifier = Modifier.padding(24.dp),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }
    itemsIndexed(rows, key = { _, r -> "row:${table.id}:${r.id}" }) { i, r ->
        Column(Modifier.padding(horizontal = 16.dp).groupRow(top = i == 0, bottom = i == rows.lastIndex)) {
            if (i > 0) RowDivider()
            DashRow(
                table,
                r,
                hideCol = if (s.values.size == 1) filterCol else null,
                expanded = r.id in open,
                onToggle = { onToggle(r.id) },
                onClick = onClick?.let { c -> { c(r) } },
            )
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
                        page * DASH_PAGE_SIZE + rows.size,
                        filtered.size,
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
