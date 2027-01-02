package dev.labdex.labterm.ui.clusters

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Badge
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.DashCardItem
import dev.labdex.labterm.core.DashRowItem
import dev.labdex.labterm.core.DashState
import dev.labdex.labterm.core.DashTableItem
import dev.labdex.labterm.core.DashboardItem
import dev.labdex.labterm.core.kubeBuiltinKind
import dev.labdex.labterm.ui.theme.StatusWarn

/** Problems written out on an object's page; more than this are a table there. */
private const val MAX_SPELLED_OUT = 3

/**
 * A dashboard: cards, warnings and one table at a time. A tap on a card opens its table, a tap on
 * an object its page (the object's facts, problems and everything that belongs to it). Back
 * returns to the overview as it was left. Everything comes from the last read.
 */
@Composable
internal fun DashboardBody(d: DashboardItem, error: String?, onRetry: () -> Unit, onYaml: ((ObjectRef) -> Unit)? = null) {
    var tab by rememberSaveable { mutableStateOf<String?>(null) }
    var path by rememberSaveable { mutableStateOf(listOf<String>()) }
    // One filter text for all tables of the overview; the rest is kept per table.
    val query = remember { mutableStateOf("") }
    val states = remember { HashMap<String, DashTableState>() }
    fun state(id: String) = states.getOrPut(id) { DashTableState(query) }
    fun openCard(c: DashCardItem, t: DashTableItem) {
        tab = t.id
        val s = state(t.id)
        s.page = 0
        s.problems = t.id != "problems" && c.state != DashState.OK && t.rows.any { it.isProblem() }
    }
    val scroll = rememberLazyListState()
    BackHandler(enabled = path.isNotEmpty()) { path = path.dropLast(1) }

    val ref = path.lastOrNull()
    if (ref != null) {
        ObjectPage(
            d,
            ref,
            error,
            onRetry,
            onBack = { path = path.dropLast(1) },
            onOpen = { o ->
                // An object already on the path: go back to it instead of looping.
                val at = path.indexOf(o)
                path = if (at >= 0) path.take(at + 1) else path + o
            },
            onYaml = onYaml,
        )
        return
    }
    val table = d.tables.firstOrNull { it.id == tab } ?: d.tables.firstOrNull()
    LazyColumn(Modifier.fillMaxSize(), state = scroll, contentPadding = PaddingValues(bottom = 24.dp)) {
        if (error != null) item(key = "error") { ReadError(error, onRetry) }
        item(key = "cards") {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                d.cards.chunked(2).forEach { pair ->
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        pair.forEach { c ->
                            val target = d.tables.firstOrNull { it.id == c.table }
                            DashCard(
                                c,
                                Modifier.weight(1f),
                                onClick = if (target != null) ({ openCard(c, target) }) else null,
                            )
                        }
                        if (pair.size == 1) Spacer(Modifier.weight(1f))
                    }
                }
                d.warnings.forEach { w ->
                    Text(w, style = MaterialTheme.typography.bodySmall, color = StatusWarn)
                }
                d.notes.forEach { n ->
                    Text(n, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        if (d.tables.size > 1 && table != null) {
            item(key = "tabs") { TableTabs(d.tables, table.id, query.value) { tab = it } }
        }
        if (table != null) dashTable(table, state(table.id), onOpenObject = { path = listOf(it) })
    }
}

/** One object and the rows of every table that belong to it. */
@Composable
private fun ObjectPage(
    d: DashboardItem,
    ref: String,
    error: String?,
    onRetry: () -> Unit,
    onBack: () -> Unit,
    onOpen: (String) -> Unit,
    onYaml: ((ObjectRef) -> Unit)?,
) {
    var tab by rememberSaveable(ref) { mutableStateOf<String?>(null) }
    val states = remember(ref) { HashMap<String, DashTableState>() }
    val query = remember(ref) { mutableStateOf("") }
    val o = parseObject(ref)
    val found = objectRow(d, ref)
    val related = relatedTables(d, ref)
    val problemTable = related.firstOrNull { it.id == "problems" }
    val problems = problemTable?.rows.orEmpty().takeIf { it.size <= MAX_SPELLED_OUT }.orEmpty()
    val tables = related.filter { it.id != "problems" || problems.isEmpty() }
    val table = tables.firstOrNull { it.id == tab } ?: tables.firstOrNull()
    val hasYaml = remember(o.kind) { kubeBuiltinKind(o.kind) != null }
    val scroll = remember(ref) { LazyListState() }

    LazyColumn(Modifier.fillMaxSize(), state = scroll, contentPadding = PaddingValues(bottom = 24.dp)) {
        if (error != null) item(key = "error") { ReadError(error, onRetry) }
        item(key = "object") {
            Column(Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
                    }
                    Column(Modifier.weight(1f)) {
                        Text(o.name, style = MaterialTheme.typography.titleMedium)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            found?.let { (_, r) ->
                                Box(Modifier.size(8.dp).background(stateColor(r.state), CircleShape))
                                Spacer(Modifier.width(6.dp))
                            }
                            Text(
                                o.namespace?.let { stringResource(R.string.dash_object_in, o.kind, it) } ?: o.kind,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    if (onYaml != null && hasYaml) {
                        TextButton(onClick = { onYaml(o) }) { Text(stringResource(R.string.cluster_yaml)) }
                    }
                }
                val parents = found?.second?.related.orEmpty()
                if (parents.isNotEmpty()) {
                    Row(
                        Modifier.horizontalScroll(rememberScrollState()).padding(horizontal = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        parents.forEach { p -> AssistChip(onClick = { onOpen(p) }, label = { Text(parseObject(p).label) }) }
                    }
                }
                if (found == null) {
                    Text(
                        stringResource(if (tables.isEmpty()) R.string.dash_object_gone else R.string.dash_object_unread),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(8.dp),
                    )
                }
            }
        }
        problems.forEach { p ->
            item(key = "problem:${p.id}") { ProblemCard(problemTable, p, showObject = p.`object` != ref, onOpen) }
        }
        if (found != null) item(key = "facts") { Facts(found.first, found.second) }
        if (tables.size > 1 && table != null) {
            item(key = "tabs") { TableTabs(tables, table.id, query.value) { tab = it } }
        } else if (table != null) {
            item(key = "title") {
                Text(table.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp))
            }
        }
        if (table != null) dashTable(table, states.getOrPut(table.id) { DashTableState(query) }, onOpenObject = onOpen)
    }
}

@Composable
private fun ProblemCard(table: DashTableItem?, p: DashRowItem, showObject: Boolean, onOpen: (String) -> Unit) {
    val title = table?.columns?.indexOfFirst { it.id == "problem" }?.let { p.cells.getOrNull(it)?.text } ?: p.id
    Card(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = stateColor(p.state))
            SelectionContainer {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    p.details.forEachIndexed { i, det ->
                        Text(if (i == 0) det.value else "${det.label}: ${det.value}", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            val target = p.`object`
            if (showObject && target != null) {
                TextButton(onClick = { onOpen(target) }) {
                    Text(stringResource(R.string.dash_open_object, parseObject(target).label))
                }
            }
        }
    }
}

/** The object's own row: its cells and details as label and value. */
@Composable
private fun Facts(table: DashTableItem, r: DashRowItem) {
    val cells = table.columns.mapIndexedNotNull { i, c ->
        val text = r.cells.getOrNull(i)?.text.orEmpty()
        if (text.isBlank() || c.id == "name" || c.id == "namespace") null else c.label to text
    }
    SelectionContainer {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            (cells + r.details.map { it.label to it.value }).forEach { (label, value) ->
                Row {
                    Text(
                        label,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.width(120.dp),
                    )
                    Text(value, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun ReadError(error: String, onRetry: () -> Unit) {
    Column(Modifier.clickable(onClick = onRetry).fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
        Text(error, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
        Text(
            stringResource(R.string.dash_stale),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** One tab per table: how many rows match the filter, and how many of them are problems. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TableTabs(tables: List<DashTableItem>, selected: String, query: String, onSelect: (String) -> Unit) {
    PrimaryScrollableTabRow(selectedTabIndex = tables.indexOfFirst { it.id == selected }.coerceAtLeast(0), edgePadding = 16.dp) {
        tables.forEach { t ->
            val rows = remember(t, query) { filterRows(t.columns, t.rows, null, query, emptySet(), false) }
            val bad = rows.count { it.isProblem() }
            val failing = rows.any { it.state == DashState.FAILING }
            Tab(
                selected = t.id == selected,
                onClick = { onSelect(t.id) },
                text = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        // Every problem is one: the badge alone says it.
                        Text(if (t.id == "problems" && bad > 0) t.title else "${t.title} ${rows.size}")
                        if (bad > 0 && t.id != "events") {
                            Spacer(Modifier.width(6.dp))
                            Badge(containerColor = if (failing) MaterialTheme.colorScheme.error else StatusWarn) { Text("$bad") }
                        }
                    }
                },
            )
        }
    }
}

@Composable
private fun DashCard(c: DashCardItem, modifier: Modifier, onClick: (() -> Unit)?) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.clickable(enabled = onClick != null) { onClick?.invoke() }.fillMaxWidth().padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(8.dp).background(stateColor(c.state), CircleShape))
                Spacer(Modifier.width(6.dp))
                Text(c.label, style = MaterialTheme.typography.labelMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Text(c.value, style = MaterialTheme.typography.titleLarge)
            c.detail?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
            }
        }
    }
}
