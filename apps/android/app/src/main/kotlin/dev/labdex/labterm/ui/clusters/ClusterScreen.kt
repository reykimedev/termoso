package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Insights
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Badge
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.ClusterItem
import dev.labdex.labterm.core.ClusterToolItem
import dev.labdex.labterm.core.ClusterView
import dev.labdex.labterm.core.ClusterViewListener
import dev.labdex.labterm.core.DashCardItem
import dev.labdex.labterm.core.DashRowItem
import dev.labdex.labterm.core.DashState
import dev.labdex.labterm.core.DashTableItem
import dev.labdex.labterm.core.DashboardItem
import dev.labdex.labterm.core.PromptRequest
import dev.labdex.labterm.data.PendingPrompt
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.PickerRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.terminal.PromptDialog
import dev.labdex.labterm.ui.theme.StatusOk
import dev.labdex.labterm.ui.theme.StatusWarn
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Rust dashboard callbacks (SSH connecting, prompts) as flows for the UI. */
internal class ClusterBridge : ClusterViewListener {
    private val _connecting = MutableStateFlow<String?>(null)
    val connecting: StateFlow<String?> = _connecting.asStateFlow()
    private val _prompt = MutableStateFlow<PendingPrompt?>(null)
    val prompt: StateFlow<PendingPrompt?> = _prompt.asStateFlow()

    override fun onConnecting(detail: String) {
        _connecting.value = detail
    }

    override fun onPrompt(promptId: ULong, request: PromptRequest) {
        _prompt.value = PendingPrompt(promptId, request)
    }

    fun answered(id: ULong) = _prompt.update { if (it?.id == id) null else it }

    fun idle() {
        _connecting.value = null
    }
}

private const val POLL_MS = 5_000L

@Composable
internal fun stateColor(s: DashState): Color = when (s) {
    DashState.OK -> StatusOk
    DashState.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
    DashState.WARNING -> StatusWarn
    DashState.FAILING -> MaterialTheme.colorScheme.error
}

/**
 * A cluster's read-only dashboard. Reads every 5 seconds only while the
 * screen is in front (not when the app is in the background or another
 * screen is on top), keeps one SSH connection while open, and closes it on
 * leave.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ClusterScreen(
    shell: ShellViewModel,
    clusterId: String,
    onBack: () -> Unit,
    onEdit: (String) -> Unit,
    onOpenGrafana: (hostId: String, scheme: String, port: UShort) -> Unit = { _, _, _ -> },
) {
    val scope = rememberCoroutineScope()
    val bridge = remember(clusterId) { ClusterBridge() }
    var cluster by remember { mutableStateOf<ClusterItem?>(null) }
    var view by remember(clusterId) { mutableStateOf<ClusterView?>(null) }
    var dash by remember(clusterId) { mutableStateOf<DashboardItem?>(null) }
    var error by remember(clusterId) { mutableStateOf<String?>(null) }
    var reading by remember { mutableStateOf(false) }
    var paused by rememberSaveable { mutableStateOf(false) }
    var refresh by remember { mutableIntStateOf(0) }
    // overview, resources, alerts or logs
    var mode by rememberSaveable { mutableStateOf("overview") }
    val resources = mode != "overview"
    var tools by remember(clusterId) { mutableStateOf<List<ClusterToolItem>>(emptyList()) }
    var browsing by remember { mutableStateOf(false) }
    val connecting by bridge.connecting.collectAsStateWithLifecycle()
    val prompt by bridge.prompt.collectAsStateWithLifecycle()
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val lifecycle = LocalLifecycleOwner.current.lifecycle

    LaunchedEffect(clusterId, revision) {
        runCatching { shell.repo.read { this.cluster(clusterId) } }
            .onSuccess { cluster = it }
            .onFailure { onBack() }
    }
    DisposableEffect(clusterId) {
        val opened = CoroutineScope(Dispatchers.IO)
        opened.launch {
            runCatching { shell.repo.read { clusterOpen(clusterId, bridge) } }
                .onSuccess { v -> withContext(Dispatchers.Main) { view = v } }
                .onFailure { e -> withContext(Dispatchers.Main) { error = e.userMessage() } }
        }
        onDispose {
            val v = view
            view = null
            CoroutineScope(Dispatchers.IO).launch {
                v?.stop()
                v?.close()
            }
        }
    }
    // Which tools the cluster has: once, after the first read connected it.
    val connected = dash != null
    LaunchedEffect(view, connected) {
        val v = view ?: return@LaunchedEffect
        if (!connected || tools.isNotEmpty()) return@LaunchedEffect
        withContext(Dispatchers.IO) { runCatching { v.tools() } }.onSuccess { tools = it.tools }
    }
    val alertmanager = tools.firstOrNull { it.kind == "alertmanager" }
    val victorialogs = tools.firstOrNull { it.kind == "victorialogs" }
    val tabs = listOfNotNull(
        "overview" to stringResource(R.string.cluster_overview),
        "resources" to stringResource(R.string.cluster_resources),
        "policies" to stringResource(R.string.cluster_policies),
        alertmanager?.let { "alerts" to stringResource(R.string.cluster_alerts) },
        victorialogs?.let { "logs" to stringResource(R.string.cluster_logs) },
    )
    // Only the overview polls; the resources browser reads when asked.
    LaunchedEffect(view, paused, refresh, resources) {
        val v = view ?: return@LaunchedEffect
        if (resources) return@LaunchedEffect
        if (paused && refresh == 0) return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                reading = true
                val r = withContext(Dispatchers.IO) { runCatching { v.read() } }
                reading = false
                bridge.idle()
                r.onSuccess { dash = it; error = null }.onFailure { error = it.userMessage() }
                if (paused) break
                delay(POLL_MS)
            }
        }
    }

    prompt?.let { p ->
        PromptDialog(p) { answer ->
            bridge.answered(p.id)
            scope.launch { withContext(Dispatchers.IO) { view?.answer(p.id, answer) } }
        }
    }

    Scaffold(
        topBar = {
            Column {
                TopAppBar(
                    title = {
                        Column {
                            Text(cluster?.label ?: "", maxLines = 1, overflow = TextOverflow.Ellipsis)
                            val sub = listOfNotNull(
                                dash?.source ?: cluster?.let { clusterWay(it) },
                                if (paused) stringResource(R.string.cluster_paused) else null,
                                dash?.let { stringResource(R.string.cluster_read_at, DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(it.readAt))) },
                            ).joinToString(" · ")
                            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    },
                    navigationIcon = {
                        IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back)) }
                    },
                    actions = {
                        if (mode == "overview" || mode == "alerts") {
                            IconButton(onClick = { paused = !paused; refresh = 0 }) {
                                Icon(
                                    if (paused) Icons.Filled.PlayArrow else Icons.Filled.Pause,
                                    contentDescription = stringResource(if (paused) R.string.cluster_resume else R.string.cluster_pause),
                                )
                            }
                        }
                        IconButton(onClick = { refresh++ }, enabled = view != null && !reading && !browsing) {
                            Icon(Icons.Filled.Refresh, contentDescription = stringResource(R.string.refresh))
                        }
                        val g = cluster
                        if (g?.grafanaHostId != null && g.grafanaPort > 0u) {
                            IconButton(onClick = { onOpenGrafana(g.grafanaHostId!!, g.grafanaScheme, g.grafanaPort) }) {
                                Icon(Icons.Filled.Insights, contentDescription = stringResource(R.string.cluster_open_grafana))
                            }
                        }
                        IconButton(onClick = { onEdit(clusterId) }) {
                            Icon(Icons.Filled.Edit, contentDescription = stringResource(R.string.edit))
                        }
                    },
                )
                PrimaryScrollableTabRow(
                    selectedTabIndex = tabs.indexOfFirst { it.first == mode }.coerceAtLeast(0),
                    edgePadding = 8.dp,
                ) {
                    tabs.forEach { (id, title) ->
                        Tab(selected = mode == id, onClick = { mode = id }, text = { Text(title) })
                    }
                }
                if (reading || browsing) LinearProgressIndicator(Modifier.fillMaxWidth()) else Spacer(Modifier.size(4.dp))
            }
        },
    ) { padding ->
        val d = dash
        // Locals: smart casts don't work on delegated state properties.
        val v = view
        val am = alertmanager
        val vl = victorialogs
        Box(Modifier.fillMaxSize().padding(padding)) {
            when {
                mode == "resources" && v != null -> ResourcesBody(v, refresh) { browsing = it }
                mode == "policies" && v != null -> PoliciesBody(v, refresh) { browsing = it }
                mode == "alerts" && v != null && am != null ->
                    AlertsBody(v, am, refresh, paused) { browsing = it }
                mode == "logs" && v != null && vl != null ->
                    LogsBody(v, vl, refresh) { browsing = it }
                d != null -> DashboardBody(d, error, onRetry = { refresh++ })
                error != null -> Column(
                    Modifier.fillMaxSize().padding(24.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(error ?: "", color = MaterialTheme.colorScheme.error)
                    OutlinedButton(onClick = { refresh++ }, modifier = Modifier.padding(top = 12.dp)) {
                        Text(stringResource(R.string.cluster_try_again))
                    }
                }
                else -> Text(
                    connecting ?: stringResource(R.string.cluster_reading),
                    modifier = Modifier.align(Alignment.Center),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun DashboardBody(d: DashboardItem, error: String?, onRetry: () -> Unit) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var filter by rememberSaveable { mutableStateOf<String?>(null) }
    var open by remember { mutableStateOf(setOf<String>()) }
    val table = d.tables.getOrNull(tab)
    val filterCol = table?.filter?.let { f -> table.columns.indexOfFirst { it.id == f } }?.takeIf { it >= 0 }
    val rows = table?.rows.orEmpty().filter { r ->
        filter == null || filterCol == null || r.cells.getOrNull(filterCol)?.text == filter
    }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 24.dp)) {
        if (error != null) {
            item(key = "error") {
                Text(
                    error,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).clickable(onClick = onRetry),
                )
            }
        }
        item(key = "cards") {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                d.cards.chunked(2).forEach { pair ->
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        pair.forEach { c -> DashCard(c, Modifier.weight(1f)) }
                        if (pair.size == 1) Spacer(Modifier.weight(1f))
                    }
                }
                d.notes.forEach { n ->
                    Text(n, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        item(key = "tabs") {
            PrimaryScrollableTabRow(selectedTabIndex = tab.coerceIn(0, (d.tables.size - 1).coerceAtLeast(0)), edgePadding = 16.dp) {
                d.tables.forEachIndexed { i, t ->
                    val bad = t.rows.count { it.state == DashState.WARNING || it.state == DashState.FAILING }
                    Tab(
                        selected = i == tab,
                        onClick = { tab = i; filter = null },
                        text = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text("${t.title} ${t.rows.size}")
                                if (bad > 0) {
                                    Spacer(Modifier.width(6.dp))
                                    Badge(containerColor = StatusWarn) { Text("$bad") }
                                }
                            }
                        },
                    )
                }
            }
        }
        if (table != null && filterCol != null) {
            item(key = "filter") {
                val values = table.rows.mapNotNull { it.cells.getOrNull(filterCol)?.text }.distinct().sorted()
                Box(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
                    PickerRow(
                        label = table.columns[filterCol].label,
                        value = filter ?: stringResource(R.string.cluster_namespace_all),
                        options = listOf<Pair<String?, String>>(null to stringResource(R.string.cluster_namespace_all)) + values.map { it to it },
                        selected = filter,
                        onPick = { filter = it },
                        empty = null,
                    )
                }
            }
        }
        if (table != null) {
            if (rows.isEmpty()) {
                item(key = "empty") {
                    Text(
                        stringResource(R.string.cluster_nothing),
                        modifier = Modifier.padding(24.dp),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            item(key = "rows:${table.id}") {
                if (rows.isNotEmpty()) {
                    SectionCard(Modifier.padding(horizontal = 16.dp)) {
                        rows.forEachIndexed { i, r ->
                            if (i > 0) RowDivider()
                            DashRow(table, r, hideCol = if (filter != null) filterCol else null, expanded = r.id in open) {
                                open = if (r.id in open) open - r.id else open + r.id
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DashCard(c: DashCardItem, modifier: Modifier) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.padding(12.dp)) {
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

/**
 * One row as a list item: the name as title, the first state cell as a chip,
 * the other cells as "Label value" under it; a tap shows the details.
 */
@Composable
internal fun DashRow(
    table: DashTableItem,
    r: DashRowItem,
    hideCol: Int?,
    expanded: Boolean,
    onToggle: () -> Unit = {},
    onClick: (() -> Unit)? = null,
) {
    val cols = table.columns
    val nameCol = cols.indexOfFirst { it.id == "name" || it.id == "object" }.takeIf { it >= 0 } ?: 0
    val stateCol = r.cells.indexOfFirst { it.state != null }.takeIf { it >= 0 && it != nameCol }
    Column(
        Modifier
            .fillMaxWidth()
            .clickable(enabled = onClick != null || r.details.isNotEmpty(), onClick = onClick ?: onToggle)
            .padding(horizontal = 16.dp, vertical = 10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(8.dp).background(stateColor(r.state), CircleShape))
            Spacer(Modifier.width(8.dp))
            Text(
                r.cells.getOrNull(nameCol)?.text ?: r.id,
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            stateCol?.let { i ->
                val cell = r.cells[i]
                val color = stateColor(cell.state ?: DashState.UNKNOWN)
                Text(
                    cell.text,
                    color = color,
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier
                        .border(1.dp, color.copy(alpha = 0.5f), RoundedCornerShape(6.dp))
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                )
            }
        }
        val rest = r.cells.withIndex()
            .filter { (i, c) -> i != nameCol && i != stateCol && i != hideCol && c.text.isNotBlank() }
            .joinToString(" · ") { (i, c) -> "${cols.getOrNull(i)?.label ?: ""} ${c.text}".trim() }
        if (rest.isNotEmpty()) {
            Text(
                rest,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 16.dp, top = 2.dp),
                maxLines = if (expanded) Int.MAX_VALUE else 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (expanded) {
            Column(Modifier.padding(start = 16.dp, top = 6.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                r.details.forEach { det ->
                    Row {
                        Text(
                            det.label,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.width(110.dp),
                        )
                        Text(det.value, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }
    }
}
