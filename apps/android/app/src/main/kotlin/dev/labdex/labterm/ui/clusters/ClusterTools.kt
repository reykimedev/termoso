package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.ClusterToolItem
import dev.labdex.labterm.core.ClusterView
import dev.labdex.labterm.core.DashboardItem
import dev.labdex.labterm.core.PolicySourceItem
import dev.labdex.labterm.core.PolicySourcesItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.PickerRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private const val ALERTS_POLL_MS = 30_000L
private const val SELECTOR_DEBOUNCE_MS = 300L
private val RANGES = listOf("5m", "15m", "1h", "6h", "24h", "7d")

/**
 * Firing alerts from the cluster's Alertmanager, read through the API
 * server's service proxy every 30 seconds while the screen is in front.
 */
@Composable
internal fun AlertsBody(view: ClusterView, tool: ClusterToolItem, refresh: Int, paused: Boolean, onReading: (Boolean) -> Unit) {
    var dash by remember(tool) { mutableStateOf<DashboardItem?>(null) }
    var error by remember(tool) { mutableStateOf<String?>(null) }
    var retry by remember { mutableIntStateOf(0) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(view, tool, refresh, retry, paused) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                onReading(true)
                val r = withContext(Dispatchers.IO) { runCatching { view.alerts(tool) } }
                onReading(false)
                r.onSuccess { dash = it; error = null }.onFailure { error = it.userMessage() }
                if (paused) break
                delay(ALERTS_POLL_MS)
            }
        }
    }
    ToolResult(dash, error, R.string.cluster_reading) { retry++ }
}

/**
 * Network policies (what each pod may reach) and Kyverno policies and reports.
 * Read when shown and on refresh; policies change rarely, so no polling.
 */
@Composable
internal fun PoliciesBody(view: ClusterView, refresh: Int, onReading: (Boolean) -> Unit) {
    var dash by remember(view) { mutableStateOf<DashboardItem?>(null) }
    var error by remember(view) { mutableStateOf<String?>(null) }
    var retry by remember { mutableIntStateOf(0) }
    var reads by remember(view) { mutableIntStateOf(0) }
    var explore by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(view, refresh, retry) {
        onReading(true)
        val r = withContext(Dispatchers.IO) { runCatching { view.policies() } }
        onReading(false)
        r.onSuccess { dash = it; error = null; reads++ }.onFailure { error = it.userMessage() }
    }
    Column(Modifier.fillMaxSize()) {
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
            SegmentedButton(selected = !explore, onClick = { explore = false }, shape = SegmentedButtonDefaults.itemShape(0, 2)) {
                Text(stringResource(R.string.policies_all))
            }
            SegmentedButton(selected = explore, onClick = { explore = true }, shape = SegmentedButtonDefaults.itemShape(1, 2)) {
                Text(stringResource(R.string.policies_explore))
            }
        }
        Box(Modifier.weight(1f)) {
            if (explore && reads > 0) {
                PolicyExplorer(view, reads)
            } else {
                ToolResult(dash, error, R.string.cluster_policies_reading) { retry++ }
            }
        }
    }
}

private enum class SourceKind { Labels, Namespace, Pod }

/**
 * Pick a source (labels, a namespace or a pod) and see what it may reach, or
 * who may reach it, worked out from the last policy read; no extra reads.
 */
@Composable
private fun PolicyExplorer(view: ClusterView, reads: Int) {
    var options by remember(view, reads) { mutableStateOf<PolicySourcesItem?>(null) }
    var kind by rememberSaveable { mutableStateOf(SourceKind.Labels) }
    var selector by rememberSaveable { mutableStateOf("") }
    var namespace by rememberSaveable { mutableStateOf<String?>(null) }
    var pod by rememberSaveable { mutableStateOf<String?>(null) }
    var outgoing by rememberSaveable { mutableStateOf(true) }
    var dash by remember { mutableStateOf<DashboardItem?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var runs by remember { mutableIntStateOf(0) }
    LaunchedEffect(view, reads) {
        withContext(Dispatchers.IO) { runCatching { view.policySources() } }
            .onSuccess { options = it }
            .onFailure { error = it.userMessage() }
    }
    val source: PolicySourceItem? = when (kind) {
        SourceKind.Labels -> selector.trim().takeIf { it.isNotEmpty() }?.let { PolicySourceItem.Selector(namespace, it) }
        SourceKind.Namespace -> namespace?.let { PolicySourceItem.Namespace(it) }
        SourceKind.Pod -> pod?.split('/', limit = 2)?.takeIf { it.size == 2 }?.let { PolicySourceItem.Pod(it[0], it[1]) }
    }
    LaunchedEffect(view, reads, source, outgoing, runs) {
        if (source == null) {
            dash = null
            error = null
            return@LaunchedEffect
        }
        // Wait for typing to settle before working out a label selector.
        if (kind == SourceKind.Labels) delay(SELECTOR_DEBOUNCE_MS)
        withContext(Dispatchers.IO) { runCatching { view.policyReach(source, outgoing) } }
            .onSuccess { dash = it; error = null }
            .onFailure { error = it.userMessage() }
    }
    val anyNamespace = stringResource(R.string.policies_any_namespace)
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val kinds = listOf(
                SourceKind.Labels to stringResource(R.string.policies_source_labels),
                SourceKind.Namespace to stringResource(R.string.policies_source_namespace),
                SourceKind.Pod to stringResource(R.string.policies_source_pod),
            )
            PickerRow(
                label = stringResource(R.string.policies_source),
                value = kinds.first { it.first == kind }.second,
                options = kinds.map { it.first.name to it.second },
                selected = kind.name,
                onPick = { k -> kind = SourceKind.entries.firstOrNull { it.name == k } ?: SourceKind.Labels },
                empty = null,
            )
            val o = options
            when (kind) {
                SourceKind.Labels -> {
                    OutlinedTextField(
                        value = selector,
                        onValueChange = { selector = it },
                        label = { Text(stringResource(R.string.policies_selector)) },
                        placeholder = { Text("app=web,tier!=db") },
                        singleLine = true,
                        textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (o != null && o.labels.isNotEmpty()) {
                        PickerRow(
                            label = stringResource(R.string.policies_add_label),
                            value = "",
                            options = o.labels.map { it to it },
                            selected = null,
                            onPick = { l -> if (l != null) selector = listOf(selector.trim(), l).filter { it.isNotEmpty() }.joinToString(",") },
                            empty = null,
                        )
                    }
                    PickerRow(
                        label = stringResource(R.string.policies_in_namespace),
                        value = namespace ?: anyNamespace,
                        options = listOf<Pair<String?, String>>(null to anyNamespace) + (o?.namespaces ?: emptyList()).map { it to it },
                        selected = namespace,
                        onPick = { namespace = it },
                        empty = anyNamespace,
                    )
                }
                SourceKind.Namespace -> PickerRow(
                    label = stringResource(R.string.policies_source_namespace),
                    value = namespace ?: "",
                    options = (o?.namespaces ?: emptyList()).map { it to it },
                    selected = namespace,
                    onPick = { namespace = it },
                    empty = null,
                )
                SourceKind.Pod -> PickerRow(
                    label = stringResource(R.string.policies_source_pod),
                    value = pod ?: "",
                    options = (o?.pods ?: emptyList()).map { it to it },
                    selected = pod,
                    onPick = { pod = it },
                    empty = null,
                )
            }
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                SegmentedButton(selected = outgoing, onClick = { outgoing = true }, shape = SegmentedButtonDefaults.itemShape(0, 2)) {
                    Text(stringResource(R.string.policies_can_reach))
                }
                SegmentedButton(selected = !outgoing, onClick = { outgoing = false }, shape = SegmentedButtonDefaults.itemShape(1, 2)) {
                    Text(stringResource(R.string.policies_reached_from))
                }
            }
        }
        Box(Modifier.weight(1f)) {
            if (source == null && error == null) {
                Box(Modifier.fillMaxSize().padding(24.dp), contentAlignment = Alignment.Center) {
                    Text(stringResource(R.string.policies_pick_source), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            } else {
                ToolResult(dash, error, R.string.cluster_reading) { runs++ }
            }
        }
    }
}

/** A LogsQL query on the cluster's VictoriaLogs, newest lines first; runs when asked. */
@Composable
internal fun LogsBody(view: ClusterView, tool: ClusterToolItem, refresh: Int, onReading: (Boolean) -> Unit) {
    var query by rememberSaveable { mutableStateOf("") }
    var range by rememberSaveable { mutableStateOf("15m") }
    var asked by rememberSaveable { mutableStateOf("") }
    var askedRange by rememberSaveable { mutableStateOf("15m") }
    var runs by remember { mutableIntStateOf(0) }
    var dash by remember(tool) { mutableStateOf<DashboardItem?>(null) }
    var error by remember(tool) { mutableStateOf<String?>(null) }
    LaunchedEffect(view, tool, refresh, runs) {
        onReading(true)
        val r = withContext(Dispatchers.IO) { runCatching { view.logs(tool, asked, askedRange) } }
        onReading(false)
        r.onSuccess { dash = it; error = null }.onFailure { error = it.userMessage() }
    }
    fun run() {
        asked = query
        askedRange = range
        runs++
    }
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text(stringResource(R.string.cluster_logs_query)) },
                placeholder = { Text("kubernetes.pod_name:\"web-1\" error") },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(onSearch = { run() }),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    PickerRow(
                        label = stringResource(R.string.cluster_logs_range),
                        value = range,
                        options = RANGES.map { it to it },
                        selected = range,
                        onPick = { range = it ?: "15m" },
                        empty = null,
                    )
                }
                Box(Modifier.width(12.dp))
                Button(onClick = { run() }) { Text(stringResource(R.string.cluster_logs_run)) }
            }
        }
        Box(Modifier.weight(1f)) {
            ToolResult(dash, error, R.string.cluster_reading) { runs++ }
        }
    }
}

@Composable
private fun ToolResult(dash: DashboardItem?, error: String?, waiting: Int, onRetry: () -> Unit) {
    when {
        dash != null -> DashboardBody(dash, error, onRetry)
        error != null -> Column(Modifier.fillMaxSize().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(error, color = MaterialTheme.colorScheme.error)
            Button(onClick = onRetry, modifier = Modifier.padding(top = 12.dp)) { Text(stringResource(R.string.cluster_try_again)) }
        }
        else -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text(stringResource(waiting), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
