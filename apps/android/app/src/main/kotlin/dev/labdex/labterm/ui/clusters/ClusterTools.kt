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
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.PickerRow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private const val ALERTS_POLL_MS = 30_000L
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
    LaunchedEffect(view, refresh, retry) {
        onReading(true)
        val r = withContext(Dispatchers.IO) { runCatching { view.policies() } }
        onReading(false)
        r.onSuccess { dash = it; error = null }.onFailure { error = it.userMessage() }
    }
    ToolResult(dash, error, R.string.cluster_policies_reading) { retry++ }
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
