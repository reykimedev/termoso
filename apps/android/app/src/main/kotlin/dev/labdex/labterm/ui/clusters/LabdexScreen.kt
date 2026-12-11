package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.DashboardItem
import dev.labdex.labterm.core.LabdexItem
import dev.labdex.labterm.core.LabdexView
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.terminal.PromptDialog
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private const val LABDEX_POLL_MS = 30_000L

/**
 * A Labdex source's Lab screen: every host (up or down, zone, site) and every drift check,
 * read-only. Reads every 30 seconds only while the screen is in front; reached through an
 * SSH host, keeps that one connection while open and closes it on leave.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LabdexScreen(
    shell: ShellViewModel,
    sourceId: String,
    onBack: () -> Unit,
    onEdit: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val bridge = remember(sourceId) { ClusterBridge() }
    var source by remember { mutableStateOf<LabdexItem?>(null) }
    var view by remember(sourceId) { mutableStateOf<LabdexView?>(null) }
    var dash by remember(sourceId) { mutableStateOf<DashboardItem?>(null) }
    var error by remember(sourceId) { mutableStateOf<String?>(null) }
    var reading by remember { mutableStateOf(false) }
    var paused by rememberSaveable { mutableStateOf(false) }
    var refresh by remember { mutableIntStateOf(0) }
    val connecting by bridge.connecting.collectAsStateWithLifecycle()
    val prompt by bridge.prompt.collectAsStateWithLifecycle()
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val lifecycle = LocalLifecycleOwner.current.lifecycle

    LaunchedEffect(sourceId, revision) {
        runCatching { shell.repo.read { labdexSources(null).firstOrNull { it.id == sourceId } } }
            .onSuccess { s -> source = s; if (s == null) onBack() }
            .onFailure { onBack() }
    }
    DisposableEffect(sourceId) {
        CoroutineScope(Dispatchers.IO).launch {
            runCatching { shell.repo.read { labdexOpen(sourceId, bridge) } }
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
    LaunchedEffect(view, paused, refresh) {
        val v = view ?: return@LaunchedEffect
        if (paused && refresh == 0) return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                reading = true
                val r = withContext(Dispatchers.IO) { runCatching { v.read() } }
                reading = false
                bridge.idle()
                r.onSuccess { dash = it; error = null }.onFailure { error = it.userMessage() }
                if (paused) break
                delay(LABDEX_POLL_MS)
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
                            Text(
                                source?.label ?: stringResource(R.string.labdex_tab),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            val sub = listOfNotNull(
                                dash?.source,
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
                        IconButton(onClick = { paused = !paused; refresh = 0 }) {
                            Icon(
                                if (paused) Icons.Filled.PlayArrow else Icons.Filled.Pause,
                                contentDescription = stringResource(if (paused) R.string.cluster_resume else R.string.cluster_pause),
                            )
                        }
                        IconButton(onClick = { refresh++ }, enabled = view != null && !reading) {
                            Icon(Icons.Filled.Refresh, contentDescription = stringResource(R.string.refresh))
                        }
                        IconButton(onClick = { onEdit(sourceId) }) {
                            Icon(Icons.Filled.Edit, contentDescription = stringResource(R.string.edit))
                        }
                    },
                )
                if (reading) LinearProgressIndicator(Modifier.fillMaxWidth()) else Spacer(Modifier.size(4.dp))
            }
        },
    ) { padding ->
        // A local: smart casts don't work on delegated state properties.
        val d = dash
        Box(Modifier.fillMaxSize().padding(padding)) {
            when {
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
                    connecting ?: stringResource(R.string.labdex_reading),
                    modifier = Modifier.align(Alignment.Center),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
