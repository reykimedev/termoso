package dev.labdex.labterm.ui.clusters

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.ClusterItem
import dev.labdex.labterm.core.KubeContextItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.keychain.KeyTextArea
import dev.labdex.labterm.ui.keychain.readTextFile
import dev.labdex.labterm.ui.shell.ShellViewModel
import kotlinx.coroutines.launch

/** "kubectl on cp-1", "API through jump", "API". */
@Composable
internal fun clusterWay(c: ClusterItem): String = when {
    c.source == "kubectl" -> stringResource(R.string.cluster_kubectl_on, c.hostLabel ?: "?")
    c.hostLabel != null -> stringResource(R.string.cluster_api_through, c.hostLabel!!)
    else -> stringResource(R.string.cluster_api)
}

/**
 * The Hosts screen's Clusters tab: the vault's Kubernetes clusters, filtered
 * by [query]. A tap opens the dashboard; the menu edits or deletes.
 * [importOpen] shows the kubeconfig import (from the add button).
 */
@Composable
fun ClustersList(
    shell: ShellViewModel,
    query: String,
    padding: PaddingValues,
    importOpen: Boolean,
    onImportClosed: () -> Unit,
    onOpen: (String) -> Unit,
    onEdit: (String) -> Unit,
    onNew: () -> Unit,
    onImport: () -> Unit,
) {
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    var clusters by remember { mutableStateOf<List<ClusterItem>>(emptyList()) }
    var deleting by remember { mutableStateOf<ClusterItem?>(null) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(revision, vaultId) {
        val v = vaultId ?: return@LaunchedEffect
        runCatching { shell.repo.read { this.clusters(v) } }
            .onSuccess { clusters = it }
            .onFailure { shell.notify(it.userMessage()) }
    }

    if (importOpen) {
        KubeconfigImportDialog(shell, vaultId, onClose = onImportClosed)
    }
    deleting?.let { c ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(stringResource(R.string.cluster_delete_title, c.label)) },
            text = { Text(stringResource(R.string.cluster_delete_text)) },
            confirmButton = {
                TextButton(onClick = {
                    deleting = null
                    scope.launch {
                        runCatching { shell.repo.write { clusterDelete(c.id) } }
                            .onFailure { shell.notify(it.userMessage()) }
                    }
                }) { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    val q = query.trim().lowercase()
    val shown = clusters.filter { c ->
        q.isEmpty() || listOf(c.label, c.server, c.hostLabel ?: "", c.context ?: "")
            .joinToString(" ").lowercase().contains(q)
    }
    if (shown.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
            EmptyState(
                title = stringResource(if (q.isEmpty()) R.string.clusters_none else R.string.clusters_no_match),
                hint = if (q.isEmpty()) stringResource(R.string.clusters_none_hint) else "",
                icon = Icons.Filled.Hub,
                action = if (q.isEmpty()) {
                    {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = onNew) { Text(stringResource(R.string.cluster_new)) }
                            TextButton(onClick = onImport) {
                                Text(stringResource(R.string.cluster_import_kubeconfig))
                            }
                        }
                    }
                } else {
                    null
                },
            )
        }
        return
    }
    LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp)) {
        item(key = "clusters") {
            SectionCard {
                shown.forEachIndexed { i, c ->
                    if (i > 0) RowDivider()
                    var menu by remember(c.id) { mutableStateOf(false) }
                    ListRow(
                        title = c.label,
                        subtitle = listOf(clusterWay(c), c.namespaces.joinToString(", ")).filter { it.isNotBlank() }.joinToString(" · "),
                        leading = { Icon(Icons.Filled.Hub, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        modifier = Modifier.clickable { onOpen(c.id) },
                        trailing = {
                            Box {
                                IconButton(onClick = { menu = true }) {
                                    Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.edit))
                                }
                                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                                    DropdownMenuItem(text = { Text(stringResource(R.string.edit)) }, onClick = { menu = false; onEdit(c.id) })
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) },
                                        onClick = { menu = false; deleting = c },
                                    )
                                }
                            }
                        },
                    )
                }
            }
        }
    }
}

/**
 * Paste or open a kubeconfig, pick contexts, save them as clusters. The text
 * goes to Rust twice (list, then import), so its credentials never sit in a
 * Kotlin model.
 */
@Composable
internal fun KubeconfigImportDialog(shell: ShellViewModel, vaultId: String?, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var text by remember { mutableStateOf("") }
    var contexts by remember { mutableStateOf<List<KubeContextItem>?>(null) }
    var picked by remember { mutableStateOf(setOf<String>()) }
    var working by remember { mutableStateOf(false) }
    val open = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            runCatching { readTextFile(context, uri) }
                .onSuccess { text = it; contexts = null }
                .onFailure { shell.notify(it.message ?: str(R.string.could_not_read_the_file)) }
        }
    }
    fun readContexts() {
        working = true
        scope.launch {
            runCatching { shell.repo.read { clusterImportParse(text) } }
                .onSuccess { list ->
                    contexts = list
                    picked = list.filter { it.current || list.size == 1 }.map { it.context }.toSet()
                }
                .onFailure { shell.notify(it.userMessage()) }
            working = false
        }
    }
    fun doImport() {
        working = true
        scope.launch {
            runCatching { shell.repo.write { clusterImport(vaultId, null, text, picked.toList()) } }
                .onSuccess { shell.notify(str(R.string.cluster_imported, it.size)); onClose() }
                .onFailure { shell.notify(it.userMessage()) }
            working = false
        }
    }
    val list = contexts
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(stringResource(R.string.cluster_import_kubeconfig)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (list == null) {
                    Text(stringResource(R.string.cluster_import_paste), style = MaterialTheme.typography.bodyMedium)
                    KeyTextArea(text, { text = it }, "apiVersion: v1\nkind: Config", minLines = 6)
                    OutlinedButton(onClick = { open.launch(arrayOf("*/*")) }) { Text(stringResource(R.string.cluster_paste_file)) }
                } else {
                    SectionLabel(stringResource(R.string.cluster_import_pick))
                    list.forEach { c ->
                        Row(
                            Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable {
                                picked = if (c.context in picked) picked - c.context else picked + c.context
                            },
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(checked = c.context in picked, onCheckedChange = null)
                            Column(Modifier.padding(start = 8.dp)) {
                                Text(c.context + if (c.current) " (${stringResource(R.string.cluster_import_current)})" else "")
                                val unsupported = c.unsupportedReason?.let { stringResource(R.string.cluster_import_unsupported, it) }
                                val noCa = if (c.hasCa) null else stringResource(R.string.cluster_import_no_ca)
                                val notes = listOfNotNull(c.server, unsupported, noCa) + c.warnings
                                Text(
                                    notes.joinToString("\n"),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (list == null) {
                TextButton(onClick = { readContexts() }, enabled = text.isNotBlank() && !working) { Text(stringResource(R.string.cluster_import_read)) }
            } else {
                TextButton(onClick = { doImport() }, enabled = picked.isNotEmpty() && !working) {
                    Text(stringResource(R.string.cluster_import_do, picked.size))
                }
            }
        },
        dismissButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.cancel)) } },
    )
}
