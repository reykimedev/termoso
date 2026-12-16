package dev.labdex.labterm.ui.clusters

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import dev.labdex.labterm.R
import dev.labdex.labterm.core.ClusterItem
import dev.labdex.labterm.core.KubeContextItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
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
