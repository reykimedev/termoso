package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.LabdexDraft
import dev.labdex.labterm.core.LabdexItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.PickerRow
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.keychain.EditorScaffold
import dev.labdex.labterm.ui.keychain.KeyTextArea
import dev.labdex.labterm.ui.shell.ShellViewModel
import kotlinx.coroutines.launch

/**
 * New Labdex source ([sourceId] null) or edit one. The token is never shown: an empty field
 * keeps the stored one. Labterm only reads Labdex, so the token must be a read-only one.
 */
@Composable
fun LabdexEditScreen(shell: ShellViewModel, sourceId: String?, onClose: () -> Unit, onSaved: (String) -> Unit) {
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var loaded by remember { mutableStateOf<LabdexItem?>(null) }
    var hosts by remember { mutableStateOf<List<HostItem>>(emptyList()) }
    var label by remember { mutableStateOf("Labdex") }
    var url by remember { mutableStateOf("") }
    var token by remember { mutableStateOf("") }
    var ca by remember { mutableStateOf("") }
    var removeCa by remember { mutableStateOf(false) }
    var tlsName by remember { mutableStateOf("") }
    var hostId by remember { mutableStateOf<String?>(null) }
    var notes by remember { mutableStateOf("") }
    var working by remember { mutableStateOf(false) }

    LaunchedEffect(sourceId, vaultId) {
        runCatching {
            shell.repo.read {
                val all = vaultId?.let { labdexSources(it) } ?: emptyList()
                val s = sourceId?.let { id -> all.firstOrNull { it.id == id } ?: labdexSources(null).firstOrNull { it.id == id } }
                val v = s?.vaultId ?: vaultId
                s to (v?.let { this.hosts(it) } ?: emptyList())
            }
        }.onSuccess { (s, h) ->
            hosts = h.filter { it.protocol == "ssh" }
            if (s != null) {
                loaded = s
                label = s.label
                url = s.url
                tlsName = s.tlsServerName ?: ""
                hostId = s.hostId
                notes = s.notes
            }
        }.onFailure { shell.notify(it.userMessage()) }
    }

    val canSave = !working && label.isNotBlank() && url.isNotBlank() && (loaded != null || token.isNotBlank())
    fun save() {
        working = true
        val s = loaded
        val draft = LabdexDraft(
            id = s?.id,
            vaultId = s?.vaultId ?: vaultId,
            label = label.trim(),
            url = url.trim(),
            // Empty keeps the stored token.
            token = token.trim().ifEmpty { null },
            // Empty keeps the stored CA; "" removes it.
            caPem = if (removeCa) "" else ca.trim().ifEmpty { null },
            tlsServerName = tlsName.trim().ifEmpty { null },
            hostId = hostId,
            transportId = if (hostId == null) s?.transportId else null,
            notes = notes,
        )
        scope.launch {
            runCatching { shell.repo.write { labdexSave(draft) } }
                .onSuccess { onSaved(it.id) }
                .onFailure { shell.notify(it.userMessage()) }
            working = false
        }
    }

    val hostOptions: List<Pair<String?, String>> =
        listOf<Pair<String?, String>>(null to stringResource(R.string.labdex_direct)) +
            hosts.map { it.id to it.label.ifBlank { it.address } }
    EditorScaffold(
        stringResource(if (sourceId == null) R.string.labdex_new else R.string.labdex_edit),
        working,
        canSave,
        onClose,
        { save() },
    ) {
        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    stringResource(R.string.labdex_explain),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                FormField(label, { label = it }, stringResource(R.string.label))
                FormField(url, { url = it }, stringResource(R.string.labdex_url), placeholder = "https://labdex.example.com", keyboard = KeyboardType.Uri)
                FormField(
                    token,
                    { token = it },
                    stringResource(R.string.labdex_token),
                    placeholder = if (loaded?.hasToken == true) stringResource(R.string.cluster_secret_set) else "ldx_…",
                    visual = PasswordVisualTransformation(),
                )
                PickerRow(
                    label = stringResource(R.string.labdex_reach),
                    value = hostOptions.firstOrNull { it.first == hostId }?.second ?: "",
                    options = hostOptions,
                    selected = hostId,
                    onPick = { hostId = it },
                    empty = null,
                )
            }
        }
        SectionLabel(stringResource(R.string.labdex_ca))
        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    stringResource(
                        when {
                            removeCa -> R.string.labdex_ca_removed
                            loaded?.hasCa == true -> R.string.labdex_ca_set
                            else -> R.string.labdex_ca_hint
                        },
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                KeyTextArea(ca, { ca = it; removeCa = false }, "-----BEGIN CERTIFICATE-----")
                if (loaded?.hasCa == true && !removeCa) {
                    TextButton(onClick = { removeCa = true; ca = "" }) { Text(stringResource(R.string.labdex_ca_remove)) }
                }
                FormField(tlsName, { tlsName = it }, stringResource(R.string.cluster_tls_name), placeholder = stringResource(R.string.cluster_tls_name_hint))
            }
        }
        SectionLabel(stringResource(R.string.notes))
        SectionCard {
            Column(Modifier.padding(16.dp)) {
                FormField(notes, { notes = it }, stringResource(R.string.notes), singleLine = false)
            }
        }
    }
}
