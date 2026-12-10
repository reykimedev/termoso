package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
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
import dev.labdex.labterm.core.ClusterDraft
import dev.labdex.labterm.core.ClusterItem
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.WebItem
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
 * New cluster ([clusterId] null) or edit one. Secrets are never shown: an
 * empty field keeps the stored token, key or CA.
 */
@Composable
fun ClusterEditScreen(shell: ShellViewModel, clusterId: String?, onClose: () -> Unit, onSaved: (String) -> Unit) {
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var loaded by remember { mutableStateOf<ClusterItem?>(null) }
    var hosts by remember { mutableStateOf<List<HostItem>>(emptyList()) }
    var label by remember { mutableStateOf("") }
    var source by remember { mutableStateOf("kubectl") }
    var hostId by remember { mutableStateOf<String?>(null) }
    var context by remember { mutableStateOf("") }
    var namespaces by remember { mutableStateOf("") }
    var server by remember { mutableStateOf("") }
    var tlsName by remember { mutableStateOf("") }
    var ca by remember { mutableStateOf("") }
    var auth by remember { mutableStateOf("token") }
    var token by remember { mutableStateOf("") }
    var cert by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var alertmanager by remember { mutableStateOf("") }
    var victorialogs by remember { mutableStateOf("") }
    // "item <id>", "hostId scheme port" (before links were items), or empty for none.
    var grafana by remember { mutableStateOf("") }
    var linkHosts by remember { mutableStateOf<List<HostItem>>(emptyList()) }
    var webItems by remember { mutableStateOf<List<WebItem>>(emptyList()) }
    var working by remember { mutableStateOf(false) }

    LaunchedEffect(clusterId, vaultId) {
        runCatching {
            shell.repo.read {
                val c = clusterId?.let { this.cluster(it) }
                val v = c?.vaultId ?: vaultId
                webItems = v?.let { this.webItems(it) } ?: emptyList()
                c to (v?.let { this.hosts(it) } ?: emptyList())
            }
        }.onSuccess { (c, h) ->
            hosts = h.filter { it.protocol == "ssh" }
            linkHosts = h.filter { it.webLinks.isNotEmpty() }
            if (c != null) {
                loaded = c
                label = c.label
                source = c.source
                hostId = c.hostId
                context = c.context ?: ""
                namespaces = c.namespaces.joinToString(", ")
                server = c.server
                tlsName = c.tlsServerName ?: ""
                auth = c.auth.ifEmpty { "token" }
                notes = c.notes
                alertmanager = c.alertmanager
                victorialogs = c.victorialogs
                grafana = c.grafanaWebLinkId?.let { "item $it" }
                    ?: c.grafanaHostId?.let { "$it ${c.grafanaScheme} ${c.grafanaPort}" } ?: ""
            }
        }.onFailure { shell.notify(it.userMessage()) }
    }

    val api = source == "api"
    val canSave = !working && label.isNotBlank() && (if (api) server.isNotBlank() else hostId != null)
    fun save() {
        working = true
        val c = loaded
        // "item <id>" is a web link item; "<host> <scheme> <port>" an older host link.
        val hostLink = grafana.takeIf { it.isNotEmpty() && !it.startsWith("item ") }?.split(' ')
        val draft = ClusterDraft(
            id = c?.id,
            vaultId = c?.vaultId ?: vaultId,
            label = label.trim(),
            source = source,
            server = server.trim(),
            tlsServerName = tlsName.trim().ifEmpty { null },
            // Empty keeps what is stored; a new cluster simply has none.
            caPem = ca.trim().ifEmpty { null },
            auth = if (api) auth else (c?.auth ?: ""),
            token = token.trim().ifEmpty { null },
            clientCertPem = cert.trim().ifEmpty { null },
            clientKeyPem = key.trim().ifEmpty { null },
            hostId = hostId,
            transportId = c?.transportId,
            context = context.trim().ifEmpty { null },
            namespaces = namespaces.split(',', ' ', '\n').map { it.trim() }.filter { it.isNotEmpty() },
            groupId = c?.groupId,
            icon = c?.icon,
            color = c?.color,
            notes = notes,
            alertmanager = alertmanager.trim(),
            victorialogs = victorialogs.trim(),
            grafanaWebLinkId = grafana.takeIf { it.startsWith("item ") }?.removePrefix("item "),
            grafanaHostId = hostLink?.getOrNull(0)?.ifEmpty { null },
            grafanaScheme = hostLink?.getOrNull(1) ?: "",
            grafanaPort = hostLink?.getOrNull(2)?.toUShortOrNull() ?: 0.toUShort(),
        )
        scope.launch {
            runCatching { shell.repo.write { clusterSave(draft) } }
                .onSuccess { onSaved(it.id) }
                .onFailure { shell.notify(it.userMessage()) }
            working = false
        }
    }

    val hostOptions: List<Pair<String?, String>> =
        (if (api) listOf<Pair<String?, String>>(null to stringResource(R.string.cluster_host_none)) else emptyList()) +
            hosts.map { it.id to it.label.ifBlank { it.address } }
    EditorScaffold(
        stringResource(if (clusterId == null) R.string.cluster_new else R.string.cluster_edit),
        working,
        canSave,
        onClose,
        { save() },
    ) {
        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                FormField(label, { label = it }, stringResource(R.string.label))
                Text(stringResource(R.string.cluster_source), style = MaterialTheme.typography.labelLarge)
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    SegmentedButton(selected = !api, onClick = { source = "kubectl" }, shape = SegmentedButtonDefaults.itemShape(0, 2)) {
                        Text(stringResource(R.string.cluster_source_kubectl))
                    }
                    SegmentedButton(selected = api, onClick = { source = "api" }, shape = SegmentedButtonDefaults.itemShape(1, 2)) {
                        Text(stringResource(R.string.cluster_source_api))
                    }
                }
                PickerRow(
                    label = stringResource(if (api) R.string.cluster_host_through else R.string.cluster_host),
                    value = hostOptions.firstOrNull { it.first == hostId }?.second ?: "",
                    options = hostOptions,
                    selected = hostId,
                    onPick = { hostId = it },
                    empty = null,
                )
                FormField(namespaces, { namespaces = it }, stringResource(R.string.cluster_namespaces), placeholder = stringResource(R.string.cluster_namespaces_hint))
                if (!api) {
                    FormField(context, { context = it }, stringResource(R.string.cluster_context), placeholder = stringResource(R.string.cluster_context_hint))
                }
            }
        }
        if (api) {
            SectionLabel(stringResource(R.string.cluster_server))
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    FormField(server, { server = it }, stringResource(R.string.cluster_server), placeholder = "https://192.0.2.10:6443", keyboard = KeyboardType.Uri)
                    FormField(tlsName, { tlsName = it }, stringResource(R.string.cluster_tls_name), placeholder = stringResource(R.string.cluster_tls_name_hint))
                    Text(
                        stringResource(if (loaded?.hasCa == true) R.string.cluster_ca_set else R.string.cluster_ca_needed),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    KeyTextArea(ca, { ca = it }, "-----BEGIN CERTIFICATE-----")
                }
            }
            SectionLabel(stringResource(R.string.cluster_auth))
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                        SegmentedButton(selected = auth == "token", onClick = { auth = "token" }, shape = SegmentedButtonDefaults.itemShape(0, 2)) {
                            Text(stringResource(R.string.cluster_auth_token))
                        }
                        SegmentedButton(selected = auth == "client_cert", onClick = { auth = "client_cert" }, shape = SegmentedButtonDefaults.itemShape(1, 2)) {
                            Text(stringResource(R.string.cluster_auth_cert))
                        }
                    }
                    if (auth == "token") {
                        FormField(
                            token,
                            { token = it },
                            stringResource(R.string.cluster_token),
                            placeholder = if (loaded?.hasToken == true) stringResource(R.string.cluster_secret_set) else null,
                            visual = PasswordVisualTransformation(),
                        )
                    } else {
                        if (loaded?.hasClientCert == true) {
                            Text(stringResource(R.string.cluster_secret_set), style = MaterialTheme.typography.bodySmall)
                        }
                        Text(stringResource(R.string.cluster_cert), style = MaterialTheme.typography.labelLarge)
                        KeyTextArea(cert, { cert = it }, "-----BEGIN CERTIFICATE-----")
                        Text(stringResource(R.string.cluster_key), style = MaterialTheme.typography.labelLarge)
                        KeyTextArea(key, { key = it }, "-----BEGIN PRIVATE KEY-----")
                    }
                }
            }
        }
        SectionLabel(stringResource(R.string.cluster_monitoring))
        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                FormField(alertmanager, { alertmanager = it }, stringResource(R.string.cluster_alertmanager), placeholder = stringResource(R.string.cluster_tool_found))
                FormField(victorialogs, { victorialogs = it }, stringResource(R.string.cluster_victorialogs), placeholder = stringResource(R.string.cluster_tool_found))
                Text(
                    stringResource(R.string.cluster_tool_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val linkOptions: List<Pair<String?, String>> =
                    listOf<Pair<String?, String>>("" to stringResource(R.string.cluster_grafana_none)) +
                        webItems.map { "item ${it.id}" to it.label } +
                        linkHosts.flatMap { h ->
                            h.webLinks.map { l -> "${h.id} ${l.scheme} ${l.port}" to "${h.label.ifBlank { h.address }} · ${l.label}" }
                        }
                PickerRow(
                    label = stringResource(R.string.cluster_grafana),
                    value = linkOptions.firstOrNull { it.first == grafana }?.second ?: stringResource(R.string.cluster_grafana_none),
                    options = linkOptions,
                    selected = grafana,
                    onPick = { grafana = it ?: "" },
                    empty = null,
                )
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
