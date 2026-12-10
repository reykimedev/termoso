package dev.labdex.labterm.ui.web

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.Close
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.GroupItem
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.TransportItem
import dev.labdex.labterm.core.WebItem
import dev.labdex.labterm.core.WebItemDraft
import dev.labdex.labterm.core.WebRouteItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.PickerRow
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.keychain.EditorScaffold
import dev.labdex.labterm.ui.shell.ShellViewModel
import kotlinx.coroutines.launch

/** One route row: `direct`, `vpn:<network>` or `ssh:<host>`, and an SSH target. */
private data class RouteRow(val way: String, val target: String)

private fun rowOf(r: WebRouteItem): RouteRow = RouteRow(
    way = when {
        r.kind == "vpn" && r.transportId != null -> "vpn:${r.transportId}"
        r.kind == "ssh" && r.hostId != null -> "ssh:${r.hostId}"
        else -> "direct"
    },
    target = r.target ?: "",
)

/** New web link item ([itemId] null, into [groupId]) or edit one. */
@Composable
fun WebItemEditScreen(shell: ShellViewModel, itemId: String?, groupId: String?, onClose: () -> Unit) {
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var loaded by remember { mutableStateOf<WebItem?>(null) }
    var label by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("") }
    val routes = remember { mutableStateListOf(RouteRow("direct", "")) }
    val pins = remember { mutableStateListOf<String>() }
    var group by remember { mutableStateOf(groupId) }
    var notes by remember { mutableStateOf("") }
    var hosts by remember { mutableStateOf<List<HostItem>>(emptyList()) }
    var networks by remember { mutableStateOf<List<TransportItem>>(emptyList()) }
    var groups by remember { mutableStateOf<List<GroupItem>>(emptyList()) }
    var working by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }

    LaunchedEffect(itemId, vaultId) {
        runCatching {
            shell.repo.read {
                val w = itemId?.let { id -> webItems(null).firstOrNull { it.id == id } }
                val v = w?.vaultId ?: vaultId
                Triple(w, v, v?.let { Triple(hosts(it), transports(it), groups(it)) })
            }
        }.onSuccess { (w, _, lists) ->
            if (lists != null) {
                hosts = lists.first.filter { it.protocol == "ssh" }
                networks = lists.second
                groups = lists.third
            }
            if (w != null) {
                loaded = w
                label = w.label
                url = w.url
                routes.clear()
                routes.addAll(w.routes.map(::rowOf))
                pins.clear()
                pins.addAll(w.certPins)
                group = w.groupId
                notes = w.notes
            }
        }.onFailure { shell.notify(it.userMessage()) }
    }

    fun save() {
        working = true
        val w = loaded
        val draft = WebItemDraft(
            id = w?.id,
            vaultId = w?.vaultId ?: vaultId,
            label = label.trim(),
            url = url.trim(),
            routes = routes.map { r ->
                val kind = r.way.substringBefore(':')
                val id = r.way.substringAfter(':', "").ifEmpty { null }
                WebRouteItem(
                    kind = kind,
                    transportId = if (kind == "vpn") id else null,
                    hostId = if (kind == "ssh") id else null,
                    target = if (kind == "ssh") r.target.trim().ifEmpty { null } else null,
                    label = "",
                )
            },
            certPins = pins.toList(),
            groupId = group,
            tagIds = w?.tagIds ?: emptyList(),
            icon = w?.icon,
            color = w?.color,
            notes = notes,
        )
        scope.launch {
            runCatching { shell.repo.write { webItemSave(draft) } }
                .onSuccess { onClose() }
                .onFailure { shell.notify(it.userMessage()) }
            working = false
        }
    }

    val wayOptions: List<Pair<String?, String>> =
        listOf<Pair<String?, String>>("direct" to stringResource(R.string.web_route_direct)) +
            networks.mapNotNull { n -> n.id?.let { "vpn:$it" to stringResource(R.string.web_route_vpn, n.label) } } +
            hosts.map { h -> "ssh:${h.id}" to stringResource(R.string.web_route_ssh, h.label.ifBlank { h.address }) }
    val groupOptions: List<Pair<String?, String>> =
        listOf<Pair<String?, String>>(null to stringResource(R.string.no_group)) + groups.map { it.id to it.label }

    EditorScaffold(
        stringResource(if (itemId == null) R.string.web_item_new else R.string.web_item_edit),
        working,
        !working && label.isNotBlank() && url.isNotBlank(),
        onClose,
        { save() },
    ) {
        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                FormField(label, { label = it }, stringResource(R.string.label))
                FormField(url, { url = it }, stringResource(R.string.web_item_url), placeholder = "https://grafana.example.com", keyboard = KeyboardType.Uri)
                PickerRow(
                    label = stringResource(R.string.group),
                    value = groupOptions.firstOrNull { it.first == group }?.second ?: stringResource(R.string.no_group),
                    options = groupOptions,
                    selected = group,
                    onPick = { group = it },
                    empty = null,
                )
            }
        }
        SectionLabel(stringResource(R.string.web_item_routes))
        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    stringResource(R.string.web_item_routes_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                routes.forEachIndexed { i, r ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            PickerRow(
                                label = stringResource(R.string.web_item_route_n, i + 1),
                                value = wayOptions.firstOrNull { it.first == r.way }?.second
                                    ?: loaded?.routes?.getOrNull(i)?.label ?: "",
                                options = wayOptions,
                                selected = r.way,
                                onPick = { routes[i] = r.copy(way = it ?: "direct") },
                                empty = null,
                            )
                            if (r.way.startsWith("ssh:")) {
                                FormField(
                                    r.target,
                                    { routes[i] = r.copy(target = it) },
                                    stringResource(R.string.web_item_target),
                                    placeholder = stringResource(R.string.web_item_target_hint),
                                )
                            }
                        }
                        IconButton(enabled = i > 0, onClick = { routes.add(i - 1, routes.removeAt(i)) }) {
                            Icon(Icons.Filled.ArrowUpward, contentDescription = stringResource(R.string.move_up))
                        }
                        IconButton(enabled = i < routes.size - 1, onClick = { routes.add(i + 1, routes.removeAt(i)) }) {
                            Icon(Icons.Filled.ArrowDownward, contentDescription = stringResource(R.string.move_down))
                        }
                        IconButton(enabled = routes.size > 1, onClick = { routes.removeAt(i) }) {
                            Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.web_item_remove))
                        }
                    }
                }
                TextButton(enabled = routes.size < 8, onClick = { routes.add(RouteRow("direct", "")) }) {
                    Text(stringResource(R.string.web_item_add_route))
                }
            }
        }
        if (pins.isNotEmpty()) {
            SectionLabel(stringResource(R.string.web_item_pins))
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    pins.toList().forEach { p ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(p, Modifier.weight(1f), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                            IconButton(onClick = { pins.remove(p) }) {
                                Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.web_item_remove))
                            }
                        }
                    }
                }
            }
        }
        SectionLabel(stringResource(R.string.notes))
        SectionCard {
            Column(Modifier.padding(16.dp)) {
                FormField(notes, { notes = it }, stringResource(R.string.notes), singleLine = false)
            }
        }
        if (loaded != null) {
            TextButton(onClick = { confirmDelete = true }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
            }
        }
    }
    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text(stringResource(R.string.web_item_delete_title)) },
            text = { Text(stringResource(R.string.web_item_delete_body, label)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = false
                    val id = loaded?.id ?: return@TextButton
                    scope.launch {
                        runCatching { shell.repo.write { webItemDelete(id) } }
                            .onSuccess { onClose() }
                            .onFailure { shell.notify(it.userMessage()) }
                    }
                }) { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}
