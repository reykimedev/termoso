package dev.labdex.labterm.ui.web

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.TravelExplore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.material3.OutlinedTextField
import dev.labdex.labterm.core.WebCertItem
import dev.labdex.labterm.core.WebFoundItem
import dev.labdex.labterm.core.WebLinkItem
import dev.labdex.labterm.core.WebLinkOwnerKind
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SwitchRow
import dev.labdex.labterm.ui.shell.ShellViewModel
import kotlinx.coroutines.launch

private fun blankLink() = WebLinkItem(label = "", scheme = "https", port = 443.toUShort(), path = "", viaSsh = false, hidden = false, url = "", certPins = emptyList())

/**
 * The web links stored on one host, group or tag. Each change is saved at
 * once, like the other lists on these screens; [id] `null` (not saved yet)
 * shows a hint instead.
 */
@Composable
fun WebLinksCard(shell: ShellViewModel, kind: WebLinkOwnerKind, id: String?, readOnly: Boolean = false) {
    val scope = rememberCoroutineScope()
    var links by remember(kind, id) { mutableStateOf<List<WebLinkItem>>(emptyList()) }
    var editing by remember { mutableStateOf<Pair<Int, WebLinkItem>?>(null) }
    var found by remember(id) { mutableStateOf<List<WebFoundItem>?>(null) }
    var finding by remember { mutableStateOf(false) }

    LaunchedEffect(kind, id) {
        if (id == null) return@LaunchedEffect
        runCatching { shell.repo.read { webLinksOwn(kind, id) } }
            .onSuccess { links = it }
            .onFailure { shell.notify(it.userMessage()) }
    }

    fun save(next: List<WebLinkItem>) {
        val owner = id ?: return
        scope.launch {
            runCatching { shell.repo.write { webLinksSave(kind, owner, next) } }
                .onSuccess { links = it }
                .onFailure { shell.notify(it.userMessage()) }
        }
    }

    SectionCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.web_links), style = MaterialTheme.typography.titleSmall)
            Text(
                stringResource(if (kind == WebLinkOwnerKind.HOST) R.string.web_links_hint_host else R.string.web_links_hint_inherited),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (id == null) {
                Text(stringResource(R.string.web_links_save_first), style = MaterialTheme.typography.bodySmall)
                return@Column
            }
            links.forEachIndexed { i, l ->
                Row(
                    Modifier.fillMaxWidth().clickable(enabled = !readOnly && !l.hidden) { editing = i to l },
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Filled.Language, null, Modifier.padding(end = 12.dp))
                    Column(Modifier.weight(1f)) {
                        if (l.hidden) {
                            Text(stringResource(R.string.web_link_hides, l.scheme, l.port.toInt()), style = MaterialTheme.typography.bodyMedium)
                        } else {
                            Text(l.label.ifBlank { "${l.scheme} ${l.port}" }, style = MaterialTheme.typography.bodyLarge)
                            Text(
                                "${l.scheme} · ${l.port}${l.path.ifBlank { "/" }}" + if (l.viaSsh) " · " + stringResource(R.string.web_via, "SSH") else "",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    if (!readOnly) {
                        IconButton(onClick = { save(links.filterIndexed { j, _ -> j != i }) }) {
                            Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.web_remove_link))
                        }
                    }
                }
            }
            if (!readOnly) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { editing = -1 to blankLink() }) {
                        Icon(Icons.Filled.Add, null)
                        Text(stringResource(R.string.web_add_link))
                    }
                    if (kind == WebLinkOwnerKind.HOST) {
                        TextButton(
                            enabled = !finding,
                            onClick = {
                                finding = true
                                found = null
                                scope.launch {
                                    runCatching { shell.repo.read { webFind(id) } }
                                        .onSuccess { found = it }
                                        .onFailure { shell.notify(it.userMessage()) }
                                    finding = false
                                }
                            },
                        ) {
                            Icon(Icons.Filled.TravelExplore, null)
                            Text(stringResource(if (finding) R.string.web_finding else R.string.web_find))
                        }
                    }
                }
            }
            found?.let { list ->
                Text(
                    stringResource(if (list.isEmpty()) R.string.web_found_none else R.string.web_found),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                list.forEach { f ->
                    val added = links.any { it.scheme == f.scheme && it.port == f.port && !it.hidden }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("${f.scheme} ${f.port} ${f.label}", Modifier.weight(1f))
                        TextButton(enabled = !added, onClick = {
                            save(links + blankLink().copy(label = f.label, scheme = f.scheme, port = f.port))
                        }) { Text(stringResource(if (added) R.string.web_added else R.string.add)) }
                    }
                }
            }
        }
    }

    editing?.let { (index, start) ->
        WebLinkDialog(
            start = start,
            paste = { text -> shell.repo.read { webCertPaste(text) } },
            onDismiss = { editing = null },
            onSave = { l ->
                editing = null
                // The store keeps one link per scheme and port, the later one.
                save(if (index < 0) links + l else links.mapIndexed { j, o -> if (j == index) l else o })
            },
        )
    }
}

@Composable
private fun WebLinkDialog(
    start: WebLinkItem,
    paste: suspend (String) -> WebCertItem,
    onDismiss: () -> Unit,
    onSave: (WebLinkItem) -> Unit,
) {
    var pins by remember { mutableStateOf(start.certPins) }
    var pem by remember { mutableStateOf("") }
    var pasted by remember { mutableStateOf<WebCertItem?>(null) }
    var pasteError by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    var label by remember { mutableStateOf(start.label) }
    var https by remember { mutableStateOf(start.scheme != "http") }
    var port by remember { mutableStateOf(start.port.toString()) }
    var path by remember { mutableStateOf(start.path) }
    var viaSsh by remember { mutableStateOf(start.viaSsh) }
    val portNumber = port.toIntOrNull()?.takeIf { it in 1..65535 }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.web_link)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FormField(label, { label = it.take(64) }, stringResource(R.string.label), placeholder = "Proxmox")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = https, onClick = {
                        if (!https && port == "80") port = "443"
                        https = true
                    }, label = { Text("https") })
                    FilterChip(selected = !https, onClick = {
                        if (https && port == "443") port = "80"
                        https = false
                    }, label = { Text("http") })
                }
                FormField(port, { port = it.filter(Char::isDigit).take(5) }, stringResource(R.string.port), keyboard = KeyboardType.Number)
                FormField(path, { path = it }, stringResource(R.string.web_path), placeholder = "/")
                SwitchRow(
                    title = stringResource(R.string.web_through_ssh),
                    subtitle = stringResource(R.string.web_through_ssh_hint),
                    checked = viaSsh,
                    onCheckedChange = { viaSsh = it },
                )
                if (https) {
                    Text(stringResource(R.string.web_cert_pins), style = MaterialTheme.typography.titleSmall)
                    Text(
                        stringResource(R.string.web_cert_pins_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    pins.forEach { p ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(p, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                            IconButton(onClick = { pins = pins - p }) {
                                Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.web_cert_remove))
                            }
                        }
                    }
                    OutlinedTextField(
                        value = pem,
                        onValueChange = { pem = it; pasteError = null },
                        label = { Text(stringResource(R.string.web_cert_paste)) },
                        placeholder = { Text("-----BEGIN CERTIFICATE-----") },
                        isError = pasteError != null,
                        supportingText = if (pasteError != null) {
                            { Text(pasteError.orEmpty()) }
                        } else {
                            null
                        },
                        minLines = 2,
                        maxLines = 6,
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    TextButton(enabled = pem.isNotBlank(), onClick = {
                        scope.launch {
                            runCatching { paste(pem) }
                                .onSuccess { pasted = it }
                                .onFailure { pasteError = it.userMessage() }
                        }
                    }) { Text(stringResource(R.string.web_cert_check)) }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = portNumber != null, onClick = {
                onSave(
                    start.copy(
                        label = label.trim(),
                        scheme = if (https) "https" else "http",
                        port = (portNumber ?: 443).toUShort(),
                        path = path.trim(),
                        viaSsh = viaSsh,
                        certPins = if (https) pins else emptyList(),
                    ),
                )
            }) { Text(stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
    pasted?.let { c ->
        CertDialog(
            cert = c,
            source = stringResource(R.string.web_cert_source_paste),
            onTrust = {
                if (c.pin !in pins) pins = pins + c.pin
                pem = ""
                pasted = null
            },
            onDismiss = { pasted = null },
        )
    }
}
