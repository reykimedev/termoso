package dev.labdex.labterm.ui.hosts

import androidx.compose.runtime.SideEffect
import dev.labdex.labterm.data.userMessage
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CloudQueue
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.labdex.labterm.R
import dev.labdex.labterm.core.WebDraft
import dev.labdex.labterm.core.DockerDraft
import dev.labdex.labterm.core.RdpDraft
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.TransportItem
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.saf.FilesIntegration
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.ChevronRow
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.SwitchRow
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.PickerRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.HostAvatar
import dev.labdex.labterm.ui.components.IconPickerSheet
import dev.labdex.labterm.ui.components.IconCatalog
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.IconTile
import dev.labdex.labterm.core.HistoryItem
import dev.labdex.labterm.ui.connections.historySubtitle
import dev.labdex.labterm.ui.components.SegmentedLabel
import dev.labdex.labterm.ui.components.SwitchRow
import dev.labdex.labterm.ui.keychain.KeyTextArea
import dev.labdex.labterm.ui.keychain.SshIdRows
import dev.labdex.labterm.ui.keychain.pasteText
import dev.labdex.labterm.ui.keychain.readTextFile
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.terminal.copyToClipboard
import dev.labdex.labterm.ui.vault.vaultLabel
import dev.labdex.labterm.core.HostDraft
import dev.labdex.labterm.core.HostKeyPinItem
import dev.labdex.labterm.core.IdentityItem
import dev.labdex.labterm.core.InheritedInfo
import dev.labdex.labterm.core.QuickTarget
import dev.labdex.labterm.core.TagItem
import dev.labdex.labterm.core.TelnetDraft
import dev.labdex.labterm.core.VaultAccess
import dev.labdex.labterm.core.VaultInfo
import dev.labdex.labterm.core.VaultKind
import dev.labdex.labterm.core.S3Draft
import dev.labdex.labterm.core.WebDavDraft
import dev.labdex.labterm.core.moshDefaultServerCommand
import kotlinx.coroutines.launch

/**
 * New / edit host form. The `⋯` menu saves pending edits before it connects,
 * so what the terminal dials is what the form shows.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HostEditorScreen(
    shell: ShellViewModel,
    hostId: String?,
    groupId: String?,
    onClose: () -> Unit,
    prefill: QuickTarget? = null,
    /** "Add as host" on a VPN peer: the network's vault, the peer's label and the network. */
    prefillVault: String? = null,
    prefillLabel: String? = null,
    prefillTransport: String? = null,
    files: FilesIntegration? = null,
    onConnect: (String) -> Unit = {},
    onSftp: (String) -> Unit = {},
    onWebdav: (String) -> Unit = {},
    onS3: (String) -> Unit = {},
    onForward: (String) -> Unit = {},
) {
    val initialVault by shell.selectedVaultId.collectAsStateWithLifecycle()
    val vm: HostEditorViewModel = viewModel(key = "host/${hostId ?: "new"}") {
        HostEditorViewModel(shell.repo, hostId, prefillVault ?: initialVault, groupId, prefill, prefillLabel, prefillTransport)
    }
    val state by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var menu by remember { mutableStateOf(false) }
    var confirmRemove by remember { mutableStateOf(false) }
    // What to do with the saved host once the write lands ("Connect" from the menu).
    var afterSave by remember { mutableStateOf<((String) -> Unit)?>(null) }

    LaunchedEffect(state.error) {
        state.error?.let { shell.notify(it); vm.errorShown() }
    }
    LaunchedEffect(state.saved) {
        if (!state.saved) return@LaunchedEffect
        state.savedMessage?.let(shell::notify)
        onClose()
        val id = state.savedId
        val next = afterSave
        if (id != null && next != null) next(id)
    }

    fun saveThen(action: (String) -> Unit) {
        if (!state.canSave) return
        afterSave = action
        vm.save()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (hostId == null) stringResource(R.string.new_host) else state.draft?.label?.ifBlank { null } ?: stringResource(R.string.edit_host)) },
                navigationIcon = {
                    IconButton(onClick = onClose) { Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.close)) }
                },
                actions = {
                    IconButton(onClick = vm::save, enabled = state.canSave) {
                        if (state.saving) {
                            CircularProgressIndicator(modifier = Modifier.height(20.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Filled.Check, contentDescription = stringResource(R.string.save))
                        }
                    }
                    val draft = state.draft
                    val savedId = draft?.id
                    if (draft != null) {
                        Box {
                            IconButton(onClick = { menu = true }) { Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.more)) }
                            DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                                if (draft.ssh || draft.telnet != null) {
                                    DropdownMenuItem(
                                        text = { Text(if (savedId == null) stringResource(R.string.save_and_connect) else stringResource(R.string.connect)) },
                                        leadingIcon = { Icon(Icons.Filled.Terminal, null) },
                                        enabled = state.canSave,
                                        onClick = { menu = false; saveThen(onConnect) },
                                    )
                                }
                                if (draft.s3 != null) {
                                    DropdownMenuItem(
                                        text = { Text(if (savedId == null) stringResource(R.string.save_and_open_s3) else stringResource(R.string.s3_files)) },
                                        leadingIcon = { Icon(Icons.Filled.CloudQueue, contentDescription = null) },
                                        onClick = { menu = false; saveThen(onS3) },
                                    )
                                }
                                if (draft.webdav != null) {
                                    DropdownMenuItem(
                                        text = { Text(if (savedId == null) stringResource(R.string.save_and_open_webdav) else stringResource(R.string.webdav_files)) },
                                        leadingIcon = { Icon(Icons.Filled.CloudQueue, null) },
                                        enabled = state.canSave,
                                        onClick = { menu = false; saveThen(onWebdav) },
                                    )
                                }
                                if (draft.ssh) {
                                    DropdownMenuItem(
                                        text = { Text(if (savedId == null) stringResource(R.string.save_and_open_sftp) else "SFTP") },
                                        leadingIcon = { Icon(Icons.Filled.FolderOpen, null) },
                                        enabled = state.canSave,
                                        onClick = { menu = false; saveThen(onSftp) },
                                    )
                                    if (savedId != null) {
                                        DropdownMenuItem(
                                            text = { Text(stringResource(R.string.port_forwarding_2)) },
                                            leadingIcon = { Icon(Icons.Filled.SwapHoriz, null) },
                                            onClick = { menu = false; onForward(savedId) },
                                        )
                                    }
                                }
                                DropdownMenuItem(
                                    text = { Text(stringResource(R.string.copy_link)) },
                                    leadingIcon = { Icon(Icons.Filled.Link, null) },
                                    enabled = draft.address.isNotBlank(),
                                    onClick = {
                                        menu = false
                                        copyToClipboard(context, draftLink(draft))
                                        shell.notify(str(R.string.link_copied))
                                    },
                                )
                                if (savedId != null) {
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.duplicate)) },
                                        leadingIcon = { Icon(Icons.Filled.ContentCopy, null) },
                                        enabled = !state.saving,
                                        onClick = { menu = false; vm.duplicate() },
                                    )
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.remove_2), color = MaterialTheme.colorScheme.error) },
                                        leadingIcon = { Icon(Icons.Filled.Delete, null, tint = MaterialTheme.colorScheme.error) },
                                        enabled = !state.saving,
                                        onClick = { menu = false; confirmRemove = true },
                                    )
                                }
                            }
                        }
                    }
                },
            )
        },
    ) { padding ->
        val draft = state.draft
        if (state.loading || draft == null) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                if (state.loading) CircularProgressIndicator()
            }
            return@Scaffold
        }
        val vault = state.vaults.firstOrNull { it.id == draft.vaultId }
    val revealAllowed: suspend () -> Boolean = {
        runCatching { shell.repo.perms.require(draft.vaultId, "secrets.reveal") }
            .onFailure { shell.notify(it.userMessage()) }
            .isSuccess
    }
    SideEffect { revealCheck = revealAllowed }
        val presence = rememberVaultPresence(shell, vault)
        val viewers = remember(presence, draft.id) { draft.id?.let { viewersByHost(presence)[it] } ?: emptyList() }
        HostForm(
            shell = shell,
            repo = shell.repo,
            state = state,
            draft = draft,
            vm = vm,
            viewers = viewers,
            files = files,
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
        )
    }

    if (confirmRemove) {
        ConfirmDialog(
            title = stringResource(R.string.remove_host),
            text = stringResource(R.string.the_host_is_removed_from_this_vault_keys),
            confirm = stringResource(R.string.remove_2),
            onConfirm = { confirmRemove = false; vm.delete() },
            onDismiss = { confirmRemove = false },
        )
    }
}

/** `ssh://user@host[:port]` from the form as it stands (Telnet-only hosts give `telnet://`, WebDAV-only the share URL). */
fun draftLink(d: HostDraft): String {
    val telnet = d.telnet
    val webdav = d.webdav
    return when {
        d.ssh -> hostLink("ssh", d.username, d.address.trim(), d.port?.toInt() ?: 22)
        telnet != null -> hostLink("telnet", "", d.address.trim(), telnet.port?.toInt() ?: 23)
        webdav != null -> webdavLink(d.address.trim(), webdav)
        d.s3 != null -> s3Link(d.address.trim(), d.s3!!)
        else -> hostLink("ssh", d.username, d.address.trim(), d.port?.toInt() ?: 22)
    }
}

@Composable
private fun HostForm(
    shell: ShellViewModel,
    repo: VaultRepository,
    state: HostEditorState,
    draft: HostDraft,
    vm: HostEditorViewModel,
    viewers: List<HostViewer>,
    files: FilesIntegration?,
    modifier: Modifier,
) {
    var groupPicker by remember { mutableStateOf(false) }
    var iconPicker by remember { mutableStateOf(false) }
    var tagPicker by remember { mutableStateOf(false) }
    var more by remember { mutableStateOf(hasAdvanced(draft)) }
    val inherited = state.inherited
    val groupPaths = remember(state.groups) { groupPaths(state.groups) }
    val identity = state.identities.firstOrNull { it.id == draft.identityId }

    Column(modifier) {
        // New hosts go into any vault you can write to; the active one is preselected.
        val writable = state.vaults.filter { it.access != VaultAccess.VIEW || it.id == draft.vaultId }
        if (draft.id == null && writable.size > 1) {
            VaultRow(writable, draft.vaultId, onSelect = vm::setVault)
        } else {
            Spacer(Modifier.height(12.dp))
        }

        if (viewers.isNotEmpty()) {
            ConnectedNowSection(repo, viewers)
            Spacer(Modifier.height(12.dp))
        }

        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                FormField(draft.label, { v -> vm.update { it.copy(label = v) } }, stringResource(R.string.alias))
                FormField(
                    draft.address,
                    { v -> vm.update { it.copy(address = v) } },
                    stringResource(R.string.hostname_or_ip_address),
                    keyboard = KeyboardType.Uri,
                )
                ExtraAddressRows(draft.extraAddresses) { list -> vm.update { it.copy(extraAddresses = list) } }
            }
            RowDivider()
            ChevronRow(
                title = stringResource(R.string.icon_and_colour),
                leading = { HostAvatar(draft.osName, icon = draft.icon, color = draft.color) },
                badge = draft.icon?.let { IconCatalog.picked(it)?.title ?: stringResource(R.string.icon_custom) } ?: stringResource(R.string.icon_automatic),
                modifier = Modifier.clickable { iconPicker = true },
            )
            RowDivider()
            ChevronRow(
                title = stringResource(R.string.group),
                badge = draft.groupId?.let { groupPaths[it] } ?: stringResource(R.string.none),
                modifier = Modifier.clickable { groupPicker = true },
            )
            RowDivider()
            ChevronRow(
                title = stringResource(R.string.tags),
                badge = tagSummary(draft, state.tags),
                modifier = Modifier.clickable { tagPicker = true },
            )
        }

        val telnet = draft.telnet
        val webdav = draft.webdav
        val s3 = draft.s3
        val web = draft.web
        val serial = draft.serial
        val docker = draft.docker
        val rdp = draft.rdp
        val sections = (if (draft.ssh) 1 else 0) + (if (telnet != null) 1 else 0) + (if (rdp != null) 1 else 0) + (if (webdav != null) 1 else 0) + (if (s3 != null) 1 else 0) + (if (web != null) 1 else 0) + (if (serial != null) 1 else 0)
        if (draft.ssh) {
            ProtocolHeader("SSH") { vm.update { it.copy(ssh = false, docker = null) } }
            SshSection(state, draft, vm, inherited, identity)
            draft.id?.let { id ->
                Spacer(Modifier.height(16.dp))
                MyCredentialsCard(shell, draft.vaultId, OVERLAY_SCOPE_HOST, id, teamUsername = draft.username.ifBlank { inherited?.username.orEmpty() })
            }
        }

        if (telnet != null) {
            ProtocolHeader("Telnet") { vm.update { it.copy(telnet = null) } }
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    FormField(
                        telnet.port?.toString() ?: "",
                        { v -> vm.updateTelnet { it.copy(port = v.filter(Char::isDigit).take(5).toUIntOrNull()?.takeIf { p -> p in 1u..65535u }?.toUShort()) } },
                        stringResource(R.string.port),
                        placeholder = "23",
                        keyboard = KeyboardType.Number,
                    )
                    FormField(telnet.username, { v -> vm.updateTelnet { it.copy(username = v) } }, stringResource(R.string.username))
                    PasswordField(
                                                password = telnet.password,
                        hasPassword = telnet.hasPassword,
                        inheritedHint = false,
                        onChange = { v -> vm.updateTelnet { it.copy(password = v) } },
                    )
                    Text(
                        stringResource(R.string.telnet_is_not_encrypted_anything_typed_including_the),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        if (rdp != null) {
            ProtocolHeader("RDP") { vm.update { it.copy(rdp = null) } }
            RdpSection(
                draft = rdp,
                hasSsh = draft.ssh,
                hosts = state.hosts.filter { it.id != draft.id && it.protocol.equals("ssh", true) },
                networks = rememberVpnNetworks(repo, draft.vaultId),
                inheritedTransportId = state.inherited?.transportId,
                onChange = { r -> vm.update { it.copy(rdp = r) } },
            )
        }

        if (webdav != null) {
            ProtocolHeader("WebDAV") { vm.update { it.copy(webdav = null) } }
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    FormField(
                        webdav.port?.toString() ?: "",
                        { v -> vm.updateWebdav { it.copy(port = v.filter(Char::isDigit).take(5).toIntOrNull()?.takeIf { p -> p in 1..65535 }?.toUShort()) } },
                        stringResource(R.string.webdav_port),
                        placeholder = if (webdav.http) "80" else "443",
                        keyboard = KeyboardType.Number,
                    )
                    FormField(
                        webdav.path,
                        { v -> vm.updateWebdav { it.copy(path = v) } },
                        stringResource(R.string.webdav_path),
                        placeholder = "/remote.php/dav/files/user/",
                        keyboard = KeyboardType.Uri,
                    )
                    Text(
                        stringResource(R.string.webdav_path_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    WebDavAuthRow(webdav.auth) { mode -> vm.updateWebdav { it.copy(auth = mode) } }
                    if (webdav.auth == WEBDAV_AUTH_TOKEN) {
                        PasswordField(
                                                        password = webdav.bearerToken,
                            hasPassword = webdav.hasBearerToken,
                            inheritedHint = false,
                            onChange = { v -> vm.updateWebdav { it.copy(bearerToken = v) } },
                            label = stringResource(R.string.webdav_token),
                            savedLabel = stringResource(R.string.webdav_token_saved),
                        )
                        Text(
                            stringResource(R.string.webdav_token_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        FormField(webdav.username, { v -> vm.updateWebdav { it.copy(username = v) } }, stringResource(R.string.username))
                        PasswordField(
                                                        password = webdav.password,
                            hasPassword = webdav.hasPassword,
                            inheritedHint = false,
                            onChange = { v -> vm.updateWebdav { it.copy(password = v) } },
                        )
                    }
                    Text(
                        stringResource(R.string.webdav_credentials_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                RowDivider()
                SwitchRow(
                    title = stringResource(R.string.webdav_plain_http),
                    checked = webdav.http,
                    onCheckedChange = { on -> vm.updateWebdav { it.copy(http = on) } },
                )
                if (!webdav.http) {
                    RowDivider()
                    TlsBlock(vm, webdav)
                    RowDivider()
                    ClientCertificateBlock(vm, state, webdav)
                }
            }
        }

        if (s3 != null) {
            ProtocolHeader("S3") { vm.update { it.copy(s3 = null) } }
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    FormField(s3.bucket, { v -> vm.updateS3 { it.copy(bucket = v) } }, stringResource(R.string.s3_bucket), placeholder = "my-bucket", keyboard = KeyboardType.Uri)
                    FormField(
                        s3.port?.toString() ?: "",
                        { v -> vm.updateS3 { it.copy(port = v.filter(Char::isDigit).take(5).toIntOrNull()?.takeIf { p -> p in 1..65535 }?.toUShort()) } },
                        stringResource(R.string.webdav_port),
                        placeholder = if (s3.http) "80" else "443",
                        keyboard = KeyboardType.Number,
                    )
                    FormField(s3.region, { v -> vm.updateS3 { it.copy(region = v) } }, stringResource(R.string.s3_region), placeholder = "us-east-1")
                    Text(stringResource(R.string.s3_region_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FormField(s3.prefix, { v -> vm.updateS3 { it.copy(prefix = v) } }, stringResource(R.string.s3_prefix), placeholder = "backups/2026", keyboard = KeyboardType.Uri)
                    Text(stringResource(R.string.s3_prefix_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FormField(s3.path, { v -> vm.updateS3 { it.copy(path = v) } }, stringResource(R.string.s3_path), placeholder = "/", keyboard = KeyboardType.Uri)
                    Text(stringResource(R.string.s3_path_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FormField(s3.accessKey, { v -> vm.updateS3 { it.copy(accessKey = v) } }, stringResource(R.string.s3_access_key), keyboard = KeyboardType.Ascii)
                    PasswordField(
                        password = s3.secretKey,
                        hasPassword = s3.hasSecretKey,
                        inheritedHint = false,
                        onChange = { v -> vm.updateS3 { it.copy(secretKey = v) } },
                        label = stringResource(R.string.s3_secret_key),
                        savedLabel = stringResource(R.string.s3_secret_key_saved),
                    )
                    Text(stringResource(R.string.s3_credentials_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                RowDivider()
                SwitchRow(
                    title = stringResource(R.string.s3_virtual_host),
                    subtitle = stringResource(R.string.s3_virtual_host_hint),
                    checked = s3.virtualHost,
                    onCheckedChange = { on -> vm.updateS3 { it.copy(virtualHost = on) } },
                )
                RowDivider()
                SwitchRow(
                    title = stringResource(R.string.webdav_plain_http),
                    checked = s3.http,
                    onCheckedChange = { on -> vm.updateS3 { it.copy(http = on) } },
                )
                if (!s3.http) {
                    RowDivider()
                    S3TlsBlock(vm, s3)
                }
            }
        }

        if (serial != null) {
            ProtocolHeader(stringResource(R.string.serial_console)) { vm.update { it.copy(serial = null) } }
            SerialConsoleSection(serial) { c -> vm.update { it.copy(serial = c) } }
        }

        if (web != null) {
            ProtocolHeader("Web") { vm.update { it.copy(web = null) } }
            WebSection(
                draft = web,
                webOnly = sections == 1,
                hosts = state.hosts.filter { it.id != draft.id && it.protocol.equals("ssh", true) },
                networks = rememberVpnNetworks(repo, draft.vaultId),
                inheritedTransportId = state.inherited?.transportId,
                onChange = { w -> vm.update { it.copy(web = w) } },
            )
        }

        if (draft.ssh && docker != null) {
            ProtocolHeader("Docker") { vm.update { it.copy(docker = null) } }
            DockerSection(docker) { d -> vm.update { it.copy(docker = d) } }
        }

        if (sections == 0) {
            Text(
                stringResource(R.string.no_sections_hint),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(top = 12.dp),
            )
        }
        if (!draft.ssh || telnet == null || rdp == null || webdav == null || s3 == null || web == null || serial == null || docker == null) {
            Row(Modifier.padding(top = 12.dp).horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (!draft.ssh) {
                    TextButton(onClick = { vm.update { it.copy(ssh = true) } }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_ssh))
                    }
                }
                if (telnet == null) {
                    TextButton(onClick = { vm.update { it.copy(telnet = TelnetDraft(port = null, username = "", password = null, identityId = null, hasPassword = false)) } }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_telnet))
                    }
                }
                if (rdp == null) {
                    TextButton(onClick = { vm.update { it.copy(rdp = emptyRdpDraft()) } }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_rdp))
                    }
                }
                if (webdav == null) {
                    TextButton(onClick = { vm.update { it.copy(webdav = emptyWebDavDraft()) } }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_webdav))
                    }
                }
                if (s3 == null) {
                    TextButton(onClick = { vm.update { it.copy(s3 = emptyS3Draft()) } }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_s3))
                    }
                }
                if (web == null) {
                    TextButton(onClick = { vm.update { it.copy(web = WebDraft(transportId = null, viaHostId = null)) } }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_web))
                    }
                }
                if (serial == null) {
                    TextButton(onClick = { vm.update { it.copy(serial = emptySerialDraft()) } }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_serial_console))
                    }
                }
                if (draft.ssh && docker == null) {
                    TextButton(onClick = { vm.update { it.copy(docker = DockerDraft(source = "api", socket = null, sudo = false, project = null)) } }) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_docker))
                    }
                }
            }
        }

        if (draft.ssh || webdav != null) {
            Spacer(Modifier.height(12.dp))
            FilesSection(state, draft, vm, files)
        }

        if (draft.ssh || draft.telnet != null || draft.webdav != null) {
            Spacer(Modifier.height(12.dp))
            SectionCard { ConnectionSection(state, draft, vm, rememberVpnNetworks(repo, draft.vaultId)) }
        }

        draft.id?.let { id -> RecentConnections(repo, id) }


        Row(
            Modifier
                .fillMaxWidth()
                .clickable { more = !more }
                .padding(vertical = 16.dp, horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(if (more) stringResource(R.string.hide_advanced) else stringResource(R.string.show_advanced), color = MaterialTheme.colorScheme.primary)
            Icon(
                if (more) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        }

        if (more) {
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    IpVersionRow(draft.ipVersion) { v -> vm.update { it.copy(ipVersion = v) } }
                    FormField(
                        draft.keepAliveInterval?.toString() ?: "",
                        { v -> vm.update { it.copy(keepAliveInterval = v.filter(Char::isDigit).take(5).toUIntOrNull()) } },
                        stringResource(R.string.keep_alive_interval_seconds),
                        placeholder = stringResource(R.string.app_default),
                        keyboard = KeyboardType.Number,
                    )
                    FormField(
                        draft.timeout?.toString() ?: "",
                        { v -> vm.update { it.copy(timeout = v.filter(Char::isDigit).take(4).toUIntOrNull()) } },
                        stringResource(R.string.connection_timeout_seconds),
                        placeholder = stringResource(R.string.app_default),
                        keyboard = KeyboardType.Number,
                    )
                }
                RowDivider()
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(stringResource(R.string.environment_variables), style = MaterialTheme.typography.labelLarge)
                    draft.envVariables.forEachIndexed { i, env ->
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = env.name,
                                onValueChange = { vm.setEnv(i, it, env.value) },
                                label = { Text(stringResource(R.string.name)) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, autoCorrectEnabled = false),
                            )
                            OutlinedTextField(
                                value = env.value,
                                onValueChange = { vm.setEnv(i, env.name, it) },
                                label = { Text(stringResource(R.string.value_)) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                            )
                            IconButton(onClick = { vm.removeEnv(i) }) { Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.remove_2)) }
                        }
                    }
                    TextButton(onClick = vm::addEnv) {
                        Icon(Icons.Filled.Add, contentDescription = null)
                        Text(stringResource(R.string.add_variable))
                    }
                }
                RowDivider()
                Column(Modifier.padding(16.dp)) {
                    OutlinedTextField(
                        value = draft.notes,
                        onValueChange = { v -> vm.update { it.copy(notes = v) } },
                        label = { Text(stringResource(R.string.notes)) },
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
        Spacer(Modifier.height(32.dp))
    }

    if (iconPicker) {
        IconPickerSheet(
            selected = draft.icon,
            automaticLabel = stringResource(R.string.icon_automatic),
            onPick = { id -> vm.update { it.copy(icon = id) }; iconPicker = false },
            onDismiss = { iconPicker = false },
            color = draft.color,
            onColor = { c -> vm.update { it.copy(color = c) } },
        )
    }
    if (groupPicker) {
        GroupPickerDialog(
            title = stringResource(R.string.group),
            groups = state.groups,
            current = draft.groupId,
            onPick = { vm.setGroup(it); groupPicker = false },
            onDismiss = { groupPicker = false },
        )
    }
    if (tagPicker) {
        TagPickerDialog(
            tags = state.tags,
            selected = draft.tagIds.toSet(),
            onToggle = vm::toggleTag,
            onCreate = vm::createTag,
            onDismiss = { tagPicker = false },
        )
    }
}

@Composable
private fun SshSection(
    state: HostEditorState,
    draft: HostDraft,
    vm: HostEditorViewModel,
    inherited: InheritedInfo?,
    identity: IdentityItem?,
) {
    SectionCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            FormField(
                draft.port?.toString() ?: "",
                { v -> vm.update { it.copy(port = v.filter(Char::isDigit).take(5).toUIntOrNull()?.takeIf { p -> p in 1u..65535u }?.toUShort()) } },
                stringResource(R.string.port),
                placeholder = inherited?.port?.toString() ?: "22",
                keyboard = KeyboardType.Number,
            )
            IdentityRow(state, draft, onPick = { id -> vm.update { it.copy(identityId = id) } })
            AdminIdentityRow(state, draft, onPick = { id -> vm.update { it.copy(adminIdentityId = id) } })
            if (identity == null) {
                FormField(
                    draft.username,
                    { v -> vm.update { it.copy(username = v) } },
                    stringResource(R.string.username),
                    placeholder = inherited?.username ?: if (draft.sshId || inherited?.sshId == true) stringResource(R.string.ssh_id_handle) else stringResource(R.string.asked_on_connect),
                )
                PasswordField(
                                        password = draft.password,
                    hasPassword = draft.hasPassword,
                    inheritedHint = inherited?.hasPassword == true,
                    onChange = { v -> vm.update { it.copy(password = v) } },
                )
                PasswordField(
                    password = draft.totpSecret,
                    hasPassword = draft.hasTotp,
                    inheritedHint = inherited?.hasTotp == true,
                    onChange = { v -> vm.update { it.copy(totpSecret = v) } },
                    label = stringResource(R.string.totp_secret),
                    savedLabel = stringResource(R.string.totp_secret_saved),
                )
                KeyRow(state, draft, onPick = { id -> vm.update { it.copy(sshKeyId = id) } })
                SshIdRows(
                    sshId = draft.sshId,
                    keyType = draft.sshIdKeyType,
                    onSshId = { v -> vm.update { it.copy(sshId = v) } },
                    onKeyType = { v -> vm.update { it.copy(sshIdKeyType = v) } },
                    usernameHint = draft.username.isBlank() && inherited?.username.isNullOrBlank(),
                )
            } else {
                Text(
                    if (identity.sshId) {
                        stringResource(R.string.username_password_key_and_ssh_id_come_from, identity.label)
                    } else {
                        stringResource(R.string.username_password_and_key_come_from_the_identity, identity.label)
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        RowDivider()
        SwitchRow(
            title = stringResource(R.string.agent_forwarding),
            checked = draft.agentForwarding,
            onCheckedChange = { v -> vm.update { it.copy(agentForwarding = v) } },
        )
        RowDivider()
        SwitchRow(
            title = stringResource(R.string.forward_x11),
            subtitle = stringResource(R.string.forward_x11_mobile_hint),
            checked = draft.forwardX11,
            onCheckedChange = { v -> vm.update { it.copy(forwardX11 = v) } },
        )
        RowDivider()
        SwitchRow(
            title = "Mosh",
            subtitle = stringResource(R.string.roaming_udp_session_ssh_only_starts_mosh_server),
            checked = draft.useMosh,
            onCheckedChange = { v -> vm.update { it.copy(useMosh = v) } },
        )
        if (draft.useMosh) {
            Box(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp)) {
                FormField(
                    draft.moshServerCommand ?: "",
                    { v -> vm.update { it.copy(moshServerCommand = v.takeIf { c -> c.isNotBlank() }) } },
                    stringResource(R.string.mosh_server_command),
                    placeholder = remember { moshDefaultServerCommand() },
                )
            }
        }
        RowDivider()
        Box(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            CodingAgentRow(state, draft, onPick = vm::setCodingAgent)
        }
        if (state.snippets.isNotEmpty() || draft.startupSnippetId != null) {
            RowDivider()
            Box(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
                StartupSnippetRow(state, draft, onPick = { id -> vm.update { it.copy(startupSnippetId = id) } })
            }
        }
        RowDivider()
        Box(Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            ShellIntegrationRow(draft.shellIntegration) { v -> vm.update { it.copy(shellIntegration = v) } }
        }
        RowDivider()
        ServerKeySection(state, draft, vm, inherited)
    }
}

/**
 * Server keys pinned for `address:port`, grouped by the vault holding them.
 * Team-vault pins sync to every member, so an admin can hand out the trusted
 * fingerprint before anyone connects; a key contradicting any pin is refused.
 */
@Composable
private fun ServerKeySection(state: HostEditorState, draft: HostDraft, vm: HostEditorViewModel, inherited: InheritedInfo?) {
    val host = draft.address.trim()
    val port = draft.port ?: inherited?.port ?: 22u
    val vault = state.vaults.firstOrNull { it.id == draft.vaultId }
    val isTeam = vault?.kind == VaultKind.TEAM
    val canWrite = vault?.access != VaultAccess.VIEW
    var paste by remember { mutableStateOf(false) }
    var line by remember { mutableStateOf("") }
    LaunchedEffect(host, port) { vm.loadHostKeyPins(host, port) }

    val here = state.hostKeyPins.filter { it.vaultId == draft.vaultId }
    val elsewhere = state.hostKeyPins.filter { it.vaultId != draft.vaultId }
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.server_key), style = MaterialTheme.typography.labelLarge)
        Text(
            when {
                host.isEmpty() -> stringResource(R.string.server_key_enter_address)
                state.hostKeyPins.isEmpty() -> stringResource(R.string.server_key_not_pinned)
                isTeam -> stringResource(R.string.server_key_team_hint)
                else -> stringResource(R.string.server_key_local_hint)
            },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        here.forEach { p ->
            PinRow(
                pin = p,
                where = if (isTeam) stringResource(R.string.server_key_where_team) else null,
                onRemove = if (canWrite) ({ vm.unpinHostKey(p.id, host, port) }) else null,
                enabled = !state.hostKeyPinsBusy,
            )
        }
        elsewhere.forEach { p ->
            val other = state.vaults.firstOrNull { it.id == p.vaultId }
            PinRow(
                pin = p,
                where = when (other?.kind) {
                    null -> stringResource(R.string.server_key_where_other)
                    VaultKind.LOCAL -> stringResource(R.string.server_key_where_device)
                    else -> other.name
                },
                onRemove = null,
                enabled = !state.hostKeyPinsBusy,
            )
        }
        state.hostKeyPinError?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
        if (canWrite && host.isNotEmpty()) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                if (elsewhere.isNotEmpty()) {
                    TextButton(enabled = !state.hostKeyPinsBusy, onClick = { vm.pinHostKey(host, port, null) }) {
                        Text(if (isTeam) stringResource(R.string.server_key_pin_for_team) else stringResource(R.string.server_key_pin_here))
                    }
                }
                TextButton(enabled = !state.hostKeyPinsBusy, onClick = { paste = !paste }) {
                    Text(if (paste) stringResource(R.string.cancel) else stringResource(R.string.server_key_paste))
                }
            }
        }
        if (paste) {
            OutlinedTextField(
                value = line,
                onValueChange = { line = it },
                label = { Text(stringResource(R.string.server_key_public_key)) },
                placeholder = { Text("ssh-ed25519 AAAA…") },
                minLines = 2,
                modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace),
            )
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(
                    enabled = !state.hostKeyPinsBusy && line.isNotBlank(),
                    onClick = {
                        vm.pinHostKey(host, port, line)
                        paste = false
                        line = ""
                    },
                ) { Text(stringResource(R.string.server_key_pin)) }
            }
        }
    }
}

@Composable
private fun PinRow(pin: HostKeyPinItem, where: String?, onRemove: (() -> Unit)?, enabled: Boolean) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Column(Modifier.weight(1f)) {
            Text(
                pin.fingerprint,
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                listOfNotNull(pin.keyType, where).joinToString(" · "),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (onRemove != null) {
            IconButton(onClick = onRemove, enabled = enabled) {
                Icon(Icons.Filled.Delete, contentDescription = stringResource(R.string.server_key_unpin))
            }
        }
    }
}

/**
 * Per-host opt-in for the system file picker. The Settings switch stays the
 * master: a host is listed only when both are on.
 */
@Composable
private fun FilesSection(state: HostEditorState, draft: HostDraft, vm: HostEditorViewModel, files: FilesIntegration?) {
    val filesEnabled = files?.enabled?.collectAsStateWithLifecycle()?.value ?: true
    SectionCard {
        SwitchRow(
            title = stringResource(R.string.show_in_files),
            subtitle = if (filesEnabled) {
                stringResource(R.string.show_in_files_summary)
            } else {
                stringResource(R.string.show_in_files_disabled_summary)
            },
            checked = draft.filesProvider,
            onCheckedChange = { v -> vm.update { it.copy(filesProvider = v) } },
        )
        val fc = state.fileCache
        if (fc != null && fc.allowed) {
            RowDivider()
            SwitchRow(
                title = stringResource(R.string.keep_local_copies),
                subtitle = stringResource(R.string.keep_local_copies_summary),
                checked = fc.enabled,
                onCheckedChange = { v -> vm.updateFileCache { it.copy(enabled = v) } },
            )
            if (fc.enabled) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    FormField(
                        fc.maxFileMib.toString(),
                        { v -> v.filter(Char::isDigit).take(6).toUIntOrNull()?.let { n -> vm.updateFileCache { it.copy(maxFileMib = n) } } },
                        stringResource(R.string.local_copies_max_file_mib),
                        keyboard = KeyboardType.Number,
                    )
                    FormField(
                        fc.maxTotalMib.toString(),
                        { v -> v.filter(Char::isDigit).take(7).toUIntOrNull()?.let { n -> vm.updateFileCache { it.copy(maxTotalMib = n) } } },
                        stringResource(R.string.local_copies_max_total_mib),
                        keyboard = KeyboardType.Number,
                    )
                    PathListField(
                        fc.includePaths,
                        { v -> vm.updateFileCache { it.copy(includePaths = v) } },
                        stringResource(R.string.local_copies_include_paths),
                        placeholder = "/var/www\n/home/me/docs",
                    )
                    PathListField(
                        fc.excludePaths,
                        { v -> vm.updateFileCache { it.copy(excludePaths = v) } },
                        stringResource(R.string.local_copies_exclude_paths),
                        placeholder = "/home/me/.ssh",
                    )
                }
                SwitchRow(
                    title = stringResource(R.string.local_copies_serve_in_files),
                    subtitle = stringResource(R.string.local_copies_serve_in_files_summary),
                    checked = fc.serveOfflineWithoutAsking,
                    onCheckedChange = { v -> vm.updateFileCache { it.copy(serveOfflineWithoutAsking = v) } },
                )
            }
        }
    }
}

/**
 * One path per line. The text is kept as typed (a half-written line or a
 * blank one stays), only the parsed list goes to the draft; commas are part
 * of a path, not a separator.
 */
@Composable
private fun PathListField(paths: List<String>, onChange: (List<String>) -> Unit, label: String, placeholder: String) {
    var text by remember(paths) {
        mutableStateOf(paths.joinToString("\n").takeIf { it.isNotEmpty() })
    }
    FormField(
        text ?: paths.joinToString("\n"),
        { v ->
            text = v
            onChange(v.lines().map { it.trim() }.filter { it.isNotEmpty() })
        },
        label,
        placeholder = placeholder,
        singleLine = false,
    )
}

@Composable
private fun CodingAgentRow(state: HostEditorState, draft: HostDraft, onPick: (String?) -> Unit) {
    val current = CodingAgents.selected(state.snippets, draft.startupSnippetId)
    PickerRow(
        label = stringResource(R.string.ai_coding_agent),
        value = current?.name ?: stringResource(R.string.none),
        options = listOf<Pair<String?, String>>(null to stringResource(R.string.none)) + CodingAgents.presets.map { it.id to it.name },
        selected = current?.id,
        onPick = onPick,
        empty = null,
    )
}

@Composable
private fun StartupSnippetRow(state: HostEditorState, draft: HostDraft, onPick: (String?) -> Unit) {
    val snippet = state.snippets.firstOrNull { it.id == draft.startupSnippetId }
    PickerRow(
        label = stringResource(R.string.startup_snippet),
        value = snippet?.label ?: if (draft.startupSnippetId != null) stringResource(R.string.unknown_snippet) else stringResource(R.string.none),
        options = listOf<Pair<String?, String>>(null to stringResource(R.string.none)) + state.snippets.map { it.id to it.label },
        selected = draft.startupSnippetId,
        onPick = onPick,
        empty = null,
    )
}

/** `http(s)://address[:port]/path/` the way the core builds it from the section. */
private fun webdavLink(address: String, w: WebDavDraft): String {
    val scheme = if (w.http) "http" else "https"
    val port = w.port?.let { ":$it" } ?: ""
    val path = "/" + w.path.trim().trim('/')
    return "$scheme://$address$port${if (path == "/") "/" else "$path/"}"
}

/** `host[:port]/bucket/prefix/` the way the core shows an S3 section. */
private fun s3Link(address: String, s: S3Draft): String {
    val port = s.port?.let { ":$it" } ?: ""
    val prefix = s.prefix.trim().trim('/')
    return "$address$port/${s.bucket.trim()}/" + if (prefix.isEmpty()) "" else "$prefix/"
}

/** TLS name override, private CA and pinned fingerprint of an S3 section. */
@Composable
private fun S3TlsBlock(vm: HostEditorViewModel, s3: S3Draft) {
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.webdav_tls), style = MaterialTheme.typography.titleSmall)
        FormField(
            s3.tlsServerName ?: "",
            { v -> vm.updateS3 { it.copy(tlsServerName = v.trim().ifEmpty { null }) } },
            stringResource(R.string.webdav_tls_server_name),
            placeholder = "s3.internal",
            keyboard = KeyboardType.Uri,
        )
        Text(stringResource(R.string.webdav_tls_server_name_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(stringResource(R.string.webdav_ca_certificate), style = MaterialTheme.typography.bodyMedium)
        KeyTextArea(
            value = s3.caCertificate ?: "",
            onChange = { v -> vm.updateS3 { it.copy(caCertificate = v.ifBlank { null }) } },
            placeholder = stringResource(R.string.begin_certificate_placeholder),
            minLines = 3,
        )
        Text(stringResource(R.string.webdav_ca_certificate_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        FormField(
            s3.certificateFingerprint ?: "",
            { v -> vm.updateS3 { it.copy(certificateFingerprint = v.trim().ifEmpty { null }) } },
            stringResource(R.string.certificate_fingerprint_sha_256),
            placeholder = "aa:bb:cc:…",
            keyboard = KeyboardType.Ascii,
        )
        Text(stringResource(R.string.webdav_fingerprint_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

private fun hasAdvanced(d: HostDraft) =
    d.envVariables.isNotEmpty() || d.keepAliveInterval != null || d.timeout != null || d.notes.isNotBlank() || d.ipVersion != "auto" ||
        d.hostChainId != null || d.proxyId != null || d.colorScheme != null || d.charset != null || d.backspace != null ||
        d.shellIntegration != null

private fun tagSummary(draft: HostDraft, tags: List<TagItem>): String {
    val labels = draft.tagIds.mapNotNull { id -> tags.firstOrNull { it.id == id }?.label }
    return when {
        labels.isEmpty() -> str(R.string.none)
        labels.size <= 2 -> labels.joinToString(", ")
        else -> "${labels.take(2).joinToString(", ")} +${labels.size - 2}"
    }
}

/** Section title with an optional "Remove" for the protocol it heads. */
@Composable
private fun ProtocolHeader(title: String, onRemove: () -> Unit) {
    // Every section can go, the last one too: a host may have none yet.
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.weight(1f)) { SectionLabel(title) }
        TextButton(onClick = onRemove) { Text(stringResource(R.string.remove_2)) }
    }
}

/**
 * Password editor over the draft convention: `null` keeps the stored secret
 * ([hasPassword]), `""` clears it, anything else replaces it.
 */
/** Set by the open editor so every [PasswordField] asks the team policy before revealing. */
private var revealCheck: suspend () -> Boolean = { true }

@Composable
private fun PasswordField(
    password: String?,
    hasPassword: Boolean,
    inheritedHint: Boolean,
    onChange: (String?) -> Unit,
    label: String = stringResource(R.string.password),
    savedLabel: String = stringResource(R.string.password_saved),
    /** Team permission check before the secret is shown (client-enforced `secrets.reveal`). */
    reveal: suspend () -> Boolean = { revealCheck() },
) {
    var visible by remember { mutableStateOf(false) }
    val revealScope = rememberCoroutineScope()
    val stored = password == null && hasPassword
    FormField(
        value = password ?: "",
        onChange = { onChange(it) },
        label = if (stored) savedLabel else label,
        placeholder = when {
            stored -> "••••••••"
            inheritedHint -> stringResource(R.string.inherited_from_group)
            else -> null
        },
        keyboard = KeyboardType.Password,
        visual = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        trailing = {
            Row {
                if (hasPassword) {
                    TextButton(onClick = { onChange(if (stored) "" else null) }) {
                        Text(if (stored) stringResource(R.string.clear) else stringResource(R.string.keep_saved))
                    }
                }
                IconButton(onClick = {
                    if (visible) visible = false
                    else revealScope.launch { if (reveal()) visible = true }
                }) {
                    Icon(
                        if (visible) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                        contentDescription = if (visible) stringResource(R.string.hide_password) else stringResource(R.string.show_password),
                    )
                }
            }
        },
    )
}

@Composable
private fun WebDavAuthRow(auth: String, onPick: (String) -> Unit) {
    val modes = listOf(
        WEBDAV_AUTH_PASSWORD to stringResource(R.string.webdav_auth_password),
        WEBDAV_AUTH_TOKEN to stringResource(R.string.webdav_auth_token),
    )
    SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
        modes.forEachIndexed { i, (mode, title) ->
            SegmentedButton(
                selected = auth == mode,
                onClick = { onPick(mode) },
                shape = SegmentedButtonDefaults.itemShape(index = i, count = modes.size),
            ) { SegmentedLabel(title) }
        }
    }
}

/**
 * mTLS client certificate of a WebDAV section. Follows the draft convention:
 * `clientCertificate == null` keeps the stored pair ([WebDavDraft.clientCertificateFingerprint]
 * says whether there is one), `""` removes it, PEM text replaces it.
 */
@Composable
private fun TlsBlock(vm: HostEditorViewModel, webdav: WebDavDraft) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val pickPem = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            runCatching { readTextFile(context, uri) }
                .onSuccess { text -> vm.updateWebdav { it.copy(caCertificate = text.trim().ifEmpty { null }) } }
                .onFailure { vm.showError(it.message ?: str(R.string.could_not_read_the_file)) }
        }
    }
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.webdav_tls), style = MaterialTheme.typography.titleSmall)
        FormField(
            webdav.tlsServerName ?: "",
            { v -> vm.updateWebdav { it.copy(tlsServerName = v.trim().ifEmpty { null }) } },
            stringResource(R.string.webdav_tls_server_name),
            placeholder = "dav.internal",
            keyboard = KeyboardType.Uri,
        )
        Text(
            stringResource(R.string.webdav_tls_server_name_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(stringResource(R.string.webdav_ca_certificate), style = MaterialTheme.typography.bodyMedium)
        KeyTextArea(
            value = webdav.caCertificate ?: "",
            onChange = { v -> vm.updateWebdav { it.copy(caCertificate = v.ifBlank { null }) } },
            placeholder = stringResource(R.string.begin_certificate_placeholder),
            minLines = 3,
        )
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = {
                pasteText(context)?.let { text -> vm.updateWebdav { it.copy(caCertificate = text.trim().ifEmpty { null }) } }
                    ?: vm.showError(str(R.string.clipboard_is_empty))
            }) {
                Icon(Icons.Filled.ContentPaste, contentDescription = null, Modifier.height(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.paste))
            }
            TextButton(onClick = { pickPem.launch(arrayOf("*/*")) }) {
                Icon(Icons.Filled.FolderOpen, contentDescription = null, Modifier.height(18.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.open_pem_file))
            }
        }
        Text(
            stringResource(R.string.webdav_ca_certificate_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        FormField(
            webdav.certificateFingerprint ?: "",
            { v -> vm.updateWebdav { it.copy(certificateFingerprint = v.ifBlank { null }) } },
            stringResource(R.string.certificate_fingerprint_sha_256),
            placeholder = stringResource(R.string.system_trust_roots),
            keyboard = KeyboardType.Ascii,
        )
        Text(
            stringResource(R.string.webdav_fingerprint_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ClientCertificateBlock(vm: HostEditorViewModel, state: HostEditorState, webdav: WebDavDraft) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val saved = webdav.clientCertificateFingerprint
    val editing = webdav.clientCertificate != null
    val pickPem = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            runCatching { readTextFile(context, uri) }
                .onSuccess(vm::importClientPem)
                .onFailure { vm.showError(it.message ?: str(R.string.could_not_read_the_file)) }
        }
    }

    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.webdav_client_certificate), style = MaterialTheme.typography.titleSmall)
        when {
            !editing && saved != null -> {
                Text(stringResource(R.string.webdav_client_certificate_saved), style = MaterialTheme.typography.bodyMedium)
                Text(saved, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { vm.updateWebdav { it.copy(clientCertificate = "", clientKey = null) } }) { Text(stringResource(R.string.replace)) }
                    TextButton(onClick = { vm.updateWebdav { it.copy(clientCertificate = "", clientKey = "") } }) { Text(stringResource(R.string.remove_2)) }
                }
            }
            !editing -> {
                Text(
                    stringResource(R.string.webdav_client_certificate_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                TextButton(onClick = { vm.updateWebdav { it.copy(clientCertificate = "", clientKey = "") } }) {
                    Icon(Icons.Filled.Add, contentDescription = null)
                    Text(stringResource(R.string.add_client_certificate))
                }
            }
            else -> {
                KeyTextArea(
                    value = webdav.clientCertificate ?: "",
                    onChange = { v -> vm.updateWebdav { it.copy(clientCertificate = v) } },
                    placeholder = stringResource(R.string.begin_certificate_placeholder),
                    minLines = 3,
                )
                KeyTextArea(
                    value = webdav.clientKey ?: "",
                    onChange = { v -> vm.updateWebdav { it.copy(clientKey = v) } },
                    placeholder = if (saved != null && webdav.clientKey == null) stringResource(R.string.webdav_client_key_kept) else stringResource(R.string.begin_private_key_placeholder),
                    minLines = 3,
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { pasteText(context)?.let(vm::importClientPem) ?: vm.showError(str(R.string.clipboard_is_empty)) }) {
                        Icon(Icons.Filled.ContentPaste, contentDescription = null, Modifier.height(18.dp))
                        Text(stringResource(R.string.paste))
                    }
                    TextButton(onClick = { pickPem.launch(arrayOf("*/*")) }) {
                        Icon(Icons.Filled.FolderOpen, contentDescription = null, Modifier.height(18.dp))
                        Text(stringResource(R.string.open_file))
                    }
                    TextButton(onClick = { vm.updateWebdav { it.copy(clientCertificate = null, clientKey = null) } }) {
                        Text(if (saved != null) stringResource(R.string.keep_saved) else stringResource(R.string.cancel))
                    }
                }
                val fingerprint = state.clientCertificateFingerprint
                val error = state.clientCertificateError
                when {
                    fingerprint != null -> Text(
                        stringResource(R.string.webdav_client_certificate_ok, fingerprint),
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    error != null -> Text(error, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    webdav.clientCertificate.isNullOrBlank() && saved != null -> Text(
                        stringResource(R.string.webdav_client_certificate_will_be_removed),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    stringResource(R.string.webdav_client_certificate_storage_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun KeyRow(state: HostEditorState, draft: HostDraft, onPick: (String?) -> Unit) {
    val key = state.keys.firstOrNull { it.id == draft.sshKeyId }
    PickerRow(
        label = stringResource(R.string.key),
        value = key?.label ?: state.inherited?.sshKeyLabel?.let { stringResource(R.string.inherited, it) } ?: stringResource(R.string.none),
        options = listOf<Pair<String?, String>>(null to stringResource(R.string.none)) + state.keys.map { it.id to "${it.label} · ${it.keyType}" },
        selected = draft.sshKeyId,
        onPick = onPick,
        empty = stringResource(R.string.no_keys_in_this_vault_yet_add_one),
    )
}

@Composable
private fun IdentityRow(state: HostEditorState, draft: HostDraft, onPick: (String?) -> Unit) {
    if (state.identities.isEmpty() && draft.identityId == null) return
    val identity = state.identities.firstOrNull { it.id == draft.identityId }
    PickerRow(
        label = stringResource(R.string.identity),
        value = identity?.label ?: state.inherited?.identityLabel?.let { stringResource(R.string.inherited, it) } ?: stringResource(R.string.none),
        options = listOf<Pair<String?, String>>(null to stringResource(R.string.none)) + state.identities.map { it.id to "${it.label} · ${it.username}" },
        selected = draft.identityId,
        onPick = onPick,
        empty = null,
    )
}

/** The team's admin credential: only "Connect as admin" in the host menu uses it. */
@Composable
private fun AdminIdentityRow(state: HostEditorState, draft: HostDraft, onPick: (String?) -> Unit) {
    val admins = state.identities.filter { it.isAdmin }
    if (admins.isEmpty() && draft.adminIdentityId == null) return
    val current = admins.firstOrNull { it.id == draft.adminIdentityId }
    PickerRow(
        label = stringResource(R.string.admin_credential),
        value = current?.label ?: stringResource(R.string.none),
        options = listOf<Pair<String?, String>>(null to stringResource(R.string.none)) + admins.map { it.id to "${it.label} · ${it.username}" },
        selected = draft.adminIdentityId,
        onPick = onPick,
        empty = null,
    )
}

@Composable
private fun IpVersionRow(value: String, onPick: (String) -> Unit) {
    // Same stored values as desktop, iOS and Labterm Web; the core maps
    // "auto" to the empty string. Auto races both families, IPv6 first.
    val options = listOf(
        "auto" to stringResource(R.string.ip_version_auto),
        "prefer4" to stringResource(R.string.ip_version_prefer4),
        "prefer6" to stringResource(R.string.ip_version_prefer6),
        "4" to stringResource(R.string.ipv4_only),
        "6" to stringResource(R.string.ipv6_only),
    )
    PickerRow(
        label = stringResource(R.string.ip_version),
        value = options.firstOrNull { it.first == value }?.second ?: value,
        options = options.map { it.first to it.second },
        selected = value,
        onPick = { onPick(it ?: "auto") },
        empty = null,
    )
}

/**
 * Per-host override of the desktop's shell integration (OSC 133 hooks typed
 * after login): follow the app setting, always on, or off for routers, jump
 * hosts and hosts whose session is a program rather than a shell.
 */
@Composable
private fun ShellIntegrationRow(value: Boolean?, onPick: (Boolean?) -> Unit) {
    val options = listOf(
        "follow" to stringResource(R.string.host_shell_integration_follow),
        "on" to stringResource(R.string.host_shell_integration_on),
        "off" to stringResource(R.string.host_shell_integration_off),
    )
    val key = when (value) { null -> "follow"; true -> "on"; false -> "off" }
    PickerRow(
        label = stringResource(R.string.host_shell_integration),
        value = options.first { it.first == key }.second,
        options = options,
        selected = key,
        onPick = { onPick(when (it) { "on" -> true; "off" -> false; else -> null }) },
        empty = null,
    )
}

@Composable
private fun VaultRow(vaults: List<VaultInfo>, selected: String, onSelect: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxWidth()) {
        ListRow(
            title = vaults.firstOrNull { it.id == selected }?.let { vaultLabel(it) } ?: stringResource(R.string.vault),
            subtitle = stringResource(R.string.vault),
            modifier = Modifier.clickable { open = true },
        ) { Icon(Icons.Filled.ArrowDropDown, contentDescription = stringResource(R.string.choose_vault)) }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            vaults.forEach { v ->
                DropdownMenuItem(text = { Text(vaultLabel(v)) }, onClick = { onSelect(v.id); open = false })
            }
        }
    }
}

@Composable
private fun TagPickerDialog(
    tags: List<TagItem>,
    selected: Set<String>,
    onToggle: (String) -> Unit,
    onCreate: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var newTag by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.tags)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (tags.isEmpty()) {
                    Text(stringResource(R.string.no_tags_yet), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                tags.sortedBy { it.label.lowercase() }.forEach { tag ->
                    Row(
                        Modifier.fillMaxWidth().clickable { onToggle(tag.id) },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = tag.id in selected, onCheckedChange = { onToggle(tag.id) })
                        Text(tag.label, Modifier.weight(1f))
                        Text("${tag.hosts}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = newTag,
                    onValueChange = { newTag = it },
                    label = { Text(stringResource(R.string.new_tag)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    trailingIcon = {
                        IconButton(
                            onClick = { onCreate(newTag); newTag = "" },
                            enabled = newTag.isNotBlank(),
                        ) { Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.add_tag)) }
                    },
                )
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.done)) } },
    )
}

/** The Docker section: how the read-only Docker dashboard reads this host (through its SSH section). */
@Composable
private fun DockerSection(draft: DockerDraft, onChange: (DockerDraft) -> Unit) {
    SectionCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                stringResource(R.string.docker_section_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val sources = listOf<Pair<String?, String>>(
                "api" to stringResource(R.string.docker_source_api),
                "cli" to stringResource(R.string.docker_source_cli),
            )
            val source = if (draft.source == "cli") "cli" else "api"
            PickerRow(
                label = stringResource(R.string.docker_source),
                value = sources.first { it.first == source }.second,
                options = sources,
                selected = source,
                onPick = { v -> onChange(draft.copy(source = v ?: "api")) },
                empty = null,
            )
            if (source == "api") {
                FormField(
                    draft.socket ?: "",
                    { v -> onChange(draft.copy(socket = v.trim().take(256).ifEmpty { null })) },
                    stringResource(R.string.docker_socket),
                    placeholder = "/var/run/docker.sock",
                )
            } else {
                SwitchRow(
                    title = stringResource(R.string.docker_sudo),
                    subtitle = stringResource(R.string.docker_sudo_hint),
                    checked = draft.sudo,
                    onCheckedChange = { v -> onChange(draft.copy(sudo = v)) },
                )
            }
            FormField(
                draft.project ?: "",
                { v -> onChange(draft.copy(project = v.trim().lowercase().take(128).ifEmpty { null })) },
                stringResource(R.string.docker_project),
                placeholder = stringResource(R.string.docker_project_all),
            )
        }
    }
}

private fun emptyRdpDraft() = RdpDraft(
    port = null,
    username = "",
    password = null,
    domain = null,
    identityId = null,
    hasPassword = false,
    transportId = null,
    viaHostId = null,
    viaSsh = false,
    security = "",
    width = null,
    height = null,
    certPins = emptyList(),
)

private fun desktopSize(v: String): UShort? =
    v.filter(Char::isDigit).take(4).toIntOrNull()?.coerceAtMost(8192)?.toUShort()

/**
 * The RDP section: port, login, security, size and the way in. The viewer is
 * on the desktop app for now; certificates are confirmed there on first use.
 */
@Composable
private fun RdpSection(
    draft: RdpDraft,
    hasSsh: Boolean,
    hosts: List<HostItem>,
    networks: List<TransportItem>,
    inheritedTransportId: String?,
    onChange: (RdpDraft) -> Unit,
) {
    SectionCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                stringResource(R.string.rdp_section_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FormField(
                draft.port?.toString() ?: "",
                { v -> onChange(draft.copy(port = v.filter(Char::isDigit).take(5).toIntOrNull()?.takeIf { p -> p in 1..65535 }?.toUShort())) },
                stringResource(R.string.port),
                placeholder = "3389",
                keyboard = KeyboardType.Number,
            )
            FormField(draft.username, { v -> onChange(draft.copy(username = v)) }, stringResource(R.string.username))
            PasswordField(
                password = draft.password,
                hasPassword = draft.hasPassword,
                inheritedHint = false,
                onChange = { v -> onChange(draft.copy(password = v)) },
            )
            FormField(
                draft.domain ?: "",
                { v -> onChange(draft.copy(domain = v)) },
                stringResource(R.string.rdp_domain),
                placeholder = stringResource(R.string.none),
            )
            Text(
                stringResource(R.string.rdp_domain_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val securities = listOf<Pair<String?, String>>(
                "" to stringResource(R.string.rdp_security_auto),
                "nla" to stringResource(R.string.rdp_security_nla),
                "tls" to stringResource(R.string.rdp_security_tls),
            )
            PickerRow(
                label = stringResource(R.string.rdp_security),
                value = securities.labelOf(draft.security),
                options = securities,
                selected = draft.security,
                onPick = { v -> onChange(draft.copy(security = v ?: "")) },
                empty = null,
            )
            FormField(
                draft.width?.toString() ?: "",
                { v -> onChange(draft.copy(width = desktopSize(v))) },
                stringResource(R.string.rdp_width),
                keyboard = KeyboardType.Number,
            )
            FormField(
                draft.height?.toString() ?: "",
                { v -> onChange(draft.copy(height = desktopSize(v))) },
                stringResource(R.string.rdp_height),
                keyboard = KeyboardType.Number,
            )
            Text(
                stringResource(R.string.rdp_size_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (hasSsh) {
                SwitchRow(
                    title = stringResource(R.string.rdp_via_own_ssh),
                    checked = draft.viaSsh,
                    onCheckedChange = { on -> onChange(draft.copy(viaSsh = on, viaHostId = if (on) null else draft.viaHostId)) },
                )
            }
            if (!draft.viaSsh) {
                val options = listOf<Pair<String?, String>>(null to stringResource(R.string.none)) +
                    hosts.map { it.id to it.label.ifBlank { it.address } }
                PickerRow(
                    label = stringResource(R.string.web_through_ssh_host),
                    value = options.labelOf(draft.viaHostId),
                    options = options,
                    selected = draft.viaHostId,
                    onPick = { id -> onChange(draft.copy(viaHostId = id)) },
                    empty = null,
                )
            }
            if (!hasSsh && !draft.viaSsh && draft.viaHostId == null) {
                VpnNetworkPicker(
                    networks = networks,
                    selected = draft.transportId,
                    inheritedId = inheritedTransportId,
                    onPick = { id -> onChange(draft.copy(transportId = id)) },
                )
            }
            Text(
                stringResource(R.string.rdp_pins, draft.certPins.size),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/** The Web section: how the host's web links are reached; alone it makes a web-only host. */
@Composable
private fun WebSection(
    draft: WebDraft,
    webOnly: Boolean,
    hosts: List<HostItem>,
    networks: List<TransportItem>,
    inheritedTransportId: String?,
    onChange: (WebDraft) -> Unit,
) {
    SectionCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                stringResource(if (webOnly) R.string.web_only_hint else R.string.web_section_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val options = listOf<Pair<String?, String>>(null to stringResource(R.string.none)) +
                hosts.map { it.id to it.label.ifBlank { it.address } }
            PickerRow(
                label = stringResource(R.string.web_through_ssh_host),
                value = options.labelOf(draft.viaHostId),
                options = options,
                selected = draft.viaHostId,
                onPick = { id -> onChange(draft.copy(viaHostId = id)) },
                empty = null,
            )
            if (webOnly && draft.viaHostId == null) {
                VpnNetworkPicker(
                    networks = networks,
                    selected = draft.transportId,
                    inheritedId = inheritedTransportId,
                    onPick = { id -> onChange(draft.copy(transportId = id)) },
                )
            }
        }
    }
}

/** Most other addresses a host can have (`labterm_core::net::MAX_EXTRA_ADDRESSES`). */
private const val MAX_EXTRA_ADDRESSES = 8

/** `IPv4`, `IPv6` or `Name`, read from what was typed; null while the row is empty. */
internal fun addressKind(a: String): String? {
    val s = a.trim().removeSurrounding("[", "]")
    return when {
        s.isEmpty() -> null
        Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(s) -> "IPv4"
        s.contains(':') -> "IPv6"
        else -> "Name"
    }
}

/**
 * The host's other addresses, raced with the main one on connect. The host key is still checked
 * against the main address's pins, whichever address answers.
 */
@Composable
private fun ExtraAddressRows(value: List<String>, onChange: (List<String>) -> Unit) {
    value.forEachIndexed { i, a ->
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = a,
                onValueChange = { v -> onChange(value.toMutableList().also { it[i] = v }) },
                label = { Text(stringResource(R.string.other_ip_or_hostname)) },
                singleLine = true,
                modifier = Modifier.weight(1f),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
            )
            addressKind(a)?.let { Text(it, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            IconButton(onClick = { onChange(value.filterIndexed { j, _ -> j != i }) }) {
                Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.remove_address))
            }
        }
    }
    if (value.size < MAX_EXTRA_ADDRESSES) {
        TextButton(onClick = { onChange(value + "") }) {
            Icon(Icons.Filled.Add, contentDescription = null)
            Text(stringResource(R.string.add_address))
        }
    }
}

/** The host's last connection attempts with their path, timing and failure reason. */
@Composable
private fun RecentConnections(repo: VaultRepository, hostId: String) {
    val revision by repo.revision.collectAsStateWithLifecycle()
    var items by remember { mutableStateOf<List<HistoryItem>>(emptyList()) }
    LaunchedEffect(revision, hostId) {
        items = runCatching { repo.read { history(500u) } }.getOrDefault(emptyList())
            .filter { it.hostId == hostId }
            .take(10)
    }
    if (items.isEmpty()) return
    SectionLabel(stringResource(R.string.recent_connections))
    SectionCard {
        items.forEachIndexed { i, h ->
            if (i > 0) RowDivider()
            ListRow(
                title = h.label.ifBlank { h.target },
                subtitle = historySubtitle(h),
                leading = { IconTile(Icons.Filled.History) },
                titleColor = if (h.error != null || h.failure != null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
            )
        }
    }
}
