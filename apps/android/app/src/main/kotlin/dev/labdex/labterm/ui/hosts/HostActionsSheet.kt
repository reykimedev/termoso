package dev.labdex.labterm.ui.hosts

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material.icons.filled.Language
import dev.labdex.labterm.core.WebLinkItem
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.DriveFileMove
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.CloudQueue
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.ViewInAr
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.ActionRow
import dev.labdex.labterm.ui.components.HostAvatar
import dev.labdex.labterm.ui.components.ItemSheetHeader
import dev.labdex.labterm.ui.components.OpenSftpRow
import dev.labdex.labterm.ui.components.OpenTerminalRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.terminal.copyToClipboard
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.Transport

/** `user@address` plus protocol/port when they are not the SSH defaults, with Mosh/Telnet/WebDAV flags. */
fun hostSubtitle(h: HostItem): String {
    // "+2": the host has two other addresses besides the one shown.
    val address = if (h.extraAddressCount > 0u) "${h.address} +${h.extraAddressCount}" else h.address
    val target = if (h.username.isNotBlank()) "${h.username}@$address" else address
    val ssh = h.protocol.equals("ssh", true)
    val webdavOnly = h.protocol.equals("webdav", true)
    val s3Only = h.protocol.equals("s3", true)
    val base = when {
        webdavOnly -> "$target · WebDAV"
        s3Only -> "${h.s3Url ?: target} · S3"
        h.protocol.equals("web", true) -> "${h.address} · Web"
        h.protocol.equals("rdp", true) -> "$target · RDP"
        h.protocol.equals("serial", true) -> listOfNotNull(h.address.ifBlank { null }, h.consoleSummary, "Serial").joinToString(" · ")
        h.protocol.equals("none", true) -> h.address
        ssh && h.port == 22.toUShort() -> target
        else -> "$target · ${h.protocol.uppercase()} ${h.port}"
    }
    val mosh = if (ssh && h.useMosh) " · Mosh" else ""
    val telnet = if (ssh && h.telnetPort != null) " · Telnet" else ""
    val webdav = if (!webdavOnly && h.webdavUrl != null) " · WebDAV" else ""
    val s3 = if (!s3Only && h.s3Url != null) " · S3" else ""
    val console = if (!h.protocol.equals("serial", true) && h.console != null) " · Serial" else ""
    return base + mosh + telnet + webdav + s3 + console
}

/** `ssh://user@host[:port]` (or `telnet://…`; the share URL for WebDAV-only hosts) for the clipboard; the default port is left out. */
fun hostLink(h: HostItem): String =
    if (h.protocol.equals("webdav", true)) h.webdavUrl ?: h.address else if (h.protocol.equals("s3", true)) h.s3Url ?: h.address else hostLink(h.protocol, h.username, h.address, h.port.toInt())

fun hostLink(protocol: String, username: String, address: String, port: Int): String {
    val ssh = protocol.equals("ssh", true)
    val scheme = if (ssh) "ssh" else protocol.lowercase()
    val default = if (ssh) 22 else 23
    val user = if (ssh && username.isNotBlank()) "$username@" else ""
    val suffix = if (port == default) "" else ":$port"
    return "$scheme://$user$address$suffix"
}

/** Termius wording: one connection closes as such, several as "Close all". */
fun closeConnectionsLabel(count: Int): String = if (count <= 1) str(R.string.close_connection) else str(R.string.close_all_2, count)

/**
 * Everything one can do with a host, reached by long-pressing it or tapping its
 * Active badge: the open terminals/SFTP to it (open one, close one, close all),
 * then the connect variants and the housekeeping actions. Bulk selection is a
 * step away through "Select".
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HostActionsSheet(
    shell: ShellViewModel,
    host: HostItem,
    badges: HostRowBadges = HostRowBadges.NONE,
    canCopyToVault: Boolean,
    onConnect: (Transport) -> Unit,
    /** Another session to a host that already has one ("Connect" goes back to it). */
    onNewSession: () -> Unit = {},
    /** Log in with the host's admin credential (shown when it has one). */
    onConnectAdmin: () -> Unit = {},
    onSftp: () -> Unit,
    onWebdav: () -> Unit,
    onS3: () -> Unit = {},
    /** The host's serial console (when it has one). */
    onConsole: () -> Unit = {},
    onOpenSftp: (String) -> Unit,
    onOpenTerminal: () -> Unit,
    onForward: () -> Unit,
    /** Open one of the host's web links in a Labterm web tab. */
    onOpenWeb: (WebLinkItem) -> Unit = {},
    /** The host's read-only Docker dashboard (when it has a Docker section). */
    onDocker: () -> Unit = {},
    onEdit: () -> Unit,
    onAddKey: () -> Unit,
    onOpksshSetup: () -> Unit = {},
    onOidcKey: () -> Unit = {},
    onTunnel: () -> Unit = {},
    /** Opens the VPN network's status page (the badge tap). */
    onOpenVpn: (String) -> Unit = {},
    onDuplicate: () -> Unit,
    onMove: () -> Unit,
    onMoveVault: () -> Unit,
    onCopy: () -> Unit,
    onSelect: () -> Unit,
    onDelete: () -> Unit,
    onClose: () -> Unit,
) {
    val context = LocalContext.current
    val allSessions by shell.sessions.sessions.collectAsStateWithLifecycle()
    val allSftp by shell.sftp.connections.collectAsStateWithLifecycle()
    val sessions = allSessions.filter { it.hostId == host.id }
    val sftp = allSftp.filter { it.hostId == host.id }
    val open = sessions.size + sftp.size
    val ssh = host.protocol.equals("ssh", true)
    val telnet = ssh && host.telnetPort != null
    val webdav = host.webdavUrl != null
    val s3 = host.s3Url != null
    val terminal = host.protocol.equals("ssh", true) || host.protocol.equals("telnet", true)

    fun then(action: () -> Unit): () -> Unit = { onClose(); action() }
    var links by remember(host.id) { mutableStateOf<List<WebLinkItem>>(emptyList()) }
    LaunchedEffect(host.id) { links = runCatching { shell.repo.read { webLinks(host.id) } }.getOrDefault(emptyList()) }

    ModalBottomSheet(onDismissRequest = onClose) {
        Column(
            Modifier
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(bottom = 24.dp),
        ) {
            ItemSheetHeader(host.label.ifBlank { host.address }, hostSubtitle(host)) { HostAvatar(host.osName, icon = host.icon, color = host.color) }
            val vpn = host.vpn
            HostFactChips(
                vpn,
                vpn?.let { badges.vpn(it) },
                badges.facts(host),
                onVpn = vpn?.let { v -> then { onOpenVpn(v.id) } },
                reach = badges.reach(host),
            )

            if (open > 0) {
                SectionLabel(if (open == 1) stringResource(R.string.active_connection) else stringResource(R.string.active_connections, open))
                SectionCard {
                    sessions.forEachIndexed { i, s ->
                        if (i > 0) RowDivider()
                        OpenTerminalRow(
                            session = s,
                            onOpen = then { shell.sessions.setActive(s.id); onOpenTerminal() },
                            onClose = { shell.requestCloseSession(s.id) },
                        )
                    }
                    sftp.forEachIndexed { i, c ->
                        if (i > 0 || sessions.isNotEmpty()) RowDivider()
                        OpenSftpRow(
                            conn = c,
                            onOpen = then { onOpenSftp(c.id) },
                            onClose = { shell.requestCloseSftp(listOf(c.id)) },
                        )
                    }
                    RowDivider()
                    ActionRow(
                        Icons.Filled.PowerSettingsNew,
                        closeConnectionsLabel(open),
                        tint = MaterialTheme.colorScheme.error,
                        onClick = then {
                            shell.requestCloseSessions(sessions.map { it.id }) { shell.requestCloseSftp(sftp.map { it.id }) }
                        },
                    )
                }
            }

            SectionLabel(stringResource(R.string.connect))
            SectionCard {
                if (terminal) {
                    ActionRow(Icons.Filled.Terminal, if (ssh) stringResource(R.string.connect) else stringResource(R.string.connect_with_telnet), onClick = then { onConnect(Transport.AUTO) })
                    if (sessions.isNotEmpty()) {
                        RowDivider()
                        ActionRow(Icons.Filled.Add, stringResource(R.string.new_session), onClick = then(onNewSession))
                    }
                }
                if (ssh && host.badges.adminLogin) {
                    RowDivider()
                    ActionRow(
                        Icons.Filled.AdminPanelSettings,
                        stringResource(R.string.connect_as_admin),
                        tint = MaterialTheme.colorScheme.error,
                        onClick = then(onConnectAdmin),
                    )
                }
                if (ssh) {
                    RowDivider()
                    ActionRow(Icons.Filled.Bolt, stringResource(R.string.connect_with_mosh), onClick = then { onConnect(Transport.MOSH) })
                    if (telnet) {
                        RowDivider()
                        ActionRow(Icons.Filled.Terminal, stringResource(R.string.connect_with_telnet), onClick = then { onConnect(Transport.TELNET) })
                    }
                    RowDivider()
                    ActionRow(Icons.Filled.FolderOpen, "SFTP", onClick = then(onSftp))
                }
                if (s3) {
                    ActionRow(Icons.Filled.CloudQueue, stringResource(R.string.s3_files), onClick = then(onS3))
                }
                if (host.console != null) {
                    if (terminal || s3) RowDivider()
                    ActionRow(Icons.Filled.Usb, stringResource(R.string.serial_console), onClick = then(onConsole))
                }
                if (webdav) {
                    if (terminal) RowDivider()
                    ActionRow(Icons.Filled.CloudQueue, stringResource(R.string.webdav_files), onClick = then(onWebdav))
                }
                if (ssh) {
                    RowDivider()
                    ActionRow(Icons.Filled.SwapHoriz, stringResource(R.string.port_forwarding_2), onClick = then(onForward))
                }
                if (ssh && host.docker) {
                    RowDivider()
                    ActionRow(Icons.Filled.ViewInAr, stringResource(R.string.docker_dashboard), onClick = then(onDocker))
                }
            }

            if (links.isNotEmpty()) {
                SectionLabel(stringResource(R.string.web_links))
                SectionCard {
                    links.forEachIndexed { i, l ->
                        if (i > 0) RowDivider()
                        val via = if (l.viaSsh) " · " + stringResource(R.string.web_via, "SSH") else ""
                        ActionRow(Icons.Filled.Language, stringResource(R.string.web_open, l.label) + via, onClick = then { onOpenWeb(l) })
                    }
                }
            }

            SectionLabel(stringResource(R.string.host))
            SectionCard {
                ActionRow(Icons.Filled.Edit, stringResource(R.string.edit), onClick = then(onEdit))
                if (ssh) {
                    RowDivider()
                    ActionRow(Icons.Filled.VpnKey, stringResource(R.string.add_ssh_key_to_host), onClick = then(onAddKey))
                    RowDivider()
                    ActionRow(Icons.Filled.Badge, stringResource(R.string.setup_opkssh_on_host), onClick = then(onOpksshSetup))
                    RowDivider()
                    ActionRow(Icons.Filled.Badge, stringResource(R.string.openid_key_for_host), onClick = then(onOidcKey))
                    RowDivider()
                    ActionRow(Icons.Filled.VpnLock, stringResource(R.string.vpn_network), onClick = then(onTunnel))
                }
                RowDivider()
                ActionRow(Icons.Filled.ContentCopy, stringResource(R.string.duplicate), onClick = then(onDuplicate))
                RowDivider()
                ActionRow(Icons.AutoMirrored.Filled.DriveFileMove, stringResource(R.string.move_to_group), onClick = then(onMove))
                if (canCopyToVault) {
                    RowDivider()
                    ActionRow(Icons.AutoMirrored.Filled.DriveFileMove, stringResource(R.string.move_to_vault), onClick = then(onMoveVault))
                    RowDivider()
                    ActionRow(Icons.Filled.ContentCopy, stringResource(R.string.copy_to_vault), onClick = then(onCopy))
                }
                RowDivider()
                ActionRow(
                    Icons.Filled.Link,
                    stringResource(R.string.copy_link),
                    onClick = then {
                        copyToClipboard(context, hostLink(host))
                        shell.notify(str(R.string.link_copied))
                    },
                )
                RowDivider()
                ActionRow(Icons.Filled.CheckCircle, stringResource(R.string.select), onClick = then(onSelect))
                RowDivider()
                ActionRow(Icons.Filled.Delete, stringResource(R.string.remove_2), tint = MaterialTheme.colorScheme.error, onClick = then(onDelete))
            }
        }
    }
}
