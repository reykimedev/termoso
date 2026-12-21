package dev.labdex.labterm.ui.hosts

import dev.labdex.labterm.ui.keychain.AddKeyToHostFlow
import dev.labdex.labterm.ui.keychain.HostOidcKeyDialog
import dev.labdex.labterm.ui.netbird.ReachBadge
import dev.labdex.labterm.ui.netbird.rememberHostReach
import dev.labdex.labterm.ui.netbird.TunnelDialog
import dev.labdex.labterm.ui.keychain.SetupOpksshForHostFlow
import dev.labdex.labterm.plural
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Sell
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.DriveFileMove
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CloudQueue
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.SortByAlpha
import androidx.compose.material.icons.filled.SwapHoriz
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import dev.labdex.labterm.R
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.swipeTabs
import dev.labdex.labterm.ui.components.tabSlide
import dev.labdex.labterm.ui.components.HostAvatar
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.LabtermSwitch
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.team.RotationOwedBanner
import dev.labdex.labterm.ui.vault.VaultBar
import dev.labdex.labterm.ui.vault.VaultPickerTitle
import dev.labdex.labterm.ui.vault.vaultLabel
import dev.labdex.labterm.core.GroupItem
import dev.labdex.labterm.core.VaultKind
import dev.labdex.labterm.ui.components.ItemMoreButton
import dev.labdex.labterm.ui.components.itemClicks
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.WebLinkItem
import dev.labdex.labterm.core.Transport
import dev.labdex.labterm.core.VaultInfo

/** Host list for a vault root or a group: search, sort, per-host actions (long-press / ⋯), multi-select, FAB. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun HostsScreen(
    shell: ShellViewModel,
    groupId: String?,
    onBack: () -> Unit,
    onOpenGroup: (String) -> Unit,
    onNewHost: () -> Unit,
    /** New-host form prefilled with an address typed into the empty state. */
    onNewHostFrom: (String) -> Unit = {},
    onEditHost: (String) -> Unit,
    onConnect: (String) -> Unit,
    /** Connect over an explicit transport (Mosh, the Telnet section). */
    onConnectWith: (String, Transport) -> Unit,
    /** Open another session even though the host already has one. */
    onConnectNew: (String) -> Unit = {},
    /** "Connect as admin": the host's admin credential, in a new session. */
    onConnectAdmin: (String) -> Unit = {},
    /** Open a session to each of these hosts; a group's "Connect all" names the tab group to put them in. */
    onConnectMany: (List<String>, String?) -> Unit = { _, _ -> },
    onSftp: (String) -> Unit,
    onWebdav: (String) -> Unit,
    onS3: (String) -> Unit = {},
    /** A host's serial console. */
    onConsole: (HostItem) -> Unit = {},
    onOpenSftp: (String) -> Unit,
    onOpenTerminal: () -> Unit,
    /** The VPN network status page, from a host's VPN badge. */
    onOpenVpn: (String) -> Unit = {},
    onForward: (String) -> Unit,
    /** Open a host's web link in a web tab. */
    onOpenWeb: (HostItem, WebLinkItem) -> Unit = { _, _ -> },
    /** Opens the Tags page (toolbar button). */
    onOpenTags: () -> Unit = {},
    /** Show all hosts with this tag label instead of a group level. */
    tag: String? = null,
    /** A vault's settings page, from the rotation-owed banner. */
    onOpenVaultSettings: (String) -> Unit = {},
    /** A cluster's dashboard, from the Clusters tab. */
    onOpenCluster: (String) -> Unit = {},
    /** A host's Docker dashboard, from the host menu. */
    onOpenDocker: (String) -> Unit = {},
    onNewCluster: () -> Unit = {},
    /** A web link item: open it in a tab. */
    onOpenWebItem: (String) -> Unit = {},
    /** Edit a web link item, or add one into the open group (null). */
    onEditWebItem: (id: String?, groupId: String?) -> Unit = { _, _ -> },
    onOpenProject: (String) -> Unit = {},
    onEditCluster: (String) -> Unit = {},
    /** A Labdex source's Lab screen, from the Lab chip. */
    onOpenLabdex: (String) -> Unit = {},
    /** Edit a Labdex source, or add one (null). */
    onEditLabdex: (String?) -> Unit = {},
) {
    val vm: HostsViewModel = viewModel(key = "hosts/${groupId ?: "root"}/${tag ?: ""}") {
        HostsViewModel(shell.repo, shell.selectedVaultId, groupId, tag)
    }
    val state by vm.state.collectAsStateWithLifecycle()
    val vaults by shell.vaults.collectAsStateWithLifecycle()
    val vaultPins by shell.vaultPins.collectAsStateWithLifecycle()
    val selectedVaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    val vault = vaults.firstOrNull { it.id == selectedVaultId }
    val sessions by shell.sessions.sessions.collectAsStateWithLifecycle()
    val sftp by shell.sftp.connections.collectAsStateWithLifecycle()
    val openByHost = (sessions.mapNotNull { it.hostId } + sftp.mapNotNull { it.hostId }).groupingBy { it }.eachCount()
    val presence = rememberVaultPresence(shell, vault)
    val viewersByHost = remember(presence) { viewersByHost(presence) }
    val online = remember(viewersByHost) { viewersByHost.values.flatten().sortedBy { it.since } }
    val vpnStates = rememberVpnStates(shell.repo, state.hosts)
    val teamVault = vault?.kind == VaultKind.TEAM
    val forwardsByHost = rememberActiveForwards(shell, selectedVaultId)
    val reach = rememberHostReach(shell.repo, state.hosts)
    val badges = HostRowBadges(vpnStates, teamVault, forwardsByHost, reach)

    LaunchedEffect(state.error) {
        state.error?.let { shell.notify(it); vm.errorShown() }
    }
    BackHandler(enabled = state.selecting) { vm.clearSelection() }

    var searching by remember { mutableStateOf(false) }
    /** Which kinds the one Items list shows (an [ItemKind] ordinal). */
    var kindIx by rememberSaveable { mutableIntStateOf(0) }
    val kind = ItemKind.entries[kindIx]
    val otherRows = rememberOtherItems(shell, groupId, tag)
    var deletingOther by remember { mutableStateOf<OtherItem?>(null) }
    val itemScope = rememberCoroutineScope()
    var clusterImport by remember { mutableStateOf(false) }
    var projectEditor by remember { mutableStateOf(false) }
    var fabMenu by remember { mutableStateOf(false) }
    var dialog by remember { mutableStateOf<HostsDialog?>(null) }
    val otherVaults = vaults.filter { it.id != selectedVaultId && !it.locked }

    Scaffold(
        topBar = {
            Column {
                if (state.selecting) {
                    SelectionBar(
                        state = state,
                        vaults = otherVaults,
                        onClose = vm::clearSelection,
                        onSelectAll = vm::selectAll,
                        onEdit = { onEditHost(state.selected.first()) },
                        onSftp = {
                            val id = state.selected.first()
                            vm.clearSelection()
                            onSftp(id)
                        },
                        onWebdav = {
                            val id = state.selected.first()
                            vm.clearSelection()
                            onWebdav(id)
                        },
                        onS3 = {
                            val id = state.selected.first()
                            vm.clearSelection()
                            onS3(id)
                        },
                        onConnectWith = { transport ->
                            val id = state.selected.first()
                            vm.clearSelection()
                            onConnectWith(id, transport)
                        },
                        onConnectAll = {
                            val ids = state.visibleHosts.filter { it.id in state.selected }.map { it.id }
                            vm.clearSelection()
                            onConnectMany(ids, null)
                        },
                        onForward = {
                            val id = state.selected.first()
                            vm.clearSelection()
                            onForward(id)
                        },
                        onDuplicate = vm::duplicateSelected,
                        onMove = { dialog = HostsDialog.Move(state.selected.toList()) },
                        onCopy = { dialog = HostsDialog.Copy(state.selected.toList()) },
                        onDelete = { dialog = HostsDialog.Delete(state.selected.toList()) },
                    )
                } else {
                    // The host list is the Hosts tab's root: no back arrow there.
                    val navigationIcon: @Composable () -> Unit = {
                        if (searching || groupId != null || tag != null) IconButton(onClick = { if (searching) { searching = false; vm.setQuery("") } else onBack() }) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back))
                        }
                    }
                    val actions: @Composable RowScope.() -> Unit = {
                        if (!searching) {
                            IconButton(onClick = { searching = true }) {
                                Icon(Icons.Filled.Search, contentDescription = stringResource(R.string.search))
                            }
                        }
                        if (!searching && tag == null) {
                            IconButton(onClick = onOpenTags) {
                                Icon(Icons.Outlined.Sell, contentDescription = stringResource(R.string.tags))
                            }
                        }
                        SortMenu(state.sort, vm::setSort)
                    }
                    when {
                        searching -> TopAppBar(
                            title = { SearchField(state.query, vm::setQuery) },
                            navigationIcon = navigationIcon,
                            actions = actions,
                        )
                        // Vault root: the vault itself is the title and switches vaults, like Termius.
                        tag != null -> TopAppBar(
                            title = { Text("# $tag") },
                            navigationIcon = navigationIcon,
                            actions = actions,
                        )
                        groupId == null -> Column {
                            CenterAlignedTopAppBar(
                                title = { VaultPickerTitle(vaults, selectedVaultId, shell::selectVault, vaultPins, shell::toggleVaultPin, shell::openVaultSettings) },
                                navigationIcon = navigationIcon,
                                actions = actions,
                            )
                            VaultBar(vaults, selectedVaultId, vaultPins, shell::selectVault, shell::toggleVaultPin, onEdit = shell::openVaultSettings)
                        }
                        else -> TopAppBar(
                            title = {
                                Column {
                                    Text(state.group?.label ?: stringResource(R.string.hosts))
                                    if (vault != null && vaults.size > 1) {
                                        Text(
                                            vaultLabel(vault),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            },
                            navigationIcon = navigationIcon,
                            actions = actions,
                        )
                    }
                }
                if (!state.selecting) ItemKindChips(kind) { kindIx = it.ordinal }
            }
        },
        floatingActionButton = {
            if (!state.selecting) {
                Box {
                    FloatingActionButton(onClick = { fabMenu = true }) {
                        Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.add))
                    }
                    DropdownMenu(expanded = fabMenu, onDismissRequest = { fabMenu = false }) {
                        if (kind == ItemKind.PROJECTS) {
                            DropdownMenuItem(text = { Text(stringResource(R.string.project_new)) }, onClick = { fabMenu = false; projectEditor = true })
                            HorizontalDivider()
                        }
                        if (kind == ItemKind.LAB) {
                            DropdownMenuItem(text = { Text(stringResource(R.string.labdex_new)) }, onClick = { fabMenu = false; onEditLabdex(null) })
                            HorizontalDivider()
                        }
                        // Every kind is made here, into the open group; then "bring things in from somewhere".
                        DropdownMenuItem(text = { Text(stringResource(R.string.new_host)) }, onClick = { fabMenu = false; onNewHost() })
                        DropdownMenuItem(text = { Text(stringResource(R.string.web_item_new)) }, onClick = { fabMenu = false; onEditWebItem(null, groupId) })
                        DropdownMenuItem(text = { Text(stringResource(R.string.cluster_new)) }, onClick = { fabMenu = false; onNewCluster() })
                        DropdownMenuItem(text = { Text(stringResource(R.string.new_group)) }, onClick = { fabMenu = false; dialog = HostsDialog.NewGroup })
                        HorizontalDivider()
                        DropdownMenuItem(text = { Text(stringResource(R.string.import_hosts)) }, onClick = { fabMenu = false; dialog = HostsDialog.QuickImport })
                        DropdownMenuItem(text = { Text(stringResource(R.string.cluster_import_kubeconfig)) }, onClick = { fabMenu = false; clusterImport = true })
                        DropdownMenuItem(text = { Text(stringResource(R.string.discover_on_local_network)) }, onClick = { fabMenu = false; dialog = HostsDialog.Discover })
                    }
                }
            }
        },
    ) { padding ->
        // Swipe sideways between the kind chips, like tapping them.
        AnimatedContent(
            targetState = kind,
            transitionSpec = { tabSlide() },
            label = "itemKind",
            modifier = Modifier.fillMaxSize().swipeTabs(kindIx, ItemKind.entries.size, enabled = !state.selecting) { kindIx = it },
        ) { shown ->
            val shownHosts = if (shown == ItemKind.WEB || shown == ItemKind.CLUSTERS) emptyList() else state.visibleHosts
            val shownOthers = otherRows.shown(shown, state.query)
            when {
                state.loading -> Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator()
                }
                shown == ItemKind.LAB -> dev.labdex.labterm.ui.clusters.LabdexList(
                    shell = shell,
                    query = state.query,
                    padding = padding,
                    onOpen = onOpenLabdex,
                    onEdit = { onEditLabdex(it) },
                    onNew = { onEditLabdex(null) },
                )
                shown == ItemKind.PROJECTS -> dev.labdex.labterm.ui.claude.ProjectsList(
                    shell = shell,
                    query = state.query,
                    padding = padding,
                    editorOpen = projectEditor,
                    onEditorClosed = { projectEditor = false },
                    onOpen = onOpenProject,
                    onNew = { projectEditor = true },
                )
                state.visibleGroups.isEmpty() && shownHosts.isEmpty() && shownOthers.isEmpty() -> Box(
                    Modifier.fillMaxSize().padding(padding),
                    contentAlignment = Alignment.Center,
                ) {
                    if (state.query.isBlank() && (shown == ItemKind.WEB || shown == ItemKind.CLUSTERS)) {
                        EmptyState(
                            title = stringResource(if (shown == ItemKind.WEB) R.string.web_links_none else R.string.clusters_none),
                            hint = stringResource(if (shown == ItemKind.WEB) R.string.web_items_none_hint else R.string.clusters_none_hint),
                            icon = if (shown == ItemKind.WEB) Icons.Filled.Language else Icons.Filled.Hub,
                            action = {
                                Button(onClick = { if (shown == ItemKind.WEB) onEditWebItem(null, groupId) else onNewCluster() }) {
                                    Text(stringResource(if (shown == ItemKind.WEB) R.string.web_item_new else R.string.cluster_new))
                                }
                            },
                        )
                    } else if (state.query.isBlank()) {
                        // Termius-style first host: type the address right here, the form opens prefilled.
                        var address by rememberSaveable { mutableStateOf("") }
                        val go = { if (address.isNotBlank()) onNewHostFrom(address.trim()) }
                        EmptyState(
                            title = if (state.group == null) stringResource(R.string.no_hosts_yet) else stringResource(R.string.empty_group),
                            hint = stringResource(R.string.save_a_server_with_its_credentials_to_connect),
                            icon = Icons.Filled.Dns,
                            action = {
                                Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                                    OutlinedTextField(
                                        value = address,
                                        onValueChange = { address = it },
                                        singleLine = true,
                                        placeholder = { Text(stringResource(R.string.type_ip_address_or_hostname)) },
                                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, capitalization = KeyboardCapitalization.None, imeAction = ImeAction.Go, autoCorrectEnabled = false),
                                        keyboardActions = KeyboardActions(onGo = { go() }),
                                        modifier = Modifier.fillMaxWidth(0.85f),
                                    )
                                    Button(onClick = go, enabled = address.isNotBlank(), modifier = Modifier.fillMaxWidth(0.85f)) { Text(stringResource(R.string.continue_)) }
                                    TextButton(onClick = onNewHost) { Text(stringResource(R.string.add_host)) }
                                }
                            },
                        )
                    } else {
                        EmptyState(
                            title = stringResource(R.string.nothing_found),
                            hint = stringResource(R.string.try_another_name_address_user_or_tag),
                            icon = Icons.Filled.Search,
                        )
                    }
                }
                else -> HostList(
                    repo = shell.repo,
                    state = state,
                    hosts = shownHosts,
                    others = shownOthers,
                    onOtherTap = { o ->
                        when (o) {
                            is OtherItem.Web -> onOpenWebItem(o.id)
                            is OtherItem.Cluster -> onOpenCluster(o.id)
                        }
                    },
                    onOtherEdit = { o ->
                        when (o) {
                            is OtherItem.Web -> onEditWebItem(o.id, groupId)
                            is OtherItem.Cluster -> onEditCluster(o.id)
                        }
                    },
                    onOtherDelete = { deletingOther = it },
                    openByHost = openByHost,
                    viewersByHost = viewersByHost,
                    online = online,
                    onOnline = { dialog = HostsDialog.Online },
                    padding = padding,
                    onOpenGroup = onOpenGroup,
                    onGroupLongPress = { dialog = HostsDialog.GroupMenu(it) },
                    badges = badges,
                    onHostTap = { host ->
                        if (state.selecting) vm.toggle(host.id) else onConnect(host.id)
                    },
                    onHostLongPress = { host ->
                        if (state.selecting) vm.toggle(host.id) else dialog = HostsDialog.HostMenu(host)
                    },
                    onHostMenu = { dialog = HostsDialog.HostMenu(it) },
                    onOpenVpn = onOpenVpn,
                    banner = if (teamVault && groupId == null && tag == null && vault?.locked == false) {
                        { RotationOwedBanner(shell, vault.id) { onOpenVaultSettings(vault.id) } }
                    } else {
                        null
                    },
                )
            }
        }
    }

    if (clusterImport) {
        dev.labdex.labterm.ui.clusters.KubeconfigImportDialog(shell, selectedVaultId) { clusterImport = false }
    }
    deletingOther?.let { o ->
        AlertDialog(
            onDismissRequest = { deletingOther = null },
            title = {
                Text(
                    when (o) {
                        is OtherItem.Web -> stringResource(R.string.web_item_delete_title)
                        is OtherItem.Cluster -> stringResource(R.string.cluster_delete_title, o.label)
                    },
                )
            },
            text = {
                Text(
                    when (o) {
                        is OtherItem.Web -> stringResource(R.string.web_item_delete_body, o.label)
                        is OtherItem.Cluster -> stringResource(R.string.cluster_delete_text)
                    },
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    deletingOther = null
                    itemScope.launch {
                        runCatching {
                            shell.repo.write {
                                when (o) {
                                    is OtherItem.Web -> webItemDelete(o.id)
                                    is OtherItem.Cluster -> clusterDelete(o.id)
                                }
                            }
                        }.onFailure { shell.notify(it.userMessage()) }
                    }
                }) { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { deletingOther = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    when (val d = dialog) {
        null -> Unit
        is HostsDialog.HostMenu -> HostActionsSheet(
            shell = shell,
            host = d.host,
            badges = badges,
            canCopyToVault = otherVaults.isNotEmpty(),
            onConnect = { transport -> if (transport == Transport.AUTO) onConnect(d.host.id) else onConnectWith(d.host.id, transport) },
            onNewSession = { onConnectNew(d.host.id) },
            onConnectAdmin = { onConnectAdmin(d.host.id) },
            onSftp = { onSftp(d.host.id) },
            onWebdav = { onWebdav(d.host.id) },
            onS3 = { onS3(d.host.id) },
            onConsole = { onConsole(d.host) },
            onOpenSftp = onOpenSftp,
            onOpenTerminal = onOpenTerminal,
            onForward = { onForward(d.host.id) },
            onOpenWeb = { onOpenWeb(d.host, it) },
            onDocker = { onOpenDocker(d.host.id) },
            onEdit = { onEditHost(d.host.id) },
            onAddKey = { dialog = HostsDialog.AddKey(d.host) },
            onOpksshSetup = { dialog = HostsDialog.OpksshSetup(d.host) },
            onOidcKey = { dialog = HostsDialog.OidcKey(d.host) },
            onTunnel = { dialog = HostsDialog.HostTunnel(d.host) },
            onOpenVpn = onOpenVpn,
            onDuplicate = { vm.duplicate(listOf(d.host.id)) },
            onMove = { dialog = HostsDialog.Move(listOf(d.host.id)) },
            onMoveVault = { dialog = HostsDialog.MoveVault(listOf(d.host.id)) },
            onCopy = { dialog = HostsDialog.Copy(listOf(d.host.id)) },
            onSelect = { vm.toggle(d.host.id) },
            onDelete = { dialog = HostsDialog.Delete(listOf(d.host.id)) },
            onClose = { dialog = null },
        )
        is HostsDialog.AddKey -> AddKeyToHostFlow(shell.repo, d.host, onNotify = shell::notify, onDismiss = { dialog = null })
        is HostsDialog.OpksshSetup -> SetupOpksshForHostFlow(shell.repo, d.host, onNotify = shell::notify, onDismiss = { dialog = null })
        is HostsDialog.OidcKey -> HostOidcKeyDialog(shell.repo, d.host, onNotify = shell::notify, onDismiss = { dialog = null })
        is HostsDialog.HostTunnel -> TunnelDialog(
            repo = shell.repo,
            vaultId = d.host.vaultId,
            title = stringResource(R.string.vpn_network),
            forGroup = false,
            load = { shell.repo.read { hostTransport(d.host.id) } },
            save = { t -> shell.repo.write { setHostTransport(d.host.id, t) } },
            onNotify = shell::notify,
            onDismiss = { dialog = null },
        )
        is HostsDialog.GroupTunnel -> TunnelDialog(
            repo = shell.repo,
            vaultId = d.group.vaultId,
            title = stringResource(R.string.vpn_network) + " · " + d.group.label,
            forGroup = true,
            load = { shell.repo.read { groupTransport(d.group.id) } },
            save = { t -> shell.repo.write { setGroupTransport(d.group.id, t) } },
            onNotify = shell::notify,
            onDismiss = { dialog = null },
        )
        is HostsDialog.Delete -> ConfirmDialog(
            title = if (d.ids.size == 1) stringResource(R.string.remove_host) else stringResource(R.string.remove_hosts, d.ids.size),
            text = stringResource(R.string.hosts_are_removed_from_this_vault_keys_in),
            confirm = stringResource(R.string.remove_2),
            onConfirm = { vm.delete(d.ids); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.Move -> GroupPickerDialog(
            title = stringResource(R.string.move_to),
            groups = state.allGroups,
            current = groupId,
            onPick = { vm.move(d.ids, it); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.Copy -> VaultTransferDialog(
            repo = shell.repo,
            source = vault,
            vaults = vaults,
            hostIds = d.ids,
            groupIds = emptyList(),
            move = false,
            onNotify = shell::notify,
            onDone = { vm.clearSelection(); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.MoveVault -> VaultTransferDialog(
            repo = shell.repo,
            source = vault,
            vaults = vaults,
            hostIds = d.ids,
            groupIds = emptyList(),
            move = true,
            onNotify = shell::notify,
            onDone = { vm.clearSelection(); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.TransferGroup -> VaultTransferDialog(
            repo = shell.repo,
            source = vault,
            vaults = vaults,
            hostIds = emptyList(),
            groupIds = listOf(d.group.id),
            move = d.move,
            onNotify = shell::notify,
            onDone = { dialog = null },
            onDismiss = { dialog = null },
        )
        HostsDialog.NewGroup -> NameDialog(
            title = stringResource(R.string.new_group),
            initial = "",
            onConfirm = { vm.createGroup(it); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.GroupMenu -> GroupActionsSheet(
            repo = shell.repo,
            group = d.group,
            onOpen = { onOpenGroup(d.group.id) },
            onConnectAll = { ids ->
                if (ids.size > CONNECT_ALL_CONFIRM_ABOVE) dialog = HostsDialog.ConfirmConnectAll(d.group, ids)
                else onConnectMany(ids, d.group.label)
            },
            onEdit = { dialog = HostsDialog.Settings(DefaultsTarget.Group(d.group.id)) },
            onVpn = { dialog = HostsDialog.GroupTunnel(d.group) },
            onOpenVpn = onOpenVpn,
            onRename = { dialog = HostsDialog.RenameGroup(d.group) },
            onDuplicate = { vm.duplicateGroup(d.group) },
            onMove = { dialog = HostsDialog.MoveGroup(d.group) },
            onMoveVault = if (otherVaults.isEmpty()) null else ({ dialog = HostsDialog.TransferGroup(d.group, move = true) }),
            onCopyVault = if (otherVaults.isEmpty()) null else ({ dialog = HostsDialog.TransferGroup(d.group, move = false) }),
            onDelete = { dialog = HostsDialog.DeleteGroup(d.group) },
            // Actions set the next dialog before this runs; keep it.
            onClose = { if (dialog == d) dialog = null },
        )
        is HostsDialog.ConfirmConnectAll -> ConfirmConnectAllDialog(
            group = d.group,
            count = d.hostIds.size,
            onConfirm = { onConnectMany(d.hostIds, d.group.label); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.DeleteGroup -> DeleteGroupDialog(
            group = d.group,
            onConfirm = { all -> vm.deleteGroup(d.group, all); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.MoveGroup -> GroupPickerDialog(
            title = stringResource(R.string.move_to),
            groups = parentCandidates(state.allGroups, d.group.id),
            current = d.group.parentId,
            onPick = { vm.moveGroup(d.group, it); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.RenameGroup -> NameDialog(
            title = stringResource(R.string.rename_group),
            initial = d.group.label,
            onConfirm = { vm.renameGroup(d.group, it); dialog = null },
            onDismiss = { dialog = null },
        )
        is HostsDialog.Settings -> DefaultsEditorDialog(
            shell = shell,
            target = d.target,
            onDismiss = { dialog = null },
        )
        HostsDialog.QuickImport -> QuickImportSheet(parse = vm::parseImport, onImport = { items -> dialog = null; vm.importHosts(items) }, onDismiss = { dialog = null })
        HostsDialog.Discover -> DiscoverSheet(onPick = { t -> dialog = null; onNewHostFrom(t) }, onDismiss = { dialog = null })
        HostsDialog.Online -> {
            var labels by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
            LaunchedEffect(selectedVaultId) {
                val id = selectedVaultId ?: return@LaunchedEffect
                labels = runCatching { shell.repo.read { hosts(id) } }.getOrDefault(emptyList())
                    .associate { it.id to it.label.ifBlank { it.address } }
            }
            TeamOnlineSheet(
                repo = shell.repo,
                viewersByHost = viewersByHost,
                hostLabel = { labels[it] },
                onClose = { dialog = null },
            )
        }
    }
}

private sealed interface HostsDialog {
    data class HostMenu(val host: HostItem) : HostsDialog
    data class ConfirmConnectAll(val group: GroupItem, val hostIds: List<String>) : HostsDialog
    data class AddKey(val host: HostItem) : HostsDialog
    data class OpksshSetup(val host: HostItem) : HostsDialog
    data class OidcKey(val host: HostItem) : HostsDialog
    data class HostTunnel(val host: HostItem) : HostsDialog
    data class GroupTunnel(val group: GroupItem) : HostsDialog
    data class Delete(val ids: List<String>) : HostsDialog
    data class Move(val ids: List<String>) : HostsDialog
    data class Copy(val ids: List<String>) : HostsDialog
    data class MoveVault(val ids: List<String>) : HostsDialog
    data object NewGroup : HostsDialog
    data class GroupMenu(val group: GroupItem) : HostsDialog
    data class RenameGroup(val group: GroupItem) : HostsDialog
    data class DeleteGroup(val group: GroupItem) : HostsDialog
    data class MoveGroup(val group: GroupItem) : HostsDialog
    data class TransferGroup(val group: GroupItem, val move: Boolean) : HostsDialog
    data class Settings(val target: DefaultsTarget) : HostsDialog
    data object Online : HostsDialog
    data object Discover : HostsDialog
    data object QuickImport : HostsDialog
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun HostList(
    repo: VaultRepository,
    state: HostsUiState,
    /** The hosts the kind chips let through. */
    hosts: List<HostItem>,
    /** Web links and clusters, listed after the hosts. */
    others: List<OtherItem>,
    onOtherTap: (OtherItem) -> Unit,
    onOtherEdit: (OtherItem) -> Unit,
    onOtherDelete: (OtherItem) -> Unit,
    openByHost: Map<String, Int>,
    viewersByHost: Map<String, List<HostViewer>>,
    /** Teammates connected anywhere in the vault; empty outside team vaults. */
    online: List<HostViewer>,
    onOnline: () -> Unit,
    padding: PaddingValues,
    onOpenGroup: (String) -> Unit,
    onGroupLongPress: (GroupItem) -> Unit,
    badges: HostRowBadges,
    onHostTap: (HostItem) -> Unit,
    onHostLongPress: (HostItem) -> Unit,
    onHostMenu: (HostItem) -> Unit,
    onOpenVpn: (String) -> Unit,
    /** Shown first, above the groups. */
    banner: (@Composable () -> Unit)? = null,
) {
    val groups = state.visibleGroups
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(padding),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 96.dp),
    ) {
        if (banner != null) item { banner() }
        if (groups.isNotEmpty()) {
            item { LabelWithOnline(stringResource(R.string.groups), repo, online, onOnline) }
            item {
                SectionCard {
                    groups.forEachIndexed { i, g ->
                        if (i > 0) RowDivider()
                        ListRow(
                            title = g.label,
                            subtitle = groupSubtitle(g),
                            leading = { GroupTile(g) },
                            modifier = Modifier.itemClicks(onClick = { onOpenGroup(g.id) }, onMenu = { onGroupLongPress(g) }),
                        ) {
                            if (!state.selecting) ItemMoreButton({ onGroupLongPress(g) }, stringResource(R.string.group_actions))
                        }
                    }
                }
            }
        }
        if (hosts.isNotEmpty()) {
            item {
                if (groups.isEmpty()) {
                    LabelWithOnline(stringResource(R.string.hosts), repo, online, onOnline)
                } else {
                    SectionLabel(stringResource(R.string.hosts))
                }
            }
            item {
                SectionCard {
                    hosts.forEachIndexed { i, h ->
                        if (i > 0) RowDivider()
                        val selected = h.id in state.selected
                        val facts = badges.facts(h)
                        val reach = badges.reach(h)
                        val viewers = viewersByHost[h.id]
                        val openCount = openByHost[h.id]
                        val hasBadges = h.tags.isNotEmpty() || facts.isNotEmpty() || h.vpn != null ||
                            reach != null || !viewers.isNullOrEmpty() || openCount != null
                        ListRow(
                            title = h.label.ifBlank { h.address },
                            subtitle = hostSubtitle(h),
                            leading = { HostAvatar(h.osName, selected = selected, icon = h.icon, color = h.color) },
                            modifier = Modifier.combinedClickable(
                                onClick = { onHostTap(h) },
                                onLongClick = { onHostLongPress(h) },
                            ),
                            // Badges get their own line under the name, so the name keeps the full width.
                            below = if (!hasBadges) null else {
                                {
                                    HostRowBadges {
                                        if (h.tags.isNotEmpty()) {
                                            Text(
                                                h.tags.take(2).joinToString(" · "),
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.primary,
                                            )
                                        }
                                        if (facts.isNotEmpty()) HostFactIcons(facts)
                                        h.vpn?.let { VpnBadge(it, badges.vpn(it), onClick = { onOpenVpn(it.id) }) }
                                        reach?.let { ReachBadge(it) }
                                        viewers?.let { PresenceStack(repo, it) }
                                        openCount?.let { OpenSessionsBadge(it, onClick = { onHostMenu(h) }) }
                                    }
                                }
                            },
                        ) {
                            if (!state.selecting) {
                                IconButton(onClick = { onHostMenu(h) }, modifier = Modifier.size(32.dp)) {
                                    Icon(
                                        Icons.Filled.MoreVert,
                                        contentDescription = stringResource(R.string.host_actions),
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
        if (others.isNotEmpty()) {
            item {
                if (groups.isEmpty() && hosts.isEmpty()) {
                    LabelWithOnline(stringResource(R.string.items), repo, online, onOnline)
                } else if (hosts.isEmpty()) {
                    SectionLabel(stringResource(R.string.items))
                }
            }
            item {
                SectionCard {
                    others.forEachIndexed { i, o ->
                        if (i > 0) RowDivider()
                        OtherItemRow(o, onTap = { onOtherTap(o) }, onEdit = { onOtherEdit(o) }, onDelete = { onOtherDelete(o) })
                    }
                }
            }
        }
    }
}

/** A web link or cluster row: a tap opens it, the menu edits or deletes it. */
@Composable
private fun OtherItemRow(o: OtherItem, onTap: () -> Unit, onEdit: () -> Unit, onDelete: () -> Unit) {
    var menu by remember(o.id) { mutableStateOf(false) }
    val then = stringResource(R.string.web_route_then)
    ListRow(
        title = o.label,
        subtitle = when (o) {
            is OtherItem.Web -> "${o.item.url} · ${o.item.routes.joinToString(then) { it.label }}"
            is OtherItem.Cluster -> listOf(dev.labdex.labterm.ui.clusters.clusterWay(o.item), o.item.namespaces.joinToString(", "))
                .filter { it.isNotBlank() }.joinToString(" · ")
        },
        leading = {
            Icon(
                if (o is OtherItem.Web) Icons.Filled.Language else Icons.Filled.Hub,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
        },
        modifier = Modifier.clickable(onClick = onTap),
        trailing = {
            Box {
                IconButton(onClick = { menu = true }, modifier = Modifier.size(32.dp)) {
                    Icon(
                        Icons.Filled.MoreVert,
                        contentDescription = stringResource(R.string.item_actions),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(text = { Text(stringResource(R.string.edit)) }, onClick = { menu = false; onEdit() })
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) },
                        onClick = { menu = false; onDelete() },
                    )
                }
            }
        },
    )
}

/** Section label with the team’s online avatars on the right (team vaults only). */
@Composable
private fun LabelWithOnline(text: String, repo: VaultRepository, online: List<HostViewer>, onClick: () -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        SectionLabel(text, Modifier.weight(1f))
        TeamOnlineStack(repo, online, onClick, Modifier.padding(top = 8.dp))
    }
}

/** Line of badges under a host's name; wraps onto more lines when they don't fit. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HostRowBadges(content: @Composable () -> Unit) {
    FlowRow(
        Modifier.padding(top = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
        itemVerticalAlignment = Alignment.CenterVertically,
    ) { content() }
}

/** “N open” pill on a host card while it has terminal sessions, like the Active badge in Termius. */
@Composable
private fun OpenSessionsBadge(count: Int, onClick: () -> Unit) {
    Row(
        Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(MaterialTheme.colorScheme.primaryContainer)
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Box(Modifier.size(6.dp).clip(CircleShape).background(MaterialTheme.colorScheme.primary))
        Text(
            if (count == 1) stringResource(R.string.active) else stringResource(R.string.active_2, count),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onPrimaryContainer,
        )
    }
}

fun groupSubtitle(g: GroupItem): String? {
    val parts = buildList {
        if (g.hostCount > 0u) add(plural(R.plurals.n_hosts, g.hostCount.toInt(), g.hostCount.toInt()))
        if (g.groupCount > 0u) add(plural(R.plurals.n_groups, g.groupCount.toInt(), g.groupCount.toInt()))
    }
    return parts.joinToString(" · ").ifEmpty { null }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SelectionBar(
    state: HostsUiState,
    vaults: List<VaultInfo>,
    onClose: () -> Unit,
    onSelectAll: () -> Unit,
    onEdit: () -> Unit,
    onSftp: () -> Unit,
    onWebdav: () -> Unit,
    onS3: () -> Unit = {},
    onConnectWith: (Transport) -> Unit,
    onConnectAll: () -> Unit,
    onForward: () -> Unit,
    onDuplicate: () -> Unit,
    onMove: () -> Unit,
    onCopy: () -> Unit,
    onDelete: () -> Unit,
) {
    var menu by remember { mutableStateOf(false) }
    val single = state.visibleHosts.firstOrNull { it.id in state.selected }.takeIf { state.selected.size == 1 }
    val singleSsh = single?.protocol.equals("ssh", ignoreCase = true)
    val singleTelnet = singleSsh && single?.telnetPort != null
    val singleWebdav = single?.webdavUrl != null
    val singleS3 = single?.s3Url != null
    TopAppBar(
        title = { Text(stringResource(R.string.selected_2, state.selected.size)) },
        navigationIcon = {
            IconButton(onClick = onClose) { Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.cancel_selection)) }
        },
        actions = {
            IconButton(onClick = onConnectAll) {
                Icon(Icons.Filled.PlayArrow, contentDescription = pluralStringResource(R.plurals.connect_n_hosts, state.selected.size, state.selected.size))
            }
            if (state.selected.size == 1) {
                IconButton(onClick = onEdit) { Icon(Icons.Filled.Edit, contentDescription = stringResource(R.string.edit)) }
                if (singleSsh) {
                    IconButton(onClick = onSftp) { Icon(Icons.Filled.FolderOpen, contentDescription = "SFTP") }
                }
                if (singleWebdav) {
                    IconButton(onClick = onWebdav) { Icon(Icons.Filled.CloudQueue, contentDescription = stringResource(R.string.webdav_files)) }
                }
                if (singleS3) {
                    IconButton(onClick = onS3) { Icon(Icons.Filled.CloudQueue, contentDescription = stringResource(R.string.s3_files)) }
                }
            }
            IconButton(onClick = onDelete) { Icon(Icons.Filled.Delete, contentDescription = stringResource(R.string.remove_2)) }
            Box {
                IconButton(onClick = { menu = true }) { Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.more)) }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.select_all)) },
                        leadingIcon = { Icon(Icons.Filled.Check, null) },
                        onClick = { menu = false; onSelectAll() },
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.duplicate)) },
                        leadingIcon = { Icon(Icons.Filled.ContentCopy, null) },
                        onClick = { menu = false; onDuplicate() },
                    )
                    if (singleSsh) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.connect_with_mosh)) },
                            leadingIcon = { Icon(Icons.Filled.Bolt, null) },
                            onClick = { menu = false; onConnectWith(Transport.MOSH) },
                        )
                        if (singleTelnet) {
                            DropdownMenuItem(
                                text = { Text(stringResource(R.string.connect_with_telnet)) },
                                leadingIcon = { Icon(Icons.Filled.Terminal, null) },
                                onClick = { menu = false; onConnectWith(Transport.TELNET) },
                            )
                        }
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.port_forwarding_2)) },
                            leadingIcon = { Icon(Icons.Filled.SwapHoriz, null) },
                            onClick = { menu = false; onForward() },
                        )
                    }
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.move_to_group)) },
                        leadingIcon = { Icon(Icons.AutoMirrored.Filled.DriveFileMove, null) },
                        onClick = { menu = false; onMove() },
                    )
                    if (vaults.isNotEmpty()) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.copy_to_vault)) },
                            leadingIcon = { Icon(Icons.Filled.ContentCopy, null) },
                            onClick = { menu = false; onCopy() },
                        )
                    }
                }
            }
        },
        colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh),
    )
}

@Composable
private fun SearchField(query: String, onChange: (String) -> Unit) {
    val focus = remember { FocusRequester() }
    LaunchedEffect(Unit) { focus.requestFocus() }
    OutlinedTextField(
        value = query,
        onValueChange = onChange,
        placeholder = { Text(stringResource(R.string.search_hosts)) },
        singleLine = true,
        modifier = Modifier.fillMaxWidth().focusRequester(focus),
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None, autoCorrectEnabled = false),
    )
}

@Composable
private fun SortMenu(sort: HostSort, onSort: (HostSort) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        IconButton(onClick = { open = true }) { Icon(Icons.Filled.SortByAlpha, contentDescription = stringResource(R.string.sort)) }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            HostSort.entries.forEach { s ->
                DropdownMenuItem(
                    text = { Text(stringResource(s.label)) },
                    trailingIcon = if (s == sort) {
                        { Icon(Icons.Filled.Check, contentDescription = null) }
                    } else {
                        null
                    },
                    onClick = { onSort(s); open = false },
                )
            }
        }
    }
}

@Composable
fun ConfirmDialog(title: String, text: String, confirm: String, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(text) },
        confirmButton = {
            TextButton(onClick = onConfirm) { Text(confirm, color = MaterialTheme.colorScheme.error) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
fun NameDialog(title: String, initial: String, onConfirm: (String) -> Unit, onDismiss: () -> Unit) {
    var value by remember { mutableStateOf(initial) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = value,
                onValueChange = { value = it },
                label = { Text(stringResource(R.string.name)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(value) }, enabled = value.isNotBlank()) { Text(stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

/** Flat list of groups with their path, plus “No group” at the top. */
@Composable
fun GroupPickerDialog(
    title: String,
    groups: List<GroupItem>,
    current: String?,
    onPick: (String?) -> Unit,
    onDismiss: () -> Unit,
) {
    val paths = remember(groups) { groupPaths(groups) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            LazyColumn(modifier = Modifier.fillMaxWidth().height(320.dp)) {
                item {
                    PickRow(stringResource(R.string.no_group), selected = current == null, onClick = { onPick(null) })
                }
                items(groups.sortedBy { paths[it.id] }, key = { it.id }) { g ->
                    PickRow(paths[g.id] ?: g.label, selected = g.id == current, onClick = { onPick(g.id) })
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

fun groupPaths(groups: List<GroupItem>): Map<String, String> {
    val byId = groups.associateBy { it.id }
    // `seen` ends the walk on a parent cycle from a sync conflict.
    fun path(g: GroupItem): String {
        val labels = ArrayDeque<String>()
        val seen = HashSet<String>()
        var cur: GroupItem? = g
        while (cur != null && seen.add(cur.id)) {
            labels.addFirst(cur.label)
            cur = cur.parentId?.let { byId[it] }
        }
        return labels.joinToString(" / ")
    }
    return groups.associate { it.id to path(it) }
}

@Composable
private fun PickRow(label: String, selected: Boolean, onClick: () -> Unit) {
    ListRow(
        title = label,
        modifier = Modifier.combinedClickable(onClick = onClick),
        titleColor = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
    ) {
        if (selected) Icon(Icons.Filled.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
    }
}
