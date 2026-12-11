package dev.labdex.labterm.ui.shell

import android.net.Uri
import androidx.annotation.StringRes
import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cable
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Handyman
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.Cable
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Handyman
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.platform.LocalContext
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavBackStackEntry
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.TextButton
import androidx.compose.ui.text.font.FontFamily
import dev.labdex.labterm.QuickAction
import dev.labdex.labterm.data.RecentShortcuts
import dev.labdex.labterm.data.joinHostTabGroups
import dev.labdex.labterm.data.liveFor
import dev.labdex.labterm.R
import dev.labdex.labterm.data.AccountManager
import dev.labdex.labterm.data.OpenTarget
import dev.labdex.labterm.data.AiManager
import dev.labdex.labterm.data.AppContainer
import dev.labdex.labterm.data.ForwardManager
import dev.labdex.labterm.data.WebManager
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.WebLinkItem
import dev.labdex.labterm.ui.web.WebScreen
import dev.labdex.labterm.data.PresenceManager
import dev.labdex.labterm.data.SessionManager
import dev.labdex.labterm.data.SftpConnection
import dev.labdex.labterm.data.SftpManager
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.account.AccountScreen
import dev.labdex.labterm.ui.account.AuthMode
import dev.labdex.labterm.ui.account.ReauthHost
import dev.labdex.labterm.ui.account.SecurityKeysScreen
import dev.labdex.labterm.ui.account.SignInScreen
import dev.labdex.labterm.ui.account.SshIdFido2Screen
import dev.labdex.labterm.ui.account.SshIdScreen
import dev.labdex.labterm.ui.connections.ConnectionsScreen
import dev.labdex.labterm.ui.forwarding.ForwardEditorScreen
import dev.labdex.labterm.ui.forwarding.ForwardWizardScreen
import dev.labdex.labterm.ui.forwarding.ForwardingScreen
import dev.labdex.labterm.ui.forwarding.TunnelPromptHost
import dev.labdex.labterm.ui.hosts.ConfirmDialog
import dev.labdex.labterm.ui.hosts.HostEditorScreen
import dev.labdex.labterm.ui.hosts.HostsScreen
import dev.labdex.labterm.ui.keychain.Fido2GenerateScreen
import dev.labdex.labterm.ui.keychain.Fido2LoadScreen
import dev.labdex.labterm.ui.keychain.GenerateKeyScreen
import dev.labdex.labterm.ui.keychain.IdentityEditorScreen
import dev.labdex.labterm.ui.keychain.ImportKeyScreen
import dev.labdex.labterm.ui.keychain.KeyDetailScreen
import dev.labdex.labterm.ui.keychain.KeychainScreen
import dev.labdex.labterm.ui.settings.LinuxScreen
import dev.labdex.labterm.ui.settings.SettingsScreen
import dev.labdex.labterm.ui.settings.TerminalAppearanceScreen
import dev.labdex.labterm.ui.settings.TerminalInputScreen
import dev.labdex.labterm.ui.sftp.SftpPickScreen
import dev.labdex.labterm.ui.sftp.SftpScreen
import dev.labdex.labterm.ui.snippets.SnippetEditorScreen
import dev.labdex.labterm.ui.snippets.SnippetsScreen
import dev.labdex.labterm.ui.team.TeamActivityScreen
import dev.labdex.labterm.ui.team.TeamRolesScreen
import dev.labdex.labterm.ui.team.TeamDevicesScreen
import dev.labdex.labterm.data.can
import dev.labdex.labterm.ui.team.TeamAccessScreen
import dev.labdex.labterm.ui.team.TeamAutomationsScreen
import dev.labdex.labterm.ui.team.TeamComplianceScreen
import dev.labdex.labterm.ui.team.TeamDataScreen
import dev.labdex.labterm.ui.team.TeamScreen
import dev.labdex.labterm.ui.team.AccessOverviewScreen
import dev.labdex.labterm.ui.team.TeamVaultScreen
import dev.labdex.labterm.ui.team.TeamsScreen
import dev.labdex.labterm.ui.terminal.TerminalScreen
import dev.labdex.labterm.ui.vault.HistoryScreen
import dev.labdex.labterm.ui.hosts.TagsScreen
import dev.labdex.labterm.ui.netbird.VpnIdleStopNotices
import dev.labdex.labterm.ui.netbird.VpnStatusStrip
import dev.labdex.labterm.ui.vault.KnownHostsScreen
import dev.labdex.labterm.ui.vault.SessionLogScreen
import dev.labdex.labterm.ui.vault.SessionLogsScreen
import dev.labdex.labterm.ui.vault.VaultScreen
import dev.labdex.labterm.core.FileProtocol
import dev.labdex.labterm.core.KeyMods
import dev.labdex.labterm.core.PfKind
import dev.labdex.labterm.core.SessionState
import dev.labdex.labterm.core.Transport
import dev.labdex.labterm.core.parseTarget
import kotlinx.coroutines.flow.first

object Routes {
    const val VAULT = "vault"
    const val CONNECTIONS = "connections"
    const val SETTINGS = "settings"
    const val SETTINGS_SECTION = "settings/{section}"
    const val VAULTS_LIST = "vaults"
    const val HOSTS = "hosts?group={group}&tag={tag}"
    const val TAGS = "tags"
    const val HOST_NEW = "hostNew?group={group}&target={target}&vault={vault}&label={label}&transport={transport}"
    const val HOST_EDIT = "hostEdit/{id}"
    const val KEYCHAIN = "keychain"
    const val KEY_GENERATE = "keyGenerate"
    const val KEY_IMPORT = "keyImport"
    const val KEY_FIDO2 = "keyFido2"
    const val KEY_FIDO2_LOAD = "keyFido2Load"
    const val KEY_DETAIL = "key/{id}"
    const val IDENTITY_NEW = "identityNew"
    const val IDENTITY_EDIT = "identity/{id}"
    const val TERMINAL_APPEARANCE = "terminalAppearance"
    const val TERMINAL_INPUT = "terminalInput"
    const val LINUX = "linux"
    const val KNOWN_HOSTS = "knownHosts"
    const val PROXIES = "proxies"
    const val JUMP_CHAINS = "jumpChains"
    const val OIDC_PROVIDERS = "oidcProviders"
    const val NETBIRD = "netbird"
    const val VPN_NETWORK = "vpn/{id}"
    const val HISTORY = "history"
    const val LOGS = "logs"
    const val LOG = "log/{id}"
    const val TERMINAL = "terminal"
    const val ACCOUNT = "account"
    const val BACKUP = "backup"
    const val MOVE_SERVER = "moveServer"
    const val TEAMS = "teams"
    const val SSH_ID = "sshId"
    const val SSH_ID_FIDO2 = "sshIdFido2"
    const val SECURITY_KEYS = "securityKeys"
    const val TEAM = "team/{id}"
    const val TEAM_ACTIVITY = "team/{id}/activity"
    const val TEAM_ROLES = "team/{id}/roles"
    const val TEAM_DEVICES = "team/{id}/devices"
    const val TEAM_ACCESS = "team/{id}/access"
    const val TEAM_LOGS = "team/{id}/logs"
    const val TEAM_DATA = "team/{id}/data"
    const val TEAM_COMPLIANCE = "team/{id}/compliance"
    const val TEAM_AUTOMATIONS = "team/{id}/automations"
    const val TEAM_VAULT = "teamVault/{id}"
    const val TEAM_VAULT_OVERVIEW = "teamVault/{id}/overview"
    const val SIGN_IN = "signIn/{mode}"
    const val SFTP = "sftp/{id}"
    const val WEB = "web/{id}"
    const val CLUSTER = "cluster/{id}"
    const val PROJECT = "project/{id}"
    const val DOCKER = "docker/{id}"
    const val CLUSTER_NEW = "clusterNew"
    const val WEB_ITEM_EDIT = "webItemEdit?id={id}&group={group}"
    const val CLUSTER_EDIT = "clusterEdit/{id}"
    const val LABDEX = "labdex/{id}"
    const val LABDEX_NEW = "labdexNew"
    const val LABDEX_EDIT = "labdexEdit/{id}"
    const val SFTP_PICK = "sftpPick"
    const val FORWARDING = "forwarding"
    const val PF_WIZARD = "pfWizard"
    const val PF_NEW = "pfNew?kind={kind}&vault={vault}&host={host}"
    const val PF_EDIT = "pfEdit/{id}"
    const val SNIPPETS = "snippets?pkg={pkg}"
    const val SNIPPET_NEW = "snippetNew?vault={vault}&pkg={pkg}"
    const val SNIPPET_EDIT = "snippetEdit/{id}"

    fun hosts(group: String?) = if (group == null) "hosts" else "hosts?group=$group"

    /** Every host of the vault with this tag label. */
    fun hostsTagged(tag: String) = "hosts?tag=${Uri.encode(tag)}"
    fun hostNew(group: String?) = if (group == null) "hostNew" else "hostNew?group=$group"

    /** New-host form prefilled from a quick-connect target (`user@host:port`, `telnet://host`). */
    fun hostNewFrom(target: String) = "hostNew?target=${Uri.encode(target)}"
    /** New-host form for a VPN peer: its name and address, in the network's vault, set to the network. */
    fun hostNewForPeer(d: dev.labdex.labterm.ui.netbird.PeerHostDraft) =
        "hostNew?target=${Uri.encode(d.address)}&vault=${Uri.encode(d.vaultId)}" +
            "&label=${Uri.encode(d.label)}&transport=${Uri.encode(d.transportId)}"
    fun hostEdit(id: String) = "hostEdit/$id"
    fun vpnNetwork(id: String) = "vpn/$id"
    fun key(id: String) = "key/$id"
    fun identity(id: String) = "identity/$id"
    fun log(id: String) = "log/$id"
    fun signIn(mode: AuthMode) = "signIn/${mode.name}"
    fun team(id: String) = "team/$id"
    fun settingsSection(section: String) = "settings/$section"
    fun teamActivity(id: String) = "team/$id/activity"
    fun teamRoles(id: String) = "team/$id/roles"
    fun teamDevices(id: String) = "team/$id/devices"
    fun teamAccess(id: String) = "team/$id/access"
    fun teamLogs(id: String) = "team/$id/logs"
    fun teamData(id: String) = "team/$id/data"
    fun teamCompliance(id: String) = "team/$id/compliance"
    fun teamAutomations(id: String) = "team/$id/automations"
    fun teamVault(id: String) = "teamVault/$id"
    fun teamVaultOverview(id: String) = "teamVault/$id/overview"
    fun sftp(id: String) = "sftp/$id"
    fun web(id: String) = "web/$id"
    fun cluster(id: String) = "cluster/$id"
    fun project(id: String) = "project/$id"
    fun docker(id: String) = "docker/$id"
    fun clusterEdit(id: String) = "clusterEdit/$id"
    fun labdex(id: String) = "labdex/$id"
    fun labdexEdit(id: String) = "labdexEdit/$id"
    fun webItemEdit(id: String?, group: String?) = "webItemEdit?id=${id ?: ""}&group=${group ?: ""}"
    fun pfNew(kind: PfKind, vault: String?, host: String?) =
        "pfNew?kind=${kind.name}" + (vault?.let { "&vault=$it" } ?: "") + (host?.let { "&host=$it" } ?: "")
    fun pfEdit(id: String) = "pfEdit/$id"
    fun snippets(pkg: String?) = if (pkg == null) "snippets" else "snippets?pkg=$pkg"
    fun snippetNew(vault: String, pkg: String?) = "snippetNew?vault=$vault" + (pkg?.let { "&pkg=$it" } ?: "")
    fun snippetEdit(id: String) = "snippetEdit/$id"
}

/** `route` is the destination pattern (for "is this tab showing"), `target` the route to open. */
private class Tab(
    val route: String,
    @StringRes val label: Int,
    val icon: ImageVector,
    val selectedIcon: ImageVector,
    val target: String = route,
)

private val tabs = listOf(
    Tab(Routes.HOSTS, R.string.hosts, Icons.Outlined.Dns, Icons.Filled.Dns, target = Routes.hosts(null)),
    Tab(Routes.CONNECTIONS, R.string.connections, Icons.Outlined.Cable, Icons.Filled.Cable),
    Tab(Routes.VAULT, R.string.tools, Icons.Outlined.Handyman, Icons.Filled.Handyman),
    Tab(Routes.SETTINGS, R.string.settings, Icons.Outlined.Settings, Icons.Filled.Settings),
)

// Pushed pages slide in from the side and back out, which is also what the predictive back
// gesture scrubs through; the NavHost default is a slow cross-fade that reads like a dialog.
// Only switching between bottom tabs keeps a short fade, as tabs are siblings, not a stack.
private val pageSlide = tween<IntOffset>(300, easing = FastOutSlowInEasing)
private val tabFadeIn = fadeIn(tween(150))
private val tabFadeOut = fadeOut(tween(150))

/** True between two different bottom tabs; Hosts into a group is the same route and slides. */
private fun AnimatedContentTransitionScope<NavBackStackEntry>.isTabSwitch(): Boolean {
    val from = initialState.destination.route
    val to = targetState.destination.route
    return from != to && tabs.any { it.route == from } && tabs.any { it.route == to }
}

/**
 * A bottom tab's page, padded by the bar's last height rather than the live Scaffold padding.
 * The bar goes away as soon as a page is pushed over a tab; padding by the live value would grow
 * the tab page's viewport while it slides out, which clamps its scroll position (to the top when
 * the page was only a little taller than the screen), and back would restore that clamped value.
 */
@Composable
private fun TabPage(bottom: State<Dp>, content: @Composable () -> Unit) {
    Box(Modifier.padding(bottom = bottom.value)) { content() }
}

/** Bottom-navigation shell: Hosts · Connections · Tools · Settings, with nested screens. */
@Composable
fun MainShell(
    container: AppContainer,
    repo: VaultRepository,
    sessions: SessionManager,
    sftp: SftpManager,
    forwards: ForwardManager,
    web: WebManager,
    account: AccountManager,
    presence: PresenceManager,
    ai: AiManager,
    onLock: () -> Unit,
) {
    val shell: ShellViewModel = viewModel { ShellViewModel(repo, sessions, sftp, forwards, web, presence, ai) }
    val workspaces = sessions.workspaces
    LaunchedEffect(shell) { account.personalVaultsHidden.collect { shell.hidePersonalVaults.value = it } }
    LaunchedEffect(Unit) {
        runCatching { dev.labdex.labterm.data.DebugUpdater.check() }.getOrNull()
            ?.let { shell.notify(dev.labdex.labterm.str(R.string.debug_update_available_notice, it.build)) }
    }
    val nav = rememberNavController()
    val scope = rememberCoroutineScope()
    val backStack by nav.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route
    // Browsing into a group keeps the Hosts tab (same destination), so the bar stays.
    val showBar = tabs.any { it.route == currentRoute }
    val snackbar = remember { SnackbarHostState() }
    // The bar's height, kept while a pushed page hides the bar (see TabPage).
    val tabBottom = remember { mutableStateOf(0.dp) }
    LaunchedEffect(shell, nav) { shell.vaultSettingsRequests.collect { nav.navigate(Routes.teamVault(it)) } }

    val context = LocalContext.current
    val notice by shell.notice.collectAsStateWithLifecycle()
    LaunchedEffect(notice) {
        val text = notice ?: return@LaunchedEffect
        snackbar.showSnackbar(text)
        shell.noticeShown()
    }
    LaunchedEffect(account) {
        account.notices.collect { snackbar.showSnackbar(it) }
    }
    LaunchedEffect(forwards) { forwards.autoStartOnce() }
    VpnIdleStopNotices(shell.repo, snackbar)
    TunnelPromptHost(forwards)
    CloseSessionPrompt(shell)
    CloseSftpPrompt(shell)
    ReauthHost(account)
    // A host behind a NetBird network this user has not signed in to yet: sign in, then connect.
    var netbirdSignIn by remember { mutableStateOf<Pair<dev.labdex.labterm.core.TransportItem, () -> Unit>?>(null) }
    netbirdSignIn?.let { (network, then) ->
        dev.labdex.labterm.ui.netbird.NetbirdSignInDialog(network, shell.repo, shell::notify) { ok ->
            netbirdSignIn = null
            if (ok) then()
        }
    }
    // A host's console whose cable could not be picked by itself.
    var consoleSheet by remember { mutableStateOf<ConsoleRequest?>(null) }
    consoleSheet?.let { req ->
        dev.labdex.labterm.ui.connections.SerialSheet(
            title = str(R.string.console_of, req.host.label.ifBlank { req.host.address }),
            hint = req.hint,
            initialLine = req.host.console?.line,
            preferredKeys = req.preferred,
            onConnect = { key, line ->
                consoleSheet = null
                shell.launch { if (shell.connectSerial(key, line, req.host.id) != null) nav.navigate(Routes.TERMINAL) { launchSingleTop = true } }
            },
            onDismiss = { consoleSheet = null },
        )
    }

    val pendingInvite by container.pendingInvite.collectAsStateWithLifecycle()
    val accountStatus by account.status.collectAsStateWithLifecycle()
    LaunchedEffect(pendingInvite, accountStatus.account?.userId) {
        if (pendingInvite == null) return@LaunchedEffect
        if (accountStatus.account == null) {
            shell.notify(str(R.string.sign_in_to_accept_the_team_invitation))
            nav.navigate(Routes.signIn(AuthMode.SignIn)) { launchSingleTop = true }
        } else if (nav.currentDestination?.route != Routes.TEAMS) {
            // Re-navigating onto the visible Teams screen would recreate it and
            // drop the dialog its previous instance just opened for this link.
            nav.navigate(Routes.TEAMS) { launchSingleTop = true }
        }
    }

    fun openTerminal() {
        nav.navigate(Routes.TERMINAL) { launchSingleTop = true }
    }

    /**
     * A Claude Code project's "New session" / "Open": a new terminal on the
     * host that types [command] once the shell is up. A host key prompt or a
     * slow VPN is answered in the terminal first, so the wait is generous.
     */
    fun runOnHost(hostId: String, vaultId: String, command: String) {
        shell.launch {
            val session = shell.connectHost(hostId, vaultId) ?: return@launch
            shell.sessions.joinHostTabGroups(session)
            openTerminal()
            val state = kotlinx.coroutines.withTimeoutOrNull(120_000) {
                session.state.first { it !is SessionState.Connecting }
            }
            if (state !is SessionState.Connected) return@launch
            // Let the login shell print its prompt before typing.
            kotlinx.coroutines.delay(1_500)
            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                runCatching { session.rust.runCommand(command) }
            }
        }
    }

    // A tap on one of the shade's notifications: land on that session / list.
    val pendingOpen by container.pendingOpen.collectAsStateWithLifecycle()
    LaunchedEffect(pendingOpen) {
        val target = pendingOpen ?: return@LaunchedEffect
        container.consumeOpen()
        fun top(route: String) = nav.navigate(route) {
            popUpTo(nav.graph.findStartDestination().id) { saveState = true }
            launchSingleTop = true
            restoreState = true
        }
        when (target) {
            is OpenTarget.Terminal -> {
                shell.sessions.setActive(target.sessionId)
                openTerminal()
            }
            OpenTarget.Connections -> top(Routes.CONNECTIONS)
            OpenTarget.Forwarding -> nav.navigate(Routes.FORWARDING) { launchSingleTop = true }
            is OpenTarget.Files -> {
                val id = target.connectionId?.takeIf { c -> shell.sftp.find(c) != null }
                if (id != null) nav.navigate(Routes.sftp(id)) { launchSingleTop = true } else top(Routes.CONNECTIONS)
            }
        }
    }

    // A labterm://join link: needs an account, then becomes a viewer terminal.
    val pendingJoin by container.pendingJoin.collectAsStateWithLifecycle()
    val pendingSerial by container.pendingSerial.collectAsStateWithLifecycle()
    val restoring by account.restoring.collectAsStateWithLifecycle()
    LaunchedEffect(pendingJoin, accountStatus.account?.userId, restoring) {
        val link = pendingJoin ?: return@LaunchedEffect
        if (restoring) return@LaunchedEffect
        if (accountStatus.account == null) {
            shell.notify(str(R.string.sign_in_to_join_the_shared_terminal))
            nav.navigate(Routes.signIn(AuthMode.SignIn)) { launchSingleTop = true }
            return@LaunchedEffect
        }
        // Consuming re-keys this effect, so the join itself runs on the shell scope.
        container.consumeJoin()
        shell.launch { if (shell.joinLive(link) != null) openTerminal() }
    }

    // Launcher shortcuts and labterm://host links: act once the shell is up.
    val pendingAction by container.pendingAction.collectAsStateWithLifecycle()
    LaunchedEffect(pendingAction, restoring) {
        val action = pendingAction ?: return@LaunchedEffect
        if (restoring) return@LaunchedEffect
        container.consumeAction()
        when (action) {
            QuickAction.NewConnection -> nav.navigate(Routes.hostNew(null)) { launchSingleTop = true }
            QuickAction.LocalTerminal -> shell.launch { if (shell.connectLocal() != null) openTerminal() }
            QuickAction.Sftp -> nav.navigate(Routes.CONNECTIONS) {
                popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                launchSingleTop = true
                restoreState = true
            }
        }
    }
    val pendingHost by container.pendingHost.collectAsStateWithLifecycle()
    LaunchedEffect(pendingHost, restoring) {
        val id = pendingHost ?: return@LaunchedEffect
        if (restoring) return@LaunchedEffect
        container.consumeHost()
        shell.launch { if (shell.connectHost(id) != null) openTerminal() }
    }

    // Files shared into the app: sent to the active terminal, or held until one is opened.
    val pendingShare by container.pendingShare.collectAsStateWithLifecycle()
    val openSessions by shell.sessions.sessions.collectAsStateWithLifecycle()
    val openSftp by shell.sftp.connections.collectAsStateWithLifecycle()
    LaunchedEffect(pendingShare, openSessions.isEmpty()) {
        if (pendingShare == null) return@LaunchedEffect
        if (openSessions.isEmpty()) {
            shell.notify(str(R.string.connect_to_a_host_the_shared_files_will))
            nav.navigate(Routes.CONNECTIONS) {
                popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                launchSingleTop = true
                restoreState = true
            }
        } else if (nav.currentDestination?.route != Routes.TERMINAL) {
            openTerminal()
        }
    }

    // Text shared into the app: pasted into the active terminal after a confirmation.
    val pendingShareText by container.pendingShareText.collectAsStateWithLifecycle()
    LaunchedEffect(pendingShareText, openSessions.isEmpty()) {
        if (pendingShareText == null) return@LaunchedEffect
        if (openSessions.isEmpty()) {
            shell.notify(str(R.string.connect_to_a_host_the_shared_files_will))
            nav.navigate(Routes.CONNECTIONS) {
                popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                launchSingleTop = true
                restoreState = true
            }
        } else if (nav.currentDestination?.route != Routes.TERMINAL) {
            openTerminal()
        }
    }
    pendingShareText?.let { text ->
        val target = shell.sessions.active ?: openSessions.firstOrNull()
        if (target != null) {
            AlertDialog(
                onDismissRequest = { container.consumeShareText() },
                title = { Text(stringResource(R.string.paste_shared_text)) },
                text = { Text(text.take(400), style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, maxLines = 8) },
                confirmButton = {
                    TextButton(onClick = { target.rust.paste(text); container.consumeShareText() }) { Text(stringResource(R.string.paste)) }
                },
                dismissButton = { TextButton(onClick = { container.consumeShareText() }) { Text(stringResource(R.string.cancel)) } },
            )
        }
    }

    fun openSftp(connectionId: String) {
        nav.navigate(Routes.sftp(connectionId)) { launchSingleTop = true }
    }

    /**
     * A host's serial console: straight to a terminal when exactly one attached
     * adapter is the saved cable, else the adapter sheet with the host's line
     * settings. The cable is saved by USB ids, never by device name.
     */
    fun openConsole(host: HostItem) {
        val console = host.console ?: return
        val found = dev.labdex.labterm.data.serial.UsbSerial.forCable(
            dev.labdex.labterm.data.serial.UsbSerial.adapters(context),
            console.usbVendorId?.toInt(),
            console.usbProductId?.toInt(),
            console.usbSerialNumber,
        )
        val only = found.singleOrNull()
        if (only != null) {
            shell.launch { if (shell.connectSerial(only.key, console.line, host.id) != null) openTerminal() }
            return
        }
        val hint = when {
            console.usbVendorId != null && found.isEmpty() ->
                str(R.string.console_cable_missing, console.portLabel ?: str(R.string.saved_cable))
            found.size > 1 -> str(R.string.console_several_cables)
            else -> str(R.string.console_pick_adapter)
        }
        consoleSheet = ConsoleRequest(host, found.map { it.key }, hint)
    }

    /** A host's web link in a web tab (the open one, when there is one). */
    fun openWeb(host: HostItem, link: WebLinkItem) {
        shell.launch {
            runCatching { shell.web.open(host.id, host.vaultId, host.label.ifBlank { host.address }, link) }
                .onSuccess { nav.navigate(Routes.web(it.id)) { launchSingleTop = true } }
                .onFailure { shell.notify(it.userMessage()) }
        }
    }

    /** A web link item in a web tab; its routes are tried in order. */
    fun openWebItem(itemId: String) {
        shell.launch {
            runCatching { shell.web.openItem(itemId) }
                .onSuccess { nav.navigate(Routes.web(it.id)) { launchSingleTop = true } }
                .onFailure { shell.notify(it.userMessage()) }
        }
    }

    /** SFTP for SSH hosts; a WebDAV-only host has no other browser, so it gets its share. */
    fun sftpHost(hostId: String) {
        shell.launch { shell.openSftpHost(hostId)?.let { openSftp(it.id) } }
    }

    fun webdavHost(hostId: String) {
        shell.launch { shell.openSftpHost(hostId, FileProtocol.WEBDAV)?.let { openSftp(it.id) } }
    }

    fun s3Host(hostId: String) {
        shell.launch { shell.openSftpHost(hostId, FileProtocol.S3)?.let { openSftp(it.id) } }
    }

    /**
     * "Connect" on a host: a terminal, or the Files browser when the host is WebDAV-only.
     * A plain connect to a host with a live session goes back to that session;
     * [newSession] (the host menu's "New session") or an explicit transport opens another.
     */
    fun connectHost(
        hostId: String,
        transport: Transport = Transport.AUTO,
        newSession: Boolean = false,
        admin: Boolean = false,
    ) {
        if (!newSession && !admin && transport == Transport.AUTO) {
            shell.sessions.liveFor(hostId)?.let {
                shell.sessions.setActive(it.id)
                openTerminal()
                // Waiting for its automatic reconnect: the tap tries now, with prompts.
                if (it.id in shell.sessions.waiting.value) shell.launch { shell.sessions.reconnect(it.id) }
                return
            }
        }
        shell.launch {
            val signIn = shell.selectedVaultId.value?.let { v ->
                runCatching { shell.repo.read { hostTransportSignIn(hostId, v) } }.getOrNull()
            }
            val host = runCatching { shell.repo.read { host(hostId) } }.getOrNull()
            if (host != null && host.protocol.equals("serial", true)) {
                // A console-only host: its serial console.
                openConsole(host)
            } else if (host != null && host.protocol.equals("none", true)) {
                // No connection yet: open the editor to add SSH or another section.
                shell.notify(str(R.string.host_no_connection))
                nav.navigate(Routes.hostEdit(hostId))
            } else if (host != null && host.protocol.equals("rdp", true)) {
                // The remote desktop viewer is on the desktop app for now.
                shell.notify(str(R.string.rdp_open_on_desktop))
            } else if (host != null && host.protocol.equals("web", true)) {
                // A web-only host has no terminal: "Connect" opens its first web UI.
                val link = runCatching { shell.repo.read { webLinks(hostId) } }.getOrDefault(emptyList()).firstOrNull()
                if (link != null) openWeb(host, link) else shell.notify(str(R.string.web_no_links))
            } else if (signIn != null) {
                netbirdSignIn = signIn to { connectHost(hostId, transport, newSession = true, admin = admin) }
            } else if (!shell.hasTerminal(hostId)) {
                shell.openSftpHost(hostId)?.let { openSftp(it.id) }
            } else {
                val session = shell.connectHost(hostId, transport, admin) ?: return@launch
                shell.sessions.joinHostTabGroups(session)
                shell.selectedVaultId.value?.let { RecentShortcuts.record(context, shell.repo, hostId, it) }
                openTerminal()
            }
        }
    }

    // A connect stopped at a team member credential: link one of yours, then connect again.
    shell.linkRequest.collectAsStateWithLifecycle().value?.let { req ->
        AlertDialog(
            onDismissRequest = { shell.dismissLinkRequest() },
            title = { Text(stringResource(R.string.link_your_credential)) },
            text = {
                Column(
                    Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(
                        stringResource(R.string.link_credential_explain, req.credential.label),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    dev.labdex.labterm.ui.hosts.MyCredentialsCard(
                        shell = shell,
                        teamVaultId = req.credential.vaultId,
                        scope = dev.labdex.labterm.ui.hosts.OVERLAY_SCOPE_CREDENTIAL,
                        targetId = req.credential.id,
                        memberAdmin = req.credential.isAdmin,
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    shell.dismissLinkRequest()
                    connectHost(req.hostId, req.transport, newSession = true, admin = req.admin)
                }) { Text(stringResource(R.string.connect)) }
            },
            dismissButton = {
                TextButton(onClick = { shell.dismissLinkRequest() }) { Text(stringResource(R.string.close)) }
            },
        )
    }

    /**
     * "Connect" on several hosts or a whole group: one session each, file-only
     * hosts skipped. A VPN network that needs a sign-in asks once and the rest
     * continue after it; hosts on the same network then share its tunnel.
     */
    fun connectHosts(hostIds: List<String>, tabGroup: String? = null) {
        shell.launch {
            val vault = shell.selectedVaultId.value ?: return@launch
            val groupId = tabGroup?.let { shell.sessions.ensureTabGroup(it) }
            var opened = 0
            for ((i, id) in hostIds.withIndex()) {
                val signIn = runCatching { shell.repo.read { hostTransportSignIn(id, vault) } }.getOrNull()
                if (signIn != null) {
                    val rest = hostIds.drop(i)
                    netbirdSignIn = signIn to { connectHosts(rest, tabGroup) }
                    break
                }
                val terminal = runCatching { shell.repo.read { host(id) } }
                    .map { it.protocol.equals("ssh", true) || it.protocol.equals("telnet", true) }
                    .getOrDefault(false)
                val session = if (terminal) shell.connectHost(id) else null
                if (session != null) {
                    if (groupId != null) shell.sessions.setInTabGroup(session.id, groupId, true)
                    shell.sessions.joinHostTabGroups(session)
                    RecentShortcuts.record(context, shell.repo, id, vault)
                    opened++
                }
            }
            if (opened > 0) openTerminal()
        }
    }

    /** Termius-style "Edit": a terminal to the same host running an editor on the file, exiting with it. */
    fun editInTerminal(conn: SftpConnection, path: String) {
        if (conn.protocol != FileProtocol.SFTP) return
        shell.launch {
            val session = when {
                conn.hostId != null && conn.vaultId != null -> shell.connectHost(conn.hostId, conn.vaultId)
                conn.quick != null -> shell.connectQuick(conn.quick)
                else -> null
            } ?: return@launch
            val quoted = "'" + path.replace("'", "'\\''") + "'"
            session.rust.sendText("\${EDITOR:-vi} $quoted; exit\n", KeyMods(ctrl = false, alt = false, shift = false))
            openTerminal()
        }
    }

    Scaffold(
        contentWindowInsets = WindowInsets(0),
        snackbarHost = { SnackbarHost(snackbar) },
        bottomBar = {
            if (showBar) {
                Column {
                    VpnStatusStrip(shell.repo, onOpen = { nav.navigate(Routes.vpnNetwork(it)) })
                    NavigationBar {
                        tabs.forEach { tab ->
                            val selected = currentRoute == tab.route
                            NavigationBarItem(
                                selected = selected,
                                onClick = {
                                    if (selected && tab.route == Routes.HOSTS) {
                                        // Back to the vault's top level from inside a group.
                                        nav.popBackStack(nav.graph.findStartDestination().id, inclusive = false)
                                    } else {
                                        nav.navigate(tab.target) {
                                            popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                                            launchSingleTop = true
                                            restoreState = true
                                        }
                                    }
                                },
                                icon = {
                                    if (tab.route == Routes.CONNECTIONS) {
                                        ConnectionsTabIcon(openSessions, openSftp, selected)
                                    } else {
                                        Icon(if (selected) tab.selectedIcon else tab.icon, contentDescription = stringResource(tab.label))
                                    }
                                },
                                label = { Text(stringResource(tab.label)) },
                            )
                        }
                    }
                }
            }
        },
    ) { padding ->
        val groupArg = navArgument("group") { type = NavType.StringType; nullable = true; defaultValue = null }
        val tagArg = navArgument("tag") { type = NavType.StringType; nullable = true; defaultValue = null }
        val targetArg = navArgument("target") { type = NavType.StringType; nullable = true; defaultValue = null }
        val idArg = navArgument("id") { type = NavType.StringType }
        fun optArg(name: String) = navArgument(name) { type = NavType.StringType; nullable = true; defaultValue = null }
        val barBottom = padding.calculateBottomPadding()
        SideEffect { if (showBar) tabBottom.value = barBottom }
        NavHost(
            navController = nav,
            startDestination = Routes.HOSTS,
            enterTransition = { if (isTabSwitch()) tabFadeIn else slideInHorizontally(pageSlide) { it } },
            exitTransition = { if (isTabSwitch()) tabFadeOut else slideOutHorizontally(pageSlide) { -it / 4 } },
            popEnterTransition = { if (isTabSwitch()) tabFadeIn else slideInHorizontally(pageSlide) { -it / 4 } },
            popExitTransition = { if (isTabSwitch()) tabFadeOut else slideOutHorizontally(pageSlide) { it } },
        ) {
            composable(Routes.VAULT) {
                TabPage(tabBottom) {
                    VaultScreen(
                        shell = shell,
                        account = account,
                        onOpenAccount = { nav.navigate(Routes.ACCOUNT) },
                        onSignIn = { nav.navigate(Routes.signIn(AuthMode.SignIn)) },
                        onOpenHosts = {
                            nav.navigate(Routes.hosts(null)) {
                                popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        onOpenKeychain = { nav.navigate(Routes.KEYCHAIN) },
                        onOpenForwarding = { nav.navigate(Routes.FORWARDING) },
                        onOpenSnippets = { nav.navigate(Routes.snippets(null)) },
                        onOpenKnownHosts = { nav.navigate(Routes.KNOWN_HOSTS) },
                        onOpenProxies = { nav.navigate(Routes.PROXIES) },
                        onOpenJumpChains = { nav.navigate(Routes.JUMP_CHAINS) },
                        onOpenOidcProviders = { nav.navigate(Routes.OIDC_PROVIDERS) },
                        onOpenNetbird = { nav.navigate(Routes.NETBIRD) },
                        onOpenHistory = { nav.navigate(Routes.HISTORY) },
                        onOpenLogs = { nav.navigate(Routes.LOGS) },
                    )
                }
            }
            composable(Routes.CONNECTIONS) {
                TabPage(tabBottom) {
                    ConnectionsScreen(
                        openSerial = pendingSerial,
                        onSerialConsumed = container::consumeSerial,
                        shell = shell,
                        onAddHost = { nav.navigate(Routes.hostNew(null)) },
                        onConnectHost = { connectHost(it) },
                        onOpenTerminal = ::openTerminal,
                        onNewSftp = { nav.navigate(Routes.SFTP_PICK) },
                        onOpenSftp = ::openSftp,
                        onEditHost = { nav.navigate(Routes.hostEdit(it)) },
                        onAddHostFrom = { nav.navigate(Routes.hostNewFrom(it)) },
                        onOpenForwarding = { nav.navigate(Routes.FORWARDING) },
                        onOpenWeb = { nav.navigate(Routes.web(it)) { launchSingleTop = true } },
                    )
                }
            }
            composable(Routes.SETTINGS) {
                TabPage(tabBottom) {
                    SettingsScreen(
                        shell = shell,
                        container = container,
                        account = account,
                        onAccount = { nav.navigate(Routes.ACCOUNT) },
                        onSignIn = { nav.navigate(Routes.signIn(AuthMode.SignIn)) },
                        onBackup = { nav.navigate(Routes.BACKUP) },
                        onLock = onLock,
                        onTerminalAppearance = { nav.navigate(Routes.TERMINAL_APPEARANCE) },
                        onTerminalInput = { nav.navigate(Routes.TERMINAL_INPUT) },
                        onLinux = { nav.navigate(Routes.LINUX) },
                        onSection = { nav.navigate(Routes.settingsSection(it)) },
                        onTeam = { nav.navigate(Routes.team(it)) },
                        onTeams = { nav.navigate(Routes.TEAMS) },
                        onVaults = { nav.navigate(Routes.VAULTS_LIST) },
                    )
                }
            }
            composable(Routes.SETTINGS_SECTION, arguments = listOf(navArgument("section") { type = NavType.StringType })) { entry ->
                SettingsScreen(
                    shell = shell,
                    container = container,
                    account = account,
                    onAccount = { nav.navigate(Routes.ACCOUNT) },
                    onSignIn = { nav.navigate(Routes.signIn(AuthMode.SignIn)) },
                    onBackup = { nav.navigate(Routes.BACKUP) },
                    onLock = onLock,
                    onTerminalAppearance = { nav.navigate(Routes.TERMINAL_APPEARANCE) },
                    onTerminalInput = { nav.navigate(Routes.TERMINAL_INPUT) },
                    onLinux = { nav.navigate(Routes.LINUX) },
                    section = entry.arguments?.getString("section"),
                    onBack = { nav.popBackStack() },
                )
            }
            composable(Routes.VAULTS_LIST) {
                dev.labdex.labterm.ui.vault.VaultsListScreen(shell = shell, onBack = { nav.popBackStack() })
            }
            composable(Routes.LINUX) { LinuxScreen(shell = shell, onBack = { nav.popBackStack() }, onOpenTerminal = ::openTerminal) }
            composable(Routes.TERMINAL_APPEARANCE) { TerminalAppearanceScreen(shell = shell, onBack = { nav.popBackStack() }) }
            composable(Routes.TERMINAL_INPUT) { TerminalInputScreen(shell = shell, onBack = { nav.popBackStack() }) }
            composable(Routes.ACCOUNT) {
                AccountScreen(
                    shell = shell,
                    account = account,
                    onBack = { nav.popBackStack() },
                    onSignedOut = { nav.popBackStack() },
                    onTeams = { nav.navigate(Routes.TEAMS) },
                    onSshId = { nav.navigate(Routes.SSH_ID) },
                    onSecurityKeys = { nav.navigate(Routes.SECURITY_KEYS) },
                    onMoveServer = { nav.navigate(Routes.MOVE_SERVER) },
                )
            }
            composable(Routes.BACKUP) {
                dev.labdex.labterm.ui.account.BackupScreen(
                    shell = shell,
                    account = account,
                    onBack = { nav.popBackStack() },
                    onMoveServer = { nav.navigate(Routes.MOVE_SERVER) },
                )
            }
            composable(Routes.MOVE_SERVER) {
                dev.labdex.labterm.ui.account.MoveServerScreen(
                    shell = shell,
                    account = account,
                    onBack = { nav.popBackStack() },
                    onSignIn = { nav.navigate(Routes.signIn(AuthMode.SignIn)) },
                )
            }
            composable(Routes.SSH_ID) {
                SshIdScreen(
                    shell = shell,
                    account = account,
                    onBack = { nav.popBackStack() },
                    onAddSecurityKey = { nav.navigate(Routes.SSH_ID_FIDO2) },
                )
            }
            composable(Routes.SSH_ID_FIDO2) {
                SshIdFido2Screen(shell = shell, account = account, onClose = { nav.popBackStack() }, onDone = { nav.popBackStack() })
            }
            composable(Routes.SECURITY_KEYS) {
                SecurityKeysScreen(shell = shell, account = account, onBack = { nav.popBackStack() })
            }
            composable(Routes.TEAMS) {
                TeamsScreen(
                    shell = shell,
                    onBack = { nav.popBackStack() },
                    onOpenTeam = { nav.navigate(Routes.team(it)) },
                    joinLink = pendingInvite,
                    onJoinLinkShown = container::consumeInvite,
                )
            }
            composable(Routes.TEAM, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                TeamScreen(
                    shell = shell,
                    account = account,
                    teamId = id,
                    onBack = { nav.popBackStack() },
                    onOpenVault = { nav.navigate(Routes.teamVault(it)) },
                    onActivity = { nav.navigate(Routes.teamActivity(id)) },
                    onRoles = { nav.navigate(Routes.teamRoles(id)) },
                    onDevices = { nav.navigate(Routes.teamDevices(id)) },
                    onAccess = { nav.navigate(Routes.teamAccess(id)) },
                    onRecordings = { nav.navigate(Routes.teamLogs(id)) },
                    onData = { nav.navigate(Routes.teamData(id)) },
                    onCompliance = { nav.navigate(Routes.teamCompliance(id)) },
                    onAutomations = { nav.navigate(Routes.teamAutomations(id)) },
                    onOpenAccount = { nav.navigate(Routes.ACCOUNT) },
                )
            }
            composable(Routes.TEAM_ACTIVITY, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                TeamActivityScreen(shell = shell, teamId = id, onBack = { nav.popBackStack() })
            }
            composable(Routes.TEAM_ROLES, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                TeamRolesScreen(shell = shell, teamId = id, onBack = { nav.popBackStack() })
            }
            composable(Routes.TEAM_DEVICES, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                TeamDevicesScreen(shell = shell, teamId = id, onBack = { nav.popBackStack() })
            }
            composable(Routes.TEAM_DATA, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                val t = shell.repo.perms.teams.collectAsState().value.firstOrNull { it.id == id }
                TeamDataScreen(shell = shell, teamId = id, canRotation = t?.can("rotation.manage") == true, onBack = { nav.popBackStack() })
            }
            composable(Routes.TEAM_LOGS, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                SessionLogsScreen(shell = shell, onBack = { nav.popBackStack() }, onOpen = { nav.navigate(Routes.log(it)) }, teamId = id)
            }
            composable(Routes.TEAM_ACCESS, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                TeamAccessScreen(shell = shell, account = account, teamId = id, onBack = { nav.popBackStack() })
            }
            composable(Routes.TEAM_COMPLIANCE, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                val t = shell.repo.perms.teams.collectAsState().value.firstOrNull { it.id == id }
                TeamComplianceScreen(shell = shell, account = account, teamId = id, canDecide = t?.can("members.remove") == true, onBack = { nav.popBackStack() })
            }
            composable(Routes.TEAM_AUTOMATIONS, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                val t = shell.repo.perms.teams.collectAsState().value.firstOrNull { it.id == id }
                TeamAutomationsScreen(shell = shell, teamId = id, canRun = t?.can("automations.run") == true, onBack = { nav.popBackStack() })
            }
            composable(Routes.TEAM_VAULT, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                TeamVaultScreen(
                    shell = shell,
                    account = account,
                    vaultId = id,
                    onBack = { nav.popBackStack() },
                    onOverview = { nav.navigate(Routes.teamVaultOverview(id)) },
                    onOpenTeam = { nav.navigate(Routes.team(it)) },
                )
            }
            composable(Routes.TEAM_VAULT_OVERVIEW, arguments = listOf(idArg)) { entry ->
                val id = entry.arguments?.getString("id") ?: return@composable
                val v = account.status.collectAsState().value.vaults.firstOrNull { it.id == id }
                AccessOverviewScreen(
                    shell = shell,
                    vaultId = id,
                    teamId = v?.teamId,
                    vaultName = v?.name.orEmpty(),
                    onEditHost = { nav.navigate(Routes.hostEdit(it)) },
                    onBack = { nav.popBackStack() },
                )
            }
            composable(Routes.SIGN_IN, arguments = listOf(navArgument("mode") { type = NavType.StringType })) { entry ->
                val mode = entry.arguments?.getString("mode")?.let { m -> AuthMode.entries.firstOrNull { it.name == m } } ?: AuthMode.SignIn
                SignInScreen(
                    container = container,
                    account = account,
                    mode = mode,
                    onBack = { nav.popBackStack() },
                    onDone = {
                        // Signing in during a server move returns to the move guide.
                        if (!nav.popBackStack(Routes.MOVE_SERVER, inclusive = false) &&
                            !nav.popBackStack(Routes.ACCOUNT, inclusive = false)
                        ) {
                            nav.navigate(Routes.ACCOUNT) { popUpTo(Routes.SIGN_IN) { inclusive = true } }
                        }
                    },
                )
            }
            composable(Routes.HOSTS, arguments = listOf(groupArg, tagArg)) { entry ->
                TabPage(tabBottom) {
                    val group = entry.arguments?.getString("group")
                    HostsScreen(
                        shell = shell,
                        groupId = group,
                        tag = entry.arguments?.getString("tag"),
                        onOpenTags = { nav.navigate(Routes.TAGS) },
                        onOpenVaultSettings = { nav.navigate(Routes.teamVault(it)) },
                        onBack = { nav.popBackStack() },
                        onOpenGroup = { nav.navigate(Routes.hosts(it)) },
                        onNewHost = { nav.navigate(Routes.hostNew(group)) },
                        onNewHostFrom = { nav.navigate(Routes.hostNewFrom(it)) },
                        onEditHost = { nav.navigate(Routes.hostEdit(it)) },
                        onConnect = { connectHost(it) },
                        onConnectWith = { id, transport -> connectHost(id, transport) },
                        onConnectNew = { connectHost(it, newSession = true) },
                        onConnectAdmin = { connectHost(it, admin = true) },
                        onConnectMany = { ids, group -> connectHosts(ids, group) },
                        onSftp = ::sftpHost,
                        onWebdav = ::webdavHost,
                        onS3 = ::s3Host,
                        onConsole = ::openConsole,
                        onOpenSftp = ::openSftp,
                        onOpenTerminal = ::openTerminal,
                        onOpenVpn = { nav.navigate(Routes.vpnNetwork(it)) },
                        onForward = { nav.navigate(Routes.pfNew(PfKind.LOCAL, null, it)) },
                        onOpenWeb = ::openWeb,
                        onOpenCluster = { nav.navigate(Routes.cluster(it)) { launchSingleTop = true } },
                        onOpenDocker = { nav.navigate(Routes.docker(it)) { launchSingleTop = true } },
                        onNewCluster = { nav.navigate(Routes.CLUSTER_NEW) },
                        onOpenWebItem = ::openWebItem,
                        onEditWebItem = { id, g -> nav.navigate(Routes.webItemEdit(id, g)) },
                        onEditCluster = { nav.navigate(Routes.clusterEdit(it)) },
                        onOpenLabdex = { nav.navigate(Routes.labdex(it)) { launchSingleTop = true } },
                        onEditLabdex = { nav.navigate(if (it == null) Routes.LABDEX_NEW else Routes.labdexEdit(it)) },
                        onOpenProject = { nav.navigate(Routes.project(it)) { launchSingleTop = true } },
                    )
                }
            }
            composable(Routes.DOCKER, arguments = listOf(idArg)) { entry ->
                dev.labdex.labterm.ui.clusters.DockerScreen(
                    shell = shell,
                    hostId = entry.arguments?.getString("id") ?: "",
                    onBack = { nav.popBackStack() },
                    onEdit = { nav.navigate(Routes.hostEdit(it)) },
                )
            }
            composable(Routes.LABDEX, arguments = listOf(idArg)) { entry ->
                dev.labdex.labterm.ui.clusters.LabdexScreen(
                    shell = shell,
                    sourceId = entry.arguments?.getString("id") ?: "",
                    onBack = { nav.popBackStack() },
                    onEdit = { nav.navigate(Routes.labdexEdit(it)) },
                )
            }
            composable(Routes.LABDEX_NEW) {
                dev.labdex.labterm.ui.clusters.LabdexEditScreen(
                    shell = shell,
                    sourceId = null,
                    onClose = { nav.popBackStack() },
                    onSaved = { id -> nav.popBackStack(); nav.navigate(Routes.labdex(id)) },
                )
            }
            composable(Routes.LABDEX_EDIT, arguments = listOf(idArg)) { entry ->
                dev.labdex.labterm.ui.clusters.LabdexEditScreen(
                    shell = shell,
                    sourceId = entry.arguments?.getString("id"),
                    onClose = { nav.popBackStack() },
                    onSaved = { nav.popBackStack() },
                )
            }
            composable(Routes.CLUSTER, arguments = listOf(idArg)) { entry ->
                dev.labdex.labterm.ui.clusters.ClusterScreen(
                    shell = shell,
                    clusterId = entry.arguments?.getString("id") ?: "",
                    onBack = { nav.popBackStack() },
                    onEdit = { nav.navigate(Routes.clusterEdit(it)) },
                    onOpenGrafana = { webLinkId, hostId, scheme, port ->
                        if (webLinkId != null) openWebItem(webLinkId) else if (hostId != null) shell.launch {
                            runCatching { shell.repo.read { this.host(hostId) } }
                                .onSuccess { h ->
                                    val link = h.webLinks.firstOrNull { it.scheme == scheme && it.port == port }
                                    if (link != null) openWeb(h, link) else shell.notify(str(R.string.cluster_grafana_gone))
                                }
                                .onFailure { shell.notify(it.userMessage()) }
                        }
                    },
                )
            }
            composable(Routes.PROJECT, arguments = listOf(idArg)) { entry ->
                dev.labdex.labterm.ui.claude.ProjectScreen(
                    shell = shell,
                    projectId = entry.arguments?.getString("id") ?: "",
                    onBack = { nav.popBackStack() },
                    onRun = ::runOnHost,
                )
            }
            composable(
                Routes.WEB_ITEM_EDIT,
                arguments = listOf(
                    navArgument("id") { type = NavType.StringType; defaultValue = "" },
                    navArgument("group") { type = NavType.StringType; defaultValue = "" },
                ),
            ) { entry ->
                dev.labdex.labterm.ui.web.WebItemEditScreen(
                    shell = shell,
                    itemId = entry.arguments?.getString("id")?.ifEmpty { null },
                    groupId = entry.arguments?.getString("group")?.ifEmpty { null },
                    onClose = { nav.popBackStack() },
                )
            }
            composable(Routes.CLUSTER_NEW) {
                dev.labdex.labterm.ui.clusters.ClusterEditScreen(
                    shell = shell,
                    clusterId = null,
                    onClose = { nav.popBackStack() },
                    onSaved = { id -> nav.popBackStack(); nav.navigate(Routes.cluster(id)) },
                )
            }
            composable(Routes.CLUSTER_EDIT, arguments = listOf(idArg)) { entry ->
                dev.labdex.labterm.ui.clusters.ClusterEditScreen(
                    shell = shell,
                    clusterId = entry.arguments?.getString("id"),
                    onClose = { nav.popBackStack() },
                    onSaved = { nav.popBackStack() },
                )
            }
            composable(Routes.TAGS) {
                TagsScreen(shell = shell, onBack = { nav.popBackStack() }, onOpenTag = { nav.navigate(Routes.hostsTagged(it)) })
            }
            composable(Routes.HOST_NEW, arguments = listOf(groupArg, targetArg, optArg("vault"), optArg("label"), optArg("transport"))) { entry ->
                val target = entry.arguments?.getString("target")
                val prefill = remember(target) { target?.let { runCatching { parseTarget(it) }.getOrNull() } }
                HostEditorScreen(
                    shell = shell,
                    hostId = null,
                    groupId = entry.arguments?.getString("group"),
                    onClose = { nav.popBackStack() },
                    prefill = prefill,
                    prefillVault = entry.arguments?.getString("vault"),
                    prefillLabel = entry.arguments?.getString("label"),
                    prefillTransport = entry.arguments?.getString("transport"),
                    files = container.files,
                    onConnect = { connectHost(it) },
                    onSftp = ::sftpHost,
                    onWebdav = ::webdavHost,
                    onS3 = ::s3Host,
                    onForward = { nav.navigate(Routes.pfNew(PfKind.LOCAL, null, it)) },
                )
            }
            composable(Routes.HOST_EDIT, arguments = listOf(navArgument("id") { type = NavType.StringType })) { entry ->
                HostEditorScreen(
                    shell = shell,
                    hostId = entry.arguments?.getString("id"),
                    groupId = null,
                    onClose = { nav.popBackStack() },
                    files = container.files,
                    onConnect = { connectHost(it) },
                    onSftp = ::sftpHost,
                    onWebdav = ::webdavHost,
                    onS3 = ::s3Host,
                    onForward = { nav.navigate(Routes.pfNew(PfKind.LOCAL, null, it)) },
                )
            }
            composable(Routes.KEYCHAIN) {
                KeychainScreen(
                    shell = shell,
                    onBack = { nav.popBackStack() },
                    onGenerate = { nav.navigate(Routes.KEY_GENERATE) },
                    onImport = { nav.navigate(Routes.KEY_IMPORT) },
                    onFido2 = { nav.navigate(Routes.KEY_FIDO2) },
                    onFido2Load = { nav.navigate(Routes.KEY_FIDO2_LOAD) },
                    onOpenKey = { nav.navigate(Routes.key(it)) },
                    onNewIdentity = { nav.navigate(Routes.IDENTITY_NEW) },
                    onOpenIdentity = { nav.navigate(Routes.identity(it)) },
                )
            }
            composable(Routes.KEY_GENERATE) {
                GenerateKeyScreen(shell = shell, onClose = { nav.popBackStack() }, onSaved = { id ->
                    nav.navigate(Routes.key(id)) { popUpTo(Routes.KEYCHAIN) }
                })
            }
            composable(Routes.KEY_IMPORT) {
                ImportKeyScreen(shell = shell, onClose = { nav.popBackStack() }, onSaved = { id ->
                    nav.navigate(Routes.key(id)) { popUpTo(Routes.KEYCHAIN) }
                })
            }
            composable(Routes.KEY_FIDO2) {
                Fido2GenerateScreen(shell = shell, onClose = { nav.popBackStack() }, onSaved = { id ->
                    nav.navigate(Routes.key(id)) { popUpTo(Routes.KEYCHAIN) }
                })
            }
            composable(Routes.KEY_FIDO2_LOAD) {
                Fido2LoadScreen(shell = shell, onClose = { nav.popBackStack() }, onLoaded = { ids ->
                    if (ids.size == 1) nav.navigate(Routes.key(ids.single())) { popUpTo(Routes.KEYCHAIN) } else nav.popBackStack()
                })
            }
            composable(Routes.KEY_DETAIL, arguments = listOf(idArg)) { entry ->
                KeyDetailScreen(shell = shell, keyId = entry.arguments?.getString("id") ?: "", onBack = { nav.popBackStack() })
            }
            composable(Routes.IDENTITY_NEW) { IdentityEditorScreen(shell = shell, identityId = null, onClose = { nav.popBackStack() }) }
            composable(Routes.IDENTITY_EDIT, arguments = listOf(idArg)) { entry ->
                IdentityEditorScreen(shell = shell, identityId = entry.arguments?.getString("id"), onClose = { nav.popBackStack() })
            }
            composable(Routes.KNOWN_HOSTS) { KnownHostsScreen(shell = shell, onBack = { nav.popBackStack() }) }
            composable(Routes.PROXIES) { dev.labdex.labterm.ui.hosts.ProxiesScreen(shell = shell, onBack = { nav.popBackStack() }) }
            composable(Routes.JUMP_CHAINS) { dev.labdex.labterm.ui.hosts.JumpChainsScreen(shell = shell, onBack = { nav.popBackStack() }) }
            composable(Routes.OIDC_PROVIDERS) { dev.labdex.labterm.ui.keychain.OidcProvidersScreen(shell = shell, onBack = { nav.popBackStack() }) }
            composable(Routes.NETBIRD) {
                dev.labdex.labterm.ui.netbird.NetbirdNetworksScreen(
                    shell = shell,
                    onBack = { nav.popBackStack() },
                    onOpenNetwork = { nav.navigate(Routes.vpnNetwork(it)) },
                )
            }
            composable(Routes.VPN_NETWORK, arguments = listOf(idArg)) { entry ->
                dev.labdex.labterm.ui.netbird.VpnNetworkScreen(
                    shell = shell,
                    networkId = entry.arguments?.getString("id") ?: "",
                    onBack = { nav.popBackStack() },
                    onOpenHost = { nav.navigate(Routes.hostEdit(it)) },
                    onAddHost = { nav.navigate(Routes.hostNewForPeer(it)) },
                )
            }
            composable(Routes.HISTORY) {
                HistoryScreen(shell = shell, onBack = { nav.popBackStack() }, onOpenHost = { nav.navigate(Routes.hostEdit(it)) }, onConnect = { connectHost(it) })
            }
            composable(Routes.LOGS) {
                SessionLogsScreen(shell = shell, onBack = { nav.popBackStack() }, onOpen = { nav.navigate(Routes.log(it)) })
            }
            composable(Routes.LOG, arguments = listOf(idArg)) { entry ->
                SessionLogScreen(shell = shell, logId = entry.arguments?.getString("id") ?: "", onBack = { nav.popBackStack() })
            }
            composable(Routes.FORWARDING) {
                ForwardingScreen(
                    shell = shell,
                    onBack = { nav.popBackStack() },
                    onNewRule = { nav.navigate(Routes.PF_WIZARD) },
                    onEditRule = { nav.navigate(Routes.pfEdit(it)) },
                )
            }
            composable(Routes.PF_WIZARD) {
                ForwardWizardScreen(
                    shell = shell,
                    onBack = { nav.popBackStack() },
                    onContinue = { kind, vault ->
                        nav.navigate(Routes.pfNew(kind, vault, null)) { popUpTo(Routes.PF_WIZARD) { inclusive = true } }
                    },
                )
            }
            val optArg = { name: String -> navArgument(name) { type = NavType.StringType; nullable = true; defaultValue = null } }
            composable(Routes.PF_NEW, arguments = listOf(optArg("kind"), optArg("vault"), optArg("host"))) { entry ->
                val kind = entry.arguments?.getString("kind")?.let { k -> PfKind.entries.firstOrNull { it.name == k } } ?: PfKind.LOCAL
                ForwardEditorScreen(
                    shell = shell,
                    ruleId = null,
                    kind = kind,
                    vaultId = entry.arguments?.getString("vault"),
                    hostId = entry.arguments?.getString("host"),
                    onClose = { nav.popBackStack() },
                )
            }
            composable(Routes.PF_EDIT, arguments = listOf(idArg)) { entry ->
                ForwardEditorScreen(
                    shell = shell,
                    ruleId = entry.arguments?.getString("id") ?: "",
                    kind = PfKind.LOCAL,
                    vaultId = null,
                    hostId = null,
                    onClose = { nav.popBackStack() },
                )
            }
            composable(Routes.SNIPPETS, arguments = listOf(optArg("pkg"))) { entry ->
                SnippetsScreen(
                    shell = shell,
                    packageId = entry.arguments?.getString("pkg"),
                    onBack = { nav.popBackStack() },
                    onOpenPackage = { nav.navigate(Routes.snippets(it)) },
                    onNewSnippet = { vault, pkg -> nav.navigate(Routes.snippetNew(vault, pkg)) },
                    onEditSnippet = { nav.navigate(Routes.snippetEdit(it)) },
                    onOpenTerminal = ::openTerminal,
                )
            }
            composable(Routes.SNIPPET_NEW, arguments = listOf(optArg("vault"), optArg("pkg"))) { entry ->
                SnippetEditorScreen(
                    shell = shell,
                    snippetId = null,
                    vaultId = entry.arguments?.getString("vault"),
                    packageId = entry.arguments?.getString("pkg"),
                    onClose = { nav.popBackStack() },
                )
            }
            composable(Routes.SNIPPET_EDIT, arguments = listOf(idArg)) { entry ->
                SnippetEditorScreen(
                    shell = shell,
                    snippetId = entry.arguments?.getString("id") ?: "",
                    vaultId = null,
                    packageId = null,
                    onClose = { nav.popBackStack() },
                )
            }
            composable(Routes.SFTP_PICK) {
                SftpPickScreen(
                    shell = shell,
                    onBack = { nav.popBackStack() },
                    onOpened = { id -> nav.navigate(Routes.sftp(id)) { popUpTo(Routes.SFTP_PICK) { inclusive = true } } },
                )
            }
            composable(Routes.WEB, arguments = listOf(idArg)) { entry ->
                WebScreen(shell = shell, tabId = entry.arguments?.getString("id") ?: "", onBack = { nav.popBackStack() })
            }
            composable(Routes.SFTP, arguments = listOf(idArg)) { entry ->
                SftpScreen(
                    shell = shell,
                    connectionId = entry.arguments?.getString("id") ?: "",
                    onBack = { nav.popBackStack() },
                    onEdit = ::editInTerminal,
                )
            }
            composable(Routes.TERMINAL) {
                TerminalScreen(
                    shell = shell,
                    onBack = { nav.popBackStack() },
                    onOpenSnippets = { nav.navigate(Routes.snippets(null)) },
                    onOpenAccount = { nav.navigate(Routes.ACCOUNT) },
                    onCustomizeKeys = { nav.navigate(Routes.TERMINAL_INPUT) },
                    pendingShare = pendingShare,
                    onShareConsumed = { container.consumeShare() },
                    onHardwareKeyHook = { container.hardwareKeyHook = it },
                    onOpenSftp = ::openSftp,
                    onForward = { nav.navigate(Routes.pfNew(PfKind.LOCAL, null, it)) },
                    onEditHost = { nav.navigate(Routes.hostEdit(it)) },
                    onAddHost = { nav.navigate(Routes.hostNewFrom(it)) },
                    onKnownHosts = { nav.navigate(Routes.KNOWN_HOSTS) },
                    onNewSession = {
                        // Leave the terminal first so it is not part of the
                        // saved tab state that restoreState would bring back.
                        nav.popBackStack()
                        nav.navigate(Routes.CONNECTIONS) {
                            popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                            launchSingleTop = true
                            restoreState = true
                        }
                    },
                )
            }
        }
    }
}

/** Asks before closing file connections with running transfers; see [ShellViewModel.requestCloseSftp]. */
@Composable
private fun CloseSftpPrompt(shell: ShellViewModel) {
    val pending = shell.pendingSftpClose.collectAsStateWithLifecycle().value ?: return
    ConfirmDialog(
        title = stringResource(R.string.disconnect_while_transferring),
        text = pluralStringResource(R.plurals.transfers_will_stop, pending.transfers, pending.transfers),
        confirm = stringResource(R.string.disconnect),
        onConfirm = { shell.answerPendingSftpClose(true) },
        onDismiss = { shell.answerPendingSftpClose(false) },
    )
}

/** Asks before closing sessions that are still connected; see [ShellViewModel.requestCloseSessions]. */
@Composable
private fun CloseSessionPrompt(shell: ShellViewModel) {
    val pending = shell.pendingClose.collectAsStateWithLifecycle().value ?: return
    ConfirmDialog(
        title = pluralStringResource(R.plurals.close_connected_sessions_title, pending.live, pending.live),
        text = pluralStringResource(R.plurals.close_connected_sessions_text, pending.live),
        confirm = stringResource(R.string.close),
        onConfirm = { shell.answerPendingClose(true) },
        onDismiss = { shell.answerPendingClose(false) },
    )
}

/** A host console waiting for the user to pick its adapter. */
private data class ConsoleRequest(val host: HostItem, val preferred: List<String>, val hint: String)
