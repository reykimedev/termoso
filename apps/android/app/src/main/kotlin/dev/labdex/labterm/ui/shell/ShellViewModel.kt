package dev.labdex.labterm.ui.shell

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.labdex.labterm.R
import dev.labdex.labterm.data.AiManager
import dev.labdex.labterm.data.SessionManager
import dev.labdex.labterm.data.LastSession
import dev.labdex.labterm.data.Workspace
import dev.labdex.labterm.data.WorkspaceTarget
import dev.labdex.labterm.data.ForwardManager
import dev.labdex.labterm.data.WebManager
import dev.labdex.labterm.data.PresenceManager
import dev.labdex.labterm.data.SftpConnection
import dev.labdex.labterm.data.SftpManager
import dev.labdex.labterm.data.TerminalSession
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.core.LocalShell
import dev.labdex.labterm.core.FileProtocol
import dev.labdex.labterm.core.MobileException
import dev.labdex.labterm.core.QuickTarget
import dev.labdex.labterm.core.SessionState
import dev.labdex.labterm.core.SnippetRun
import dev.labdex.labterm.core.Transport
import dev.labdex.labterm.core.UnlinkedCredentialItem
import dev.labdex.labterm.core.VaultInfo
import dev.labdex.labterm.ui.sftp.showsProgress
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import dev.labdex.labterm.core.VaultKind
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/** Time for the shell to print its prompt before a snippet is typed into a fresh session. */
private const val SHELL_READY_DELAY_MS = 400L

/** Time for the last line to reach the server before a close-after-run snippet drops the session. */
private const val CLOSE_AFTER_RUN_DELAY_MS = 1_000L

/** Cross-tab state: the vault currently shown in Vaults → Hosts, open terminals, one-shot notices. */
class ShellViewModel(
    val repo: VaultRepository,
    val sessions: SessionManager,
    val sftp: SftpManager,
    val forwards: ForwardManager,
    val web: WebManager,
    val presence: PresenceManager,
    val ai: AiManager,
) : ViewModel() {
    private val _vaults = MutableStateFlow<List<VaultInfo>>(emptyList())
    /** Corporate mode (`/server/info` personal_vaults=false): the personal vault is not offered. */
    val hidePersonalVaults = MutableStateFlow(false)
    val vaults: StateFlow<List<VaultInfo>> =
        combine(_vaults, hidePersonalVaults) { list, hide ->
            if (hide) list.filter { it.kind != VaultKind.PERSONAL } else list
        }.stateIn(viewModelScope, SharingStarted.Eagerly, emptyList())

    private val _vaultPins = MutableStateFlow<List<String>>(emptyList())
    /** Pinned vault ids, first pin first; synced per user in their personal vault. */
    val vaultPins: StateFlow<List<String>> = _vaultPins.asStateFlow()

    private val _selectedVaultId = MutableStateFlow(repo.settings.value.selectedVaultId)
    val selectedVaultId: StateFlow<String?> = _selectedVaultId.asStateFlow()

    private val _vaultSettings = MutableSharedFlow<String>(extraBufferCapacity = 1)
    /** Vault ids whose settings page should open (from the switcher sheet or a long-pressed tile). */
    val vaultSettingsRequests: SharedFlow<String> = _vaultSettings.asSharedFlow()

    fun openVaultSettings(id: String) {
        _vaultSettings.tryEmit(id)
    }

    private val _notice = MutableStateFlow<String?>(null)
    val notice: StateFlow<String?> = _notice.asStateFlow()

    /** A connect that stopped at a team member credential you haven't linked yet. */
    data class LinkRequest(
        val hostId: String,
        val transport: Transport,
        val admin: Boolean,
        val credential: UnlinkedCredentialItem,
    )

    private val _linkRequest = MutableStateFlow<LinkRequest?>(null)
    val linkRequest: StateFlow<LinkRequest?> = _linkRequest.asStateFlow()

    fun dismissLinkRequest() {
        _linkRequest.value = null
    }

    init {
        viewModelScope.launch {
            repo.revision.collect { reload() }
        }
    }

    /**
     * Refresh the vault list. The selection only moves when the list is
     * known and the vault is really gone (left the team, signed out); a
     * failed read keeps whatever the user had picked.
     */
    private suspend fun reload() {
        val list = runCatching { repo.read { vaults() } }.getOrNull() ?: return
        _vaults.value = list
        runCatching { repo.read { vaultPins() } }.getOrNull()?.let { _vaultPins.value = it }
        if (list.isNotEmpty() && list.none { it.id == _selectedVaultId.value }) {
            _selectedVaultId.value = list.first().id
        }
    }

    fun selectVault(id: String) {
        if (_selectedVaultId.value == id) return
        _selectedVaultId.value = id
        viewModelScope.launch {
            runCatching { repo.updateSettings { it.copy(selectedVaultId = id) } }
        }
    }

    fun toggleVaultPin(id: String) {
        viewModelScope.launch {
            runCatching { repo.write { toggleVaultPin(id) } }
                .onSuccess { _vaultPins.value = runCatching { repo.read { vaultPins() } }.getOrDefault(_vaultPins.value) }
                .onFailure { notify(it.userMessage()) }
        }
    }

    fun notify(message: String) {
        _notice.value = message
    }

    /** Work started from a menu that dismisses itself first, so a composition scope would cancel it. */
    fun launch(block: suspend CoroutineScope.() -> Unit): Job = viewModelScope.launch(block = block)

    /**
     * Open a terminal to a saved host of the selected vault. Returns null
     * (after a notice) when Rust refuses to even start — the host is missing
     * or belongs to another vault; connection errors themselves arrive later
     * through the session state.
     */
    suspend fun connectHost(hostId: String, transport: Transport = Transport.AUTO, admin: Boolean = false): TerminalSession? =
        runCatching { connectHost(hostId, requireVault(), transport, admin) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** Same, for a host of an explicit vault — the one an open connection to it was made from. */
    suspend fun connectHost(
        hostId: String,
        vaultId: String,
        transport: Transport = Transport.AUTO,
        admin: Boolean = false,
    ): TerminalSession? =
        runCatching { sessions.connectHost(hostId, vaultId, transport, admin) }
            .onFailure { e ->
                // Offer the link instead of only saying it is missing.
                val missing = (e as? MobileException.Other)?.takeIf { it.kind == "credential_not_linked" }
                    ?.let { runCatching { repo.read { unlinkedForHost(hostId, admin) } }.getOrNull() }
                if (missing != null) {
                    _linkRequest.value = LinkRequest(hostId, transport, admin, missing)
                } else {
                    notify(e.userMessage())
                }
            }
            .getOrNull()

    private fun requireVault(): String =
        selectedVaultId.value ?: throw MobileException.NotFound(str(R.string.no_vault_selected))

    suspend fun connectQuick(target: QuickTarget): TerminalSession? =
        runCatching { sessions.connectQuick(target) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** Another tab to the same target as an open session. */
    suspend fun duplicateSession(id: String): TerminalSession? =
        runCatching { sessions.duplicate(id) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** Reopen every tab of a saved workspace or the previous session; returns how many opened. */
    suspend fun openWorkspace(targets: List<WorkspaceTarget>): Int =
        sessions.openWorkspace(targets, onError = { notify(it.userMessage()) })

    /** Reopen the previous session's tabs in the tab groups they were in. */
    suspend fun restorePrevious(previous: LastSession): Int =
        sessions.restorePrevious(previous, onError = { notify(it.userMessage()) })

    /** Save the open tabs under [name]; null when nothing is worth saving. */
    fun saveWorkspace(name: String): Workspace? {
        val ws = sessions.workspaces?.save(name, sessions.sessions.value)
        if (ws == null) notify(str(R.string.workspace_nothing_to_save)) else notify(str(R.string.workspace_saved, ws.name))
        return ws
    }

    /** A shell on this device. */
    suspend fun connectLocal(): TerminalSession? =
        runCatching { sessions.connectLocal() }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** The plain Android shell, even when a Linux system is installed. */
    suspend fun connectAndroidShell(): TerminalSession? =
        runCatching { sessions.connectLocal(LocalShell(argv = listOf("/system/bin/sh"), home = "", env = emptyList())) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** A serial console over a USB-UART adapter; [consoleOf] = the saved host it is the console of. */
    suspend fun connectSerial(
        adapterKey: String,
        line: dev.labdex.labterm.core.SerialLine,
        consoleOf: String? = null,
    ): TerminalSession? =
        runCatching { sessions.connectSerial(adapterKey, line, consoleOf) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** Send a break on a serial console. */
    suspend fun sendBreak(sessionId: String) {
        runCatching { sessions.sendBreak(sessionId) }
            .onSuccess { notify(str(R.string.break_sent)) }
            .onFailure { notify(it.userMessage()) }
    }

    /** Join a `labterm://join/…` share as a viewer; the link is validated in Rust. */
    suspend fun joinLive(link: String): TerminalSession? =
        runCatching { sessions.joinLive(link.trim()) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** Files browser for a saved host; `protocol` picks SFTP or WebDAV, `null` = the host's primary one. */
    suspend fun openSftpHost(hostId: String, protocol: FileProtocol? = null): SftpConnection? =
        runCatching { openSftpHost(hostId, requireVault(), protocol) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** Same, for a host of an explicit vault — the one an open session to it was made from. */
    suspend fun openSftpHost(hostId: String, vaultId: String, protocol: FileProtocol? = null): SftpConnection? =
        runCatching { sftp.openHost(hostId, vaultId, protocol) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /**
     * Whether the saved host lives in the vault the UI is showing. Lists built
     * from device-wide data (connection history) must check this before
     * connecting: a host of another vault must not be reachable from here.
     */
    suspend fun inSelectedVault(hostId: String): Boolean {
        val vaultId = selectedVaultId.value ?: return false
        return runCatching { repo.read { host(hostId) } }
            .map { it.vaultId == vaultId }
            .getOrDefault(false)
    }

    /** Whether "Connect" on this host means a terminal (false for WebDAV-only hosts, which open Files). */
    suspend fun hasTerminal(hostId: String): Boolean =
        runCatching { repo.read { host(hostId) } }
            .map { !it.protocol.equals("webdav", true) && !it.protocol.equals("none", true) }
            .getOrDefault(true)

    /**
     * SFTP for an open terminal: reuses its SSH login (no prompts); a terminal
     * without one to reuse (Mosh, after a disconnect) falls back to a fresh
     * connection to the same host.
     */
    suspend fun openSftpSession(session: TerminalSession): SftpConnection? {
        val reused = runCatching { sftp.openSession(session) }.getOrNull()
        if (reused != null) return reused
        val hostId = session.hostId
        val vaultId = session.vaultId
        return when {
            hostId != null && vaultId != null -> openSftpHost(hostId, vaultId)
            session.quick != null -> openSftpQuick(session.quick)
            else -> null
        }
    }

    suspend fun openSftpQuick(target: QuickTarget): SftpConnection? =
        runCatching { sftp.openQuick(target) }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /** Files browser for the local shell's home directory; reuses the open one if there is any. */
    suspend fun openLocalFiles(): SftpConnection? =
        sftp.findLocal() ?: runCatching { sftp.openLocal() }
            .onFailure { notify(it.userMessage()) }
            .getOrNull()

    /**
     * Expand the snippet in Rust and type it into the given open terminals.
     * `paste` leaves out the trailing newline. Sessions the snippet asks to
     * close are dropped shortly after the text went out.
     */
    suspend fun runSnippet(
        snippetId: String,
        targets: List<TerminalSession>,
        vars: Map<String, String>,
        paste: Boolean,
    ): SnippetRun? {
        val run = runCatching { repo.read { runSnippet(snippetId, targets.map { it.rust }, vars, paste) } }
            .onFailure { notify(it.userMessage()) }
            .getOrNull() ?: return null
        if (run.closeAfterRun) {
            viewModelScope.launch {
                delay(CLOSE_AFTER_RUN_DELAY_MS)
                run.sessionIds.forEach { sessions.close(it) }
            }
        }
        return run
    }

    /** Open a terminal to a saved host and run the snippet once its shell is up. */
    suspend fun connectAndRunSnippet(
        hostId: String,
        snippetId: String,
        vars: Map<String, String>,
        paste: Boolean,
    ): TerminalSession? {
        val session = connectHost(hostId) ?: return null
        viewModelScope.launch {
            val state = session.state.first { it !is SessionState.Connecting }
            if (state is SessionState.Connected && sessions.find(session.id) != null) {
                delay(SHELL_READY_DELAY_MS)
                runSnippet(snippetId, listOf(session), vars, paste)
            }
        }
        return session
    }

    fun noticeShown() {
        _notice.value = null
    }

    /** A close waiting for the "close connected session?" answer. */
    class PendingClose(val ids: List<String>, val live: Int, val then: suspend () -> Unit)

    private val _pendingClose = MutableStateFlow<PendingClose?>(null)
    val pendingClose: StateFlow<PendingClose?> = _pendingClose.asStateFlow()

    /**
     * Close terminal sessions, asking first when one is still connected and
     * the setting is on (the desktop app does the same). [then] runs only
     * once they are closed, e.g. to drop the host's SFTP connections too.
     */
    fun requestCloseSessions(ids: Collection<String>, then: suspend () -> Unit = {}) {
        val list = ids.distinct().filter { sessions.find(it) != null }
        // Leaving someone else's shared terminal ends nothing on the host, so it doesn't count.
        val live = list.count { id -> sessions.find(id)?.let { !it.isView && it.state.value is SessionState.Connected } == true }
        if (live > 0 && repo.settings.value.confirmCloseSession) {
            _pendingClose.value = PendingClose(list, live, then)
            return
        }
        launch { sessions.closeMany(list); then() }
    }

    fun requestCloseSession(id: String) = requestCloseSessions(listOf(id))

    fun answerPendingClose(accept: Boolean) {
        val pending = _pendingClose.value ?: return
        _pendingClose.value = null
        if (accept) launch { sessions.closeMany(pending.ids); pending.then() }
    }

    /** A file-connection close waiting for "stop the running transfers?". */
    class PendingSftpClose(val ids: List<String>, val transfers: Int, val then: suspend () -> Unit)

    private val _pendingSftpClose = MutableStateFlow<PendingSftpClose?>(null)
    val pendingSftpClose: StateFlow<PendingSftpClose?> = _pendingSftpClose.asStateFlow()

    /**
     * Close file connections. Closing stops their transfers and deletes the
     * partial files, so ask first while any are queued, running or paused.
     * [then] runs once they are closed.
     */
    fun requestCloseSftp(ids: Collection<String>, then: suspend () -> Unit = {}) {
        val list = ids.distinct()
        val transfers = list.sumOf { id -> sftp.find(id)?.transfers?.value?.count { it.status.showsProgress } ?: 0 }
        if (transfers > 0) {
            _pendingSftpClose.value = PendingSftpClose(list, transfers, then)
            return
        }
        launch { sftp.closeMany(list); then() }
    }

    fun answerPendingSftpClose(accept: Boolean) {
        val pending = _pendingSftpClose.value ?: return
        _pendingSftpClose.value = null
        if (accept) launch { sftp.closeMany(pending.ids); pending.then() }
    }
}
