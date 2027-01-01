package dev.labdex.labterm.data

import android.net.ConnectivityManager
import android.net.Network
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import dev.labdex.labterm.R
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.initialConnecting
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.LiveEndReason
import dev.labdex.labterm.core.LiveListener
import dev.labdex.labterm.core.LiveParticipantCard
import dev.labdex.labterm.core.LiveShare
import dev.labdex.labterm.core.LocalShell
import dev.labdex.labterm.core.SerialLine
import dev.labdex.labterm.core.SerialLink
import dev.labdex.labterm.core.SerialPipe
import dev.labdex.labterm.data.serial.UsbSerial
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import dev.labdex.labterm.core.PromptAnswer
import dev.labdex.labterm.core.PromptRequest
import dev.labdex.labterm.core.QuickTarget
import dev.labdex.labterm.core.SessionListener
import dev.labdex.labterm.core.SessionState
import dev.labdex.labterm.core.SshSession
import dev.labdex.labterm.core.TerminalOptions
import dev.labdex.labterm.core.TerminalPalette
import dev.labdex.labterm.core.TerminalTheme
import dev.labdex.labterm.core.Transport
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import java.util.UUID
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import dev.labdex.labterm.core.TransportState
import dev.labdex.labterm.core.reconnectDelayMs
import kotlinx.coroutines.withContext

/**
 * Which adapter and line settings a serial console was opened with, and the
 * saved host it is the console of (titles the tab). The session itself has no
 * `hostId`: that would make it look like an SSH session to the host.
 */
data class SerialTarget(val adapterKey: String, val line: SerialLine, val consoleOf: String? = null)

@Suppress("DEPRECATION")
private inline fun <reified T : android.os.Parcelable> Intent.parcelable(key: String): T? =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) getParcelableExtra(key, T::class.java)
    else getParcelableExtra(key) as? T

/** A prompt the user has to answer before the connection can continue. */
data class PendingPrompt(val id: ULong, val request: PromptRequest)

/** One-shot signals from the remote that the UI reacts to once. */
sealed interface SessionEvent {
    data object Bell : SessionEvent

    /** OSC 52: the remote asked to place [text] on the clipboard. */
    data class Clipboard(val text: String) : SessionEvent
}

/**
 * Receives Rust callbacks (from tokio threads) and republishes them as flows the
 * UI collects on the main thread. Renders are conflated: the UI pulls one fresh
 * frame per tick it observes, no matter how many arrived in between.
 */
class SessionBridge : SessionListener {
    private val _state = MutableStateFlow<SessionState>(initialConnecting())
    val state: StateFlow<SessionState> = _state.asStateFlow()

    private val _frameTick = MutableStateFlow(0L)
    val frameTick: StateFlow<Long> = _frameTick.asStateFlow()

    private val _title = MutableStateFlow<String?>(null)
    val title: StateFlow<String?> = _title.asStateFlow()

    private val _prompt = MutableStateFlow<PendingPrompt?>(null)
    val prompt: StateFlow<PendingPrompt?> = _prompt.asStateFlow()

    private val _osName = MutableStateFlow<String?>(null)
    val osName: StateFlow<String?> = _osName.asStateFlow()

    private val _events = MutableSharedFlow<SessionEvent>(extraBufferCapacity = 16)
    val events: SharedFlow<SessionEvent> = _events.asSharedFlow()

    override fun onState(state: SessionState) {
        _state.value = state
        if (state !is SessionState.Connecting) _prompt.value = null
    }

    override fun onRender() {
        _frameTick.update { it + 1 }
    }

    override fun onPrompt(promptId: ULong, request: PromptRequest) {
        _prompt.value = PendingPrompt(promptId, request)
    }

    override fun onTitle(title: String?) {
        _title.value = title?.takeIf { it.isNotBlank() }
    }

    override fun onBell() {
        _events.tryEmit(SessionEvent.Bell)
    }

    override fun onClipboard(text: String) {
        _events.tryEmit(SessionEvent.Clipboard(text))
    }

    override fun onOsDetected(osName: String) {
        _osName.value = osName
    }

    /** Drop [id] from the UI; a newer prompt Rust already raised stays untouched. */
    fun promptAnswered(id: ULong) {
        _prompt.update { if (it?.id == id) null else it }
    }
}

/** One-shot multiplayer signals (host and viewer side). */
sealed interface LiveEvent {
    /** Viewer: the host granted ([canWrite]) or took back control. */
    data class Control(val canWrite: Boolean) : LiveEvent

    /** The share is over; the viewer's terminal closes right after. */
    data class Ended(val reason: LiveEndReason, val message: String) : LiveEvent
}

/**
 * Multiplayer state of one terminal: who is connected, whether we may type
 * (always true for the host) and the host's share handle while sharing. Rust
 * calls in from tokio threads; the UI collects the flows.
 */
class LiveBridge(viewer: Boolean = false) : LiveListener {
    private val _participants = MutableStateFlow<List<LiveParticipantCard>>(emptyList())
    val participants: StateFlow<List<LiveParticipantCard>> = _participants.asStateFlow()

    private val _canWrite = MutableStateFlow(!viewer)
    val canWrite: StateFlow<Boolean> = _canWrite.asStateFlow()

    private val _share = MutableStateFlow<LiveShare?>(null)
    val share: StateFlow<LiveShare?> = _share.asStateFlow()

    private val _ended = MutableStateFlow<LiveEvent.Ended?>(null)
    val ended: StateFlow<LiveEvent.Ended?> = _ended.asStateFlow()

    private val _events = MutableSharedFlow<LiveEvent>(extraBufferCapacity = 16)
    val events: SharedFlow<LiveEvent> = _events.asSharedFlow()

    /** User id of whoever typed last; emitted about once a second while they keep typing. */
    private val _typing = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val typing: SharedFlow<String> = _typing.asSharedFlow()

    override fun onParticipants(participants: List<LiveParticipantCard>) {
        _participants.value = participants
    }

    override fun onControl(canWrite: Boolean) {
        _canWrite.value = canWrite
        _events.tryEmit(LiveEvent.Control(canWrite))
    }

    override fun onTyping(userId: String) {
        _typing.tryEmit(userId)
    }

    override fun onEnded(reason: LiveEndReason, message: String) {
        val ev = LiveEvent.Ended(reason, message)
        _ended.value = ev
        _share.value = null
        _participants.value = emptyList()
        _events.tryEmit(ev)
    }

    internal fun started(share: LiveShare) {
        _share.value = share
        _participants.value = share.participants()
    }

    internal fun stopped() {
        _share.value = null
        _participants.value = emptyList()
    }
}

/** A live terminal: the Rust session plus everything the UI needs to show it. */
class TerminalSession(
    override val id: String,
    val label: String,
    val target: String,
    val hostId: String?,
    /** Vault of [hostId]; a reconnect must find the host there again. */
    val vaultId: String?,
    /** Set for quick-connect sessions (no saved host). */
    val quick: QuickTarget?,
    /** How the shell was opened; a reconnect keeps it. */
    val transport: Transport,
    /** OS saved on the host; [detectedOs] supersedes it once the shell opens. */
    val savedOsName: String?,
    val rust: SshSession,
    private val bridge: SessionBridge,
    /** True for a terminal joined from somebody's share: read-only until granted. */
    val isView: Boolean = false,
    /** Set for a shell running on this device. */
    val local: LocalShell? = null,
    /** Set for a USB-UART console; a reconnect reopens the same adapter. */
    val serial: SerialTarget? = null,
    private val live: LiveBridge = LiveBridge(),
    /** The saved host's icon and colour (`HostItem.icon` / `.color`), so the session looks like its host. */
    val hostIcon: String? = null,
    val hostColor: String? = null,
    /** Logged in with the host's admin credential ("Connect as admin"): red accent and Admin chip. */
    val admin: Boolean = false,
) : Targetable {
    /** Tab groups this session is in (several allowed); see [SessionManager.tabGroups]. */
    val tabGroupIds = MutableStateFlow<Set<String>>(emptySet())
    override val groupIds: Set<String> get() = tabGroupIds.value

    /** Tags and host group of the saved host, for automatic command targets. */
    @Volatile override var hostInfo: SessionHostInfo = SessionHostInfo()

    val state: StateFlow<SessionState> get() = bridge.state
    val frameTick: StateFlow<Long> get() = bridge.frameTick
    val title: StateFlow<String?> get() = bridge.title
    val prompt: StateFlow<PendingPrompt?> get() = bridge.prompt
    val events: SharedFlow<SessionEvent> get() = bridge.events
    val detectedOs: StateFlow<String?> get() = bridge.osName

    val participants: StateFlow<List<LiveParticipantCard>> get() = live.participants
    val canWrite: StateFlow<Boolean> get() = live.canWrite
    val share: StateFlow<LiveShare?> get() = live.share
    val liveEnded: StateFlow<LiveEvent.Ended?> get() = live.ended
    val liveEvents: SharedFlow<LiveEvent> get() = live.events
    /** User id of the participant who just typed (host included, this device too). */
    val typing: SharedFlow<String> get() = live.typing

    /** Theme picked for this terminal only from the side panel; `null` follows the global setting. */
    val themeOverride = MutableStateFlow<String?>(null)

    /** Can be reconnected by us (not a view, has a target). */
    val reconnectable: Boolean get() = !isView && (hostId != null || quick != null || local != null || serial != null)

    internal val liveListener: LiveBridge get() = live

    suspend fun answer(prompt: PendingPrompt, answer: PromptAnswer): Boolean {
        bridge.promptAnswered(prompt.id)
        return withContext(Dispatchers.IO) { rust.answer(prompt.id, answer) }
    }
}

/**
 * Owns every open terminal for one unlocked vault. Connecting runs the Rust
 * connect on the IO dispatcher; the returned session drives itself from tokio.
 * The foreground service mirrors the session count so Android keeps the process
 * (and the sockets) alive while the user is in another app.
 */
/** Error kind of an automatic attempt that needed the user (`labterm_mobile::connect::NEEDS_USER`). */
const val NEEDS_USER = "needs_user"

/** Lines of the old screen shown above a reconnected shell. */
private const val CARRY_LINES = 300u

class SessionManager(
    private val context: Context,
    private val repo: VaultRepository,
    /** `HOME` and working directory of local shells; created on first use. */
    private val localHome: File,
    /** The optional Linux userland the default local shell runs in. */
    val linux: LinuxManager,
    /** Saved workspaces; told about every change so the last session can be restored. */
    val workspaces: Workspaces? = null,
) {
    private val _sessions = MutableStateFlow<List<TerminalSession>>(emptyList())
    val sessions: StateFlow<List<TerminalSession>> = _sessions.asStateFlow()

    private val _activeId = MutableStateFlow<String?>(null)
    val activeId: StateFlow<String?> = _activeId.asStateFlow()

    private val _tabGroups = MutableStateFlow<Map<String, TabGroup>>(emptyMap())
    /** Tab groups by id; one goes away with its last session. In memory only, not synced. */
    val tabGroups: StateFlow<Map<String, TabGroup>> = _tabGroups.asStateFlow()

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var reconnectJob: Job? = null

    /** Pending automatic attempt per session id (see [retryAfter]). */
    private val retryJobs = HashMap<String, Job>()
    /** State watcher per open session (see [watchDrops]). */
    private val watchers = HashMap<String, Job>()
    private val _waiting = MutableStateFlow<Set<String>>(emptySet())
    /** Sessions that dropped and wait for their next automatic attempt; a host tap attaches to them. */
    val waiting: StateFlow<Set<String>> = _waiting.asStateFlow()
    private var vpnWatch: Job? = null

    init {
        watchNetwork()
        // Dispatched, not immediate: the rest of the manager is set up first.
        scope.launch(Dispatchers.Main) { restoreOnStart() }
    }

    private fun autoReconnectOn() = repo.settings.value.autoReconnect

    /** Remote sessions only: a local shell or a USB console has nothing to come back to. */
    private fun autoReconnects(s: TerminalSession) = s.reconnectable && (s.hostId != null || s.quick != null)

    /** Whether [state] is an automatic attempt that stopped for a password, host key or sign-in. */
    private fun needsUser(state: SessionState) = state is SessionState.Failed && state.kind == NEEDS_USER

    /**
     * Follow a session that is connecting: when it comes up it is done; when it fails or drops,
     * the next attempt follows after the shared schedule's wait (2, 5, 15, 30 s, then every
     * minute) until the host is back, the tab is closed or the setting is turned off.
     */
    private fun follow(id: String, attempt: Int) {
        retryJobs.remove(id)?.cancel()
        val session = find(id) ?: return settle(id)
        _waiting.update { it + id }
        retryJobs[id] = scope.launch {
            val end = session.state.first { it !is SessionState.Connecting }
            when {
                end is SessionState.Connected -> settle(id)
                needsUser(end) || session.rust.endedOnPurpose() -> settle(id)
                else -> retryAfter(id, attempt + 1)
            }
        }
        watchVpnWhileWaiting()
    }

    /** Wait, then try [id] again without prompts; see [follow]. */
    private fun retryAfter(id: String, attempt: Int) {
        retryJobs.remove(id)?.cancel()
        _waiting.update { it + id }
        retryJobs[id] = scope.launch {
            delay(reconnectDelayMs(attempt.toUInt()).toLong())
            if (!autoReconnectOn()) return@launch settle(id)
            retryJobs.remove(id)
            val fresh = runCatching { reconnect(id, unattended = true) }.getOrNull()
            settle(id)
            if (fresh != null) follow(fresh.id, attempt)
        }
        watchVpnWhileWaiting()
    }

    private fun settle(id: String) {
        retryJobs.remove(id)
        _waiting.update { it - id }
    }

    private fun stopRetrying(id: String) {
        retryJobs.remove(id)?.cancel()
        _waiting.update { it - id }
        watchers.remove(id)?.cancel()
    }

    /** A connected session that closes without the user (no exit status, no Disconnect) is a drop. */
    private fun watchDrops(session: TerminalSession) {
        watchers.remove(session.id)?.cancel()
        watchers[session.id] = scope.launch {
            var wasConnected = false
            session.state.collect { st ->
                when (st) {
                    is SessionState.Connected -> wasConnected = true
                    is SessionState.Closed, is SessionState.Failed -> {
                        if (wasConnected && autoReconnectOn() && autoReconnects(session) &&
                            !session.rust.endedOnPurpose() && find(session.id) != null
                        ) {
                            retryAfter(session.id, 1)
                        }
                        wasConnected = false
                    }
                    else -> {}
                }
            }
        }
    }

    /**
     * NetBird coming back changes nothing Android reports (it is not a system VPN), so while
     * sessions wait, read their hosts' networks and try them right away when one connects.
     */
    private fun watchVpnWhileWaiting() {
        if (vpnWatch?.isActive == true) return
        vpnWatch = scope.launch {
            val seen = HashMap<String, Boolean>()
            while (_waiting.value.isNotEmpty()) {
                delay(5_000)
                val hostIds = _waiting.value.mapNotNull { find(it)?.hostId }.toSet()
                val back = runCatching {
                    withContext(Dispatchers.IO) {
                        repo.read {
                            val nets = hostIds.mapNotNull { h -> runCatching { host(h).vpn?.id }.getOrNull() }.toSet()
                            nets.any { n ->
                                val up = runCatching { transportState(n) }.getOrNull() is TransportState.Connected
                                val before = seen.put(n, up)
                                up && before == false
                            }
                        }
                    }
                }.getOrDefault(false)
                if (back) reconnectDropped(now = true)
            }
        }
    }

    /**
     * With auto reconnect on, the tabs that were open when the app quit come back by themselves
     * (once per unlock, when nothing is open yet).
     */
    private suspend fun restoreOnStart() {
        val previous = workspaces?.previous?.value ?: return
        if (!autoReconnectOn() || _sessions.value.isNotEmpty()) return
        restorePrevious(previous, unattended = true, onError = {})
    }

    /**
     * Reopen the tabs of the previous session, each back in the tab groups it was in. A snapshot
     * from before groups were kept puts host tabs into their host group and tag groups instead,
     * like a connect from the host list.
     */
    suspend fun restorePrevious(previous: LastSession, unattended: Boolean = false, onError: (Throwable) -> Unit): Int =
        openWorkspace(previous.targets, unattended, onError) { i, session ->
            val saved = previous.groups?.getOrNull(i)
            if (saved == null) {
                joinHostTabGroups(session)
            } else {
                saved.forEach { setInTabGroup(session.id, ensureTabGroup(it.name, it.color), true) }
            }
        }

    /**
     * Auto-reconnect: when the device gets a (new) network, every remote session
     * that dropped on its own comes back. A session closed by the user is gone
     * from the list, so anything still here in Closed/Failed is an unexpected drop.
     */
    private fun watchNetwork() {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        var first = true
        runCatching {
            cm.registerDefaultNetworkCallback(object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (first) {
                        first = false
                        return
                    }
                    reconnectDropped()
                }
            })
        }
    }

    /**
     * The app came back to the foreground. Android may have cut the connections while it was away
     * (Doze, a network that changed with the screen off) without a network callback afterwards.
     */
    fun onForeground() = reconnectDropped()

    /**
     * Try every session that dropped on its own right away, without prompts (network back,
     * app in front, VPN network connected). Ones that ended on purpose or wait for the user's
     * Reconnect stay as they are.
     */
    private fun reconnectDropped(now: Boolean = false) {
        if (!autoReconnectOn()) return
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            // Let routes settle; a captive portal or DNS that is not up yet fails anyway.
            if (!now) delay(1500)
            val dropped = _sessions.value.filter { s ->
                autoReconnects(s) && !s.rust.endedOnPurpose() &&
                    s.state.value.let { (it is SessionState.Closed || it is SessionState.Failed) && !needsUser(it) }
            }
            for (s in dropped) {
                retryJobs.remove(s.id)?.cancel()
                _waiting.update { it - s.id }
                val fresh = runCatching { reconnect(s.id, unattended = true) }.getOrNull() ?: continue
                follow(fresh.id, 1)
            }
        }
    }

    val active: TerminalSession? get() = _sessions.value.firstOrNull { it.id == _activeId.value }

    fun find(id: String): TerminalSession? = _sessions.value.firstOrNull { it.id == id }

    fun setActive(id: String) {
        if (_sessions.value.any { it.id == id }) _activeId.value = id
    }

    /**
     * Connect a saved host. [vaultId] is the vault the caller took the host
     * from; Rust refuses a host of any other vault before reading credentials.
     */
    suspend fun connectHost(
        hostId: String,
        vaultId: String,
        transport: Transport = Transport.AUTO,
        admin: Boolean = false,
        unattended: Boolean = false,
    ): TerminalSession {
        val host: HostItem = repo.read { host(hostId) }
        repo.perms.require(
            vaultId,
            when {
                transport == Transport.TELNET || host.protocol == "telnet" -> "connect.telnet"
                transport == Transport.MOSH || (transport == Transport.AUTO && host.useMosh) -> "connect.mosh"
                else -> "connect.ssh"
            },
        )
        val bridge = SessionBridge()
        val rust = repo.read { connectHost(hostId, vaultId, options(transport, admin, unattended), bridge) }
        val telnet = transport == Transport.TELNET || host.protocol == "telnet"
        val user = host.username.takeIf { it.isNotBlank() && !telnet }?.let { "$it@" } ?: ""
        val mosh = !telnet && (transport == Transport.MOSH || (transport == Transport.AUTO && host.useMosh))
        val suffix = when {
            telnet -> " · Telnet"
            mosh -> " · Mosh"
            else -> ""
        }
        val target = "$user${host.address}:${if (telnet) host.telnetPort ?: host.port else host.port}$suffix"
        val info = SessionHostInfo(host.tags, host.groupPath)
        return register(
            TerminalSession(
                rust.id(),
                host.label.ifBlank { host.address },
                target,
                hostId,
                vaultId,
                null,
                if (telnet) Transport.TELNET else transport,
                host.osName,
                rust,
                bridge,
                hostIcon = host.icon,
                hostColor = host.color,
                admin = admin,
            ).also { it.hostInfo = info },
        )
    }

    suspend fun connectQuick(target: QuickTarget, unattended: Boolean = false): TerminalSession {
        val bridge = SessionBridge()
        val telnet = target.protocol == "telnet"
        val transport = if (telnet) Transport.TELNET else Transport.SSH
        val rust = repo.read { connectQuick(target, options(transport, unattended = unattended), bridge) }
        val text = if (telnet) "${target.host}:${target.port} · Telnet" else listOf(target.username, "${target.host}:${target.port}").filter { it.isNotBlank() }.joinToString("@")
        return register(TerminalSession(rust.id(), target.host, text, null, null, target, transport, null, rust, bridge))
    }

    /**
     * A serial console over a USB-UART adapter. The adapter is opened here and
     * its bytes are pumped into the Rust terminal; the far side is whatever is
     * on the wire, so nothing is saved except the connection history.
     */
    suspend fun connectSerial(adapterKey: String, line: SerialLine, consoleOf: String? = null): TerminalSession {
        repo.perms.requireAnywhere("connect.serial")
        val host = consoleOf?.let { id -> runCatching { repo.read { host(id) } }.getOrNull() }
        val adapter = UsbSerial.find(context, adapterKey)
            ?: throw IllegalStateException(str(R.string.usb_adapter_not_found))
        if (!UsbSerial.requestPermission(context, adapter.device)) {
            throw IllegalStateException(str(R.string.usb_permission_denied))
        }
        val port = withContext(Dispatchers.IO) { UsbSerial.open(context, adapter, line) }
        val bridge = SessionBridge()
        lateinit var pipe: SerialPipe
        val link = object : SerialLink {
            override fun write(data: ByteArray) {
                runCatching { port.write(data) }
                    .onFailure { pipe.closed(it.message ?: str(R.string.usb_write_failed)) }
            }

            override fun release() {
                port.close()
            }
        }
        val label = host?.label?.ifBlank { null } ?: adapter.name
        val opened = repo.read { connectSerial(adapter.key, label, line, link, options(Transport.SSH), bridge) }
        pipe = opened.pipe
        serialPorts[opened.session.id()] = port
        val reader = Thread({
            val buffer = ByteArray(4096)
            try {
                while (port.isOpen) {
                    val chunk = port.read(buffer) ?: break
                    if (chunk.isNotEmpty()) pipe.feed(chunk)
                }
                pipe.closed(null)
            } catch (e: Throwable) {
                pipe.closed(e.message ?: str(R.string.usb_read_failed))
            }
        }, "usb-serial-${adapter.key}")
        reader.isDaemon = true
        reader.start()
        val detach = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent) {
                val gone = intent.parcelable<UsbDevice>(UsbManager.EXTRA_DEVICE) ?: return
                if (gone.deviceName != adapter.device.deviceName) return
                runCatching { ctx.unregisterReceiver(this) }
                port.close()
                pipe.closed(str(R.string.usb_adapter_unplugged))
            }
        }
        val filter = IntentFilter(UsbManager.ACTION_USB_DEVICE_DETACHED)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(detach, filter, Context.RECEIVER_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(detach, filter)
        }
        return register(
            TerminalSession(
                id = opened.session.id(),
                label = label,
                target = str(R.string.serial_target, line.baudRate.toLong(), adapter.driver.label),
                hostId = null,
                vaultId = null,
                quick = null,
                transport = Transport.SSH,
                savedOsName = null,
                rust = opened.session,
                bridge = bridge,
                serial = SerialTarget(adapter.key, line, host?.id),
                hostIcon = host?.icon,
                hostColor = host?.color,
            ),
        )
    }

    /** Open USB ports of serial sessions, for Send Break. */
    private val serialPorts = java.util.concurrent.ConcurrentHashMap<String, UsbSerial.Port>()

    /** Send a break on a serial console (ROMMON, password recovery on network gear). */
    suspend fun sendBreak(id: String) {
        val port = serialPorts[id]?.takeIf { it.isOpen }
            ?: throw IllegalStateException(str(R.string.serial_break_not_open))
        withContext(Dispatchers.IO) { port.sendBreak() }
    }

    /** A shell on this device (`/system/bin/sh` in [localHome] unless [shell] says otherwise). */
    suspend fun connectLocal(
        shell: LocalShell = LocalShell(argv = emptyList(), home = "", env = emptyList()),
        title: String? = null,
    ): TerminalSession {
        repo.perms.requireAnywhere("connect.local_terminal")
        // No program named: the installed Linux system when there is one, else the Android shell.
        val linuxShell = if (shell.argv.isEmpty()) linux.shell() else null
        val shell = linuxShell?.shell ?: shell
        val bridge = SessionBridge()
        val home = shell.home.ifBlank {
            withContext(Dispatchers.IO) { localHome.mkdirs() }
            localHome.absolutePath
        }
        val rust = repo.read { connectLocal(shell.copy(home = home), options(Transport.SSH), bridge) }
        val program = shell.argv.firstOrNull()?.substringAfterLast('/') ?: "sh"
        val target = title ?: linuxShell?.title ?: str(R.string.on_this_device, program)
        return register(
            TerminalSession(
                id = rust.id(),
                label = str(R.string.local),
                target = target,
                hostId = null,
                vaultId = null,
                quick = null,
                transport = Transport.SSH,
                savedOsName = "android",
                rust = rust,
                bridge = bridge,
                local = shell,
            ),
        )
    }

    /**
     * Join a `labterm://join/…` link as a viewer. The link is parsed in Rust;
     * Kotlin never sees the secret in its fragment separately.
     */
    suspend fun joinLive(link: String): TerminalSession {
        repo.perms.requireAnywhere("live.join")
        val bridge = SessionBridge()
        val live = LiveBridge(viewer = true)
        val rust = repo.read { joinLive(link, options(Transport.SSH), bridge, live) }
        return register(
            TerminalSession(
                id = rust.id(),
                label = str(R.string.shared_terminal),
                target = str(R.string.multiplayer),
                hostId = null,
                vaultId = null,
                quick = null,
                transport = Transport.SSH,
                savedOsName = null,
                rust = rust,
                bridge = bridge,
                isView = true,
                live = live,
            ),
        )
    }

    /** Start sharing [id]; returns the opaque join link. */
    suspend fun share(id: String): String {
        val session = find(id) ?: throw IllegalStateException("no such session")
        val share = repo.read { shareSession(session.rust, session.label, session.liveListener) }
        session.liveListener.started(share)
        return share.link()
    }

    suspend fun stopShare(id: String) {
        val session = find(id) ?: return
        val share = session.share.value ?: return
        session.liveListener.stopped()
        withContext(Dispatchers.IO) { runCatching { share.stop() } }
    }

    suspend fun setControl(id: String, userId: String, enabled: Boolean) {
        val share = find(id)?.share?.value ?: return
        withContext(Dispatchers.IO) { share.setControl(userId, enabled) }
    }

    /** Account went away: stop every share we host and leave every view. */
    suspend fun endLive() {
        val list = _sessions.value
        list.filter { it.share.value != null }.forEach { stopShare(it.id) }
        list.filter { it.isView }.forEach { close(it.id) }
    }

    /** A second tab to the same target as [id]; shared views cannot be duplicated. */
    suspend fun duplicate(id: String): TerminalSession? {
        val old = find(id) ?: return null
        return when {
            old.isView -> null
            old.hostId != null && old.vaultId != null -> connectHost(old.hostId, old.vaultId, old.transport)
            old.quick != null -> connectQuick(old.quick)
            old.local != null -> connectLocal(old.local, old.target)
            old.serial != null -> connectSerial(old.serial.adapterKey, old.serial.line, old.serial.consoleOf)
            else -> null
        }
    }

    /** Replace a closed/failed session with a fresh connection to the same target. */
    /**
     * Replace a closed/failed session with a fresh connection to the same target. [unattended]
     * for the automatic attempts: no prompts, and the tab in front stays in front.
     */
    suspend fun reconnect(id: String, unattended: Boolean = false): TerminalSession? {
        val old = find(id) ?: return null
        val front = _activeId.value
        if (!unattended) {
            retryJobs.remove(id)?.cancel()
            _waiting.update { it - id }
        }
        // Carry the old screen over so the user keeps their context above the new prompt.
        val carried = withContext(Dispatchers.IO) { runCatching { old.rust.dumpText(CARRY_LINES) }.getOrDefault("") }
        val fresh = when {
            old.hostId != null && old.vaultId != null ->
                connectHost(old.hostId, old.vaultId, old.transport, old.admin, unattended)
            old.quick != null -> connectQuick(old.quick, unattended)
            old.local != null -> connectLocal(old.local, old.target)
            old.serial != null -> connectSerial(old.serial.adapterKey, old.serial.line, old.serial.consoleOf)
            else -> return null
        }
        fresh.tabGroupIds.value = old.tabGroupIds.value
        _sessions.update { list -> list.filterNot { it.id == fresh.id }.map { if (it.id == id) fresh else it } }
        watchers.remove(id)?.cancel()
        _activeId.value = if (front == id || front == null) fresh.id else front
        withContext(Dispatchers.IO) {
            runCatching { old.rust.disconnect() }
            if (carried.isNotBlank()) {
                runCatching { fresh.rust.preload(carried + "\r\n\u001b[2m" + "─".repeat(24) + " reconnected \u001b[0m\r\n") }
            }
        }
        return fresh
    }

    /** Recolour every open terminal after the scheme changed in Settings. */
    suspend fun applyPalette(palette: TerminalPalette) = withContext(Dispatchers.IO) {
        _sessions.value.filter { it.themeOverride.value == null }.forEach { runCatching { it.rust.setPalette(palette) } }
    }

    /** Recolour one terminal; a `null` theme reverts it to [fallback] (the global theme). */
    suspend fun applySessionTheme(session: TerminalSession, theme: TerminalTheme?, fallback: TerminalPalette) =
        withContext(Dispatchers.IO) {
            session.themeOverride.value = theme?.id
            runCatching { session.rust.setPalette(theme?.palette ?: fallback) }
        }

    private fun options(transport: Transport, admin: Boolean = false, unattended: Boolean = false) = TerminalOptions(
        cols = 80u,
        rows = 24u,
        termType = "",
        palette = null,
        transport = transport,
        admin = admin,
        unattended = unattended,
    )

    private fun register(session: TerminalSession): TerminalSession {
        watchDrops(session)
        _sessions.update { it + session }
        _activeId.value = session.id
        workspaces?.record(_sessions.value, _tabGroups.value)
        return session
    }

    /**
     * Open every target of a workspace (or the previous session); failures are reported, not
     * fatal. [unattended] when the app reopens the previous session by itself: no prompts, and
     * a host that doesn't answer yet is retried like a dropped session.
     */
    suspend fun openWorkspace(
        targets: List<WorkspaceTarget>,
        unattended: Boolean = false,
        onError: (Throwable) -> Unit,
        opened: (index: Int, session: TerminalSession) -> Unit = { _, _ -> },
    ): Int {
        var count = 0
        for ((i, t) in targets.withIndex()) {
            runCatching {
                when (t) {
                    is WorkspaceTarget.Host -> connectHost(t.hostId, t.vaultId, t.transport, unattended = unattended)
                    is WorkspaceTarget.Quick -> connectQuick(t.target, unattended)
                    is WorkspaceTarget.Local -> connectLocal(t.shell, t.title)
                }
            }.onSuccess {
                count++
                opened(i, it)
                if (unattended && autoReconnects(it)) follow(it.id, 1)
            }.onFailure(onError)
        }
        return count
    }

    /** Disconnect and drop the tab. */
    suspend fun close(id: String) {
        val session = find(id) ?: return
        serialPorts.remove(id)
        stopRetrying(id)
        _sessions.update { list -> list.filterNot { it.id == id } }
        pruneTabGroups()
        if (_activeId.value == id) _activeId.value = _sessions.value.lastOrNull()?.id
        workspaces?.record(_sessions.value, _tabGroups.value)
        withContext(Dispatchers.IO) { runCatching { session.rust.disconnect() } }
    }

    /** Disconnect and drop several tabs at once; unknown ids are skipped. */
    suspend fun closeMany(ids: Collection<String>) {
        val wanted = ids.toSet()
        val closing = _sessions.value.filter { it.id in wanted }
        if (closing.isEmpty()) return
        wanted.forEach {
            serialPorts.remove(it)
            stopRetrying(it)
        }
        _sessions.update { list -> list.filterNot { it.id in wanted } }
        pruneTabGroups()
        if (_activeId.value in wanted) _activeId.value = _sessions.value.lastOrNull()?.id
        workspaces?.record(_sessions.value, _tabGroups.value)
        withContext(Dispatchers.IO) { closing.forEach { runCatching { it.rust.disconnect() } } }
    }

    // ---- tab groups and the command window ----

    /** The tab group called [name], created with the next free colour when there is none. */
    fun ensureTabGroup(name: String, color: Long? = null): String {
        _tabGroups.value.values.firstOrNull { it.name == name }?.let { return it.id }
        val group = TabGroup(UUID.randomUUID().toString(), name, color ?: nextTabGroupColor(_tabGroups.value.values.map { it.color }))
        _tabGroups.update { it + (group.id to group) }
        return group.id
    }

    /** Put a session into a tab group or take it out; a session can be in several. */
    fun setInTabGroup(sessionId: String, groupId: String, member: Boolean) {
        val session = find(sessionId) ?: return
        if (groupId !in _tabGroups.value) return
        session.tabGroupIds.update { if (member) it + groupId else it - groupId }
        pruneTabGroups()
        workspaces?.record(_sessions.value, _tabGroups.value)
    }

    /** Groups left without a session go away. */
    private fun pruneTabGroups() {
        val used = _sessions.value.flatMap { it.tabGroupIds.value }.toSet()
        _tabGroups.update { groups -> groups.filterKeys { it in used } }
        val t = commandTarget.value
        if (t is CommandTarget.Group && t.id !in _tabGroups.value) commandTarget.value = CommandTarget.Active
    }

    /** Where the compose sheet sends; this session until the user picks another target. */
    val commandTarget = MutableStateFlow<CommandTarget>(CommandTarget.Active)

    /** Sessions a command for [target] reaches now: connected and allowed to type, each once. */
    fun commandTargets(target: CommandTarget): List<TerminalSession> =
        resolveTargets(_sessions.value, _activeId.value, target) { s ->
            s.state.value is SessionState.Connected && (!s.isView || s.canWrite.value)
        }

    /** Run [command] (Enter included) in every session [target] reaches; returns how many. */
    suspend fun sendCommand(target: CommandTarget, command: String): Int {
        val sessions = commandTargets(target)
        withContext(Dispatchers.IO) {
            sessions.forEach { s -> runCatching { s.rust.runCommand(command); s.rust.scrollToBottom() } }
        }
        return sessions.size
    }

    /** Every open tab to a saved host. */
    fun forHost(hostId: String): List<TerminalSession> = _sessions.value.filter { it.hostId == hostId }

    suspend fun closeAll() {
        val list = _sessions.value
        serialPorts.clear()
        _sessions.value = emptyList()
        _tabGroups.value = emptyMap()
        _activeId.value = null
        workspaces?.record(emptyList())
        withContext(Dispatchers.IO) { list.forEach { runCatching { it.rust.disconnect() } } }
    }
}
