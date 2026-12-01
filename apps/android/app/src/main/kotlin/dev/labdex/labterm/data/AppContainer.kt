package dev.labdex.labterm.data

import android.content.Context
import android.os.Build
import android.content.pm.PackageManager
import android.app.admin.DevicePolicyManager
import android.app.KeyguardManager
import dev.labdex.labterm.QuickAction
import android.net.Uri
import android.os.SystemClock
import dev.labdex.labterm.ui.security.DeviceAuthPrompt
import android.view.KeyEvent
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import dev.labdex.labterm.saf.FilesIntegration
import dev.labdex.labterm.core.Fido2Listener
import dev.labdex.labterm.core.LabtermApp
import dev.labdex.labterm.core.UnlockKeyCard
import dev.labdex.labterm.core.unlockWithSecurityKey as rustUnlockWithSecurityKey
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** Vault lifecycle: locked until the master key is unwrapped and the store opened. */
sealed interface VaultState {
    data object Locked : VaultState
    data class Open(
        val repo: VaultRepository,
        val sessions: SessionManager,
        val sftp: SftpManager,
        val forwards: ForwardManager,
        val web: WebManager,
        val account: AccountManager,
        val keepAlive: KeepAlive,
        val presence: PresenceManager,
        val ai: AiManager,
    ) : VaultState
}

/**
 * Process-wide dependencies (no DI framework): the profile directory, the
 * Keystore-wrapped master key and the open [LabtermApp] handle.
 */
class AppContainer(context: Context) {
    init {
        RecentShortcuts.ensureBase(context)
    }

    private val appContext = context.applicationContext
    val profileDir: File = File(context.noBackupFilesDir, "profile")

    /** `HOME` of local shells, the one app-private directory the Files browser and provider expose. */
    val localHome: File = File(appContext.filesDir, "home")
    val linux = LinuxManager(appContext)
    val masterKeys = MasterKeyStore(context)
    val appPin = AppPin(context)
    val workspaces = Workspaces(appContext)

    /** FIDO2 tokens on USB/NFC; process-wide, started on first use by the UI. */
    val fido2 = Fido2Manager(appContext)

    /** Whether opening the vault needs device authentication (auth-bound Keystore wrapper). */
    private val _appLock = MutableStateFlow(masterKeys.authRequired())
    val appLock: StateFlow<Boolean> = _appLock.asStateFlow()

    /** Whether security keys can open the vault (`master.factors` in the profile). */
    private val factorsFile = File(profileDir, "master.factors")
    private val _securityKeys = MutableStateFlow(factorsFile.exists())
    val securityKeys: StateFlow<Boolean> = _securityKeys.asStateFlow()

    fun hasSecurityKeys(): Boolean = factorsFile.exists()

    private val _vault = MutableStateFlow<VaultState>(VaultState.Locked)
    val vault: StateFlow<VaultState> = _vault.asStateFlow()
    private val lock = Mutex()

    /**
     * In-use app lock: the vault stays open (SSH sessions keep running under the
     * foreground service) but the UI is covered until the user authenticates.
     * Raised when the app returns from the background after the configured delay.
     */
    private val _gated = MutableStateFlow(false)
    val gated: StateFlow<Boolean> = _gated.asStateFlow()
    private var backgroundedAt = 0L

    /**
     * A team invitation link the app was opened with (`labterm://invite/<token>`),
     * held until the vault is open and the shell can show the join dialog.
     */
    private val _pendingInvite = MutableStateFlow<String?>(null)
    val pendingInvite: StateFlow<String?> = _pendingInvite.asStateFlow()

    fun offerInvite(link: String) {
        _pendingInvite.value = link
    }

    fun consumeInvite() {
        _pendingInvite.value = null
    }

    /**
     * A `labterm://join/…` multiplayer link the app was opened with. Held as one
     * opaque string (its fragment is the session secret) until a signed-in
     * shell can hand it to Rust; never logged.
     */
    private val _pendingJoin = MutableStateFlow<String?>(null)
    val pendingJoin: StateFlow<String?> = _pendingJoin.asStateFlow()

    fun offerJoin(link: String) {
        _pendingJoin.value = link
    }

    fun consumeJoin() {
        _pendingJoin.value = null
    }

    /** A launcher shortcut (`labterm://new|local|sftp`) the app was opened with. */
    private val _pendingAction = MutableStateFlow<QuickAction?>(null)
    val pendingAction: StateFlow<QuickAction?> = _pendingAction.asStateFlow()

    fun offerAction(action: QuickAction) {
        _pendingAction.value = action
    }

    fun consumeAction() {
        _pendingAction.value = null
    }

    /** Host id from a `labterm://host/<id>` link or a recent-host shortcut. */
    private val _pendingHost = MutableStateFlow<String?>(null)
    val pendingHost: StateFlow<String?> = _pendingHost.asStateFlow()

    fun offerHost(hostId: String) {
        _pendingHost.value = hostId
    }

    fun consumeHost() {
        _pendingHost.value = null
    }

    /**
     * Flow id from a `termoso://sso?flow=<id>` callback the browser sent us back
     * with. Carries no secret (the result is fetched from the server by Rust and
     * only for a flow this app started); held until the sign-in screen picks it up.
     */
    private val _pendingSso = MutableStateFlow<String?>(null)
    val pendingSso: StateFlow<String?> = _pendingSso.asStateFlow()

    fun offerSso(flowId: String) {
        _pendingSso.value = flowId
    }

    fun consumeSso(flowId: String) {
        _pendingSso.compareAndSet(flowId, null)
    }

    /**
     * Files shared into the app (`ACTION_SEND[_MULTIPLE]`), waiting for the
     * terminal to offer sending them to the active session. Content URIs stay
     * on the Kotlin side; Rust only ever sees app-owned scratch copies.
     */
    private val _pendingShare = MutableStateFlow<List<Uri>?>(null)
    val pendingShare: StateFlow<List<Uri>?> = _pendingShare.asStateFlow()

    fun offerShare(uris: List<Uri>) {
        if (uris.isNotEmpty()) _pendingShare.value = uris
    }

    fun consumeShare() {
        _pendingShare.value = null
    }

    /** Plain text shared into the app (`ACTION_SEND` text/plain), offered to the active terminal. */
    private val _pendingShareText = MutableStateFlow<String?>(null)
    val pendingShareText: StateFlow<String?> = _pendingShareText.asStateFlow()

    fun offerShareText(text: String) {
        if (text.isNotEmpty()) _pendingShareText.value = text
    }

    fun consumeShareText() {
        _pendingShareText.value = null
    }

    /** Where a tap on one of the shade's notifications wants the app to land. */
    private val _pendingOpen = MutableStateFlow<OpenTarget?>(null)
    val pendingOpen: StateFlow<OpenTarget?> = _pendingOpen.asStateFlow()

    fun offerOpen(target: OpenTarget) {
        _pendingOpen.value = target
    }

    fun consumeOpen() {
        _pendingOpen.value = null
    }

    private val _pendingSerial = MutableStateFlow(false)

    /** A USB-UART adapter was just plugged in; Connections offers to open it. */
    val pendingSerial: StateFlow<Boolean> = _pendingSerial.asStateFlow()

    fun offerSerial() {
        _pendingSerial.value = true
    }

    fun consumeSerial() {
        _pendingSerial.value = false
    }

    /**
     * Hardware-key hook installed by the terminal while it is on screen
     * (volume-key bindings, Ctrl(+Shift) hotkeys). The activity consults it
     * before normal dispatch; `null` or a `false` return keeps the system
     * behaviour, so volume keys stay volume keys everywhere else.
     */
    @Volatile
    var hardwareKeyHook: ((KeyEvent) -> Boolean)? = null

    /** SFTP hosts as a storage root for the system Files UI and other apps. */
    val files = FilesIntegration(appContext)

    init {
        ProcessLifecycleOwner.get().lifecycle.addObserver(
            object : DefaultLifecycleObserver {
                override fun onStop(owner: LifecycleOwner) {
                    // The screen-lock credential screen is another app's activity, so
                    // entering a PIN there stops us too. That is the unlock itself,
                    // not time away: counting it would gate again right after.
                    if (!DeviceAuthPrompt.showing) backgroundedAt = SystemClock.elapsedRealtime()
                }

                override fun onStart(owner: LifecycleOwner) {
                    if (backgroundLockDue()) _gated.value = true
                    backgroundedAt = 0L
                    (_vault.value as? VaultState.Open)?.sessions?.onForeground()
                }
            },
        )
        files.watch(this)
    }

    /**
     * Whether the in-use app lock would cover the UI right now: the vault is
     * open, "lock when in background" is on and the app has been away longer
     * than the configured delay. Raised as [gated] when the UI returns; other
     * entry points (the documents provider) consult it directly.
     */
    fun backgroundLockDue(): Boolean {
        val open = _vault.value as? VaultState.Open ?: return false
        val settings = open.repo.settings.value
        if (!settings.lockOnBackground || !(masterKeys.authRequired() || appPin.isSet || hasSecurityKeys()) || backgroundedAt == 0L) return false
        val away = (SystemClock.elapsedRealtime() - backgroundedAt) / 1000
        return away >= settings.lockAfterSeconds.toLong()
    }

    fun gate() {
        if (_vault.value is VaultState.Open && (masterKeys.authRequired() || appPin.isSet || hasSecurityKeys())) _gated.value = true
    }

    /**
     * Blocking Keystore work; call off the main thread after the user authenticated.
     * With security keys enrolled there is no plain wrapper to fall back to: app
     * lock adds or drops only the device-authentication wrapper.
     */
    fun setAppLock(enabled: Boolean) {
        try {
            if (!hasSecurityKeys()) {
                masterKeys.setAuthRequired(enabled)
            } else if (enabled) {
                withMasterKey { masterKeys.storeAuth(it) }
            } else {
                masterKeys.removeAuth()
            }
        } finally {
            _appLock.value = masterKeys.authRequired()
        }
    }

    /** The open vault's master key for a moment, wiped afterwards. */
    private fun <T> withMasterKey(block: (ByteArray) -> T): T {
        val open = _vault.value as? VaultState.Open ?: error("the vault is locked")
        val key = open.repo.app.masterKeyCopy()
        try {
            return block(key)
        } finally {
            key.fill(0)
        }
    }

    /** Security keys enrolled for this vault (blocking). */
    fun securityKeyList(): List<UnlockKeyCard> {
        val open = _vault.value as? VaultState.Open ?: return emptyList()
        return open.repo.app.unlockKeys()
    }

    /**
     * Enroll a security key (blocking: two touches; [pin] only when the key asked
     * for one). From then on the vault opens with a key, or with the device
     * authentication when app lock is on; the plain wrapper goes.
     */
    fun addSecurityKey(deviceId: String?, name: String, pin: String?, listener: Fido2Listener?): UnlockKeyCard {
        val open = _vault.value as? VaultState.Open ?: error("the vault is locked")
        val card = open.repo.app.unlockKeyAdd(deviceId, name, pin, listener)
        _securityKeys.value = hasSecurityKeys()
        masterKeys.removePlain()
        return card
    }

    /**
     * Forget an enrolled security key (blocking). When it is the last one and app
     * lock is off, the vault goes back to opening without the user, so the caller
     * must have confirmed with that key first.
     */
    fun removeSecurityKey(id: String) {
        val open = _vault.value as? VaultState.Open ?: error("the vault is locked")
        val last = open.repo.app.unlockKeys().size <= 1
        if (last && !masterKeys.authRequired()) withMasterKey { masterKeys.storePlain(it) }
        open.repo.app.unlockKeyRemove(id)
        _securityKeys.value = hasSecurityKeys()
    }

    fun ungate() {
        _gated.value = false
    }

    /** True when a profile exists on disk (returning user), false on first launch. */
    fun hasProfile(): Boolean = masterKeys.exists() || hasSecurityKeys()

    /** Only a security key opens the vault: no Keystore wrapper is left. */
    class SecurityKeyRequired : Exception("a security key is needed to open the vault")

    /**
     * Open the encrypted store, creating the master key on first launch. Throws
     * [SecurityKeyRequired] when only a security key can open it.
     */
    suspend fun unlock(): VaultRepository = open {
        when {
            masterKeys.exists() -> masterKeys.unwrap()
            hasSecurityKeys() -> throw SecurityKeyRequired()
            else -> masterKeys.create()
        }
    }

    /**
     * Open the store with a security key over USB or NFC (blocking on the token:
     * one touch, or the NFC tap). [deviceId] `null` asks every attached key.
     */
    suspend fun unlockWithSecurityKey(deviceId: String?, listener: Fido2Listener?): VaultRepository = open {
        rustUnlockWithSecurityKey(profileDir.absolutePath, deviceId, listener)
    }

    private suspend fun open(masterKey: () -> ByteArray): VaultRepository = lock.withLock {
        (_vault.value as? VaultState.Open)?.let { return it.repo }
        withContext(Dispatchers.IO) {
            val key = masterKey()
            val app = try {
                LabtermApp.open(profileDir.absolutePath, key)
            } finally {
                key.fill(0)
            }
            VaultRepository(app)
        }.also {
            val sessions = SessionManager(appContext, it, localHome, linux, workspaces)
            val sftp = SftpManager(appContext, it, localHome, linux)
            val forwards = ForwardManager(it)
            reportPosture(appContext, it.app)
            val account = AccountManager(it, onSignOut = sessions::endLive)
            _vault.value = VaultState.Open(
                repo = it,
                sessions = sessions,
                sftp = sftp,
                forwards = forwards,
                web = WebManager(it),
                account = account,
                keepAlive = KeepAlive(appContext, sessions, sftp, forwards, it),
                presence = PresenceManager(it, account),
                ai = AiManager(it, account),
            )
        }
    }

    /**
     * Open the vault only if that needs no one present: a profile exists and
     * its master key is not bound to device authentication. `null` otherwise —
     * never creates a profile and never bypasses the app lock.
     */
    suspend fun unlockSilently(): VaultRepository? {
        (_vault.value as? VaultState.Open)?.let { return it.repo }
        if (!masterKeys.exists() || masterKeys.authRequired()) return null
        return unlock()
    }

    /** Disconnect every terminal, close the store and drop the handle. */
    suspend fun lockVault() = lock.withLock {
        val open = _vault.value as? VaultState.Open ?: return@withLock
        _vault.value = VaultState.Locked
        _gated.value = false
        open.sessions.closeAll()
        open.sftp.closeAll()
        open.forwards.closeAll()
        open.web.closeAll()
        open.keepAlive.close()
        open.presence.close()
        open.ai.close()
        open.account.close()
        fido2.close()
        withContext(Dispatchers.IO) {
            open.repo.app.forgetCachedPassphrases()
            open.repo.app.close()
        }
    }
}

/** A destination requested from outside the UI (notification taps). */
sealed interface OpenTarget {
    data class Terminal(val sessionId: String) : OpenTarget
    data object Connections : OpenTarget
    data object Forwarding : OpenTarget
    data class Files(val connectionId: String?) : OpenTarget
}

/** What this phone can prove about itself; the server checks it against team posture policies. */
private fun reportPosture(context: Context, app: LabtermApp) {
    val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
    val encrypted = when (dpm?.storageEncryptionStatus) {
        DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE,
        DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER,
        DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY,
        -> true
        DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE, DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED -> false
        else -> null
    }
    val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
    val pm = context.packageManager
    val hardwareKey = pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE) ||
        (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE))
    app.setPosture(
        osVersion = "Android ${Build.VERSION.RELEASE}",
        diskEncryption = encrypted,
        screenLock = keyguard?.isDeviceSecure,
        secureKeyStorage = hardwareKey,
    )
}
