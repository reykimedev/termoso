package dev.labdex.labterm.data

import dev.labdex.labterm.str
import dev.labdex.labterm.R
import android.os.Build
import dev.labdex.labterm.core.AccountStatus
import dev.labdex.labterm.core.DeviceCard
import dev.labdex.labterm.core.Fido2Listener
import dev.labdex.labterm.core.LoginForm
import dev.labdex.labterm.core.LoginOutcome
import dev.labdex.labterm.core.MfaCard
import dev.labdex.labterm.core.MfaMethod
import dev.labdex.labterm.core.MobileException
import dev.labdex.labterm.core.ReauthOutcome
import dev.labdex.labterm.core.RegisterForm
import dev.labdex.labterm.core.Registered
import dev.labdex.labterm.core.SecurityKeyCredential
import dev.labdex.labterm.core.SecurityKeyRequest
import dev.labdex.labterm.core.SsoOutcome
import dev.labdex.labterm.core.SsoDiscoverCard
import dev.labdex.labterm.core.SsoStarted
import dev.labdex.labterm.core.SyncChange
import dev.labdex.labterm.core.SyncListener
import dev.labdex.labterm.core.SyncState
import dev.labdex.labterm.core.SyncStatus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import dev.labdex.labterm.core.serverInfo
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** labdex cloud, the hosted Labterm server (invite only for now). Same constant as the desktop client. */
const val CLOUD_URL = "https://sync.labdex.dev"

/** Which server a sign-in targets. */
enum class ServerChoice { Cloud, SelfHosted }

/** The user dismissed the re-authentication prompt; the guarded action did not run. */
class ReauthCancelled : Exception(str(R.string.cancelled))

/**
 * A sensitive action is waiting for the user to prove the password again.
 * [ReauthHost] shows the prompt and calls [finish] with the result.
 */
class ReauthRequest internal constructor(private val result: CompletableDeferred<Boolean>) {
    fun finish(confirmed: Boolean) {
        result.complete(confirmed)
    }
}

/**
 * Account and sync state of one opened vault. Rust owns the session, keys and
 * the sync engine; this class mirrors its status into flows, forwards change
 * notifications to [VaultRepository.revision] so lists reload, and restores
 * the persisted session on creation. Lives exactly as long as the open vault.
 */
class AccountManager(
    private val repo: VaultRepository,
    /** Runs before the Rust sign-out so account-bound sessions (shares, views) end first. */
    private val onSignOut: suspend () -> Unit = {},
) : SyncListener {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _status = MutableStateFlow(
        AccountStatus(account = null, pending = null, sync = idleSync(), vaults = emptyList(), localCredentials = 0u),
    )
    val status: StateFlow<AccountStatus> = _status.asStateFlow()

    /** True until the first [resume] attempt finished. */
    private val _restoring = MutableStateFlow(true)
    val restoring: StateFlow<Boolean> = _restoring.asStateFlow()

    private val _notices = MutableSharedFlow<String>(extraBufferCapacity = 4, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    /** One-shot messages worth a snackbar (e.g. signed out by the server). */
    val notices: SharedFlow<String> = _notices.asSharedFlow()

    private val _presenceChanges = MutableSharedFlow<String>(extraBufferCapacity = 16, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    /** Team ids whose presence snapshot the server says changed. */
    val presenceChanges: SharedFlow<String> = _presenceChanges.asSharedFlow()

    private val _reauthRequest = MutableStateFlow<ReauthRequest?>(null)

    /** Non-null while a guarded action waits for the step-up prompt. */
    val reauthRequest: StateFlow<ReauthRequest?> = _reauthRequest.asStateFlow()

    init {
        repo.app.setDeviceName(deviceName())
        repo.app.setSyncListener(this)
        scope.launch {
            try {
                refresh()
                runCatching { repo.app.accountResume() }
                    .onFailure { _notices.tryEmit(str(R.string.could_not_restore_the_account_session, it.userMessage())) }
                refresh()
            } finally {
                _restoring.value = false
            }
        }
    }

    val signedIn: Boolean get() = _status.value.account != null

    suspend fun refresh(): AccountStatus =
        repo.read { accountStatus() }.also {
            _status.value = it
            if (it.account != null) repo.perms.refresh() else repo.perms.clear()
            refreshServerCapabilities(it.account?.serverUrl)
        }

    private val _personalVaultsHidden = MutableStateFlow(false)

    /** Corporate mode of the signed-in server: `personal_vaults=false` hides the personal vault. */
    val personalVaultsHidden: StateFlow<Boolean> = _personalVaultsHidden.asStateFlow()

    private fun refreshServerCapabilities(serverUrl: String?) {
        if (serverUrl == null) {
            _personalVaultsHidden.value = false
            return
        }
        scope.launch {
            runCatching { serverInfo(serverUrl) }
                .onSuccess { _personalVaultsHidden.value = !it.personalVaults }
        }
    }

    /**
     * OPAQUE login with the Labterm password. With [sso] the identity was just
     * verified by a provider ([ssoStart] … [ssoPoll]): Rust attaches the one-time
     * SSO session it kept and the server skips the email-based device approval.
     */
    suspend fun login(server: String, email: String, password: String, sso: Boolean = false, captcha: String? = null): LoginOutcome =
        repo.read { accountLogin(LoginForm(serverUrl = server, email = email, password = password, sso = sso, captcha = captcha)) }
            .also { done(it) }

    suspend fun register(
        server: String,
        email: String,
        password: String,
        displayName: String?,
        invite: String?,
        sso: Boolean = false,
        captcha: String? = null,
    ): Registered =
        repo.read {
            accountRegister(
                RegisterForm(
                    serverUrl = server,
                    email = email,
                    password = password,
                    displayName = displayName,
                    inviteToken = invite,
                    sso = sso,
                    captcha = captcha,
                ),
            )
        }.also { afterSignIn() }

    /**
     * Begin a browser-based single sign-on. Only the flow id and the URL to
     * open come back; the provider's tokens and the resulting SSO session stay
     * on the server / in Rust and never reach Kotlin.
     */
    /** Home-realm discovery for the sign-in form: which IdP owns the e-mail domain. */
    suspend fun ssoDiscover(url: String, email: String): SsoDiscoverCard = repo.read { accountSsoDiscover(url, email) }

    suspend fun ssoStart(server: String, provider: String): SsoStarted = repo.read { accountSsoStart(server, provider) }

    suspend fun ssoPoll(): SsoOutcome = repo.read { accountSsoPoll() }

    /** The `termoso://sso?flow=<id>` callback arrived; errors unless [flowId] is the flow started here. */
    suspend fun ssoCallback(flowId: String): SsoOutcome = repo.read { accountSsoCallback(flowId) }

    suspend fun ssoCancel() = repo.read { accountSsoCancel() }

    suspend fun mfa(method: MfaMethod, code: String): LoginOutcome =
        repo.read { accountMfa(method, code) }.also { done(it) }

    /**
     * Second factor with a FIDO2 security key over USB/NFC. Rust runs the
     * whole WebAuthn ceremony against the token; blocks until it is touched.
     * [deviceId] null = whichever attached key recognises the account.
     */
    suspend fun mfaSecurityKey(deviceId: String?, pin: String?, listener: Fido2Listener): LoginOutcome =
        repo.read { accountMfaSecurityKey(SecurityKeyRequest(deviceId = deviceId, pin = pin), listener) }.also { done(it) }

    suspend fun sendMfaEmail() = repo.read { accountMfaEmailSend() }

    suspend fun mfaStatus(): MfaCard = repo.read { accountMfaStatus() }

    suspend fun registerSecurityKey(name: String, deviceId: String, pin: String?, listener: Fido2Listener): SecurityKeyCredential =
        withReauth { repo.read { accountRegisterSecurityKey(name, SecurityKeyRequest(deviceId = deviceId, pin = pin), listener) } }

    suspend fun removeSecurityKey(id: String) = withReauth { repo.read { accountRemoveSecurityKey(id) } }

    suspend fun setSecurityKeysOnly(enabled: Boolean): MfaCard = withReauth { repo.read { accountSetSecurityKeysOnly(enabled) } }

    suspend fun cancelRecoveryWait() = repo.read { accountCancelRecoveryWait() }

    // ---- step-up ----

    /**
     * Run a sensitive account change. When the server answers
     * `ReauthRequired`, the step-up prompt is raised through [reauthRequest];
     * once the user confirms, the action runs once more. Dismissing the
     * prompt throws [ReauthCancelled].
     */
    suspend fun <T> withReauth(action: suspend () -> T): T =
        try {
            action()
        } catch (e: MobileException.ReauthRequired) {
            if (!requestReauth()) throw ReauthCancelled()
            action()
        }

    private suspend fun requestReauth(): Boolean {
        val result = CompletableDeferred<Boolean>()
        val request = ReauthRequest(result)
        _reauthRequest.value = request
        try {
            return result.await()
        } finally {
            _reauthRequest.compareAndSet(request, null)
        }
    }

    suspend fun reauthStart(password: String): ReauthOutcome = repo.read { reauthStart(password) }

    suspend fun reauthMfa(method: MfaMethod, code: String): ReauthOutcome = repo.read { reauthMfa(method, code) }

    suspend fun reauthSecurityKey(deviceId: String?, pin: String?, listener: Fido2Listener): ReauthOutcome =
        repo.read { reauthSecurityKey(SecurityKeyRequest(deviceId = deviceId, pin = pin), listener) }

    suspend fun reauthEmailCode(code: String): ReauthOutcome = repo.read { reauthEmailCode(code) }

    suspend fun reauthSendMfaEmail() = repo.read { reauthMfaEmailSend() }

    suspend fun reauthCancel() = repo.read { reauthCancel() }

    suspend fun approveDevice(code: String): LoginOutcome =
        repo.read { accountApproveDevice(code) }.also { done(it) }

    suspend fun resendDeviceCode() = repo.read { accountResendDeviceCode() }

    suspend fun cancelLogin() {
        repo.read { accountCancelLogin() }
        refresh()
    }

    suspend fun signOut() {
        onSignOut()
        repo.read { accountSignOut() }
        refresh()
        repo.bump()
    }

    suspend fun syncNow(): SyncStatus = repo.read { syncNow() }.also { s -> _status.update { it.copy(sync = s) } }

    /**
     * Turn Personal-vault credential sync on (push + re-pull) or off (server tombstones, rows on
     * this phone kept). The setting is persisted by Rust; reload it so the settings flow agrees.
     */
    suspend fun setCredentialSync(on: Boolean): AccountStatus =
        try {
            repo.read { setCredentialSync(on) }.also { _status.value = it }
        } finally {
            repo.reloadSettings()
            repo.bump()
        }

    suspend fun devices(): List<DeviceCard> = repo.read { accountDevices() }

    suspend fun revokeDevice(id: String) = withReauth { repo.read { accountRevokeDevice(id) } }

    private suspend fun done(outcome: LoginOutcome) {
        if (outcome is LoginOutcome.Done) afterSignIn() else refresh()
    }

    private suspend fun afterSignIn() {
        refresh()
        repo.bump()
    }

    /** Stop listening; the Rust side stops its engine when the handle is closed. */
    fun close() {
        runCatching { repo.app.setSyncListener(null) }
        scope.cancel()
    }

    // ---- SyncListener (Rust worker threads) ----

    override fun onStatus(status: SyncStatus) {
        _status.update { it.copy(sync = status) }
    }

    override fun onChanged(change: SyncChange) {
        if (change is SyncChange.Presence) {
            _presenceChanges.tryEmit(change.teamId)
            return
        }
        repo.bump()
        if (change is SyncChange.Vaults || change is SyncChange.Account) {
            scope.launch { runCatching { refresh() } }
        }
    }

    override fun onSignedOut(reason: String?) {
        scope.launch { runCatching { refresh() } }
        repo.bump()
        reason?.let { _notices.tryEmit(it) }
    }

    private fun deviceName(): String {
        val model = Build.MODEL.orEmpty().trim()
        val brand = Build.MANUFACTURER.orEmpty().trim()
        val name = when {
            model.isEmpty() -> "Android"
            model.startsWith(brand, ignoreCase = true) -> model
            brand.isEmpty() -> model
            else -> "${brand.replaceFirstChar { it.uppercase() }} $model"
        }
        return "$name (Android)"
    }

    private companion object {
        fun idleSync() = SyncStatus(
            state = SyncState.IDLE,
            realtime = false,
            lastSyncAt = null,
            lastError = null,
            pushed = 0u,
            pulled = 0u,
            conflicts = 0u,
        )
    }
}
