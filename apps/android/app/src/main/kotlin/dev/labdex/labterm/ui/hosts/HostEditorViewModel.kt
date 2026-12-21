package dev.labdex.labterm.ui.hosts

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.labdex.labterm.R
import dev.labdex.labterm.str
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.core.EnvVar
import dev.labdex.labterm.core.GatewayCard
import dev.labdex.labterm.core.GroupItem
import dev.labdex.labterm.core.HostChainDraft
import dev.labdex.labterm.core.HostChainItem
import dev.labdex.labterm.core.HostDraft
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.ProxyDraft
import dev.labdex.labterm.core.SnippetDraft
import dev.labdex.labterm.core.ProxyItem
import dev.labdex.labterm.core.HostKeyPinItem
import dev.labdex.labterm.core.IdentityItem
import dev.labdex.labterm.core.InheritedInfo
import dev.labdex.labterm.core.KeyItem
import dev.labdex.labterm.core.QuickTarget
import dev.labdex.labterm.core.SnippetItem
import dev.labdex.labterm.core.TagItem
import dev.labdex.labterm.core.TelnetDraft
import dev.labdex.labterm.core.VaultInfo
import dev.labdex.labterm.core.S3Draft
import dev.labdex.labterm.core.WebDavDraft
import dev.labdex.labterm.core.PromptAnswer
import dev.labdex.labterm.core.PromptRequest
import dev.labdex.labterm.core.QuietHostResult
import dev.labdex.labterm.core.QuietRun
import dev.labdex.labterm.core.QuietRunListener
import dev.labdex.labterm.data.PendingPrompt
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import dev.labdex.labterm.core.terminalThemes
import dev.labdex.labterm.core.FileCacheSettings

/** [WebDavDraft.auth] values, as the store spells them. */
const val WEBDAV_AUTH_PASSWORD = "password"
const val WEBDAV_AUTH_TOKEN = "token"

/** A blank WebDAV section for "+ Add WebDAV". */
fun emptyWebDavDraft() = WebDavDraft(
    port = null,
    path = "",
    http = false,
    tlsServerName = null,
    caCertificate = null,
    username = "",
    password = null,
    identityId = null,
    certificateFingerprint = null,
    hasPassword = false,
    auth = WEBDAV_AUTH_PASSWORD,
    bearerToken = null,
    hasBearerToken = false,
    clientCertificate = null,
    clientKey = null,
    clientCertificateFingerprint = null,
)

/** A blank S3 section for "+ Add S3". */
fun emptyS3Draft() = S3Draft(
    bucket = "",
    region = "",
    port = null,
    path = "",
    prefix = "",
    http = false,
    virtualHost = false,
    tlsServerName = null,
    caCertificate = null,
    accessKey = "",
    secretKey = null,
    identityId = null,
    certificateFingerprint = null,
    hasSecretKey = false,
)

/**
 * A fresh draft started from a quick-connect target ("Add to hosts" on an ad-hoc
 * terminal): address, user and port land in the matching protocol section; a
 * Telnet target gets a Telnet section instead of the SSH one.
 */
fun HostDraft.prefilled(target: QuickTarget?): HostDraft {
    if (target == null) return this
    return if (target.protocol.equals("telnet", true)) {
        copy(
            address = target.host,
            ssh = false,
            telnet = TelnetDraft(
                port = target.port.takeIf { it != 23.toUShort() },
                username = target.username,
                password = null,
                identityId = null,
                hasPassword = false,
            ),
        )
    } else {
        copy(
            address = target.host,
            ssh = true,
            username = target.username,
            port = target.port.takeIf { it != 22.toUShort() },
        )
    }
}

data class HostEditorState(
    val loading: Boolean = true,
    val draft: HostDraft? = null,
    val vaults: List<VaultInfo> = emptyList(),
    val groups: List<GroupItem> = emptyList(),
    val tags: List<TagItem> = emptyList(),
    val keys: List<KeyItem> = emptyList(),
    val identities: List<IdentityItem> = emptyList(),
    val snippets: List<SnippetItem> = emptyList(),
    val proxies: List<ProxyItem> = emptyList(),
    val chains: List<HostChainItem> = emptyList(),
    /** Team gateways the signed-in account can use; empty when offline or personal. */
    val gateways: List<GatewayCard> = emptyList(),
    /** One-line feedback under the connection block (Wake-on-LAN result). */
    val notice: String? = null,
    /** Host-key or sign-in prompt of a Wake-on-LAN sent through another host. */
    val wakePrompt: PendingPrompt? = null,
    /** Hosts of the draft's vault, candidates for a jump chain. */
    val hosts: List<HostItem> = emptyList(),
    val inherited: InheritedInfo? = null,
    val saving: Boolean = false,
    /** The form is finished (saved, duplicated or removed) and should close. */
    val saved: Boolean = false,
    /** Id of the host just written by [HostEditorViewModel.save], for "save, then connect" flows. */
    val savedId: String? = null,
    /** Toast for the finished form ("Host saved", "Host added", …). */
    val savedMessage: String? = null,
    /** Offline-copy settings (device-local, saved with the host); null until loaded. */
    val fileCache: FileCacheSettings? = null,
    val error: String? = null,
    /** Leaf SHA-256 of the WebDAV client certificate typed into the form, once it validated. */
    val clientCertificateFingerprint: String? = null,
    /** Why the typed WebDAV client certificate / key pair does not validate. */
    val clientCertificateError: String? = null,
    /** Server keys pinned for the draft's `address:port`, across all unlocked vaults. */
    val hostKeyPins: List<HostKeyPinItem> = emptyList(),
    val hostKeyPinsBusy: Boolean = false,
    val hostKeyPinError: String? = null,
) {
    val canSave: Boolean
        get() {
            val d = draft ?: return false
            if (saving) return false
            // Every section, WebDAV included, lives at the host's address; a
            // console-only device (a board on the bench) may have none.
            val consoleOnly = d.serial != null && !d.ssh && d.telnet == null && d.webdav == null && d.s3 == null && d.web == null
            return d.address.isNotBlank() || (consoleOnly && d.label.isNotBlank())
        }
}

/**
 * New/edit host form over [HostDraft]. The draft is the only thing that holds a
 * password, and only when the user typed one; `null` keeps the stored secret.
 */
private val DEFAULT_FILE_CACHE = FileCacheSettings(
    allowed = true,
    enabled = false,
    maxFileMib = 32u,
    maxTotalMib = 512u,
    includePaths = emptyList(),
    excludePaths = emptyList(),
    serveOfflineWithoutAsking = false,
)

class HostEditorViewModel(
    private val repo: VaultRepository,
    private val hostId: String?,
    private val initialVault: String?,
    private val groupId: String?,
    /** For a new host: the quick-connect target (`user@host:port`, `telnet://host`) to start the form from. */
    private val prefill: QuickTarget? = null,
    /** For a new host from a VPN peer: its label and the network it is reached through. */
    private val prefillLabel: String? = null,
    private val prefillTransport: String? = null,
) : ViewModel() {
    /** Built-in colour schemes plus the user's own from the vault. */
    suspend fun allThemes() = runCatching { repo.read { terminalThemesAll(null) } }.getOrDefault(terminalThemes())

    private val _state = MutableStateFlow(HostEditorState())
    val state: StateFlow<HostEditorState> = _state.asStateFlow()

    init {
        viewModelScope.launch { load() }
    }

    private suspend fun load() {
        runCatching {
            repo.read {
                val vaults = vaults().filter { !it.locked }
                val draft = if (hostId != null) {
                    hostDraft(hostId)
                } else {
                    val vault = initialVault ?: vaults.first().id
                    // A new host starts without sections: SSH is added like Telnet and the rest.
                    newHostDraft(vault, groupId).copy(ssh = false).prefilled(prefill).let { d ->
                        d.copy(label = prefillLabel ?: d.label, transportId = prefillTransport ?: d.transportId)
                    }
                }
                HostEditorState(
                    loading = false,
                    draft = draft,
                    vaults = vaults,
                    groups = groups(draft.vaultId),
                    tags = tags(draft.vaultId),
                    keys = keys(draft.vaultId),
                    identities = identities(draft.vaultId),
                    snippets = snippets(draft.vaultId),
                    proxies = proxies(draft.vaultId),
                    chains = hostChains(draft.vaultId),
                    hosts = hosts(draft.vaultId),
                    inherited = inheritedFor(draft.vaultId, draft.groupId, draft.tagIds),
                    fileCache = if (hostId != null) fileCacheSettings(hostId) else DEFAULT_FILE_CACHE,
                )
            }
        }.onSuccess { s -> _state.value = s }
            .onFailure { e -> _state.update { it.copy(loading = false, error = e.userMessage()) } }
    }

    fun updateFileCache(transform: (FileCacheSettings) -> FileCacheSettings) {
        _state.update { s -> s.copy(fileCache = s.fileCache?.let(transform)) }
    }

    fun update(transform: (HostDraft) -> HostDraft) {
        _state.update { s -> s.draft?.let { s.copy(draft = transform(it)) } ?: s }
    }

    private fun reloadConnection(vaultId: String) {
        viewModelScope.launch {
            runCatching { repo.read { Triple(proxies(vaultId), hostChains(vaultId), hosts(vaultId)) } }
                .onSuccess { (p, c, h) -> _state.update { it.copy(proxies = p, chains = c, hosts = h) } }
            runCatching { repo.read { gateways() } }
                .onSuccess { g -> _state.update { it.copy(gateways = g.filter { gw -> vaultId in gw.vaultIds }) } }
        }
    }

    private var wakeRun: QuietRun? = null

    /**
     * Wake-on-LAN for the draft. A saved host that sends its packet from
     * another host runs the send command there over SSH (with its saved
     * settings); everything else broadcasts from this phone.
     */
    fun wake(sent: String) {
        val draft = _state.value.draft ?: return
        val mac = draft.macAddress?.trim().orEmpty()
        if (mac.isEmpty()) return
        val id = draft.id
        if (draft.wolViaHostId != null) {
            if (id == null) _state.update { it.copy(notice = str(R.string.wol_save_first)) } else wakeThroughHost(id)
            return
        }
        viewModelScope.launch {
            runCatching { repo.read { wakeHost(mac, draft.wolBroadcast?.trim()?.ifEmpty { null }) } }
                .onSuccess { _state.update { it.copy(notice = sent) } }
                .onFailure { e -> _state.update { it.copy(notice = e.userMessage()) } }
        }
    }

    private fun wakeThroughHost(hostId: String) {
        wakeRun?.cancel()
        val listener = object : QuietRunListener {
            override fun onResult(result: QuietHostResult) {
                val code = result.exitCode
                val failed = result.error
                    ?: if (code != null && code != 0u) result.stderr.trim().ifEmpty { str(R.string.wake_failed) } else null
                _state.update { it.copy(notice = failed ?: str(R.string.wol_sent_through_host)) }
            }

            override fun onDone() {
                _state.update { it.copy(wakePrompt = null) }
            }

            override fun onPrompt(promptId: ULong, request: PromptRequest) {
                _state.update { it.copy(wakePrompt = PendingPrompt(promptId, request)) }
            }
        }
        viewModelScope.launch {
            runCatching { repo.read { startHostWake(hostId, listener) } }
                .onSuccess { wakeRun = it }
                .onFailure { e -> _state.update { it.copy(notice = e.userMessage()) } }
        }
    }

    fun answerWake(prompt: PendingPrompt, answer: PromptAnswer) {
        _state.update { it.copy(wakePrompt = null) }
        wakeRun?.answer(prompt.id, answer)
    }

    /** Pick a CLI coding agent to start on connect: reuse or create its startup snippet. */
    fun setCodingAgent(agentId: String?) {
        val s = _state.value
        val draft = s.draft ?: return
        val agent = CodingAgents.byId(agentId)
        if (agent == null) {
            if (CodingAgents.selected(s.snippets, draft.startupSnippetId) != null) update { it.copy(startupSnippetId = null) }
            return
        }
        s.snippets.firstOrNull { CodingAgents.of(it)?.id == agent.id }?.let { existing ->
            update { it.copy(startupSnippetId = existing.id) }
            return
        }
        viewModelScope.launch {
            runCatching {
                repo.write {
                    saveSnippet(
                        SnippetDraft(
                            id = null,
                            vaultId = draft.vaultId,
                            label = CodingAgents.snippetLabel(agent),
                            script = agent.command,
                            packageId = null,
                            closeAfterRun = false,
                            targetHostIds = emptyList(),
                        ),
                    )
                }
            }.onSuccess { created ->
                val list = runCatching { repo.read { snippets(draft.vaultId) } }.getOrDefault(s.snippets + created)
                _state.update { st -> st.copy(snippets = list, draft = st.draft?.copy(startupSnippetId = created.id)) }
            }.onFailure { e -> _state.update { it.copy(error = e.userMessage()) } }
        }
    }

    fun saveProxy(draft: ProxyDraft, onSaved: (String) -> Unit) {
        viewModelScope.launch {
            runCatching { repo.write { saveProxy(draft) } }
                .onSuccess { id -> reloadConnection(draft.vaultId); onSaved(id) }
                .onFailure { e -> _state.update { it.copy(error = e.userMessage()) } }
        }
    }

    fun deleteProxy(id: String) {
        val vaultId = _state.value.draft?.vaultId ?: return
        viewModelScope.launch {
            runCatching { repo.write { deleteProxy(id) } }
                .onSuccess { reloadConnection(vaultId) }
                .onFailure { e -> _state.update { it.copy(error = e.userMessage()) } }
        }
    }

    fun saveChain(draft: HostChainDraft, onSaved: (String) -> Unit) {
        viewModelScope.launch {
            runCatching { repo.write { saveHostChain(draft) } }
                .onSuccess { id -> reloadConnection(draft.vaultId); onSaved(id) }
                .onFailure { e -> _state.update { it.copy(error = e.userMessage()) } }
        }
    }

    fun deleteChain(id: String) {
        val vaultId = _state.value.draft?.vaultId ?: return
        viewModelScope.launch {
            runCatching { repo.write { deleteHostChain(id) } }
                .onSuccess { reloadConnection(vaultId) }
                .onFailure { e -> _state.update { it.copy(error = e.userMessage()) } }
        }
    }

    fun loadHostKeyPins(host: String, port: UShort) {
        if (host.isBlank()) {
            _state.update { it.copy(hostKeyPins = emptyList(), hostKeyPinError = null) }
            return
        }
        viewModelScope.launch {
            runCatching { repo.read { hostKeyPins(host.trim(), port) } }
                .onSuccess { pins -> _state.update { it.copy(hostKeyPins = pins) } }
                .onFailure { e -> _state.update { it.copy(hostKeyPinError = e.userMessage()) } }
        }
    }

    /** Pin a pasted OpenSSH public key (or, with `null`, the keys trusted in other vaults) into the draft's vault. */
    fun pinHostKey(host: String, port: UShort, publicKey: String?) {
        val vaultId = _state.value.draft?.vaultId ?: return
        _state.update { it.copy(hostKeyPinsBusy = true, hostKeyPinError = null) }
        viewModelScope.launch {
            runCatching { repo.write { pinHostKey(vaultId, host.trim(), port, publicKey) } }
                .onSuccess { pins -> _state.update { it.copy(hostKeyPins = pins, hostKeyPinsBusy = false) } }
                .onFailure { e -> _state.update { it.copy(hostKeyPinsBusy = false, hostKeyPinError = e.userMessage()) } }
        }
    }

    fun unpinHostKey(id: String, host: String, port: UShort) {
        _state.update { it.copy(hostKeyPinsBusy = true, hostKeyPinError = null) }
        viewModelScope.launch {
            runCatching {
                repo.write { unpinHostKey(id) }
                repo.read { hostKeyPins(host.trim(), port) }
            }
                .onSuccess { pins -> _state.update { it.copy(hostKeyPins = pins, hostKeyPinsBusy = false) } }
                .onFailure { e -> _state.update { it.copy(hostKeyPinsBusy = false, hostKeyPinError = e.userMessage()) } }
        }
    }

    /** Edit the Telnet section; no-op while the host has none. */
    fun updateTelnet(transform: (TelnetDraft) -> TelnetDraft) = update { d ->
        d.telnet?.let { d.copy(telnet = transform(it)) } ?: d
    }

    /** Edit the S3 section; no-op while the host has none. */
    fun updateS3(transform: (S3Draft) -> S3Draft) = update { d ->
        d.s3?.let { d.copy(s3 = transform(it)) } ?: d
    }

    /** Edit the WebDAV section; no-op while the host has none. */
    fun updateWebdav(transform: (WebDavDraft) -> WebDavDraft) {
        update { d -> d.webdav?.let { d.copy(webdav = transform(it)) } ?: d }
        validateClientCertificate()
    }

    /**
     * Split a pasted / picked PEM file into the client certificate and key
     * fields; a part the file does not contain leaves the field alone.
     */
    fun importClientPem(text: String) {
        viewModelScope.launch {
            runCatching { repo.read { splitClientPem(text) } }
                .onSuccess { parts ->
                    updateWebdav {
                        it.copy(
                            clientCertificate = parts.certificate.ifBlank { it.clientCertificate ?: "" },
                            clientKey = parts.privateKey.ifBlank { it.clientKey ?: "" },
                        )
                    }
                }
                .onFailure { e -> _state.update { it.copy(error = e.userMessage()) } }
        }
    }

    private var certificateCheck: Job? = null

    private fun validateClientCertificate() {
        val w = _state.value.draft?.webdav
        val cert = w?.clientCertificate?.trim().orEmpty()
        val key = w?.clientKey?.trim().orEmpty()
        certificateCheck?.cancel()
        if (cert.isEmpty() || key.isEmpty()) {
            _state.update { it.copy(clientCertificateFingerprint = null, clientCertificateError = null) }
            return
        }
        certificateCheck = viewModelScope.launch {
            val result = runCatching { repo.read { inspectClientCertificate(cert, key) } }
            _state.update {
                it.copy(
                    clientCertificateFingerprint = result.getOrNull(),
                    clientCertificateError = result.exceptionOrNull()?.userMessage(),
                )
            }
        }
    }

    /** Switching vault (new hosts only) resets group/tags/key/identity, which are per-vault. */
    fun setVault(vaultId: String) {
        val current = _state.value.draft ?: return
        if (current.vaultId == vaultId || current.id != null) return
        viewModelScope.launch {
            runCatching {
                repo.read {
                    _state.value.copy(
                        draft = current.copy(
                            vaultId = vaultId,
                            groupId = null,
                            tagIds = emptyList(),
                            sshKeyId = null,
                            identityId = null,
                            startupSnippetId = null,
                        ),
                        groups = groups(vaultId),
                        tags = tags(vaultId),
                        keys = keys(vaultId),
                        identities = identities(vaultId),
                        snippets = snippets(vaultId),
                        proxies = proxies(vaultId),
                        chains = hostChains(vaultId),
                        hosts = hosts(vaultId),
                        inherited = inherited(null),
                    )
                }
            }.onSuccess { _state.value = it }
                .onFailure { e -> _state.update { it.copy(error = e.userMessage()) } }
        }
    }

    fun setGroup(groupId: String?) {
        update { it.copy(groupId = groupId) }
        refreshInherited()
    }

    fun toggleTag(tagId: String) {
        update { it.copy(tagIds = if (tagId in it.tagIds) it.tagIds - tagId else it.tagIds + tagId) }
        refreshInherited()
    }

    /** Placeholders follow the group and the tags (tags can carry settings too). */
    private fun refreshInherited() {
        val d = _state.value.draft ?: return
        viewModelScope.launch {
            runCatching { repo.read { inheritedFor(d.vaultId, d.groupId, d.tagIds) } }
                .onSuccess { inh -> _state.update { it.copy(inherited = inh) } }
        }
    }

    fun createTag(label: String) {
        val draft = _state.value.draft ?: return
        viewModelScope.launch {
            runCatching { repo.write { createTag(draft.vaultId, label.trim()) } }
                .onSuccess { tag ->
                    _state.update { s ->
                        s.copy(
                            tags = (s.tags + tag).distinctBy { it.id },
                            draft = s.draft?.copy(tagIds = s.draft.tagIds + tag.id),
                        )
                    }
                }
                .onFailure { e -> _state.update { it.copy(error = e.userMessage()) } }
        }
    }

    fun setEnv(index: Int, name: String, value: String) = update {
        it.copy(envVariables = it.envVariables.toMutableList().apply { this[index] = EnvVar(name, value) })
    }

    fun addEnv() = update { it.copy(envVariables = it.envVariables + EnvVar("", "")) }

    fun removeEnv(index: Int) = update {
        it.copy(envVariables = it.envVariables.toMutableList().apply { removeAt(index) })
    }

    fun save() {
        val draft = _state.value.draft ?: return
        if (!_state.value.canSave) return
        _state.update { it.copy(saving = true) }
        viewModelScope.launch {
            val clean = draft.copy(
                label = draft.label.trim().ifBlank { draft.address.trim() },
                address = draft.address.trim(),
                username = draft.username.trim(),
                telnet = draft.telnet?.let { it.copy(username = it.username.trim()) },
                webdav = draft.webdav?.let {
                    val tokenMode = it.auth == WEBDAV_AUTH_TOKEN
                    it.copy(
                        path = it.path.trim(),
                        tlsServerName = it.tlsServerName?.trim()?.ifEmpty { null },
                        caCertificate = it.caCertificate?.trim()?.ifEmpty { null },
                        username = if (tokenMode) "" else it.username.trim(),
                        // Switching modes drops the other mode's secret.
                        password = if (tokenMode) "" else it.password,
                        bearerToken = if (tokenMode) it.bearerToken else "",
                        certificateFingerprint = it.certificateFingerprint?.trim()?.ifEmpty { null },
                        // A new certificate with an empty key field keeps the stored key (renewal).
                        clientKey = if (it.clientCertificateFingerprint != null) it.clientKey?.ifBlank { null } else it.clientKey,
                    )
                },
                s3 = draft.s3?.let {
                    it.copy(
                        bucket = it.bucket.trim(),
                        region = it.region.trim(),
                        path = it.path.trim(),
                        prefix = it.prefix.trim(),
                        accessKey = it.accessKey.trim(),
                        tlsServerName = it.tlsServerName?.trim()?.ifEmpty { null },
                        caCertificate = it.caCertificate?.trim()?.ifEmpty { null },
                        certificateFingerprint = it.certificateFingerprint?.trim()?.ifEmpty { null },
                    )
                },
                envVariables = draft.envVariables.filter { it.name.isNotBlank() },
            )
            val fileCache = _state.value.fileCache
            runCatching {
                repo.write {
                    val host = saveHost(clean)
                    if (fileCache != null && (fileCache.enabled || hostId != null)) {
                        runCatching { setFileCacheSettings(host.id, fileCache) }
                    }
                    host
                }
            }
                .onSuccess { host ->
                    val msg = str(if (hostId == null) R.string.feedback_host_added else R.string.feedback_host_saved)
                    _state.update { it.copy(saving = false, saved = true, savedId = host.id, savedMessage = msg) }
                }
                .onFailure { e -> _state.update { it.copy(saving = false, error = e.userMessage()) } }
        }
    }

    /** Existing hosts only: a copy next to the original, then the form closes. */
    fun duplicate() = finishWith(str(R.string.feedback_host_duplicated)) { id -> repo.write { duplicateHost(id) } }

    /** Existing hosts only: remove the host, then the form closes. */
    fun delete() = finishWith(str(R.string.feedback_host_deleted)) { id -> repo.write { deleteHosts(listOf(id)) } }

    private fun finishWith(message: String, block: suspend (String) -> Unit) {
        val id = _state.value.draft?.id ?: return
        _state.update { it.copy(saving = true) }
        viewModelScope.launch {
            runCatching { block(id) }
                .onSuccess { _state.update { it.copy(saving = false, saved = true, savedMessage = message) } }
                .onFailure { e -> _state.update { it.copy(saving = false, error = e.userMessage()) } }
        }
    }

    fun errorShown() = _state.update { it.copy(error = null) }

    fun showError(message: String) = _state.update { it.copy(error = message) }
}
