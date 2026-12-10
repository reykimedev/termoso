package dev.labdex.labterm.ui.keychain

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.labdex.labterm.R
import dev.labdex.labterm.ui.components.DeleteCard
import dev.labdex.labterm.ui.components.EditScreen
import androidx.compose.foundation.layout.Spacer
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.PickerRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SecretField
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.SwitchRow
import dev.labdex.labterm.ui.hosts.ConfirmDialog
import dev.labdex.labterm.ui.hosts.MyCredentialsCard
import dev.labdex.labterm.ui.hosts.OVERLAY_SCOPE_CREDENTIAL
import androidx.compose.material3.MaterialTheme
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.vault.vaultLabel
import dev.labdex.labterm.core.IdentityDraft
import dev.labdex.labterm.core.IdentityItem
import dev.labdex.labterm.core.KeyItem
import dev.labdex.labterm.core.SshIdKeyKind
import dev.labdex.labterm.core.VaultAccess
import dev.labdex.labterm.core.VaultInfo
import dev.labdex.labterm.core.VaultKind
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class IdentityEditorState(
    val loading: Boolean = true,
    val existing: IdentityItem? = null,
    val vaults: List<VaultInfo> = emptyList(),
    val keys: List<KeyItem> = emptyList(),
    val vaultId: String? = null,
    val label: String = "",
    val username: String = "",
    /** null = keep the stored password; "" = clear it. */
    val password: String? = null,
    /** null = keep the stored TOTP secret; "" = clear it. */
    val totpSecret: String? = null,
    val sshKeyId: String? = null,
    val sshId: Boolean = false,
    val sshIdKeyType: SshIdKeyKind? = null,
    /** Admin credential: only "Connect as admin" uses it. */
    val isAdmin: Boolean = false,
    /** Member credential (team vaults): no secret, each member links their own. */
    val perMember: Boolean = false,
    /** Team vaults: who changed it last, as the server reports it. */
    val lastChangedBy: String? = null,
    val working: Boolean = false,
    val done: Boolean = false,
    /** Toast once the editor closes. */
    val doneMessage: String? = null,
    val error: String? = null,
) {
    /** A team access rule limits this credential (`connect` or `read`): no changes. */
    val limited get() = existing?.access != null

    /** Team vaults: only managers may set or clear the Admin flag. */
    val canMarkAdmin get() = vaults.firstOrNull { it.id == vaultId }
        ?.let { it.kind != VaultKind.TEAM || it.access == VaultAccess.MANAGE } ?: false
    val teamVault get() = vaults.firstOrNull { it.id == vaultId }?.kind == VaultKind.TEAM
    val canSave get() = !working && !limited && vaultId != null &&
        (label.isNotBlank() || username.isNotBlank() || sshId || perMember)
}

class IdentityEditorViewModel(
    private val repo: VaultRepository,
    private val identityId: String?,
    private val initialVault: String?,
) : ViewModel() {
    private val _state = MutableStateFlow(IdentityEditorState())
    val state: StateFlow<IdentityEditorState> = _state.asStateFlow()

    init {
        viewModelScope.launch { load() }
    }

    private suspend fun load() {
        runCatching {
            repo.read {
                val vaults = vaults().filter { !it.locked }
                val existing = identityId?.let { id -> identities(null).firstOrNull { it.id == id } ?: error(str(R.string.identity_not_found)) }
                val vault = existing?.vaultId ?: initialVault ?: vaults.first().id
                IdentityEditorState(
                    loading = false,
                    existing = existing,
                    vaults = vaults,
                    keys = keys(vault),
                    vaultId = vault,
                    label = existing?.label ?: "",
                    username = existing?.username ?: "",
                    sshKeyId = existing?.sshKeyId,
                    sshId = existing?.sshId ?: false,
                    sshIdKeyType = existing?.sshIdKeyType,
                    isAdmin = existing?.isAdmin ?: false,
                    perMember = existing?.perMember ?: false,
                )
            }
        }.onSuccess { s ->
            _state.value = s
            loadLastChangedBy(s)
        }
            .onFailure { e -> _state.update { it.copy(loading = false, error = e.userMessage()) } }
    }

    /** Names come from the server's member list; nothing is shown while it can't be read. */
    private suspend fun loadLastChangedBy(s: IdentityEditorState) {
        val by = s.existing?.updatedBy ?: return
        if (!s.teamVault) return
        val vault = s.vaultId ?: return
        val members = runCatching { repo.read { teamVaultMembers(vault) } }.getOrNull() ?: return
        val m = members.firstOrNull { it.userId == by }
        val who = when {
            m?.me == true -> str(R.string.last_changed_by_you)
            m != null -> m.displayName ?: m.email
            else -> str(R.string.last_changed_by_former)
        }
        _state.update { it.copy(lastChangedBy = who) }
    }

    fun update(transform: (IdentityEditorState) -> IdentityEditorState) = _state.update(transform)

    fun setVault(id: String) {
        viewModelScope.launch {
            val keys = runCatching { repo.read { keys(id) } }.getOrDefault(emptyList())
            _state.update { it.copy(vaultId = id, keys = keys, sshKeyId = it.sshKeyId?.takeIf { k -> keys.any { key -> key.id == k } }) }
        }
    }

    fun errorShown() = _state.update { it.copy(error = null) }

    fun save() {
        val s = _state.value
        val vault = s.vaultId ?: return
        if (!s.canSave) return
        _state.update { it.copy(working = true) }
        viewModelScope.launch {
            runCatching {
                repo.write {
                    saveIdentity(
                        IdentityDraft(
                            id = s.existing?.id,
                            vaultId = vault,
                            label = s.label.trim().ifBlank { s.username.trim() }
                                .ifBlank { str(if (s.perMember) R.string.member_credential else R.string.ssh_id) },
                            username = s.username.trim(),
                            // A member credential holds no secret: clear anything stored.
                            password = if (s.perMember) "".takeIf { s.existing?.hasPassword == true } else s.password,
                            totpSecret = if (s.perMember) "".takeIf { s.existing?.hasTotp == true } else s.totpSecret,
                            sshKeyId = s.sshKeyId.takeIf { !s.perMember },
                            sshId = s.sshId && !s.perMember,
                            sshIdKeyType = s.sshIdKeyType.takeIf { s.sshId && !s.perMember },
                            // Only sent when changed, so editors can still save the rest.
                            isAdmin = s.isAdmin.takeIf { it != (s.existing?.isAdmin ?: false) },
                            perMember = s.perMember.takeIf { it != (s.existing?.perMember ?: false) },
                        ),
                    )
                }
            }.onSuccess {
                val msg = str(if (s.existing == null) R.string.feedback_credential_created else R.string.feedback_credential_saved)
                _state.update { it.copy(working = false, done = true, doneMessage = msg) }
            }
                .onFailure { e -> _state.update { it.copy(working = false, error = e.userMessage()) } }
        }
    }

    fun delete() {
        val id = _state.value.existing?.id ?: return
        _state.update { it.copy(working = true) }
        viewModelScope.launch {
            runCatching { repo.write { deleteIdentity(id) } }
                .onSuccess { _state.update { it.copy(working = false, done = true, doneMessage = str(R.string.feedback_credential_deleted)) } }
                .onFailure { e -> _state.update { it.copy(working = false, error = e.userMessage()) } }
        }
    }
}

/** New / edit identity: label, username, password, SSH key, SSH ID. The certificate is preserved by Rust. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun IdentityEditorScreen(shell: ShellViewModel, identityId: String?, onClose: () -> Unit) {
    val initialVault by shell.selectedVaultId.collectAsStateWithLifecycle()
    val vm: IdentityEditorViewModel = viewModel(key = "identity/${identityId ?: "new"}") {
        IdentityEditorViewModel(shell.repo, identityId, initialVault)
    }
    val s by vm.state.collectAsStateWithLifecycle()
    var confirmDelete by remember { mutableStateOf(false) }

    LaunchedEffect(s.error) { s.error?.let { shell.notify(it); vm.errorShown() } }
    LaunchedEffect(s.done) {
        if (s.done) {
            s.doneMessage?.let(shell::notify)
            onClose()
        }
    }

    EditScreen(
        title = if (identityId == null) stringResource(R.string.new_identity) else stringResource(R.string.edit_identity),
        canSave = s.canSave,
        onSave = vm::save,
        onClose = onClose,
        saving = s.working,
    ) { padding ->
        if (s.loading) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
            return@EditScreen
        }
        Column(
            Modifier.fillMaxSize().padding(padding).imePadding().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            s.lastChangedBy?.let { who ->
                Text(
                    stringResource(R.string.last_changed_by, who),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            s.existing?.access?.let { access ->
                SectionCard {
                    ListRow(
                        title = stringResource(if (access == "connect") R.string.item_access_connect else R.string.item_access_read),
                        subtitle = stringResource(if (access == "connect") R.string.item_access_connect_hint else R.string.item_access_read_hint),
                    )
                }
            }
            if (s.existing == null && s.vaults.size > 1) {
                PickerRow(
                    label = stringResource(R.string.vault),
                    value = s.vaults.firstOrNull { it.id == s.vaultId }?.let(::vaultLabel) ?: "",
                    options = s.vaults.map { it.id to vaultLabel(it) },
                    selected = s.vaultId,
                    onPick = { id -> id?.let(vm::setVault) },
                    empty = null,
                )
            }
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    FormField(s.label, { v -> vm.update { it.copy(label = v) } }, stringResource(R.string.label), placeholder = s.username.ifBlank { stringResource(R.string.work_account) })
                    FormField(s.username, { v -> vm.update { it.copy(username = v) } }, stringResource(R.string.username))
                    if (s.perMember) {
                        Text(
                            stringResource(R.string.member_username_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            SectionCard {
                SwitchRow(
                    title = stringResource(R.string.admin_credential),
                    subtitle = stringResource(if (s.canMarkAdmin) R.string.admin_credential_hint else R.string.admin_credential_managers_only),
                    checked = s.isAdmin,
                    enabled = s.canMarkAdmin && !s.limited,
                    onCheckedChange = { v -> vm.update { it.copy(isAdmin = v) } },
                )
                if (s.teamVault) {
                    RowDivider()
                    SwitchRow(
                        title = stringResource(R.string.member_credential),
                        subtitle = stringResource(R.string.member_credential_hint),
                        checked = s.perMember,
                        enabled = !s.limited,
                        onCheckedChange = { v -> vm.update { it.copy(perMember = v) } },
                    )
                }
            }

            val saved = s.existing
            if (s.teamVault && saved != null && saved.perMember) {
                MyCredentialsCard(
                    shell = shell,
                    teamVaultId = saved.vaultId,
                    scope = OVERLAY_SCOPE_CREDENTIAL,
                    targetId = saved.id,
                    memberAdmin = saved.isAdmin,
                )
            }

            if (!s.perMember) {
                SectionLabel(stringResource(R.string.credentials))
                SectionCard {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        SshIdRows(
                            sshId = s.sshId,
                            keyType = s.sshIdKeyType,
                            onSshId = { v -> vm.update { it.copy(sshId = v) } },
                            onKeyType = { v -> vm.update { it.copy(sshIdKeyType = v) } },
                            usernameHint = s.username.isBlank(),
                        )
                        val keepStored = s.password == null && s.existing?.hasPassword == true
                        SecretField(
                            value = s.password ?: "",
                            onChange = { v -> vm.update { it.copy(password = v) } },
                            label = stringResource(R.string.password),
                            placeholder = if (keepStored) stringResource(R.string.saved) else null,
                            leadingActions = if (keepStored) {
                                { TextButton(onClick = { vm.update { it.copy(password = "") } }) { Text(stringResource(R.string.clear)) } }
                            } else {
                                null
                            },
                        )
                        val keepTotp = s.totpSecret == null && s.existing?.hasTotp == true
                        SecretField(
                            value = s.totpSecret ?: "",
                            onChange = { v -> vm.update { it.copy(totpSecret = v) } },
                            label = stringResource(R.string.totp_secret),
                            placeholder = if (keepTotp) stringResource(R.string.saved) else stringResource(R.string.totp_secret_hint),
                            leadingActions = if (keepTotp) {
                                { TextButton(onClick = { vm.update { it.copy(totpSecret = "") } }) { Text(stringResource(R.string.clear)) } }
                            } else {
                                null
                            },
                        )
                        val keyLabel = s.keys.firstOrNull { it.id == s.sshKeyId }?.label ?: stringResource(R.string.none)
                        PickerRow(
                            label = stringResource(R.string.ssh_key),
                            value = keyLabel,
                            options = listOf<Pair<String?, String>>(null to stringResource(R.string.none)) + s.keys.map { it.id to it.label },
                            selected = s.sshKeyId,
                            onPick = { id -> vm.update { it.copy(sshKeyId = id) } },
                            empty = stringResource(R.string.no_keys_in_this_vault_yet),
                        )
                    }
                    if (s.existing?.hasCertificate == true) {
                        RowDivider()
                        ListRow(title = stringResource(R.string.certificate), subtitle = stringResource(R.string.attached_on_desktop_kept_as_is))
                    }
                }
            }

            if (s.existing != null && !s.limited) {
                Spacer(Modifier.height(4.dp))
                DeleteCard(stringResource(R.string.delete_identity), { confirmDelete = true })
            }
        }
    }

    if (confirmDelete) {
        ConfirmDialog(
            title = stringResource(R.string.delete_identity_2),
            text = stringResource(R.string.hosts_using_will_lose_these_credentials, s.label),
            confirm = stringResource(R.string.delete),
            onConfirm = { confirmDelete = false; vm.delete() },
            onDismiss = { confirmDelete = false },
        )
    }
}
