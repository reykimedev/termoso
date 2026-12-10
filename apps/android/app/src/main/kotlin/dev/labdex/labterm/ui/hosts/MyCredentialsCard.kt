package dev.labdex.labterm.ui.hosts

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.core.IdentityDraft
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.core.IdentityItem
import dev.labdex.labterm.core.KeyItem
import dev.labdex.labterm.core.OverlayDraft
import dev.labdex.labterm.core.OverlayItem
import dev.labdex.labterm.core.VaultKind
import kotlinx.coroutines.launch

/** [OverlayDraft.scope] values, as the store spells them. */
const val OVERLAY_SCOPE_HOST = "host"
const val OVERLAY_SCOPE_GROUP = "group"
const val OVERLAY_SCOPE_TAG = "tag"
const val OVERLAY_SCOPE_VAULT = "vault"
/** A link to a team member credential: fills in that login wherever the team uses it. */
const val OVERLAY_SCOPE_CREDENTIAL = "credential"

private data class OverlayLoad(
    val ownVaultId: String,
    val current: OverlayItem?,
    val identities: List<IdentityItem>,
    val openIdKeys: List<KeyItem>,
    /** Plain keys of yours no credential wraps yet; picking one makes a credential on save. */
    val bareKeys: List<KeyItem>,
)

/**
 * "My own credentials" for a team host, group, tag or whole team vault. The
 * link and the credentials stay in the member's personal (or local) vault;
 * the team never sees them. Renders nothing outside team vaults.
 */
@Composable
fun MyCredentialsCard(
    shell: ShellViewModel,
    teamVaultId: String,
    scope: String,
    targetId: String?,
    /** The login the team set; prefills the username when you pick a bare key. */
    teamUsername: String = "",
    /** Scope `credential`: the member credential is an admin login. */
    memberAdmin: Boolean = false,
) {
    val coroutines = rememberCoroutineScope()
    var load by remember(teamVaultId, scope, targetId) { mutableStateOf<OverlayLoad?>(null) }
    var identityId by remember(teamVaultId, scope, targetId) { mutableStateOf<String?>(null) }
    var adminId by remember(teamVaultId, scope, targetId) { mutableStateOf<String?>(null) }
    var openIdKeyId by remember(teamVaultId, scope, targetId) { mutableStateOf<String?>(null) }
    var keyId by remember(teamVaultId, scope, targetId) { mutableStateOf<String?>(null) }
    var username by remember(teamVaultId, scope, targetId) { mutableStateOf(teamUsername) }
    var agentForwarding by remember(teamVaultId, scope, targetId) { mutableStateOf(false) }
    var forwardX11 by remember(teamVaultId, scope, targetId) { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var reload by remember { mutableStateOf(0) }
    // A link fills in one team login: an admin login takes only admin credentials.
    val link = scope == OVERLAY_SCOPE_CREDENTIAL
    val linkedMessage = stringResource(if (link) R.string.overlay_link_saved else R.string.overlay_linked)
    val removedMessage = stringResource(if (link) R.string.overlay_unlinked else R.string.overlay_removed)

    LaunchedEffect(teamVaultId, scope, targetId, reload) {
        runCatching {
            shell.repo.read {
                val vaults = vaults().filter { !it.locked }
                val team = vaults.firstOrNull { it.id == teamVaultId }
                if (team?.kind != VaultKind.TEAM) return@read null
                val current = overlayFor(teamVaultId, scope, targetId)
                val own = current?.vaultId
                    ?: vaults.firstOrNull { it.kind == VaultKind.PERSONAL }?.id
                    ?: vaults.firstOrNull { it.kind == VaultKind.LOCAL }?.id
                    ?: return@read null
                val ids = identities(own)
                val keys = keys(own)
                val wrapped = ids.mapNotNull { it.sshKeyId }.toSet()
                OverlayLoad(
                    ownVaultId = own,
                    current = current,
                    identities = ids,
                    openIdKeys = keys.filter { it.keyType == "opkssh" },
                    bareKeys = keys.filter { it.keyType != "opkssh" && it.id !in wrapped },
                )
            }
        }.onSuccess { l ->
            load = l
            identityId = l?.current?.identityId
            adminId = l?.current?.adminIdentityId
            keyId = null
            openIdKeyId = l?.current?.oidcKeyId
            agentForwarding = l?.current?.agentForwarding ?: false
            forwardX11 = l?.current?.forwardX11 ?: false
        }.onFailure { shell.notify(it.userMessage()) }
    }

    val l = load ?: return
    val current = l.current
    // A group, tag or whole vault is filled by the team: keys only there.
    val keysOnly = scope != OVERLAY_SCOPE_HOST
    val usable = l.identities.filter { !keysOnly || it.sshKeyId != null || it.hasCertificate || it.sshId }
    // Plain Connect never logs in as admin, so admin credentials get their own picker.
    val choices = if (link) usable.filter { it.isAdmin == memberAdmin } else usable.filter { !it.isAdmin || it.id == identityId }
    val adminChoices = if (link) emptyList() else usable.filter { it.isAdmin }
    val bareKeys = if (link && memberAdmin) emptyList() else l.bareKeys

    fun run(block: suspend () -> Unit, done: String) {
        busy = true
        coroutines.launch {
            runCatching { block() }
                .onSuccess { shell.notify(done); reload++ }
                .onFailure { shell.notify(it.userMessage()) }
            busy = false
        }
    }

    SectionCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(if (link) R.string.overlay_link_title else R.string.overlay_title), style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                AssistChip(
                    onClick = {},
                    label = {
                        Text(
                            stringResource(
                                when {
                                    current?.paused == true -> R.string.overlay_status_paused
                                    link && current != null -> R.string.overlay_status_linked
                                    link -> R.string.overlay_status_not_linked
                                    current != null -> R.string.overlay_status_mine
                                    else -> R.string.overlay_status_team
                                },
                            ),
                        )
                    },
                )
            }
            Text(
                stringResource(
                    when (scope) {
                        OVERLAY_SCOPE_HOST -> R.string.overlay_hint_host
                        OVERLAY_SCOPE_GROUP -> R.string.overlay_hint_group
                        OVERLAY_SCOPE_TAG -> R.string.overlay_hint_tag
                        OVERLAY_SCOPE_CREDENTIAL -> R.string.overlay_hint_credential
                        else -> R.string.overlay_hint_vault
                    },
                ),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (current?.paused == true) {
                Text(
                    stringResource(R.string.overlay_paused, current.pinnedAddress ?: "?"),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedButton(
                    enabled = !busy,
                    onClick = { run({ shell.repo.write { confirmOverlay(current.id) } }, linkedMessage) },
                ) { Text(stringResource(R.string.overlay_use_again)) }
            }
            val pickedKey = bareKeys.firstOrNull { it.id == keyId }
            if (choices.isEmpty() && adminChoices.isEmpty() && bareKeys.isEmpty() && l.openIdKeys.isEmpty()) {
                Text(
                    stringResource(R.string.overlay_nothing_own),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                CredentialPicker(
                    label = stringResource(R.string.overlay_credentials),
                    selected = pickedKey?.label ?: choices.firstOrNull { it.id == identityId }?.let { i ->
                        if (i.username.isBlank()) i.label else "${i.label} (${i.username})"
                    },
                    credentials = choices.map { it.id to if (it.username.isBlank()) it.label else "${it.label} (${it.username})" },
                    keys = bareKeys.map { it.id to it.label },
                    onPickCredential = { identityId = it; keyId = null },
                    onPickKey = { keyId = it; identityId = null },
                    noneLabel = stringResource(if (link) R.string.overlay_none_link else R.string.overlay_none_team),
                )
                Text(
                    stringResource(
                        when {
                            link && memberAdmin -> R.string.overlay_admin_link_hint
                            keysOnly -> R.string.overlay_keys_only
                            else -> R.string.overlay_private
                        },
                    ),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (pickedKey != null) {
                FormField(username, { username = it }, stringResource(R.string.username), placeholder = teamUsername.ifBlank { "root" })
                Text(
                    stringResource(if (link) R.string.overlay_link_username_hint else R.string.overlay_key_username_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (adminChoices.isNotEmpty() || adminId != null) {
                Picker(
                    label = stringResource(R.string.admin_credential),
                    selected = adminChoices.firstOrNull { it.id == adminId }?.let { i ->
                        if (i.username.isBlank()) i.label else "${i.label} (${i.username})"
                    },
                    options = adminChoices.map { it.id to if (it.username.isBlank()) it.label else "${it.label} (${it.username})" },
                    onPick = { adminId = it },
                )
                Text(
                    stringResource(R.string.overlay_admin_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (l.openIdKeys.isNotEmpty()) {
                Picker(
                    label = stringResource(R.string.overlay_openid_key),
                    selected = l.openIdKeys.firstOrNull { it.id == openIdKeyId }?.label,
                    options = l.openIdKeys.map { it.id to it.label },
                    onPick = { openIdKeyId = it },
                )
            }
            ToggleRow(stringResource(R.string.overlay_agent_forwarding), agentForwarding) { agentForwarding = it }
            ToggleRow(stringResource(R.string.overlay_x11_forwarding), forwardX11) { forwardX11 = it }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                if (current != null) {
                    TextButton(
                        enabled = !busy,
                        onClick = { run({ shell.repo.write { deleteOverlay(current.id) } }, removedMessage) },
                    ) { Text(stringResource(if (link) R.string.overlay_unlink else R.string.overlay_use_team)) }
                }
                Button(
                    enabled = !busy && (identityId != null || keyId != null || openIdKeyId != null || adminId != null),
                    onClick = {
                        val key = bareKeys.firstOrNull { it.id == keyId }
                        val user = username.trim()
                        val draft = OverlayDraft(
                            id = current?.id,
                            vaultId = l.ownVaultId,
                            targetVaultId = teamVaultId,
                            scope = scope,
                            targetId = targetId,
                            identityId = identityId,
                            adminIdentityId = adminId,
                            oidcKeyId = openIdKeyId,
                            agentForwarding = agentForwarding,
                            forwardX11 = forwardX11,
                        )
                        run({
                            shell.repo.write {
                                // A bare key becomes a credential of your own vault first.
                                val ident = key?.let {
                                    saveIdentity(
                                        IdentityDraft(
                                            id = null,
                                            vaultId = l.ownVaultId,
                                            label = if (user.isEmpty()) it.label else "${it.label} ($user)",
                                            username = user,
                                            password = null,
                                            totpSecret = null,
                                            sshKeyId = it.id,
                                            sshId = false,
                                            sshIdKeyType = null,
                                            isAdmin = null,
                                        ),
                                    ).id
                                }
                                saveOverlay(if (ident != null) draft.copy(identityId = ident) else draft)
                            }
                        }, linkedMessage)
                    },
                ) {
                    Text(
                        stringResource(
                            when {
                                current != null -> R.string.save
                                link -> R.string.overlay_link
                                else -> R.string.overlay_use_mine
                            },
                        ),
                    )
                }
            }
        }
    }
}

@Composable
private fun Picker(
    label: String,
    selected: String?,
    options: List<Pair<String, String>>,
    onPick: (String?) -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    Column {
        Text(label, style = MaterialTheme.typography.labelMedium)
        Box {
            OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
                Text(selected ?: stringResource(R.string.none))
            }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.none)) },
                    onClick = { onPick(null); open = false },
                )
                options.forEach { (id, name) ->
                    DropdownMenuItem(text = { Text(name) }, onClick = { onPick(id); open = false })
                }
            }
        }
    }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

/** Picker with your credentials, then your plain keys, each under its own heading. */
@Composable
private fun CredentialPicker(
    label: String,
    selected: String?,
    credentials: List<Pair<String, String>>,
    keys: List<Pair<String, String>>,
    onPickCredential: (String?) -> Unit,
    onPickKey: (String) -> Unit,
    noneLabel: String,
) {
    var open by remember { mutableStateOf(false) }
    Column {
        Text(label, style = MaterialTheme.typography.labelMedium)
        Box {
            OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
                Text(selected ?: noneLabel)
            }
            DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                DropdownMenuItem(
                    text = { Text(noneLabel) },
                    onClick = { onPickCredential(null); open = false },
                )
                if (credentials.isNotEmpty()) {
                    HorizontalDivider()
                    MenuHeading(stringResource(R.string.overlay_your_credentials))
                    credentials.forEach { (id, name) ->
                        DropdownMenuItem(text = { Text(name) }, onClick = { onPickCredential(id); open = false })
                    }
                }
                if (keys.isNotEmpty()) {
                    HorizontalDivider()
                    MenuHeading(stringResource(R.string.overlay_your_keys))
                    keys.forEach { (id, name) ->
                        DropdownMenuItem(text = { Text(name) }, onClick = { onPickKey(id); open = false })
                    }
                }
            }
        }
    }
}

@Composable
private fun MenuHeading(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
    )
}
