package dev.labdex.labterm.ui.keychain

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.IdentityDraft
import dev.labdex.labterm.core.IdentityItem
import dev.labdex.labterm.core.KeyItem
import dev.labdex.labterm.core.OverlayDraft
import dev.labdex.labterm.core.OverlayItem
import dev.labdex.labterm.core.VaultInfo
import dev.labdex.labterm.core.VaultKind
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.hosts.OVERLAY_SCOPE_CREDENTIAL
import kotlinx.coroutines.launch

/** One of the selection: a credential of yours, or a key that becomes one on save. */
private data class LinkPick(val id: String, val label: String, val admin: Boolean, val identity: IdentityItem?, val key: KeyItem?)

/**
 * "Link to team credential…" for keys and credentials selected in your own
 * vault: one row per member credential of your team vaults, each filled with
 * one of the selection (as on desktop).
 */
@Composable
fun LinkToTeamDialog(
    repo: VaultRepository,
    ownVaultId: String,
    vaults: List<VaultInfo>,
    keys: List<KeyItem>,
    identities: List<IdentityItem>,
    onNotify: (String) -> Unit,
    onDone: () -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val teams = vaults.filter { it.kind == VaultKind.TEAM && !it.locked }
    var members by remember { mutableStateOf<List<IdentityItem>>(emptyList()) }
    var links by remember { mutableStateOf<List<OverlayItem>>(emptyList()) }
    val choice = remember { mutableStateMapOf<String, String?>() }
    var busy by remember { mutableStateOf(false) }

    // Links are keys only: credentials without a key can't fill a team login.
    val picks = identities.filter { it.sshKeyId != null || it.hasCertificate || it.sshId }
        .map { LinkPick("i:${it.id}", if (it.username.isBlank()) it.label else "${it.label} (${it.username})", it.isAdmin, it, null) } +
        keys.filter { it.keyType != "opkssh" }
            .map { LinkPick("k:${it.id}", "${it.label} · ${str(R.string.link_pick_key)}", false, null, it) }
    val skipped = identities.size + keys.size - picks.size

    LaunchedEffect(Unit) {
        runCatching {
            repo.read {
                identities(null).filter { i -> i.perMember && teams.any { it.id == i.vaultId } } to
                    overlays().filter { it.scope == OVERLAY_SCOPE_CREDENTIAL }
            }
        }.onSuccess { (m, l) -> members = m; links = l }
            .onFailure { onNotify(it.userMessage()) }
    }

    fun linkOf(m: IdentityItem) = links.firstOrNull { it.targetId == m.id }
    // An admin login takes only an admin credential; a bare key becomes a normal one.
    fun fitting(m: IdentityItem) = picks.filter { it.admin == m.isAdmin }
    fun valueOf(m: IdentityItem): String? =
        if (choice.containsKey(m.id)) {
            choice[m.id]
        } else {
            fitting(m).singleOrNull()?.id?.takeIf { linkOf(m) == null }
        }
    val changes = members.filter { valueOf(it) != null }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(stringResource(R.string.link_to_team_credential)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(stringResource(R.string.link_to_team_explain), style = MaterialTheme.typography.bodySmall)
                if (skipped > 0) {
                    Text(
                        stringResource(R.string.link_to_team_skipped, skipped),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (members.isEmpty()) {
                    Text(stringResource(R.string.link_to_team_none), style = MaterialTheme.typography.bodyMedium)
                }
                teams.filter { t -> members.any { it.vaultId == t.id } }.forEach { t ->
                    Text(t.name, style = MaterialTheme.typography.titleSmall)
                    members.filter { it.vaultId == t.id }.forEach { m ->
                        val current = linkOf(m)
                        val options = fitting(m)
                        var open by remember { mutableStateOf(false) }
                        Column {
                            Text(
                                if (m.isAdmin) "${m.label} · ${str(R.string.admin)}" else m.label,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Text(
                                current?.let { str(R.string.credential_linked_to, it.identityLabel ?: "?") }
                                    ?: str(R.string.overlay_status_not_linked),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            val keep = stringResource(if (current != null) R.string.link_keep else R.string.link_leave_unlinked)
                            Box {
                                OutlinedButton(
                                    enabled = options.isNotEmpty() && !busy,
                                    onClick = { open = true },
                                    modifier = Modifier.fillMaxWidth(),
                                ) { Text(options.firstOrNull { it.id == valueOf(m) }?.label ?: keep) }
                                DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
                                    DropdownMenuItem(text = { Text(keep) }, onClick = { choice[m.id] = null; open = false })
                                    options.forEach { p ->
                                        DropdownMenuItem(text = { Text(p.label) }, onClick = { choice[m.id] = p.id; open = false })
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && changes.isNotEmpty(),
                onClick = {
                    busy = true
                    scope.launch {
                        runCatching {
                            repo.write {
                                val wrapped = mutableMapOf<String, String>()
                                for (m in changes) {
                                    val p = picks.firstOrNull { it.id == valueOf(m) } ?: continue
                                    val identityId = p.identity?.id ?: wrapped.getOrPut(p.key!!.id) {
                                        // Empty username: the team login's name rule applies.
                                        saveIdentity(
                                            IdentityDraft(
                                                id = null,
                                                vaultId = ownVaultId,
                                                label = p.key.label,
                                                username = "",
                                                password = null,
                                                totpSecret = null,
                                                sshKeyId = p.key.id,
                                                sshId = false,
                                                sshIdKeyType = null,
                                                isAdmin = null,
                                            ),
                                        ).id
                                    }
                                    val current = linkOf(m)
                                    saveOverlay(
                                        OverlayDraft(
                                            id = current?.id,
                                            vaultId = current?.vaultId ?: ownVaultId,
                                            targetVaultId = m.vaultId,
                                            scope = OVERLAY_SCOPE_CREDENTIAL,
                                            targetId = m.id,
                                            identityId = identityId,
                                            adminIdentityId = null,
                                            oidcKeyId = null,
                                            agentForwarding = current?.agentForwarding ?: false,
                                            forwardX11 = current?.forwardX11 ?: false,
                                        ),
                                    )
                                }
                            }
                        }.onSuccess {
                            onNotify(str(R.string.link_to_team_done, changes.size))
                            onDone()
                        }.onFailure { onNotify(it.userMessage()) }
                        busy = false
                    }
                },
            ) { Text(stringResource(R.string.overlay_link)) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
