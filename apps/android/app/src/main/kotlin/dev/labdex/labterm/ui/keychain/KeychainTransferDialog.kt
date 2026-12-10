package dev.labdex.labterm.ui.keychain

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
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
import dev.labdex.labterm.core.IdentityItem
import dev.labdex.labterm.core.KeyItem
import dev.labdex.labterm.core.VaultAccess
import dev.labdex.labterm.core.VaultInfo
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.plural
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.vault.vaultLabel
import kotlinx.coroutines.launch

/** "“laptop”" for one item, else "2 keys, 3 credentials". */
fun keychainWhat(keys: List<KeyItem>, identities: List<IdentityItem>): String {
    if (keys.size + identities.size == 1) return "“${keys.firstOrNull()?.label ?: identities.first().label}”"
    return listOfNotNull(
        keys.size.takeIf { it > 0 }?.let { plural(R.plurals.keychain_n_keys, it, it) },
        identities.size.takeIf { it > 0 }?.let { plural(R.plurals.keychain_n_credentials, it, it) },
    ).joinToString(", ")
}

/**
 * "Move to vault…" / "Copy to vault…" for keys and credentials: one flow for a single item and
 * for a selection (labterm_client::keychain::transfer, same as desktop and Web).
 */
@Composable
fun KeychainTransferDialog(
    repo: VaultRepository,
    source: VaultInfo?,
    vaults: List<VaultInfo>,
    keys: List<KeyItem>,
    identities: List<IdentityItem>,
    move: Boolean,
    onNotify: (String) -> Unit,
    onDone: () -> Unit,
    onDismiss: () -> Unit,
) {
    val targets = vaults.filter { it.id != source?.id && !it.locked && it.access != VaultAccess.VIEW }
    // Items with limited access (a team rule) or a view-only vault: copy at most.
    val moveDenied = source?.access == VaultAccess.VIEW || (keys.any { it.access != null } || identities.any { it.access != null })
    var moving by remember { mutableStateOf(move && !moveDenied) }
    var target by remember { mutableStateOf(targets.singleOrNull()) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val what = keychainWhat(keys, identities)

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = {
            Text(
                if (moving) stringResource(R.string.keychain_transfer_move_title, what)
                else stringResource(R.string.keychain_transfer_copy_title, what),
            )
        },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    SegmentedButton(
                        selected = moving,
                        enabled = !moveDenied,
                        onClick = { moving = true },
                        shape = SegmentedButtonDefaults.itemShape(0, 2),
                    ) { Text(stringResource(R.string.move)) }
                    SegmentedButton(
                        selected = !moving,
                        onClick = { moving = false },
                        shape = SegmentedButtonDefaults.itemShape(1, 2),
                    ) { Text(stringResource(R.string.copy)) }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    if (moving) stringResource(R.string.keychain_transfer_move_hint)
                    else stringResource(R.string.keychain_transfer_copy_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(8.dp))
                if (targets.isEmpty()) Text(stringResource(R.string.transfer_no_other_vaults))
                targets.forEach { v ->
                    Row(
                        Modifier.fillMaxWidth().clickable { target = v }.padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = target?.id == v.id, onClick = { target = v })
                        Text(vaultLabel(v), style = MaterialTheme.typography.bodyMedium)
                    }
                }
                error?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && target != null,
                onClick = {
                    val t = target ?: return@TextButton
                    busy = true
                    error = null
                    val mv = moving
                    scope.launch {
                        runCatching {
                            repo.write { transferKeychain(keys.map { it.id }, identities.map { it.id }, t.id, mv) }
                        }.onSuccess {
                            onNotify(
                                if (mv) str(R.string.keychain_transfer_moved, what, vaultLabel(t))
                                else str(R.string.keychain_transfer_copied, what, vaultLabel(t)),
                            )
                            onDone()
                        }.onFailure { error = it.userMessage(); busy = false }
                    }
                },
            ) { Text(if (moving) stringResource(R.string.move) else stringResource(R.string.copy)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) { Text(stringResource(R.string.cancel)) }
        },
    )
}
