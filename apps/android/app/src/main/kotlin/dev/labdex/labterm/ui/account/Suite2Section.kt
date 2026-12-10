package dev.labdex.labterm.ui.account

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.Suite2Status
import dev.labdex.labterm.core.VaultUpgrade
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.shell.ShellViewModel
import kotlinx.coroutines.launch

/**
 * The account's CNSA 2.0 fingerprint, the suggestion to make a new
 * recovery key once this phone gave the account its suite 2 keys
 * (the old recovery key cannot restore them), and the vaults that still use
 * classic keys, each with an Upgrade button. docs/CNSA2.md.
 */
@Composable
fun Suite2Section(shell: ShellViewModel, serverUrl: String) {
    val scope = rememberCoroutineScope()
    val uri = LocalUriHandler.current
    var status by remember { mutableStateOf<Suite2Status?>(null) }
    var reload by remember { mutableIntStateOf(0) }
    var upgrades by remember { mutableStateOf<List<VaultUpgrade>>(emptyList()) }
    var upgrading by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(reload) {
        runCatching { shell.repo.read { suite2Status() } }.onSuccess { status = it }
        runCatching { shell.repo.read { vaultUpgrades() } }.onSuccess { upgrades = it }
    }
    val s = status ?: return
    val upgradedMsg = stringResource(R.string.suite2_upgraded)

    SectionLabel(stringResource(R.string.suite2_title))
    SectionCard {
        if (s.recoveryNudge) {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                Text(stringResource(R.string.suite2_recovery_nudge), style = MaterialTheme.typography.bodyMedium)
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                    TextButton(onClick = {
                        runCatching { uri.openUri(serverUrl.trimEnd('/') + "/account") }
                    }) { Text(stringResource(R.string.suite2_open_web_account)) }
                    TextButton(onClick = {
                        scope.launch {
                            runCatching { shell.repo.write { suite2DismissNudge() } }
                                .onSuccess { reload++ }
                                .onFailure { shell.notify(it.userMessage()) }
                        }
                    }) { Text(stringResource(R.string.done)) }
                }
            }
            RowDivider()
        }
        if (upgrades.any { it.waitingFor.isEmpty() }) {
            Text(
                stringResource(R.string.suite2_upgrade_prompt),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
            )
            RowDivider()
        }
        for (v in upgrades) {
            Row(
                Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 6.dp, bottom = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        if (v.personal) stringResource(R.string.suite2_personal_vault) else v.name,
                        style = MaterialTheme.typography.bodyLarge,
                    )
                    Text(
                        if (v.waitingFor.isEmpty()) {
                            stringResource(R.string.suite2_classic_keys)
                        } else {
                            stringResource(R.string.suite2_waiting_for, v.waitingFor.joinToString(", "))
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                TextButton(
                    enabled = v.waitingFor.isEmpty() && upgrading == null,
                    onClick = {
                        upgrading = v.vaultId
                        scope.launch {
                            runCatching { shell.repo.write { upgradeVault(v.vaultId) } }
                                .onSuccess { shell.notify(upgradedMsg.format(v.name)); reload++ }
                                .onFailure { shell.notify(it.userMessage()) }
                            upgrading = null
                        }
                    },
                ) {
                    Text(
                        stringResource(
                            if (upgrading == v.vaultId) R.string.suite2_upgrading else R.string.suite2_upgrade,
                        ),
                    )
                }
            }
            RowDivider()
        }
        Column(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
            Text(stringResource(R.string.suite2_fingerprint), style = MaterialTheme.typography.bodyLarge)
            SelectionContainer {
                Text(s.shortFingerprint, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
            }
            Text(
                stringResource(R.string.suite2_fingerprint_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
