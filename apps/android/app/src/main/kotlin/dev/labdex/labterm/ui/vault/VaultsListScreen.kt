package dev.labdex.labterm.ui.vault

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.VaultKind
import dev.labdex.labterm.ui.components.ChevronRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.SubScreen
import dev.labdex.labterm.ui.components.VaultTile
import dev.labdex.labterm.ui.shell.ShellViewModel

/** Settings → All vaults: pinned first, then the rest; a row opens the vault's settings page. */
@Composable
fun VaultsListScreen(shell: ShellViewModel, onBack: () -> Unit) {
    val vaults by shell.vaults.collectAsStateWithLifecycle()
    val pins by shell.vaultPins.collectAsStateWithLifecycle()
    val (top, rest) = splitPinned(vaults, pins)
    SubScreen(title = stringResource(R.string.all_vaults), onBack = onBack) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
        ) {
            listOf(R.string.pinned to top, R.string.vaults to rest).forEach { (label, list) ->
                if (list.isEmpty()) return@forEach
                SectionLabel(stringResource(label))
                SectionCard {
                    list.forEachIndexed { i, v ->
                        if (i > 0) RowDivider()
                        ChevronRow(
                            title = vaultLabel(v),
                            subtitle = when (v.kind) {
                                VaultKind.LOCAL -> stringResource(R.string.local_only)
                                VaultKind.PERSONAL -> stringResource(R.string.personal_synced)
                                VaultKind.TEAM -> stringResource(R.string.team)
                            },
                            leading = { VaultTile(v) },
                            modifier = Modifier.clickable { shell.openVaultSettings(v.id) },
                        )
                    }
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}
