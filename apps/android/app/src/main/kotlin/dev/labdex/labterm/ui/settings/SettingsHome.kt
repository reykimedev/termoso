package dev.labdex.labterm.ui.settings

import androidx.compose.foundation.clickable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.GroupAdd
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.data.AccountManager
import dev.labdex.labterm.ui.components.ChevronRow
import dev.labdex.labterm.ui.components.IconTile
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.TeamTile
import dev.labdex.labterm.ui.shell.ShellViewModel

/**
 * The settings home below the account card: one row per team, all vaults,
 * then the app's own pages. Each row opens a page of its own instead of one
 * long scroll.
 */
@Composable
internal fun SettingsHome(
    shell: ShellViewModel,
    account: AccountManager,
    onTeam: (String) -> Unit,
    onTeams: () -> Unit,
    onVaults: () -> Unit,
    onSection: (String) -> Unit,
) {
    val status by account.status.collectAsStateWithLifecycle()
    val teams by shell.repo.perms.teams.collectAsStateWithLifecycle()
    val vaults by shell.vaults.collectAsStateWithLifecycle()
    val pins by shell.vaultPins.collectAsStateWithLifecycle()

    if (status.account != null) {
        SectionLabel(stringResource(R.string.teams))
        SectionCard {
            teams.forEach { t ->
                ChevronRow(
                    title = t.name,
                    leading = { TeamTile(t) },
                    modifier = Modifier.clickable { onTeam(t.id) },
                )
                RowDivider()
            }
            ChevronRow(
                title = stringResource(R.string.create_or_join),
                leading = { IconTile(Icons.Filled.GroupAdd) },
                modifier = Modifier.clickable(onClick = onTeams),
            )
        }
    }

    SectionLabel(stringResource(R.string.vaults))
    SectionCard {
        ChevronRow(
            title = stringResource(R.string.all_vaults),
            subtitle = stringResource(R.string.vaults_count_pinned, vaults.size, pins.count { id -> vaults.any { it.id == id } }),
            leading = { IconTile(Icons.Filled.Lock) },
            modifier = Modifier.clickable(onClick = onVaults),
        )
    }

    SectionLabel(stringResource(R.string.settings_app))
    SectionCard {
        SETTINGS_SECTIONS.forEachIndexed { i, key ->
            if (i > 0) RowDivider()
            val (title, icon) = when (key) {
                "appearance" -> R.string.appearance to Icons.Filled.Palette
                "terminal" -> R.string.terminal to Icons.Filled.Terminal
                "security" -> R.string.security to Icons.Filled.Shield
                "files" -> R.string.files_integration to Icons.Filled.Folder
                else -> R.string.about to Icons.Filled.Info
            }
            ChevronRow(
                title = stringResource(title),
                leading = { IconTile(icon) },
                modifier = Modifier.clickable { onSection(key) },
            )
        }
    }
}
