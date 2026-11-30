package dev.labdex.labterm.ui.team

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.RestrictedGroupCard
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.IconTile
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.hosts.ConfirmDialog
import dev.labdex.labterm.ui.shell.ShellViewModel
import kotlinx.coroutines.launch

@Composable
private fun groupLabel(g: RestrictedGroupCard): String = g.name ?: stringResource(R.string.locked_group)

/** Groups the signed-in account manages that still owe a key rotation. */
private fun owed(list: List<RestrictedGroupCard>) = list.filter { it.manager && it.rotationOwed }

/**
 * Restricted groups of a team vault: parts with their own key. After someone
 * leaves one, its managers rotate the key so a copy the person kept is
 * useless for anything changed later.
 */
@Composable
fun RestrictedGroupsSection(shell: ShellViewModel, vaultId: String, canRestrict: Boolean = false) {
    val scope = rememberCoroutineScope()
    val revision by shell.repo.revision.collectAsState()
    var groups by remember { mutableStateOf<List<RestrictedGroupCard>>(emptyList()) }
    var reload by remember { mutableIntStateOf(0) }
    var confirm by remember { mutableStateOf<RestrictedGroupCard?>(null) }
    var takingOver by remember { mutableStateOf<RestrictedGroupCard?>(null) }
    var busy by remember { mutableStateOf(false) }
    var restricting by remember { mutableStateOf(false) }
    var open by remember { mutableStateOf<RestrictedGroupCard?>(null) }
    var fingerprint by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(vaultId, reload, revision) {
        runCatching { shell.repo.read { restrictedGroups(vaultId) } }.onSuccess { groups = it }
    }
    LaunchedEffect(Unit) {
        runCatching { shell.repo.read { mySigningFingerprint() } }.onSuccess { fingerprint = it }
    }
    if (groups.isEmpty() && !canRestrict) return
    val owing = owed(groups)

    SectionLabel(stringResource(R.string.restricted_groups))
    SectionCard {
        Text(
            stringResource(R.string.restricted_groups_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
        )
        if (owing.isNotEmpty()) {
            RowDivider()
            Text(
                if (owing.size == 1) {
                    stringResource(R.string.rotation_owed_one, groupLabel(owing[0]))
                } else {
                    stringResource(R.string.rotation_owed_many, owing.size)
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
            )
        }
        if (groups.any { it.canTakeOver }) {
            RowDivider()
            Text(
                stringResource(R.string.group_can_be_taken_over),
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
            )
        }
        groups.forEach { g ->
            RowDivider()
            val tags = buildList {
                add(stringResource(R.string.restricted_group_meta, g.members.toInt(), g.keyVersion.toLong()))
                if (g.manager) add(stringResource(R.string.you_manage))
                if (g.rotationOwed && !g.manager) add(stringResource(R.string.rotation_owed))
                g.takenOverBy?.let { add(stringResource(R.string.taken_over_by, it)) }
            }
            ListRow(
                title = groupLabel(g),
                subtitle = tags.joinToString(" · "),
                leading = { IconTile(Icons.Filled.Lock) },
                modifier = if (g.unlocked) Modifier.clickable { open = g } else Modifier,
                trailing = when {
                    g.manager && g.rotationOwed -> {
                        {
                            Button(
                                onClick = { confirm = g },
                                enabled = g.unlocked && !busy,
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                            ) { Text(stringResource(R.string.rotate_key)) }
                        }
                    }
                    g.canTakeOver -> {
                        { TextButton(onClick = { takingOver = g }, enabled = !busy) { Text(stringResource(R.string.take_over)) } }
                    }
                    else -> null
                },
            )
        }
        if (canRestrict) {
            RowDivider()
            ListRow(
                title = stringResource(R.string.restrict_a_group),
                titleColor = MaterialTheme.colorScheme.primary,
                leading = { IconTile(Icons.Filled.Lock, tint = MaterialTheme.colorScheme.primary) },
                modifier = Modifier.clickable { restricting = true },
            )
        }
    }
    fingerprint?.let {
        Text(
            stringResource(R.string.your_fingerprint, it),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
        )
    }

    if (restricting) {
        RestrictDialog(
            shell = shell,
            vaultId = vaultId,
            onDismiss = { restricting = false },
            onDone = { restricting = false; reload++ },
        )
    }
    open?.let { g ->
        RestrictedMembersDialog(
            shell = shell,
            vaultId = vaultId,
            group = groups.firstOrNull { it.id == g.id } ?: g,
            label = groupLabel(g),
            onDismiss = { open = null; reload++ },
        )
    }

    takingOver?.let { g ->
        ConfirmDialog(
            title = stringResource(R.string.take_over_title, groupLabel(g)),
            text = stringResource(R.string.take_over_text),
            confirm = stringResource(R.string.take_over),
            onConfirm = {
                takingOver = null
                busy = true
                scope.launch {
                    runCatching { shell.repo.write { takeOverRestrictedGroup(vaultId, g.id) } }
                        .onSuccess { shell.notify(str(R.string.took_over_group)) }
                        .onFailure { shell.notify(it.userMessage()) }
                    busy = false
                    reload++
                }
            },
            onDismiss = { takingOver = null },
        )
    }
    confirm?.let { g ->
        ConfirmDialog(
            title = stringResource(R.string.rotate_group_key_title, groupLabel(g)),
            text = stringResource(R.string.rotate_group_key_text),
            confirm = stringResource(R.string.rotate),
            onConfirm = {
                confirm = null
                busy = true
                scope.launch {
                    runCatching { shell.repo.write { rotateRestrictedGroup(vaultId, g.id) } }
                        .onSuccess { shell.notify(str(R.string.group_key_rotated)) }
                        .onFailure { shell.notify(it.userMessage()) }
                    busy = false
                    reload++
                }
            },
            onDismiss = { confirm = null },
        )
    }
}

/**
 * Shown above the hosts of a team vault while a restricted group you manage
 * owes a key rotation, so it doesn't wait until someone opens the vault's
 * settings.
 */
@Composable
fun RotationOwedBanner(shell: ShellViewModel, vaultId: String, onOpen: () -> Unit) {
    val revision by shell.repo.revision.collectAsState()
    var owing by remember { mutableStateOf<List<RestrictedGroupCard>>(emptyList()) }
    var hidden by remember(vaultId) { mutableStateOf(false) }
    LaunchedEffect(vaultId, revision) {
        runCatching { shell.repo.read { restrictedGroups(vaultId) } }.onSuccess { owing = owed(it) }
    }
    if (hidden || owing.isEmpty()) return
    Card(
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Row(Modifier.padding(start = 16.dp, end = 4.dp, top = 6.dp, bottom = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.onErrorContainer)
            Spacer(Modifier.width(12.dp))
            Text(
                if (owing.size == 1) {
                    stringResource(R.string.rotation_owed_banner_one, groupLabel(owing[0]))
                } else {
                    stringResource(R.string.rotation_owed_banner_many, owing.size)
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onOpen) { Text(stringResource(R.string.review)) }
            TextButton(onClick = { hidden = true }) { Text(stringResource(R.string.later)) }
        }
    }
}

/**
 * Extra line for a remove or leave dialog: restricted groups whose only
 * remaining manager is the person leaving. Nobody could add people to them or
 * rotate their keys afterwards. Null while loading or when there are none.
 */
@Composable
fun rememberOrphanWarning(shell: ShellViewModel, vaultIds: List<String>, userId: String?, me: Boolean): String? {
    var groups by remember(vaultIds, userId) { mutableStateOf<List<RestrictedGroupCard>>(emptyList()) }
    LaunchedEffect(vaultIds, userId) {
        val who = userId ?: return@LaunchedEffect
        groups = vaultIds.flatMap { id ->
            runCatching { shell.repo.read { restrictedGroupsOrphanedBy(id, who) } }.getOrDefault(emptyList())
        }
    }
    val first = groups.firstOrNull() ?: return null
    val name = groupLabel(first)
    return when {
        me && groups.size == 1 -> stringResource(R.string.orphaned_group_me, name)
        me -> stringResource(R.string.orphaned_groups_me, groups.size)
        groups.size == 1 -> stringResource(R.string.orphaned_group, name)
        else -> stringResource(R.string.orphaned_groups, groups.size)
    }
}

/** [text], followed by [warning] as its own paragraph when there is one. */
fun withWarning(text: String, warning: String?): String = if (warning == null) text else "$text\n\n$warning"
