package dev.labdex.labterm.ui.team

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.RestrictedGroupCard
import dev.labdex.labterm.core.RestrictedMemberCard
import dev.labdex.labterm.core.TransferPlanCard
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.hosts.actionText
import dev.labdex.labterm.ui.hosts.blockerText
import dev.labdex.labterm.ui.hosts.kindText
import dev.labdex.labterm.ui.shell.ShellViewModel
import kotlinx.coroutines.launch

/**
 * "Restrict a group": pick a group of the vault, preview what moves in and
 * what is copied in, then make it a restricted group with you as manager.
 */
@Composable
fun RestrictDialog(shell: ShellViewModel, vaultId: String, onDismiss: () -> Unit, onDone: () -> Unit) {
    val scope = rememberCoroutineScope()
    var groups by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    var picked by remember { mutableStateOf<String?>(null) }
    var plan by remember { mutableStateOf<TransferPlanCard?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    LaunchedEffect(vaultId) {
        runCatching { shell.repo.read { groups(vaultId).map { it.id to it.label } } }.onSuccess { groups = it }
    }
    LaunchedEffect(picked) {
        val id = picked ?: return@LaunchedEffect
        plan = null
        error = null
        runCatching { shell.repo.read { restrictGroupPlan(id) } }
            .onSuccess { plan = it }
            .onFailure { error = it.userMessage() }
    }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(stringResource(R.string.restrict_a_group)) },
        text = {
            Column(Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState())) {
                Text(stringResource(R.string.restrict_intro), style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                groups.forEach { (id, label) ->
                    Row(
                        Modifier.fillMaxWidth().clickable { picked = id }.padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = picked == id, onClick = { picked = id })
                        Text(label, style = MaterialTheme.typography.bodyMedium)
                    }
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                val p = plan
                when {
                    picked != null && p == null && error == null -> CircularProgressIndicator(Modifier.padding(8.dp))
                    p == null -> {}
                    p.blocked.isNotEmpty() -> p.blocked.forEach { b ->
                        Text(
                            (if (b.label.isNotEmpty()) "“${b.label}”: " else "") + blockerText(b.reason),
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                    else -> {
                        Spacer(Modifier.height(8.dp))
                        Text(
                            stringResource(R.string.transfer_summary, p.groups.toInt(), p.hosts.toInt()),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            stringResource(R.string.restrict_warning),
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            stringResource(R.string.restrict_note),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        p.dependencies.groupBy { it.action }.forEach { (action, items) ->
                            Spacer(Modifier.height(8.dp))
                            Text(actionText(action), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Medium)
                            Text(
                                items.joinToString(", ") { kindText(it.kind) + if (it.label.isNotEmpty()) " “${it.label}”" else "" },
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            val p = plan
            TextButton(
                enabled = !busy && p != null && p.blocked.isEmpty(),
                onClick = {
                    val id = picked ?: return@TextButton
                    busy = true
                    scope.launch {
                        runCatching { shell.repo.write { restrictGroup(id) } }
                            .onSuccess { shell.notify(str(R.string.group_restricted)); onDone() }
                            .onFailure { error = it.userMessage(); busy = false }
                    }
                },
            ) { Text(stringResource(R.string.restrict)) }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text(stringResource(R.string.cancel)) } },
    )
}

private fun memberName(m: RestrictedMemberCard) = m.displayName ?: m.email ?: str(R.string.someone_who_left)

/**
 * Who is in a restricted group. Managers add people after comparing their
 * fingerprint with them, remove them and change what they may do.
 */
@Composable
fun RestrictedMembersDialog(
    shell: ShellViewModel,
    vaultId: String,
    group: RestrictedGroupCard,
    label: String,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var members by remember { mutableStateOf<List<RestrictedMemberCard>?>(null) }
    var reload by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    var adding by remember { mutableStateOf<RestrictedMemberCard?>(null) }
    LaunchedEffect(reload) {
        runCatching { shell.repo.read { restrictedGroupMembers(vaultId, group.id) } }
            .onSuccess { members = it }
            .onFailure { shell.notify(it.userMessage()) }
    }
    fun mutate(block: suspend () -> Unit) {
        busy = true
        scope.launch {
            runCatching { block() }.onFailure { shell.notify(it.userMessage()) }
            busy = false
            reload++
        }
    }
    val list = members.orEmpty()
    val inside = list.filter { it.mode != null }
    val outside = list.filter { it.mode == null }
    val lastManager = inside.count { it.manager } <= 1
    val manage = group.manager

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(label) },
        text = {
            Column(Modifier.heightIn(max = 520.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                if (members == null) CircularProgressIndicator(Modifier.padding(8.dp))
                Text(stringResource(R.string.in_this_group), style = MaterialTheme.typography.labelMedium)
                inside.forEach { m ->
                    Column {
                        Text(memberName(m), style = MaterialTheme.typography.bodyMedium)
                        val notes = buildList {
                            m.fingerprint?.let { add(it) }
                            add(
                                when {
                                    m.manager -> str(R.string.manager)
                                    m.mode == "edit" -> str(R.string.can_edit)
                                    else -> str(R.string.can_view)
                                },
                            )
                            if (m.leftVault) add(str(R.string.left_the_vault))
                            if (m.keyChanged) add(str(R.string.key_changed))
                        }
                        Text(
                            notes.joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = if (m.leftVault || m.keyChanged) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (manage) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (!m.manager) {
                                    TextButton(
                                        enabled = !busy,
                                        onClick = {
                                            val next = if (m.mode == "edit") "read" else "edit"
                                            mutate { shell.repo.read { setRestrictedMemberMode(vaultId, group.id, m.userId, next) } }
                                        },
                                    ) { Text(stringResource(if (m.mode == "edit") R.string.make_view_only else R.string.allow_editing)) }
                                }
                                Checkbox(
                                    checked = m.manager,
                                    enabled = !busy && !(m.manager && lastManager),
                                    onCheckedChange = { on -> mutate { shell.repo.read { setRestrictedManager(vaultId, group.id, m.userId, on) } } },
                                )
                                Text(stringResource(R.string.manager), style = MaterialTheme.typography.bodySmall)
                                TextButton(
                                    enabled = !busy && !(m.manager && lastManager),
                                    onClick = { mutate { shell.repo.read { removeRestrictedMember(vaultId, group.id, m.userId) } } },
                                ) { Text(stringResource(R.string.remove_member), color = MaterialTheme.colorScheme.error) }
                            }
                        }
                    }
                    HorizontalDivider()
                }
                if (manage && outside.isNotEmpty()) {
                    Text(stringResource(R.string.others_in_the_vault), style = MaterialTheme.typography.labelMedium)
                    outside.forEach { m ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(memberName(m), modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                            TextButton(enabled = !busy && m.fingerprint != null, onClick = { adding = m }) {
                                Text(stringResource(if (m.fingerprint != null) R.string.add else R.string.no_key_yet))
                            }
                        }
                    }
                }
                if (manage && group.rotationOwed) {
                    Text(stringResource(R.string.rotate_after_members), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.close)) } },
    )

    adding?.let { m ->
        AddMemberDialog(
            member = m,
            busy = busy,
            onDismiss = { adding = null },
            onAdd = { mode, fp ->
                adding = null
                mutate { shell.repo.read { addRestrictedMember(vaultId, group.id, m.userId, mode, fp) } }
            },
        )
    }
}

/** Compare the fingerprint with the person, then add them. */
@Composable
private fun AddMemberDialog(
    member: RestrictedMemberCard,
    busy: Boolean,
    onDismiss: () -> Unit,
    onAdd: (String, String) -> Unit,
) {
    var typed by remember { mutableStateOf("") }
    var edit by remember { mutableStateOf(false) }
    val expected = member.fingerprint.orEmpty()
    fun norm(s: String) = s.filterNot { it.isWhitespace() || it == ':' || it == '-' }.uppercase()
    val matches = expected.isNotEmpty() && norm(typed) == norm(expected)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.add_person, memberName(member))) },
        text = {
            Column {
                Text(stringResource(R.string.compare_fingerprint_hint), style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                Text(expected, fontFamily = FontFamily.Monospace)
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = typed,
                    onValueChange = { typed = it },
                    label = { Text(stringResource(R.string.fingerprint_they_read)) },
                    isError = typed.isNotEmpty() && !matches,
                    supportingText = { if (typed.isNotEmpty() && !matches) Text(stringResource(R.string.fingerprint_mismatch)) },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = edit, onCheckedChange = { edit = it })
                    Text(stringResource(R.string.allow_editing))
                }
            }
        },
        confirmButton = {
            TextButton(enabled = !busy && matches, onClick = { onAdd(if (edit) "edit" else "read", expected) }) {
                Text(stringResource(R.string.add))
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
