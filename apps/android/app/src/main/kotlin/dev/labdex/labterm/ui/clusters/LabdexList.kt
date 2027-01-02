package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Inventory
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.LabdexItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.shell.ShellViewModel
import kotlinx.coroutines.launch

/**
 * The Hosts screen's Lab tab: saved Labdex sources, filtered by [query]. A tap opens the Lab
 * screen (hosts and drift, read-only); the menu edits or deletes.
 */
@Composable
fun LabdexList(
    shell: ShellViewModel,
    query: String,
    padding: PaddingValues,
    onOpen: (String) -> Unit,
    onEdit: (String) -> Unit,
    onNew: () -> Unit,
) {
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    var sources by remember { mutableStateOf<List<LabdexItem>>(emptyList()) }
    var deleting by remember { mutableStateOf<LabdexItem?>(null) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(revision, vaultId) {
        val v = vaultId ?: return@LaunchedEffect
        runCatching { shell.repo.read { labdexSources(v) } }
            .onSuccess { sources = it }
            .onFailure { shell.notify(it.userMessage()) }
    }

    deleting?.let { s ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(stringResource(R.string.labdex_delete_title, s.label)) },
            text = { Text(stringResource(R.string.labdex_delete_text)) },
            confirmButton = {
                TextButton(onClick = {
                    deleting = null
                    scope.launch {
                        runCatching { shell.repo.write { labdexDelete(s.id) } }
                            .onFailure { shell.notify(it.userMessage()) }
                    }
                }) { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    val q = query.trim().lowercase()
    val shown = sources.filter { s ->
        q.isEmpty() || listOf(s.label, s.url, s.hostLabel ?: "", s.notes).joinToString(" ").lowercase().contains(q)
    }
    if (shown.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
            EmptyState(
                title = stringResource(if (q.isEmpty()) R.string.labdex_none else R.string.labdex_no_match),
                hint = if (q.isEmpty()) stringResource(R.string.labdex_none_hint) else "",
                icon = Icons.Filled.Inventory,
                action = if (q.isEmpty()) {
                    { Button(onClick = onNew) { Text(stringResource(R.string.labdex_new)) } }
                } else {
                    null
                },
            )
        }
        return
    }
    LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp)) {
        item(key = "labdex") {
            SectionCard {
                shown.forEachIndexed { i, s ->
                    if (i > 0) RowDivider()
                    var menu by remember(s.id) { mutableStateOf(false) }
                    val through = s.hostLabel?.let { stringResource(R.string.labdex_through, it) }
                    val noToken = if (s.hasToken) null else stringResource(R.string.labdex_no_token)
                    ListRow(
                        title = s.label,
                        subtitle = listOfNotNull(s.url, through, noToken).joinToString(" · "),
                        leading = { Icon(Icons.Filled.Inventory, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        modifier = Modifier.clickable { onOpen(s.id) },
                        trailing = {
                            Box {
                                IconButton(onClick = { menu = true }) {
                                    Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.edit))
                                }
                                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                                    DropdownMenuItem(text = { Text(stringResource(R.string.edit)) }, onClick = { menu = false; onEdit(s.id) })
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) },
                                        onClick = { menu = false; deleting = s },
                                    )
                                }
                            }
                        },
                    )
                }
            }
        }
    }
}
