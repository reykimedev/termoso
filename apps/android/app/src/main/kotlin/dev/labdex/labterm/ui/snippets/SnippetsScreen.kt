package dev.labdex.labterm.ui.snippets

import dev.labdex.labterm.data.userMessage
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberCoroutineScope
import dev.labdex.labterm.plural
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.automirrored.filled.DriveFileMove
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.LibraryAdd
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.automirrored.filled.PlaylistPlay
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.labdex.labterm.R
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.ChevronRow
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.IconTile
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.ItemActionsSheet
import dev.labdex.labterm.ui.components.ItemMoreButton
import dev.labdex.labterm.ui.components.SheetAction
import dev.labdex.labterm.ui.components.SheetSection
import dev.labdex.labterm.ui.components.itemClicks
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.SubScreen
import dev.labdex.labterm.ui.hosts.ConfirmDialog
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.vault.vaultLabel
import dev.labdex.labterm.core.SnippetItem
import dev.labdex.labterm.core.SnippetPackageItem
import dev.labdex.labterm.core.VaultInfo

/**
 * Snippets of the selected vault, one package level at a time (Termius: packages
 * are folders). Tap a snippet to edit, the play button to run it into open
 * terminals; long-press for the menu.
 */
@Composable
fun SnippetsScreen(
    shell: ShellViewModel,
    packageId: String?,
    onBack: () -> Unit,
    onOpenPackage: (String) -> Unit,
    onNewSnippet: (vaultId: String, packageId: String?) -> Unit,
    onEditSnippet: (String) -> Unit,
    onOpenTerminal: () -> Unit,
) {
    val vm: SnippetsViewModel = viewModel { SnippetsViewModel(shell.repo, shell.selectedVaultId) }
    val state by vm.state.collectAsStateWithLifecycle()
    val permScope = rememberCoroutineScope()
    val vaults by shell.vaults.collectAsStateWithLifecycle()
    var fabMenu by remember { mutableStateOf(false) }
    var packageDialog by remember { mutableStateOf<SnippetPackageItem?>(null) }
    var newPackage by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf<SnippetItem?>(null) }
    var confirmDeletePackage by remember { mutableStateOf<SnippetPackageItem?>(null) }
    var run by remember { mutableStateOf<SnippetItem?>(null) }
    var quiet by remember { mutableStateOf<SnippetItem?>(null) }
    var transfer by remember { mutableStateOf<VaultTransfer?>(null) }

    LaunchedEffect(state.error) { state.error?.let { shell.notify(it); vm.errorShown() } }
    LaunchedEffect(state.notice) { state.notice?.let { shell.notify(it); vm.noticeShown() } }

    val here = state.packages.firstOrNull { it.id == packageId }
    val packages = state.packages.filter { it.parentId == packageId }
    val snippets = state.snippets.filter { it.packageId == packageId }
    val vaultId = state.vaultId
    val destinations = vaultId?.let { vaultDestinations(vaults, it) } ?: emptyList()

    SubScreen(
        title = here?.label ?: stringResource(R.string.snippets),
        onBack = onBack,
        floating = {
            if (vaultId != null && (packages.isNotEmpty() || snippets.isNotEmpty())) {
                Box {
                    FloatingActionButton(onClick = { fabMenu = true }) { Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.new_item)) }
                    NewMenu(
                        expanded = fabMenu,
                        onDismiss = { fabMenu = false },
                        onSnippet = { onNewSnippet(vaultId, packageId) },
                        onPackage = { newPackage = true },
                    )
                }
            }
        },
    ) { padding ->
        when {
            state.loading -> Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
            packages.isEmpty() && snippets.isEmpty() -> Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                EmptyState(
                    title = if (here == null) stringResource(R.string.no_snippets_yet) else stringResource(R.string.empty_package),
                    hint = stringResource(R.string.save_commands_you_type_often_and_run_them),
                    icon = Icons.Filled.Code,
                    action = if (vaultId == null) {
                        null
                    } else {
                        {
                            Box {
                                Button(onClick = { fabMenu = true }) { Text(stringResource(R.string.create)) }
                                NewMenu(
                                    expanded = fabMenu,
                                    onDismiss = { fabMenu = false },
                                    onSnippet = { onNewSnippet(vaultId, packageId) },
                                    onPackage = { newPackage = true },
                                )
                            }
                        }
                    },
                )
            }
            else -> LazyColumn(
                Modifier.fillMaxSize().padding(padding),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
            ) {
                if (packages.isNotEmpty()) {
                    item { SectionLabel(stringResource(R.string.packages)) }
                    item {
                        SectionCard {
                            packages.forEachIndexed { i, p ->
                                if (i > 0) RowDivider()
                                PackageRow(
                                    pkg = p,
                                    onOpen = { onOpenPackage(p.id) },
                                    onRename = { packageDialog = p },
                                    onTransfer = if (destinations.isEmpty()) null else { move -> transfer = VaultTransfer.Package(p, move) },
                                    onDelete = { confirmDeletePackage = p },
                                )
                            }
                        }
                    }
                    item { Spacer(Modifier.height(16.dp)) }
                }
                if (snippets.isNotEmpty()) {
                    item { SectionLabel(stringResource(R.string.snippets)) }
                    item {
                        SectionCard {
                            snippets.forEachIndexed { i, s ->
                                if (i > 0) RowDivider()
                                SnippetRow(
                                    snippet = s,
                                    onEdit = { onEditSnippet(s.id) },
                                    onRun = {
                                        permScope.launch {
                                            runCatching { shell.repo.perms.require(s.vaultId, "snippets.run") }
                                                .onSuccess { run = s }
                                                .onFailure { shell.notify(it.userMessage()) }
                                        }
                                    },
                                    onRunQuiet = {
                                        permScope.launch {
                                            runCatching { shell.repo.perms.require(s.vaultId, "snippets.run") }
                                                .onSuccess { quiet = s }
                                                .onFailure { shell.notify(it.userMessage()) }
                                        }
                                    },
                                    onDuplicate = { vm.duplicate(s.id) },
                                    onTransfer = if (destinations.isEmpty()) null else { move -> transfer = VaultTransfer.Snippet(s, move) },
                                    onDelete = { confirmDelete = s },
                                )
                            }
                        }
                    }
                }
                item { Spacer(Modifier.height(88.dp)) }
            }
        }
    }

    if (newPackage && vaultId != null) {
        PackageDialog(
            existing = null,
            onSave = { label -> vm.savePackage(vaultId, null, label, packageId); newPackage = false },
            onDismiss = { newPackage = false },
        )
    }
    packageDialog?.let { p ->
        PackageDialog(
            existing = p,
            onSave = { label -> vm.savePackage(p.vaultId, p.id, label, p.parentId); packageDialog = null },
            onDismiss = { packageDialog = null },
        )
    }
    confirmDelete?.let { s ->
        ConfirmDialog(
            title = stringResource(R.string.delete_snippet),
            text = stringResource(R.string.will_be_removed_from_this_vault, s.label),
            confirm = stringResource(R.string.delete),
            onConfirm = { vm.delete(s.id); confirmDelete = null },
            onDismiss = { confirmDelete = null },
        )
    }
    confirmDeletePackage?.let { p ->
        ConfirmDialog(
            title = stringResource(R.string.delete_package),
            text = stringResource(R.string.package_will_be_removed, p.label),
            confirm = stringResource(R.string.delete),
            onConfirm = { vm.deletePackage(p.id); confirmDeletePackage = null },
            onDismiss = { confirmDeletePackage = null },
        )
    }
    transfer?.let { t ->
        VaultTransferDialog(
            transfer = t,
            vaults = destinations,
            onConfirm = { dest ->
                when (t) {
                    is VaultTransfer.Snippet -> vm.copyToVault(t.snippet, dest, t.move)
                    is VaultTransfer.Package -> vm.copyPackageToVault(t.pkg, dest, t.move)
                }
                transfer = null
            },
            onDismiss = { transfer = null },
        )
    }
    quiet?.let { s -> QuietRunDialog(shell = shell, snippet = s, onDismiss = { quiet = null }) }
    run?.let { s ->
        RunSnippetDialog(
            shell = shell,
            snippet = s,
            preselect = emptyList(),
            onDismiss = { run = null },
            onLaunched = { launch ->
                run = null
                if (launch.sessions > 0 || launch.connected > 0) onOpenTerminal()
            },
        )
    }
}

@Composable
private fun NewMenu(expanded: Boolean, onDismiss: () -> Unit, onSnippet: () -> Unit, onPackage: () -> Unit) {
    DropdownMenu(expanded = expanded, onDismissRequest = onDismiss) {
        DropdownMenuItem(
            text = { Text(stringResource(R.string.new_snippet)) },
            leadingIcon = { Icon(Icons.Filled.Code, null) },
            onClick = { onDismiss(); onSnippet() },
        )
        DropdownMenuItem(
            text = { Text(stringResource(R.string.new_package)) },
            leadingIcon = { Icon(Icons.Filled.CreateNewFolder, null) },
            onClick = { onDismiss(); onPackage() },
        )
    }
}

/** A pending copy/move; `move` removes the source once the copy exists. */
private sealed interface VaultTransfer {
    val move: Boolean

    data class Snippet(val snippet: SnippetItem, override val move: Boolean) : VaultTransfer

    data class Package(val pkg: SnippetPackageItem, override val move: Boolean) : VaultTransfer
}

/**
 * Copy/Move to vault entries for a quick menu; none when there is no other vault. Team rules
 * (`access`) close moving below edit and copying for run-only items.
 */
@Composable
private fun transferActions(onTransfer: ((move: Boolean) -> Unit)?, access: String?): List<SheetAction> =
    if (onTransfer == null) {
        emptyList()
    } else {
        listOf(
            SheetAction(Icons.Filled.LibraryAdd, stringResource(R.string.copy_to_vault), enabled = access != "connect") { onTransfer(false) },
            SheetAction(Icons.AutoMirrored.Filled.DriveFileMove, stringResource(R.string.move_to_vault), enabled = access == null) { onTransfer(true) },
        )
    }

/** "Connect only" / "Read only" when a team rule limits the item. */
@Composable
private fun accessLabel(access: String?): String? = when (access) {
    "connect" -> stringResource(R.string.item_access_connect)
    "read" -> stringResource(R.string.item_access_read)
    else -> null
}

@Composable
private fun PackageRow(
    pkg: SnippetPackageItem,
    onOpen: () -> Unit,
    onRename: () -> Unit,
    onTransfer: ((move: Boolean) -> Unit)?,
    onDelete: () -> Unit,
) {
    var menu by remember { mutableStateOf(false) }
    ChevronRow(
        title = pkg.label,
        subtitle = accessLabel(pkg.access),
        badge = pkg.snippetCount.toString(),
        leading = { IconTile(Icons.Filled.Folder) },
        modifier = Modifier.itemClicks(onClick = onOpen, onMenu = { menu = true }),
    )
    if (menu) {
        ItemActionsSheet(
            title = pkg.label,
            subtitle = pluralStringResource(R.plurals.n_items, pkg.snippetCount.toInt(), pkg.snippetCount.toInt()),
            leading = { IconTile(Icons.Filled.Folder) },
            sections = listOf(
                SheetSection(
                    stringResource(R.string.packages),
                    listOf(
                        SheetAction(Icons.Filled.FolderOpen, stringResource(R.string.open), onClick = onOpen),
                        SheetAction(Icons.Filled.Edit, stringResource(R.string.rename), enabled = pkg.access == null, onClick = onRename),
                    ) + transferActions(onTransfer, pkg.access),
                ),
                SheetSection(null, listOf(SheetAction(Icons.Filled.Delete, stringResource(R.string.delete), danger = true, enabled = pkg.access == null, onClick = onDelete))),
            ),
            onClose = { menu = false },
        )
    }
}

@Composable
private fun SnippetRow(
    snippet: SnippetItem,
    onEdit: () -> Unit,
    onRun: () -> Unit,
    onRunQuiet: () -> Unit,
    onDuplicate: () -> Unit,
    onTransfer: ((move: Boolean) -> Unit)?,
    onDelete: () -> Unit,
) {
    var menu by remember { mutableStateOf(false) }
    // Connect only: run it, the script stays closed.
    val runOnly = snippet.access == "connect"
    ListRow(
        title = snippet.label,
        subtitle = snippetSubtitle(snippet),
        leading = { IconTile(Icons.Filled.Code) },
        modifier = Modifier.itemClicks(onClick = if (runOnly) onRun else onEdit, onMenu = { menu = true }),
    ) {
        IconButton(onClick = onRun) { Icon(Icons.Filled.PlayArrow, contentDescription = stringResource(R.string.run), tint = MaterialTheme.colorScheme.primary) }
        ItemMoreButton({ menu = true })
    }
    if (menu) {
        ItemActionsSheet(
            title = snippet.label,
            subtitle = snippetSubtitle(snippet),
            leading = { IconTile(Icons.Filled.Code) },
            sections = listOf(
                SheetSection(
                    stringResource(R.string.run),
                    listOf(
                        SheetAction(Icons.Filled.PlayArrow, stringResource(R.string.run), onClick = onRun),
                        SheetAction(Icons.AutoMirrored.Filled.PlaylistPlay, stringResource(R.string.run_quietly), onClick = onRunQuiet),
                    ),
                ),
                SheetSection(
                    stringResource(R.string.snippets),
                    listOf(
                        SheetAction(Icons.Filled.Edit, stringResource(if (snippet.access == null) R.string.edit else R.string.open), enabled = !runOnly, onClick = onEdit),
                        SheetAction(Icons.Filled.ContentCopy, stringResource(R.string.duplicate), enabled = !runOnly, onClick = onDuplicate),
                    ) + transferActions(onTransfer, snippet.access),
                ),
                SheetSection(null, listOf(SheetAction(Icons.Filled.Delete, stringResource(R.string.delete), danger = true, enabled = snippet.access == null, onClick = onDelete))),
            ),
            onClose = { menu = false },
        )
    }
}

/** First script line plus the badges Termius shows: variable count, close-after-run. */
fun snippetSubtitle(snippet: SnippetItem): String {
    if (snippet.access == "connect") return str(R.string.item_access_connect)
    val first = snippet.script.lineSequence().firstOrNull { it.isNotBlank() }?.trim() ?: ""
    val extras = buildList {
        if (snippet.variables.isNotEmpty()) add(plural(R.plurals.n_vars, snippet.variables.size, snippet.variables.size))
        if (snippet.targetHostIds.isNotEmpty()) add(plural(R.plurals.n_targets, snippet.targetHostIds.size, snippet.targetHostIds.size))
        if (snippet.closeAfterRun) add(str(R.string.closes_session))
    }
    return if (extras.isEmpty()) first else "$first · ${extras.joinToString(" · ")}"
}

@Composable
private fun VaultTransferDialog(
    transfer: VaultTransfer,
    vaults: List<VaultInfo>,
    onConfirm: (VaultInfo) -> Unit,
    onDismiss: () -> Unit,
) {
    var target by remember { mutableStateOf(vaults.firstOrNull()?.id) }
    val (subject, label) = when (transfer) {
        is VaultTransfer.Snippet -> TransferSubject.Snippet to transfer.snippet.label
        is VaultTransfer.Package -> TransferSubject.Package to transfer.pkg.label
    }
    val verb = if (transfer.move) stringResource(R.string.move) else stringResource(R.string.copy)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.to_vault, verb)) },
        text = {
            Column {
                vaults.forEach { v ->
                    Row(
                        Modifier.fillMaxWidth().combinedClickable(onClick = { target = v.id }).padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = target == v.id, onClick = { target = v.id })
                        Text(vaultLabel(v))
                    }
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    transferExplanation(subject, label, transfer.move),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = { vaults.firstOrNull { it.id == target }?.let(onConfirm) },
                enabled = target != null,
            ) {
                Text(verb, color = if (transfer.move) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun PackageDialog(existing: SnippetPackageItem?, onSave: (String) -> Unit, onDismiss: () -> Unit) {
    var label by remember { mutableStateOf(existing?.label ?: "") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (existing == null) stringResource(R.string.new_package) else stringResource(R.string.rename_package)) },
        text = { FormField(label, { label = it }, stringResource(R.string.name)) },
        confirmButton = {
            TextButton(onClick = { onSave(label) }, enabled = label.isNotBlank()) { Text(if (existing == null) stringResource(R.string.create) else stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
