package dev.labdex.labterm.ui.keychain

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.material.icons.automirrored.filled.Label
import androidx.compose.material.icons.filled.CheckBox
import androidx.compose.material.icons.filled.CheckBoxOutlineBlank
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.Checklist
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.automirrored.filled.DriveFileMove
import androidx.compose.material.icons.filled.LibraryAdd
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.SelectAll
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.IconButton
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.AdminChip
import dev.labdex.labterm.ui.components.IconTile
import dev.labdex.labterm.ui.components.ItemActionsSheet
import dev.labdex.labterm.ui.components.ItemMoreButton
import dev.labdex.labterm.ui.components.SheetAction
import dev.labdex.labterm.ui.components.SheetSection
import dev.labdex.labterm.ui.components.itemClicks
import dev.labdex.labterm.ui.hosts.ConfirmDialog
import dev.labdex.labterm.ui.terminal.copyToClipboard
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.SubScreen
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.core.IdentityItem
import dev.labdex.labterm.core.KeyItem
import dev.labdex.labterm.core.KeyGroupBy
import dev.labdex.labterm.core.KeyOrganizeDraft
import dev.labdex.labterm.core.KeychainViewItem
import dev.labdex.labterm.ui.components.TileColors
import dev.labdex.labterm.core.SecretItem
import dev.labdex.labterm.core.VaultKind
import kotlinx.coroutines.launch

/** Keys and identities of the selected vault; `+` offers Generate / Paste key / FIDO2 / New identity. */
@Composable
fun KeychainScreen(
    shell: ShellViewModel,
    onBack: () -> Unit,
    onGenerate: () -> Unit,
    onImport: () -> Unit,
    onFido2: () -> Unit,
    onFido2Load: () -> Unit,
    onOpenKey: (String) -> Unit,
    onNewIdentity: () -> Unit,
    onOpenIdentity: (String) -> Unit,
) {
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    var keys by remember { mutableStateOf<List<KeyItem>>(emptyList()) }
    var view by remember { mutableStateOf<KeychainViewItem?>(null) }
    var groupBy by remember { mutableStateOf(KeyGroupBy.USE) }
    var useFilter by remember { mutableStateOf<String?>(null) }
    var organize by remember { mutableStateOf<KeyItem?>(null) }
    var identities by remember { mutableStateOf<List<IdentityItem>>(emptyList()) }
    var secrets by remember { mutableStateOf<List<SecretItem>>(emptyList()) }
    var secretMenu by remember { mutableStateOf<SecretItem?>(null) }
    // A secret being edited; `null` inside = a new one.
    var editSecret by remember { mutableStateOf<Pair<SecretItem?, Boolean>?>(null) }
    var confirmSecretDelete by remember { mutableStateOf<SecretItem?>(null) }
    var menu by remember { mutableStateOf(false) }
    var openid by remember { mutableStateOf<String?>(null) }
    var keyMenu by remember { mutableStateOf<KeyItem?>(null) }
    var identityMenu by remember { mutableStateOf<IdentityItem?>(null) }
    var confirmKeyDelete by remember { mutableStateOf<KeyItem?>(null) }
    var confirmIdentityDelete by remember { mutableStateOf<IdentityItem?>(null) }
    val vaults by shell.vaults.collectAsStateWithLifecycle()
    // Several keys and credentials at once, for Move/Copy to vault.
    var selecting by remember { mutableStateOf(false) }
    var selKeys by remember { mutableStateOf<Set<String>>(emptySet()) }
    var selIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    var transfer by remember { mutableStateOf<Triple<List<KeyItem>, List<IdentityItem>, Boolean>?>(null) }
    fun clearSelection() { selecting = false; selKeys = emptySet(); selIds = emptySet() }
    var linking by remember { mutableStateOf<Pair<List<KeyItem>, List<IdentityItem>>?>(null) }
    // Your own keys can fill a team's member credentials once you are in a team.
    val canLinkToTeam = vaults.firstOrNull { it.id == vaultId }?.kind.let { it == VaultKind.PERSONAL || it == VaultKind.LOCAL } &&
        vaults.any { it.kind == VaultKind.TEAM && !it.locked }
    val selCount = selKeys.size + selIds.size
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    LaunchedEffect(vaultId, revision, groupBy) {
        runCatching { shell.repo.read { Triple(keys(vaultId), identities(vaultId), keychainView(vaultId, "", groupBy)) } }
            .onSuccess { (k, i, v) -> keys = k; identities = i; view = v }
            .onFailure { shell.notify(it.userMessage()) }
        val v = vaultId
        runCatching { if (v == null) emptyList() else shell.repo.read { secrets(v) } }
            .onSuccess { secrets = it }
            .onFailure { shell.notify(it.userMessage()) }
    }

    SubScreen(
        if (selecting) stringResource(R.string.selected_2, selCount) else stringResource(R.string.keychain),
        if (selecting) ::clearSelection else onBack,
        actions = {
            if (selecting) {
                IconButton(onClick = { selKeys = keys.map { it.id }.toSet(); selIds = identities.map { it.id }.toSet() }) {
                    Icon(Icons.Filled.SelectAll, contentDescription = stringResource(R.string.select_all))
                }
                if (canLinkToTeam) {
                    IconButton(
                        enabled = selCount > 0,
                        onClick = { linking = keys.filter { it.id in selKeys } to identities.filter { it.id in selIds } },
                    ) { Icon(Icons.Filled.Link, contentDescription = stringResource(R.string.link_to_team_credential)) }
                }
                IconButton(
                    enabled = selCount > 0,
                    onClick = { transfer = Triple(keys.filter { it.id in selKeys }, identities.filter { it.id in selIds }, true) },
                ) { Icon(Icons.AutoMirrored.Filled.DriveFileMove, contentDescription = stringResource(R.string.keychain_move_to_vault)) }
                IconButton(
                    enabled = selCount > 0,
                    onClick = { transfer = Triple(keys.filter { it.id in selKeys }, identities.filter { it.id in selIds }, false) },
                ) { Icon(Icons.Filled.LibraryAdd, contentDescription = stringResource(R.string.keychain_copy_to_vault)) }
                IconButton(onClick = ::clearSelection) { Icon(Icons.Filled.Close, contentDescription = stringResource(R.string.cancel_selection)) }
            } else if (keys.isNotEmpty() || identities.isNotEmpty()) {
                IconButton(onClick = { selecting = true }) {
                    Icon(Icons.Filled.Checklist, contentDescription = stringResource(R.string.keychain_select_several))
                }
            }
        },
        floating = {
            Box {
                FloatingActionButton(onClick = { menu = true }) { Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.add)) }
                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                    // One Add menu, the same on every client: Create / Import / Credential.
                    MenuHeader(stringResource(R.string.keychain_create))
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.generate_key)) },
                        leadingIcon = { Icon(Icons.Filled.VpnKey, contentDescription = null) },
                        onClick = { menu = false; onGenerate() },
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.new_fido2_key)) },
                        leadingIcon = { Icon(Icons.Filled.Security, contentDescription = null) },
                        onClick = { menu = false; onFido2() },
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.openid_key)) },
                        leadingIcon = { Icon(Icons.Filled.Badge, contentDescription = null) },
                        enabled = vaultId != null,
                        onClick = { menu = false; openid = "key" },
                    )
                    HorizontalDivider()
                    MenuHeader(stringResource(R.string.keychain_import))
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.paste_or_import_key)) },
                        leadingIcon = { Icon(Icons.Filled.ContentPaste, contentDescription = null) },
                        onClick = { menu = false; onImport() },
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.load_from_security_key)) },
                        leadingIcon = { Icon(Icons.Filled.Usb, contentDescription = null) },
                        onClick = { menu = false; onFido2Load() },
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.new_identity)) },
                        leadingIcon = { Icon(Icons.Filled.Person, contentDescription = null) },
                        onClick = { menu = false; onNewIdentity() },
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.secret_new)) },
                        leadingIcon = { Icon(Icons.Filled.Password, contentDescription = null) },
                        enabled = vaultId != null,
                        onClick = { menu = false; editSecret = null to true },
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.openid_providers)) },
                        leadingIcon = { Icon(Icons.Filled.Badge, contentDescription = null) },
                        enabled = vaultId != null,
                        onClick = { menu = false; openid = "providers" },
                    )
                }
            }
        },
    ) { padding ->
        if (keys.isEmpty() && identities.isEmpty() && secrets.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                EmptyState(
                    title = stringResource(R.string.add_credentials),
                    hint = stringResource(R.string.generate_an_ssh_key_or_paste_one_from),
                    icon = Icons.Filled.Key,
                    action = {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Button(onClick = onGenerate) { Text(stringResource(R.string.generate_key)) }
                            TextButton(onClick = onImport) { Text(stringResource(R.string.paste_or_import_key)) }
                        }
                    },
                )
            }
            return@SubScreen
        }
        LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 96.dp)) {
            if (keys.isNotEmpty()) {
                // Use chips (counts over all keys) and the Group by switch, as on the desktop.
                item {
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        item {
                            FilterChip(
                                selected = useFilter == null,
                                onClick = { useFilter = null },
                                label = { Text(stringResource(R.string.keychain_all_count, keys.size)) },
                            )
                        }
                        items(view?.uses.orEmpty().filter { it.count > 0u || it.builtin }) { u ->
                            FilterChip(
                                selected = useFilter == u.value,
                                onClick = { useFilter = if (useFilter == u.value) null else u.value },
                                label = { Text("${keyUseLabel(u.value)} ${u.count}") },
                            )
                        }
                    }
                }
                item {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(stringResource(R.string.keychain_group_by), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        listOf(
                            KeyGroupBy.USE to R.string.keychain_group_use,
                            KeyGroupBy.TAG to R.string.keychain_group_tag,
                            KeyGroupBy.TYPE to R.string.keychain_group_type,
                            KeyGroupBy.NONE to R.string.keychain_group_none,
                        ).forEach { (g, label) ->
                            FilterChip(selected = groupBy == g, onClick = { groupBy = g }, label = { Text(stringResource(label)) })
                        }
                    }
                }
                val byId = keys.associateBy { it.id }
                val only = useFilter
                val groups = view?.groups.orEmpty().map { g ->
                    g to g.ids.mapNotNull { byId[it] }.filter { k -> only == null || only in k.uses }
                }.filter { it.second.isNotEmpty() }
                groups.forEach { (g, members) ->
                    item(key = "group:${g.key}") {
                        SectionLabel(if (groupBy == KeyGroupBy.NONE) stringResource(R.string.keys) else "${g.title} · ${members.size}")
                    }
                    item(key = "cards:${g.key}") {
                        SectionCard {
                            members.forEachIndexed { i, k ->
                                if (i > 0) RowDivider()
                                ListRow(
                                    title = k.label,
                                    subtitle = listOf(keyUsesLine(k), keySubtitle(k)).filter { it.isNotBlank() }.joinToString(" · "),
                                    leading = {
                                        if (selecting) {
                                            Checkbox(checked = k.id in selKeys, onCheckedChange = { selKeys = selKeys.toggle(k.id) })
                                        } else {
                                            val tint = TileColors.parse(k.color)
                                            if (tint != null) IconTile(Icons.Filled.Key, tint = Color.White, container = tint)
                                            else IconTile(Icons.Filled.Key)
                                        }
                                    },
                                    titleColor = if (k.unreadable) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.itemClicks(
                                        onClick = { if (selecting) selKeys = selKeys.toggle(k.id) else onOpenKey(k.id) },
                                        onMenu = { if (selecting) selKeys = selKeys.toggle(k.id) else keyMenu = k },
                                    ),
                                ) { if (!selecting) ItemMoreButton({ keyMenu = k }, stringResource(R.string.key_actions)) }
                            }
                        }
                    }
                }
            }
            if (identities.isNotEmpty()) {
                item { SectionLabel(stringResource(R.string.identities)) }
                item {
                    SectionCard {
                        identities.forEachIndexed { i, id ->
                            if (i > 0) RowDivider()
                            ListRow(
                                title = id.label,
                                subtitle = identitySubtitle(id),
                                leading = {
                                    if (selecting) {
                                        Checkbox(checked = id.id in selIds, onCheckedChange = { selIds = selIds.toggle(id.id) })
                                    } else {
                                        IconTile(Icons.Filled.Person)
                                    }
                                },
                                modifier = Modifier.itemClicks(
                                    onClick = { if (selecting) selIds = selIds.toggle(id.id) else onOpenIdentity(id.id) },
                                    onMenu = { if (selecting) selIds = selIds.toggle(id.id) else identityMenu = id },
                                ),
                            ) {
                                if (id.isAdmin) AdminChip()
                                if (!selecting) ItemMoreButton({ identityMenu = id })
                            }
                        }
                    }
                }
            }
            if (secrets.isNotEmpty() && !selecting) {
                item { SectionLabel(stringResource(R.string.secrets)) }
                item {
                    SectionCard {
                        secrets.forEachIndexed { i, sec ->
                            if (i > 0) RowDivider()
                            ListRow(
                                title = sec.name,
                                subtitle = secretSubtitle(sec).ifBlank { null },
                                leading = { IconTile(Icons.Filled.Password) },
                                titleColor = if (sec.expired) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.itemClicks(
                                    onClick = { secretMenu = sec },
                                    onMenu = { secretMenu = sec },
                                ),
                            ) { ItemMoreButton({ secretMenu = sec }) }
                        }
                    }
                }
            }
        }
    }

    keyMenu?.let { k ->
        ItemActionsSheet(
            title = k.label,
            subtitle = keySubtitle(k),
            leading = { IconTile(Icons.Filled.Key) },
            sections = listOf(
                SheetSection(
                    stringResource(R.string.key_used_for),
                    KEY_USES.map { u ->
                        val on = u in k.uses
                        SheetAction(if (on) Icons.Filled.CheckBox else Icons.Filled.CheckBoxOutlineBlank, keyUseLabel(u), enabled = k.access == null) {
                            scope.launch {
                                runCatching {
                                    shell.repo.write {
                                        organizeKey(
                                            k.id,
                                            KeyOrganizeDraft(
                                                uses = if (on) k.uses - u else k.uses + u,
                                                tagIds = k.tagIds,
                                                color = k.color,
                                                icon = k.icon,
                                                notes = k.notes,
                                            ),
                                        )
                                    }
                                }.onFailure { shell.notify(it.userMessage()) }
                            }
                        }
                    } + SheetAction(Icons.AutoMirrored.Filled.Label, stringResource(R.string.key_organize), enabled = k.access == null) { organize = k },
                ),
                SheetSection(
                    stringResource(R.string.ssh_key),
                    listOfNotNull(
                        SheetAction(Icons.Filled.Edit, stringResource(R.string.edit)) { onOpenKey(k.id) },
                        k.publicKey.takeIf { it.isNotBlank() }?.let { pub ->
                            SheetAction(Icons.Filled.ContentCopy, stringResource(R.string.copy_public_key)) {
                                copyToClipboard(context, pub)
                                shell.notify(str(R.string.copied, k.label))
                            }
                        },
                    ),
                ),
                SheetSection(
                    null,
                    listOf(
                        SheetAction(Icons.AutoMirrored.Filled.DriveFileMove, stringResource(R.string.keychain_move_to_vault), enabled = k.access == null) {
                            transfer = Triple(listOf(k), emptyList(), true)
                        },
                        SheetAction(Icons.Filled.LibraryAdd, stringResource(R.string.keychain_copy_to_vault), enabled = k.access != "connect") {
                            transfer = Triple(listOf(k), emptyList(), false)
                        },
                        SheetAction(Icons.Filled.Checklist, stringResource(R.string.keychain_select_several)) {
                            selecting = true
                            selKeys = setOf(k.id)
                        },
                    ) + if (canLinkToTeam && k.keyType != "opkssh") {
                        listOf(SheetAction(Icons.Filled.Link, stringResource(R.string.link_to_team_credential)) { linking = listOf(k) to emptyList() })
                    } else {
                        emptyList()
                    },
                ),
                SheetSection(null, listOf(SheetAction(Icons.Filled.Delete, stringResource(R.string.delete), danger = true) { confirmKeyDelete = k })),
            ),
            onClose = { keyMenu = null },
        )
    }
    identityMenu?.let { id ->
        ItemActionsSheet(
            title = id.label,
            subtitle = identitySubtitle(id),
            leading = { IconTile(Icons.Filled.Person) },
            sections = listOf(
                SheetSection(
                    stringResource(R.string.identity),
                    listOf(SheetAction(Icons.Filled.Edit, stringResource(R.string.edit)) { onOpenIdentity(id.id) }),
                ),
                SheetSection(
                    null,
                    listOf(
                        SheetAction(Icons.AutoMirrored.Filled.DriveFileMove, stringResource(R.string.keychain_move_to_vault), enabled = id.access == null) {
                            transfer = Triple(emptyList(), listOf(id), true)
                        },
                        SheetAction(Icons.Filled.LibraryAdd, stringResource(R.string.keychain_copy_to_vault), enabled = id.access != "connect") {
                            transfer = Triple(emptyList(), listOf(id), false)
                        },
                        SheetAction(Icons.Filled.Checklist, stringResource(R.string.keychain_select_several)) {
                            selecting = true
                            selIds = setOf(id.id)
                        },
                    ) + if (canLinkToTeam && (id.sshKeyId != null || id.hasCertificate || id.sshId)) {
                        listOf(SheetAction(Icons.Filled.Link, stringResource(R.string.link_to_team_credential)) { linking = emptyList<KeyItem>() to listOf(id) })
                    } else {
                        emptyList()
                    },
                ),
                SheetSection(null, listOf(SheetAction(Icons.Filled.Delete, stringResource(R.string.delete), danger = true) { confirmIdentityDelete = id })),
            ),
            onClose = { identityMenu = null },
        )
    }
    secretMenu?.let { sec ->
        ItemActionsSheet(
            title = sec.name,
            subtitle = secretSubtitle(sec),
            leading = { IconTile(Icons.Filled.Password) },
            sections = listOf(
                SheetSection(
                    stringResource(R.string.secret),
                    listOf(
                        SheetAction(Icons.Filled.ContentCopy, stringResource(R.string.secret_copy_value)) {
                            scope.launch {
                                runCatching { shell.repo.read { revealSecret(sec.id) } }
                                    .onSuccess { copyText(context, str(R.string.secret), it, sensitive = true); shell.notify(str(R.string.copied, sec.name)) }
                                    .onFailure { shell.notify(it.userMessage()) }
                            }
                        },
                        SheetAction(Icons.Filled.Edit, stringResource(R.string.edit)) { editSecret = sec to true },
                    ),
                ),
                SheetSection(null, listOf(SheetAction(Icons.Filled.Delete, stringResource(R.string.delete), danger = true) { confirmSecretDelete = sec })),
            ),
            onClose = { secretMenu = null },
        )
    }
    confirmSecretDelete?.let { sec ->
        ConfirmDialog(
            title = stringResource(R.string.secret_delete_title),
            text = stringResource(R.string.secret_delete_text, sec.name),
            confirm = stringResource(R.string.delete),
            onConfirm = {
                confirmSecretDelete = null
                scope.launch { runCatching { shell.repo.write { deleteSecret(sec.id) } }.onFailure { shell.notify(it.userMessage()) } }
            },
            onDismiss = { confirmSecretDelete = null },
        )
    }
    editSecret?.let { (sec, _) ->
        val v = sec?.vaultId ?: vaultId
        if (v != null) {
            SecretEditorDialog(
                repo = shell.repo,
                vaultId = v,
                secret = sec,
                onNotify = shell::notify,
                onDone = { editSecret = null },
                onDismiss = { editSecret = null },
            )
        }
    }
    confirmKeyDelete?.let { k ->
        ConfirmDialog(
            title = stringResource(R.string.delete_key_2),
            text = stringResource(R.string.will_be_removed_from_the_vault, k.label) +
                if (k.usedBy > 0u) stringResource(R.string.host_s_reference_it, k.usedBy.toInt()) else "",
            confirm = stringResource(R.string.delete),
            onConfirm = {
                confirmKeyDelete = null
                scope.launch { runCatching { shell.repo.write { deleteKey(k.id) } }.onFailure { shell.notify(it.userMessage()) } }
            },
            onDismiss = { confirmKeyDelete = null },
        )
    }
    confirmIdentityDelete?.let { id ->
        ConfirmDialog(
            title = stringResource(R.string.delete_identity_2),
            text = stringResource(R.string.hosts_using_will_lose_these_credentials, id.label),
            confirm = stringResource(R.string.delete),
            onConfirm = {
                confirmIdentityDelete = null
                scope.launch { runCatching { shell.repo.write { deleteIdentity(id.id) } }.onFailure { shell.notify(it.userMessage()) } }
            },
            onDismiss = { confirmIdentityDelete = null },
        )
    }

    organize?.let { k ->
        KeyOrganizeDialog(shell.repo, k, onNotify = shell::notify, onDismiss = { organize = null })
    }

    transfer?.let { (k, i, mv) ->
        KeychainTransferDialog(
            repo = shell.repo,
            source = vaults.firstOrNull { it.id == vaultId },
            vaults = vaults,
            keys = k,
            identities = i,
            move = mv,
            onNotify = shell::notify,
            onDone = { transfer = null; clearSelection() },
            onDismiss = { transfer = null },
        )
    }

    val own = vaultId
    val pending = linking
    if (own != null && pending != null) {
        LinkToTeamDialog(
            repo = shell.repo,
            ownVaultId = own,
            vaults = vaults,
            keys = pending.first,
            identities = pending.second,
            onNotify = shell::notify,
            onDone = { linking = null; clearSelection() },
            onDismiss = { linking = null },
        )
    }

    val vault = vaultId
    if (vault != null) {
        when (openid) {
            "key" -> NewOpksshKeyDialog(
                shell.repo,
                vault,
                onNotify = shell::notify,
                onCreated = { openid = null; onOpenKey(it) },
                onManageProviders = { openid = "providers" },
                onDismiss = { openid = null },
            )
            "providers" -> OidcProvidersDialog(shell.repo, vault, onNotify = shell::notify, onDismiss = { openid = null })
        }
    }
}

fun keySubtitle(k: KeyItem): String = listOfNotNull(
    keyTypeLabel(k.keyType, k.bits),
    k.fingerprint.takeIf { it.isNotBlank() }?.removePrefix("SHA256:")?.take(12),
    when {
        k.unreadable -> str(R.string.unreadable)
        k.encrypted && k.hasPassphrase -> str(R.string.passphrase_saved)
        k.encrypted -> str(R.string.passphrase)
        else -> null
    },
    if (k.hasCertificate) str(R.string.certificate_2) else null,
    if (k.usedBy > 0u) str(R.string.used_by, k.usedBy) else null,
).joinToString(" · ")

fun identitySubtitle(id: IdentityItem): String {
    if (id.perMember) {
        return listOfNotNull(
            id.username.takeIf { it.isNotBlank() },
            id.linkedLabel?.let { str(R.string.credential_member_linked, it) }
                ?: str(R.string.credential_member_not_linked),
        ).joinToString(" · ")
    }
    val own = listOfNotNull(
        id.username.takeIf { it.isNotBlank() },
        if (id.hasPassword) str(R.string.password_2) else null,
        id.sshKeyLabel,
        if (id.hasCertificate) str(R.string.certificate_2) else null,
    ).joinToString(" · ").ifBlank { str(R.string.no_credentials) }
    return if (id.linkedTo.isEmpty()) own
    else "$own · ${str(R.string.credential_linked_to, id.linkedTo.joinToString(", "))}"
}

fun keyTypeLabel(keyType: String, bits: UInt): String {
    val t = keyType.lowercase()
    val base = when {
        t == "opkssh" -> return str(R.string.openid_key)
        t.contains("ed25519") -> "Ed25519"
        t.contains("rsa") -> str(R.string.rsa, bits)
        t.contains("ecdsa") || t.contains("nistp") -> str(R.string.ecdsa, bits)
        t.contains("dsa") -> str(R.string.dsa, bits)
        t.isBlank() -> str(R.string.unknown)
        else -> "${keyType.uppercase()} $bits".trim()
    }
    return if (t.startsWith("sk-")) str(R.string.fido2, base) else base
}

internal fun Set<String>.toggle(id: String): Set<String> = if (id in this) this - id else this + id

@Composable
private fun MenuHeader(text: String) {
    Text(
        text.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 4.dp),
    )
}
