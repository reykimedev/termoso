package dev.labdex.labterm.ui.web

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Language
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.WebItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.shell.ShellViewModel

/**
 * The Hosts screen's Web links tab: the vault's web link items under
 * [groupId] (or with [tag]), grouped by group and filtered by [query]. A tap
 * opens the link in a tab; the pencil edits it.
 */
@Composable
fun WebLinksList(
    shell: ShellViewModel,
    groupId: String?,
    tag: String?,
    query: String,
    padding: PaddingValues,
    onOpen: (String) -> Unit,
    onEdit: (String) -> Unit,
) {
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    var rows by remember { mutableStateOf<List<Pair<String, WebItem>>>(emptyList()) }
    LaunchedEffect(revision, vaultId, groupId, tag) {
        val v = vaultId ?: return@LaunchedEffect
        runCatching {
            shell.repo.read {
                val items = webItems(v)
                val groups = groups(v)
                val names = groups.associate { it.id to it.label }
                val shown = when {
                    tag != null -> {
                        val ids = tags(v).filter { it.label.equals(tag, ignoreCase = true) }.map { it.id }.toSet()
                        items.filter { w -> w.tagIds.any { it in ids } }
                    }
                    groupId == null -> items
                    else -> {
                        val under = mutableSetOf(groupId)
                        var grew = true
                        while (grew) {
                            grew = groups.filter { it.parentId in under }.map { it.id }.let { under.addAll(it) }
                        }
                        items.filter { it.groupId in under }
                    }
                }
                shown.map { (it.groupId?.let { g -> names[g] } ?: "") to it }
            }
        }
            .onSuccess { rows = it }
            .onFailure { shell.notify(it.userMessage()) }
    }
    val q = query.trim().lowercase()
    val groups = rows
        .filter { (_, w) ->
            q.isEmpty() ||
                (listOf(w.label, w.url, w.notes) + w.routes.map { it.label })
                    .joinToString(" ").lowercase().contains(q)
        }
        .groupBy({ it.first }, { it.second })
        .toSortedMap(compareBy<String> { it.isNotEmpty() }.thenBy { it.lowercase() })

    if (groups.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
            EmptyState(
                title = stringResource(if (q.isEmpty()) R.string.web_links_none else R.string.web_links_no_match),
                hint = if (q.isEmpty()) stringResource(R.string.web_items_none_hint) else "",
                icon = Icons.Filled.Language,
            )
        }
        return
    }
    val then = stringResource(R.string.web_route_then)
    LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp)) {
        groups.forEach { (group, items) ->
            item(key = "g:$group") {
                SectionLabel(group.ifEmpty { stringResource(R.string.no_group) }, Modifier.padding(top = 8.dp))
                SectionCard {
                    items.forEachIndexed { i, w ->
                        if (i > 0) RowDivider()
                        ListRow(
                            title = w.label,
                            subtitle = "${w.url} · ${w.routes.joinToString(then) { it.label }}",
                            leading = { Icon(Icons.Filled.Language, contentDescription = null) },
                            modifier = Modifier.clickable { onOpen(w.id) },
                            trailing = {
                                IconButton(onClick = { onEdit(w.id) }) {
                                    Icon(Icons.Filled.Edit, contentDescription = stringResource(R.string.edit))
                                }
                            },
                        )
                    }
                }
            }
        }
    }
}
