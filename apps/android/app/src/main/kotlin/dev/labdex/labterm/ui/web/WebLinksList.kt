package dev.labdex.labterm.ui.web

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Language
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
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.WebLinkItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.HostAvatar
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.shell.ShellViewModel

/**
 * The Hosts screen's Web links tab: the links of every host under [groupId]
 * (or with [tag]), own and inherited, like bookmarks; grouped by host group,
 * filtered by [query], a tap opens the tab. Links are edited on their host,
 * group or tag.
 */
@Composable
fun WebLinksList(
    shell: ShellViewModel,
    groupId: String?,
    tag: String?,
    query: String,
    padding: PaddingValues,
    onOpen: (HostItem, WebLinkItem) -> Unit,
) {
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    var hosts by remember { mutableStateOf<List<HostItem>>(emptyList()) }
    LaunchedEffect(revision, vaultId, groupId, tag) {
        val v = vaultId ?: return@LaunchedEffect
        runCatching {
            shell.repo.read {
                val all = hosts(v)
                when {
                    tag != null -> all.filter { h -> h.tags.any { it.equals(tag, ignoreCase = true) } }
                    groupId == null -> all
                    else -> {
                        val groups = groups(v)
                        val under = mutableSetOf(groupId)
                        var grew = true
                        while (grew) {
                            grew = groups.filter { it.parentId in under }.map { it.id }.let { under.addAll(it) }
                        }
                        all.filter { it.groupId in under }
                    }
                }
            }
        }
            .onSuccess { hosts = it }
            .onFailure { shell.notify(it.userMessage()) }
    }
    val q = query.trim().lowercase()
    val groups = hosts
        .flatMap { h -> h.webLinks.map { h to it } }
        .filter { (h, l) ->
            q.isEmpty() ||
                (listOf(h.label, h.address, l.label, l.url) + h.groupPath + h.tags)
                    .joinToString(" ").lowercase().contains(q)
        }
        .groupBy { (h, _) -> h.groupPath.joinToString(" / ") }
        .toSortedMap(compareBy<String> { it.isNotEmpty() }.thenBy { it.lowercase() })

    if (groups.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
            EmptyState(
                title = stringResource(if (q.isEmpty()) R.string.web_links_none else R.string.web_links_no_match),
                hint = if (q.isEmpty()) stringResource(R.string.web_links_none_hint) else "",
                icon = Icons.Filled.Language,
            )
        }
        return
    }
    LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp)) {
        groups.forEach { (group, rows) ->
            item(key = "g:$group") {
                SectionLabel(group.ifEmpty { stringResource(R.string.no_group) }, Modifier.padding(top = 8.dp))
                SectionCard {
                    rows.forEachIndexed { i, (h, l) ->
                        if (i > 0) RowDivider()
                        ListRow(
                            title = "${h.label.ifBlank { h.address }} · ${l.label}",
                            subtitle = listOfNotNull(l.url, way(h, l)).joinToString(" · "),
                            leading = { HostAvatar(h.osName, icon = h.icon, color = h.color) },
                            modifier = Modifier.clickable { onOpen(h, l) },
                        )
                    }
                }
            }
        }
    }
}

/** How a link is reached: through an SSH host, the host's SSH session, or its VPN network. */
@Composable
private fun way(h: HostItem, l: WebLinkItem): String? = when {
    h.webVia != null -> stringResource(R.string.web_via, h.webVia!!)
    l.viaSsh -> stringResource(R.string.web_through_ssh)
    else -> h.vpn?.label
}
