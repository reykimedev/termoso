package dev.labdex.labterm.ui.hosts

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Inventory
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.ClusterItem
import dev.labdex.labterm.core.WebItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.shell.ShellViewModel

/**
 * Which kinds the Items list shows. Projects and Labdex sources (Lab) are not group items, so they
 * keep their own lists.
 */
enum class ItemKind { ALL, HOSTS, WEB, CLUSTERS, PROJECTS, LAB }

/** A web link or cluster in the Items list, next to the groups and hosts. */
sealed interface OtherItem {
    val id: String
    val label: String

    data class Web(val item: WebItem) : OtherItem {
        override val id: String get() = item.id
        override val label: String get() = item.label
    }

    data class Cluster(val item: ClusterItem) : OtherItem {
        override val id: String get() = item.id
        override val label: String get() = item.label
    }
}

/**
 * The open level's web links and clusters: those in [groupId] (null = the vault root), or with
 * [tag] when the screen lists a tag. Same placing rules as the hosts, so groups hold every kind.
 * Clusters carry no tags on mobile yet, so a tag list shows web links only.
 */
@Composable
fun rememberOtherItems(shell: ShellViewModel, groupId: String?, tag: String?): List<OtherItem> {
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    var rows by remember { mutableStateOf<List<OtherItem>>(emptyList()) }
    LaunchedEffect(revision, vaultId, groupId, tag) {
        val v = vaultId ?: return@LaunchedEffect
        runCatching {
            shell.repo.read {
                val out = mutableListOf<OtherItem>()
                if (tag != null) {
                    val ids = tags(v).filter { it.label.equals(tag, ignoreCase = true) }.map { it.id }.toSet()
                    webItems(v).filter { w -> w.tagIds.any { it in ids } }.mapTo(out) { OtherItem.Web(it) }
                } else {
                    webItems(v).filter { it.groupId == groupId }.mapTo(out) { OtherItem.Web(it) }
                    clusters(v).filter { it.groupId == groupId }.mapTo(out) { OtherItem.Cluster(it) }
                }
                out.toList()
            }
        }
            .onSuccess { list -> rows = list.sortedBy { it.label.lowercase() } }
            .onFailure { shell.notify(it.userMessage()) }
    }
    return rows
}

/** The items of [rows] that [kind] shows and [query] matches. */
fun List<OtherItem>.shown(kind: ItemKind, query: String): List<OtherItem> {
    val q = query.trim().lowercase()
    return filter { o ->
        when (o) {
            is OtherItem.Web -> kind == ItemKind.ALL || kind == ItemKind.WEB
            is OtherItem.Cluster -> kind == ItemKind.ALL || kind == ItemKind.CLUSTERS
        }
    }.filter { o ->
        q.isEmpty() || when (o) {
            is OtherItem.Web -> (listOf(o.item.label, o.item.url, o.item.notes) + o.item.routes.map { it.label })
            is OtherItem.Cluster -> listOf(o.item.label, o.item.server, o.item.hostLabel ?: "", o.item.context ?: "", o.item.notes) + o.item.namespaces
        }.joinToString(" ").lowercase().contains(q)
    }
}

/** All / Hosts / Web links / Clusters / Projects / Lab chips under the top bar. */
@Composable
fun ItemKindChips(kind: ItemKind, onChange: (ItemKind) -> Unit) {
    val chips: List<Triple<ItemKind, Int, ImageVector>> = listOf(
        Triple(ItemKind.ALL, R.string.items_all, Icons.Filled.Apps),
        Triple(ItemKind.HOSTS, R.string.hosts, Icons.Filled.Dns),
        Triple(ItemKind.WEB, R.string.web_links, Icons.Filled.Language),
        Triple(ItemKind.CLUSTERS, R.string.clusters, Icons.Filled.Hub),
        Triple(ItemKind.PROJECTS, R.string.projects, Icons.Filled.Terminal),
        Triple(ItemKind.LAB, R.string.labdex_tab, Icons.Filled.Inventory),
    )
    Row(
        Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        chips.forEach { (k, label, icon) ->
            FilterChip(
                selected = kind == k,
                onClick = { onChange(k) },
                label = { Text(stringResource(label)) },
                leadingIcon = { Icon(icon, contentDescription = null, modifier = Modifier.size(FilterChipDefaults.IconSize)) },
            )
        }
    }
}
