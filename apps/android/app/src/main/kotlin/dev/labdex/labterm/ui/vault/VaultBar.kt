package dev.labdex.labterm.ui.vault

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Laptop
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreHoriz
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.VaultInfo
import dev.labdex.labterm.core.VaultKind
import dev.labdex.labterm.ui.components.IconCatalog
import dev.labdex.labterm.ui.components.TileColors
import dev.labdex.labterm.ui.components.distroVector
import dev.labdex.labterm.ui.components.rememberCustomIcon

/** The vault's own colour (set in its settings), else a stable pick. */
private fun tileColor(v: VaultInfo): Color {
    TileColors.parse(v.color)?.let { return it }
    val i = Math.floorMod(v.id.hashCode(), TileColors.palette.size)
    return TileColors.parse(TileColors.palette[i]) ?: Color.Gray
}

private fun initials(name: String): String {
    val words = name.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
    val s = if (words.size > 1) "${words[0].first()}${words[1].first()}" else (words.firstOrNull() ?: "?").take(2)
    return s.uppercase()
}

/**
 * A vault's tile. The kind is a corner badge (person = Personal, laptop =
 * Local, none = team), never the icon or colour, which every vault may set.
 * Pinned: filled with a pin badge; unpinned: outlined.
 */
@Composable
fun VaultTile(v: VaultInfo, pinned: Boolean, active: Boolean, size: Dp = 40.dp, pinBadge: Boolean = pinned) {
    val color = tileColor(v)
    val shape = RoundedCornerShape(size * 0.28f)
    Box(Modifier.size(size + 6.dp), contentAlignment = Alignment.Center) {
        Box(
            Modifier
                .size(size)
                .then(if (active) Modifier.border(2.dp, MaterialTheme.colorScheme.onSurface, RoundedCornerShape(size * 0.34f)).padding(3.dp) else Modifier)
                .clip(shape)
                .background(if (pinned) color else Color.Transparent)
                .then(if (pinned) Modifier else Modifier.border(BorderStroke(1.5.dp, color), shape)),
            contentAlignment = Alignment.Center,
        ) {
            val custom = rememberCustomIcon(v.icon)
            val picked = remember(v.icon) { IconCatalog.picked(v.icon) }
            if (v.locked) {
                Icon(Icons.Filled.Lock, contentDescription = null, tint = if (pinned) Color.White else color, modifier = Modifier.size(size * 0.45f))
            } else if (custom != null) {
                Image(bitmap = custom, contentDescription = null, modifier = Modifier.size(size * 0.65f))
            } else if (picked != null) {
                Icon(distroVector(picked), contentDescription = null, tint = if (pinned) Color.White else color, modifier = Modifier.size(size * 0.55f))
            } else {
                Text(
                    initials(vaultLabel(v)),
                    color = if (pinned) Color.White else color,
                    fontWeight = FontWeight.Bold,
                    fontSize = (size.value * 0.34f).sp,
                )
            }
        }
        val badge = when (v.kind) {
            VaultKind.PERSONAL -> Icons.Filled.Person
            VaultKind.LOCAL -> Icons.Filled.Laptop
            VaultKind.TEAM -> null
        }
        if (badge != null) {
            Surface(
                shape = CircleShape,
                color = MaterialTheme.colorScheme.onSurface,
                border = BorderStroke(2.dp, MaterialTheme.colorScheme.surface),
                modifier = Modifier.align(Alignment.BottomEnd).size(18.dp),
            ) {
                Icon(badge, contentDescription = null, tint = MaterialTheme.colorScheme.surface, modifier = Modifier.padding(2.dp))
            }
        }
        if (pinBadge) {
            Icon(
                Icons.Filled.PushPin,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.align(Alignment.TopEnd).offset(x = 2.dp, y = (-2).dp).size(14.dp).rotate(30f),
            )
        }
    }
}

/**
 * Vault bar under a page title. On Hosts and Tools it holds only the pinned
 * vaults (filled tiles, no pin badges): the title is the switcher, so the bar
 * leaves all its room to pins and hides when nothing is pinned. On
 * Connections it filters sessions: "All", the pinned vaults, the filtered
 * vault when it is not pinned, and "More" for any other vault.
 */
@Composable
fun VaultBar(
    vaults: List<VaultInfo>,
    selectedId: String?,
    pinned: List<String>,
    onPick: (String) -> Unit,
    onTogglePin: (String) -> Unit,
    modifier: Modifier = Modifier,
    /** Filter mode (Connections): "All" clears the filter, "More" picks any vault. */
    onAll: (() -> Unit)? = null,
    /** Long press on a tile, and the gear in the switcher: the vault's settings page. */
    onEdit: ((String) -> Unit)? = null,
) {
    if (vaults.size < 2) return
    val filter = onAll != null
    val (top, rest) = splitPinned(vaults, pinned)
    if (!filter && top.isEmpty()) return
    val extra = if (filter) rest.firstOrNull { it.id == selectedId } else null
    var sheet by remember { mutableStateOf(false) }
    Column(modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerLowest)) {
        HorizontalDivider()
        Row(
            Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 8.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
            verticalAlignment = Alignment.Bottom,
        ) {
            if (onAll != null) {
                IconItem(Icons.Filled.Apps, stringResource(R.string.vault_bar_all), active = selectedId == null, onClick = onAll)
            }
            top.forEach { BarItem(it, true, it.id == selectedId, onPick, onEdit) }
            if (extra != null) {
                if (top.isNotEmpty()) {
                    VerticalDivider(Modifier.height(36.dp).padding(horizontal = 4.dp).align(Alignment.CenterVertically))
                }
                BarItem(extra, false, true, onPick, onEdit)
            }
            if (filter && rest.any { it.id != extra?.id }) {
                IconItem(Icons.Filled.MoreHoriz, stringResource(R.string.more), active = false) { sheet = true }
            }
        }
        HorizontalDivider()
    }
    if (sheet) {
        VaultPickerSheet(
            vaults = vaults,
            selectedId = selectedId,
            pinned = pinned,
            onPick = onPick,
            onTogglePin = onTogglePin,
            onEdit = onEdit,
            onDismiss = { sheet = false },
        )
    }
}

/** "All" and "More" in filter mode: an icon in a neutral tile, labelled like a vault. */
@Composable
private fun IconItem(icon: ImageVector, label: String, active: Boolean, onClick: () -> Unit) {
    Column(
        Modifier
            .width(64.dp)
            .clip(RoundedCornerShape(8.dp))
            .clickable(role = Role.Tab, onClick = onClick)
            .semantics { selected = active }
            .padding(vertical = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            Modifier
                .size(46.dp)
                .then(if (active) Modifier.border(2.dp, MaterialTheme.colorScheme.onSurface, RoundedCornerShape(13.dp)) else Modifier)
                .padding(3.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(MaterialTheme.colorScheme.surfaceContainerHigh),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null)
        }
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun BarItem(v: VaultInfo, pinned: Boolean, active: Boolean, onPick: (String) -> Unit, onEdit: ((String) -> Unit)?) {
    val label = vaultLabel(v)
    Column(
        Modifier
            .width(64.dp)
            .clip(RoundedCornerShape(8.dp))
            .combinedClickable(
                enabled = !v.locked,
                role = Role.Tab,
                onLongClickLabel = if (onEdit != null) stringResource(R.string.vault_settings) else null,
                onLongClick = onEdit?.let { e -> { e(v.id) } },
            ) { onPick(v.id) }
            .semantics {
                selected = active
                contentDescription = label
            }
            .padding(vertical = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        VaultTile(v, pinned = pinned, active = active, size = 40.dp, pinBadge = false)
        Text(
            label,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
            color = if (active) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
