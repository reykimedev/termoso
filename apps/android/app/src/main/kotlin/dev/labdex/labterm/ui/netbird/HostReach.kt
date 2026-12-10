package dev.labdex.labterm.ui.netbird

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CloudOff
import androidx.compose.material.icons.filled.HourglassEmpty
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.HostReachItem
import dev.labdex.labterm.core.HostReachState
import dev.labdex.labterm.core.HostReachStats
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.theme.StatusOk
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.flow

/**
 * Reachability of hosts whose VPN network connects directly on the host's LAN
 * (labterm-client `reach`): the core answers from a cache and checks each host
 * at most every 5 s in the background, so polling here stays cheap.
 */
object HostReach {
    /** Badges by host id for [hostIds], read every second. */
    fun observe(repo: VaultRepository, hostIds: Collection<String>): Flow<Map<String, HostReachItem>> = flow {
        val wanted = hostIds.toList()
        while (true) {
            val byId = if (wanted.isEmpty()) {
                emptyMap()
            } else {
                runCatching { repo.read { hostReach(wanted) } }.getOrDefault(emptyList()).associateBy { it.hostId }
            }
            emit(byId)
            // Reading the cache is cheap; the core rechecks every 5 s, so a
            // new result shows within a second of the ping.
            delay(1_000)
        }
    }.distinctUntilChanged()

    /** Check [hostId] again on the next read. */
    suspend fun recheck(repo: VaultRepository, hostId: String) {
        runCatching { repo.read { hostReachRecheck(hostId) } }
    }
}

/** Badges for the VPN hosts shown, polled while the list is on screen. */
@Composable
fun rememberHostReach(repo: VaultRepository, hosts: List<HostItem>): Map<String, HostReachItem> {
    val ids = remember(hosts) { hosts.filter { it.vpn != null }.map { it.id } }
    val flow = remember(ids) { HostReach.observe(repo, ids) }
    val reach by flow.collectAsStateWithLifecycle(emptyMap())
    return reach
}

/** Short label ("LAN", "Via VPN", "Unreachable"). */
fun HostReachItem.label(): String = when (state) {
    HostReachState.LAN -> str(R.string.reach_lan)
    HostReachState.VPN, HostReachState.VPN_OFF -> str(R.string.reach_vpn)
    HostReachState.UNREACHABLE -> str(R.string.reach_unreachable)
    HostReachState.CHECKING -> str(R.string.reach_checking)
}

/** The sentence that explains the badge, for the quick menu and TalkBack. */
fun HostReachItem.detail(): String {
    val resolved = " " + if (lanResolved.isEmpty()) {
        str(R.string.reach_not_resolved)
    } else {
        str(R.string.reach_resolves_to, lanResolved.joinToString(", "))
    }
    val why = (if (lanUntrusted) " " + str(R.string.reach_lan_untrusted) else "") + resolved
    val base = when (state) {
        HostReachState.LAN -> str(R.string.reach_lan_detail, lanAddress ?: "") +
            (lanUs?.let { " " + str(R.string.reach_lan_ms, formatMs(it)) } ?: "")
        HostReachState.VPN -> str(R.string.reach_vpn_detail, (vpnMs ?: 0uL).toLong()) + why
        HostReachState.VPN_OFF -> str(R.string.reach_vpn_off_detail) + why
        HostReachState.UNREACHABLE -> str(R.string.reach_unreachable_detail) + (error?.let { " $it" } ?: "") + why
        HostReachState.CHECKING -> str(R.string.reach_checking_detail)
    }
    return base + stats.joinToString("") { " " + it.sentence() }
}

/** Microseconds as milliseconds: one decimal below 10 ms, whole above. */
fun formatMs(us: ULong): String {
    val ms = us.toDouble() / 1000.0
    return if (ms < 10) String.format(java.util.Locale.ROOT, "%.1f", ms) else Math.round(ms).toString()
}

/** Min, average, max and loss on one path over the window (memory only). */
fun HostReachStats.sentence(): String {
    val name = if (path == "lan") str(R.string.reach_lan) else str(R.string.reach_path_vpn)
    val minutes = maxOf(1L, Math.round(windowSecs.toDouble() / 60.0))
    val min = minUs
    val avg = avgUs
    val max = maxUs
    return if (answered == 0u || min == null || avg == null || max == null) {
        str(R.string.reach_stats_no_answer, name, minutes, sent.toLong())
    } else {
        str(
            R.string.reach_stats,
            name,
            minutes,
            formatMs(min),
            formatMs(avg),
            formatMs(max),
            lossPercent.toLong(),
            sent.toLong(),
        )
    }
}

private fun HostReachItem.icon(): ImageVector = when (state) {
    HostReachState.LAN -> Icons.Filled.Home
    HostReachState.VPN, HostReachState.VPN_OFF -> Icons.Filled.VpnLock
    HostReachState.UNREACHABLE -> Icons.Filled.CloudOff
    HostReachState.CHECKING -> Icons.Filled.HourglassEmpty
}

/** Green when it answers, red when it doesn't, grey when not checked. */
@Composable
private fun HostReachItem.tint(): Color = when (state) {
    HostReachState.LAN, HostReachState.VPN -> StatusOk
    HostReachState.UNREACHABLE -> MaterialTheme.colorScheme.error
    else -> MaterialTheme.colorScheme.outline
}

/** Pill next to the VPN network pill: filled when checked, outlined otherwise. */
@Composable
fun ReachBadge(reach: HostReachItem) {
    val color = reach.tint()
    val shape = RoundedCornerShape(999.dp)
    val description = reach.label() + ". " + reach.detail()
    val checked = reach.state != HostReachState.CHECKING && reach.state != HostReachState.VPN_OFF
    Row(
        Modifier
            .clip(shape)
            .then(
                if (checked) {
                    Modifier.background(color.copy(alpha = 0.16f))
                } else {
                    Modifier.border(1.dp, color.copy(alpha = 0.6f), shape)
                },
            )
            .padding(horizontal = 7.dp, vertical = 3.dp)
            .semantics { contentDescription = description },
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Icon(reach.icon(), contentDescription = null, tint = color, modifier = Modifier.size(12.dp))
        Text(reach.label(), style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurface, maxLines = 1)
    }
}
