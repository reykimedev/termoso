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
 * at most every 30 s in the background, so polling here stays cheap.
 */
object HostReach {
    /** labterm-client `reach::TTL`: a result this old is being checked again. */
    private const val TTL_SECS = 30uL
    /** Badges by host id for [hostIds], read every 5 s (every second while a check runs). */
    fun observe(repo: VaultRepository, hostIds: Collection<String>): Flow<Map<String, HostReachItem>> = flow {
        val wanted = hostIds.toList()
        while (true) {
            val byId = if (wanted.isEmpty()) {
                emptyMap()
            } else {
                runCatching { repo.read { hostReach(wanted) } }.getOrDefault(emptyList()).associateBy { it.hostId }
            }
            emit(byId)
            // Every second while a check runs: a first one, or a recheck, which
            // the core starts once a result is TTL_SECS old and which keeps
            // the old result until it is done.
            val running = byId.values.any {
                it.state == HostReachState.CHECKING || (it.checkedSecsAgo ?: 0uL) >= TTL_SECS
            }
            delay(if (running) 1_000 else 5_000)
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
    return when (state) {
        HostReachState.LAN -> str(R.string.reach_lan_detail, lanAddress ?: "")
        HostReachState.VPN -> str(R.string.reach_vpn_detail, (vpnMs ?: 0uL).toLong()) + why
        HostReachState.VPN_OFF -> str(R.string.reach_vpn_off_detail) + why
        HostReachState.UNREACHABLE -> str(R.string.reach_unreachable_detail) + (error?.let { " $it" } ?: "") + why
        HostReachState.CHECKING -> str(R.string.reach_checking_detail)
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
