package dev.labdex.labterm.ui.netbird

/** What "Add as host" on a VPN peer starts the new-host form with. */
data class PeerHostDraft(val vaultId: String, val label: String, val address: String, val transportId: String)

/** The peer's DNS name without the root dot, lower case; "" when it has none. */
internal fun peerName(fqdn: String): String = fqdn.trimEnd('.').lowercase()

/** Its DNS name as the address (the IP without one), its first name label as the label. */
fun peerHostDraft(fqdn: String, ip: String, vaultId: String, networkId: String): PeerHostDraft {
    val name = peerName(fqdn)
    return PeerHostDraft(
        vaultId = vaultId,
        label = if (name.isEmpty()) ip else name.substringBefore('.'),
        address = name.ifEmpty { ip },
        transportId = networkId,
    )
}

/** Index of the host (by its address) that already points at the peer, by DNS name or IP; -1 if none. */
fun peerHostIndex(fqdn: String, ip: String, hostAddresses: List<String>): Int {
    val names = listOf(peerName(fqdn), ip.lowercase()).filter { it.isNotEmpty() }
    return hostAddresses.indexOfFirst { peerName(it.trim()) in names }
}
