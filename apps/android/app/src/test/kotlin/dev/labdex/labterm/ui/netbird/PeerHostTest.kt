package dev.labdex.labterm.ui.netbird

import org.junit.Assert.assertEquals
import org.junit.Test

class PeerHostTest {
    @Test
    fun draftUsesTheDnsNameAndItsFirstLabel() {
        assertEquals(
            PeerHostDraft("vault-1", "nas", "nas.netbird.example.com", "net-1"),
            peerHostDraft("nas.netbird.example.com.", "100.64.0.7", "vault-1", "net-1"),
        )
    }

    @Test
    fun draftFallsBackToTheIp() {
        val d = peerHostDraft("", "100.64.0.7", "vault-1", "net-1")
        assertEquals("100.64.0.7", d.label)
        assertEquals("100.64.0.7", d.address)
    }

    @Test
    fun findsAHostByNameOrIp() {
        val hosts = listOf("NAS.netbird.example.com", "100.64.0.9")
        assertEquals(0, peerHostIndex("nas.netbird.example.com.", "100.64.0.7", hosts))
        assertEquals(1, peerHostIndex("pi.netbird.example.com", "100.64.0.9", hosts))
        assertEquals(-1, peerHostIndex("web.netbird.example.com", "100.64.0.8", hosts))
    }
}
