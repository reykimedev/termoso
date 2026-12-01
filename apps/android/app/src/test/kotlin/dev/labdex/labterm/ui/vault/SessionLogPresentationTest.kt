package dev.labdex.labterm.ui.vault

import dev.labdex.labterm.ResourceTest
import dev.labdex.labterm.core.SessionLogCard
import dev.labdex.labterm.core.StyledLine
import dev.labdex.labterm.core.StyledSpan
import dev.labdex.labterm.core.TerminalPalette
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SessionLogPresentationTest : ResourceTest() {
    private fun card(
        mine: Boolean = true,
        author: String? = null,
        completed: Boolean = true,
        endedAt: Long? = 90_000,
    ) = SessionLogCard(
        id = "l",
        vaultId = "v",
        hostId = "h",
        label = "prod",
        target = "root@10.0.0.1:22",
        protocol = "ssh",
        startedAt = 0,
        endedAt = endedAt,
        bytes = 2048u,
        mine = mine,
        author = author,
        completed = completed,
        downloaded = false,
        pinned = false,
        note = "",
    )

    @Test
    fun recordingCopiesAsPlainText() {
        val palette = TerminalPalette(0xECECEAu, 0x0B0B0Au, 0xF59A23u, List(16) { 0u })
        val view = RecordingView(
            palette,
            listOf(
                StyledLine(listOf(StyledSpan("dir", 0x5AA9FFu, 0x0B0B0Au, 1u), StyledSpan("  run.sh", 0x3ECF8Eu, 0x0B0B0Au, 0u))),
                StyledLine(emptyList()),
                StyledLine(listOf(StyledSpan("done", 0xECECEAu, 0x0B0B0Au, 0u))),
            ),
        )
        assertEquals("dir  run.sh\n\ndone", view.plainText())
    }

    @Test
    fun durationIsHumanReadable() {
        assertEquals("5s", formatDuration(5))
        assertEquals("1m", formatDuration(90))
        assertEquals("1h 1m", formatDuration(3660))
    }

    @Test
    fun subtitleShowsAuthorForTeammatesAndRecordingState() {
        val mine = logSubtitle(card())
        assertTrue(mine.startsWith("SSH · "))
        assertTrue(mine.contains("1m"))
        assertFalse(mine.contains("recording"))

        val theirs = logSubtitle(card(mine = false, author = "kate"))
        assertTrue(theirs.contains("kate"))

        val anonymous = logSubtitle(card(mine = false, author = null))
        assertTrue(anonymous.contains("teammate"))

        val live = logSubtitle(card(completed = false, endedAt = null))
        assertTrue(live.endsWith("recording…"))
    }
}
