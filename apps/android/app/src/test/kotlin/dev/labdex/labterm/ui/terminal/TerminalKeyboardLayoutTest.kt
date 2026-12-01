package dev.labdex.labterm.ui.terminal

import dev.labdex.labterm.core.SpecialKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TerminalKeyboardLayoutTest {
    private fun letters(rows: KbRows): List<String> =
        rows.rows.map { row -> row.filter { it.action is KbAction.Text && it.label.length == 1 && it.label[0].isLetter() }.joinToString("") { it.label } }
            .filter { it.isNotEmpty() }

    @Test
    fun usAndSwissLetterRows() {
        assertEquals(
            listOf("qwertyuiop", "asdfghjkl", "zxcvbnm"),
            letters(TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.LETTERS, compact = false)),
        )
        assertEquals(
            listOf("qwertzuiopü", "asdfghjklöä", "yxcvbnm"),
            letters(TerminalKeyboardLayout.rows(KbLayout.CH, KbLayer.LETTERS, compact = false)),
        )
    }

    @Test
    fun shellSymbolsSitOnTheSameKeysInBothLayouts() {
        fun holds(layout: KbLayout) = TerminalKeyboardLayout.rows(layout, KbLayer.LETTERS, compact = true).rows
            .take(3)
            .map { row -> row.filter { it.action is KbAction.Text }.take(7).map { it.holdLabel } }
        assertEquals(holds(KbLayout.US), holds(KbLayout.CH))
        // The pipe is the third key of the first letter row.
        val first = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.LETTERS, compact = true).rows.first()
        assertEquals(KbAction.Text("|"), first[2].hold)
    }

    @Test
    fun numberRowHoldsFunctionKeysAndCompactHidesIt() {
        val full = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.LETTERS, compact = false).rows
        val numbers = full.first()
        assertEquals(12, numbers.size)
        assertEquals(KbAction.Key(SpecialKey.F1), numbers.first().hold)
        assertEquals(KbAction.Key(SpecialKey.F12), numbers.last().hold)
        val compact = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.LETTERS, compact = true).rows
        assertEquals(full.size - 1, compact.size)
        // F-keys stay reachable behind ⋯ even in compact mode.
        val fn = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.FUNCTIONS, compact = true).rows.first()
        assertEquals(TerminalKeyboardLayout.F_KEYS.map { KbAction.Key(it) }, fn.map { it.action })
    }

    @Test
    fun specialRowAndArrowsAreAlwaysThere() {
        for (layer in KbLayer.entries) {
            val rows = TerminalKeyboardLayout.rows(KbLayout.CH, layer, compact = false)
            assertEquals(listOf("esc", "tab", "ctrl", "alt", "home", "end", "pgup", "pgdn"), rows.special.take(8).map { it.label })
            val bottom = rows.rows.last()
            val arrows = bottom.flatMap { listOfNotNull(it, it.below) }.mapNotNull { (it.action as? KbAction.Key)?.key }
            assertTrue(arrows.containsAll(listOf(SpecialKey.LEFT, SpecialKey.UP, SpecialKey.DOWN, SpecialKey.RIGHT, SpecialKey.ENTER)))
            assertTrue(bottom.single { it.cursorDrag }.action == KbAction.Text(" "))
        }
    }

    @Test
    fun layerKeysLeadBackToLetters() {
        val fn = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.FUNCTIONS, compact = false)
        assertEquals(KbAction.Layer(KbLayer.LETTERS), fn.special.last().action)
        val sym = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.SYMBOLS, compact = false)
        assertEquals(KbAction.Layer(KbLayer.LETTERS), sym.rows.last().first().action)
    }

    @Test
    fun shiftOnlyUpperCasesSingleLetters() {
        assertEquals("Q", TerminalKeyboardLayout.shifted("q", shift = true))
        assertEquals("Ü", TerminalKeyboardLayout.shifted("ü", shift = true))
        assertEquals("|", TerminalKeyboardLayout.shifted("|", shift = true))
        assertEquals("q", TerminalKeyboardLayout.shifted("q", shift = false))
        assertEquals(" ", TerminalKeyboardLayout.shifted(" ", shift = true))
    }

    @Test
    fun layoutIdsFallBackToUs() {
        assertEquals(KbLayout.CH, KbLayout.of("ch"))
        assertEquals(KbLayout.US, KbLayout.of("dvorak"))
        assertFalse(KbLayout.entries.any { it.id.isBlank() })
    }

    @Test
    fun keysStayFingerSizedOnAPhoneHeldUpright() {
        val m = TerminalKeyboardLayout.metrics(screenHeightDp = 780)
        assertTrue(m.charHeight >= 36)
        assertTrue(m.slimHeight >= 30)
        // Special row, number row, three letter rows and the space row, before the outer padding.
        val full = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.LETTERS, compact = false)
        assertEquals(224, TerminalKeyboardLayout.height(full, m))
        val compact = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.LETTERS, compact = true)
        assertEquals(190, TerminalKeyboardLayout.height(compact, m))
    }

    @Test
    fun shortScreensGetSlimmerKeys() {
        val landscape = TerminalKeyboardLayout.metrics(screenHeightDp = 400)
        val portrait = TerminalKeyboardLayout.metrics(screenHeightDp = 780)
        assertTrue(landscape.charHeight < portrait.charHeight)
        val full = TerminalKeyboardLayout.rows(KbLayout.CH, KbLayer.LETTERS, compact = false)
        assertTrue(TerminalKeyboardLayout.height(full, landscape) <= 200)
    }

    @Test
    fun numberAndFunctionRowsAreSlim() {
        val rows = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.LETTERS, compact = false).rows
        assertTrue(TerminalKeyboardLayout.isSlim(rows.first()))
        assertFalse(TerminalKeyboardLayout.isSlim(rows[1]))
        val fn = TerminalKeyboardLayout.rows(KbLayout.US, KbLayer.FUNCTIONS, compact = false).rows
        assertTrue(TerminalKeyboardLayout.isSlim(fn.first()))
    }
}
