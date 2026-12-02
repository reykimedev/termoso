package dev.labdex.labterm.ui.components

import org.junit.Assert.assertEquals
import org.junit.Test

class PageScrollTest {
    @Test
    fun keepsWhatWasSavedPerPage() {
        PageScrollMemory.put("tools-test", 340)
        PageScrollMemory.put("settings-test", 12)
        assertEquals(340, PageScrollMemory.get("tools-test"))
        PageScrollMemory.put("tools-test", 0)
        assertEquals(0, PageScrollMemory.get("tools-test"))
        assertEquals(12, PageScrollMemory.get("settings-test"))
        assertEquals(0, PageScrollMemory.get("never-opened"))
    }

    @Test
    fun restoresOnceTheContentIsTallEnough() {
        // Still loading: go as far as possible and keep trying.
        assertEquals(300 to false, restoreStep(target = 900, maxValue = 300))
        assertEquals(900 to true, restoreStep(target = 900, maxValue = 1500))
    }
}
