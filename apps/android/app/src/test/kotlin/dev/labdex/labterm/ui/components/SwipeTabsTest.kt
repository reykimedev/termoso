package dev.labdex.labterm.ui.components

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SwipeTabsTest {
    private fun target(index: Int, dx: Float, velocity: Float = 0f, count: Int = 2) =
        swipeTarget(index, count, dx, velocity, distancePx = 100f, velocityPx = 1000f)

    @Test
    fun leftSwipeGoesToNextTab() = assertEquals(1, target(0, dx = -150f))

    @Test
    fun rightSwipeGoesToPreviousTab() = assertEquals(0, target(1, dx = 150f))

    @Test
    fun noTabPastTheEnds() {
        assertNull(target(1, dx = -150f))
        assertNull(target(0, dx = 150f))
    }

    @Test
    fun shortSlowDragDoesNothing() = assertNull(target(0, dx = -40f, velocity = -200f))

    @Test
    fun shortFlickSwitches() = assertEquals(1, target(0, dx = -40f, velocity = -1500f))

    @Test
    fun flickBackCancels() = assertNull(target(0, dx = -40f, velocity = 1500f))

    @Test
    fun middleTabGoesBothWays() {
        assertEquals(2, target(1, dx = -150f, count = 3))
        assertEquals(0, target(1, dx = 150f, count = 3))
    }
}
