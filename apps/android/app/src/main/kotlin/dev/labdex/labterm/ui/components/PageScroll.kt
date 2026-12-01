package dev.labdex.labterm.ui.components

import androidx.compose.foundation.ScrollState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Where the user last scrolled each page to, for this app process.
 *
 * Navigation's own saved state isn't enough for the bottom-tab pages: whatever the page lays out
 * on its way out or back in (bar hidden, a list not loaded yet) can clamp the scroll offset, and
 * that clamped offset is what gets saved. Here only positions the user scrolled to are kept.
 */
object PageScrollMemory {
    private val saved = HashMap<String, Int>()

    fun get(key: String): Int = synchronized(saved) { saved[key] ?: 0 }

    fun put(key: String, value: Int) {
        synchronized(saved) { if (value > 0) saved[key] = value else saved.remove(key) }
    }
}

// Pages fill in over a few frames; stop trying after this so a page that got shorter stays put.
private const val RESTORE_MS = 2_000L

/** Saved position once the content is tall enough, as close as it gets before that. */
internal fun restoreStep(target: Int, maxValue: Int): Pair<Int, Boolean> =
    minOf(target, maxValue) to (maxValue >= target)

/**
 * A [ScrollState] for the page under [key] that comes back where the user left it. Use it for
 * pages people return to (tab roots); a page opened fresh should keep a plain rememberScrollState.
 */
@Composable
fun rememberPageScroll(key: String): ScrollState {
    val state = remember(key) { ScrollState(PageScrollMemory.get(key)) }
    LaunchedEffect(state, key) {
        val target = PageScrollMemory.get(key)
        if (target > 0 && state.value != target) {
            withTimeoutOrNull(RESTORE_MS) {
                snapshotFlow { state.maxValue }.first { max ->
                    // The user took over: their position wins.
                    if (state.isScrollInProgress) return@first true
                    val (to, reached) = restoreStep(target, max)
                    if (max != Int.MAX_VALUE) state.scrollTo(to)
                    reached && max != Int.MAX_VALUE
                }
            }
        }
        // Only what the user scrolled to counts; a clamp from a layout change does not.
        launch {
            snapshotFlow { state.value }.collect { if (state.isScrollInProgress) PageScrollMemory.put(key, it) }
        }
        snapshotFlow { state.isScrollInProgress }.collect { scrolling ->
            if (!scrolling) PageScrollMemory.put(key, state.value)
        }
    }
    return state
}
