package dev.labdex.labterm.ui.components

import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChange
import androidx.compose.ui.input.pointer.util.VelocityTracker
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import kotlin.math.abs

/**
 * Decides whether a finished horizontal drag switches tabs, and to which one.
 * Pulled out of the gesture so it can be unit tested. [dx] is the total
 * horizontal travel (negative = finger moved left = next tab), [velocity] the
 * release speed in px/s.
 */
internal fun swipeTarget(index: Int, count: Int, dx: Float, velocity: Float, distancePx: Float, velocityPx: Float): Int? {
    val forward = when {
        abs(dx) >= distancePx -> dx < 0
        // A short flick counts too, as long as it isn't flicked back.
        abs(velocity) >= velocityPx && velocity * dx > 0 -> velocity < 0
        else -> return null
    }
    val next = if (forward) index + 1 else index - 1
    return next.takeIf { it in 0 until count }
}

/**
 * Swipe left or right to move to the next or previous of [count] tabs.
 *
 * Listens after the children (main pass, bottom-up), so whatever they take
 * first keeps it: a list's vertical scroll, a row that scrolls sideways, a
 * text field's selection. The drag is only claimed once it has gone past
 * touch slop clearly sideways; until then taps and long presses on the
 * content work as before, and once claimed they are cancelled.
 */
fun Modifier.swipeTabs(index: Int, count: Int, enabled: Boolean = true, onChange: (Int) -> Unit): Modifier = composed {
    if (!enabled || count < 2) return@composed this
    val currentIndex by rememberUpdatedState(index)
    val change by rememberUpdatedState(onChange)
    val density = LocalDensity.current
    val distancePx = with(density) { SWIPE_DISTANCE.toPx() }
    val velocityPx = with(density) { SWIPE_VELOCITY.toPx() }
    pointerInput(count) {
        val slop = viewConfiguration.touchSlop
        awaitEachGesture {
            val down = awaitFirstDown(requireUnconsumed = false)
            if (down.isConsumed) return@awaitEachGesture
            var total = Offset.Zero
            // Phase 1: wait until the finger has moved far enough to tell the direction.
            while (true) {
                val ev = awaitPointerEvent(PointerEventPass.Main)
                val c = ev.changes.firstOrNull { it.id == down.id } ?: return@awaitEachGesture
                if (!c.pressed || c.isConsumed || ev.changes.size > 1) return@awaitEachGesture
                total += c.positionChange()
                if (total.getDistance() < slop) continue
                // Mostly vertical, or diagonal: leave it to the content.
                if (abs(total.x) < abs(total.y) * 2f) return@awaitEachGesture
                c.consume()
                break
            }
            // Phase 2: ours. Follow the finger until it lifts.
            val tracker = VelocityTracker()
            tracker.addPosition(down.uptimeMillis, down.position)
            while (true) {
                val ev = awaitPointerEvent(PointerEventPass.Main)
                val c = ev.changes.firstOrNull { it.id == down.id } ?: return@awaitEachGesture
                tracker.addPosition(c.uptimeMillis, c.position)
                if (!c.pressed) {
                    c.consume()
                    val v = tracker.calculateVelocity().x
                    swipeTarget(currentIndex, count, total.x, v, distancePx, velocityPx)?.let { change(it) }
                    return@awaitEachGesture
                }
                total += c.positionChange()
                c.consume()
            }
        }
    }
}

/**
 * Slide the new tab in from the side it was swiped (or tapped) towards, so a
 * swipe visibly lands somewhere. Use with `AnimatedContent(targetState = tab)`.
 */
fun <T : Comparable<T>> AnimatedContentTransitionScope<T>.tabSlide(): ContentTransform {
    val forward = targetState > initialState
    val spec = tween<IntOffset>(TAB_SLIDE_MS)
    return (slideInHorizontally(spec) { w -> if (forward) w / 4 else -w / 4 } + fadeIn(tween(TAB_SLIDE_MS)))
        .togetherWith(slideOutHorizontally(spec) { w -> if (forward) -w / 4 else w / 4 } + fadeOut(tween(TAB_SLIDE_MS / 2)))
}

private val SWIPE_DISTANCE = 72.dp
private val SWIPE_VELOCITY = 600.dp // per second
private const val TAB_SLIDE_MS = 180
