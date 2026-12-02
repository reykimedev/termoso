package dev.labdex.labterm.ui.terminal

import android.os.SystemClock
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.labdex.labterm.core.KeyMods
import dev.labdex.labterm.core.SpecialKey

private val KbKeyShape = RoundedCornerShape(7.dp)
/** Hold this long for a key's second symbol (or for auto-repeat to start). */
private const val HOLD_MS = 380L
private const val REPEAT_MS = 55L
/** Two taps on ctrl/alt/shift within this window lock the modifier. */
private const val LOCK_TAP_MS = 350L

private enum class ModState { OFF, ONCE, LOCKED }

/**
 * Labterm's own terminal keyboard, drawn in place of the system keyboard when the user opts in
 * (Settings → Keyboard & gestures). Keys go straight to [controller], so nothing typed in the
 * terminal passes through a keyboard app.
 *
 * Ctrl and Alt share the controller's sticky flags with the key panel; a double tap locks them
 * until tapped again. Shift is the keyboard's own and only changes letters.
 */
@Composable
fun TerminalKeyboard(
    controller: TerminalController,
    layout: KbLayout,
    compact: Boolean,
    onKeyPressed: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var layer by rememberSaveable { mutableStateOf(KbLayer.LETTERS) }
    var shift by remember { mutableStateOf(ModState.OFF) }
    var ctrlLocked by remember { mutableStateOf(false) }
    var altLocked by remember { mutableStateOf(false) }
    val lastModTap = remember { mutableMapOf<StickyMod, Long>() }
    val rows = remember(layout, layer, compact) { TerminalKeyboardLayout.rows(layout, layer, compact) }
    val metrics = TerminalKeyboardLayout.metrics(LocalConfiguration.current.screenHeightDp)

    fun afterKey() {
        if (shift == ModState.ONCE) shift = ModState.OFF
        // The controller drops its sticky flags after every key; a locked one comes straight back.
        if (ctrlLocked) controller.ctrl = true
        if (altLocked) controller.alt = true
    }

    fun tapMod(which: StickyMod) {
        val now = SystemClock.uptimeMillis()
        val quick = now - (lastModTap[which] ?: 0L) < LOCK_TAP_MS
        lastModTap[which] = now
        when (which) {
            StickyMod.SHIFT -> shift = when {
                shift == ModState.LOCKED -> ModState.OFF
                shift == ModState.ONCE && quick -> ModState.LOCKED
                shift == ModState.ONCE -> ModState.OFF
                else -> ModState.ONCE
            }
            StickyMod.CTRL -> when {
                ctrlLocked -> { ctrlLocked = false; controller.ctrl = false }
                controller.ctrl && quick -> { ctrlLocked = true }
                else -> { controller.ctrl = !controller.ctrl }
            }
            StickyMod.ALT -> when {
                altLocked -> { altLocked = false; controller.alt = false }
                controller.alt && quick -> { altLocked = true }
                else -> { controller.alt = !controller.alt }
            }
        }
    }

    fun fire(action: KbAction) {
        onKeyPressed()
        when (action) {
            is KbAction.Text -> {
                // Ctrl+letter stays lower case so it encodes as the control byte.
                controller.sendText(TerminalKeyboardLayout.shifted(action.text, shift != ModState.OFF && !controller.ctrl))
                afterKey()
            }
            is KbAction.Key -> {
                controller.sendKey(action.key, KeyMods(ctrl = false, alt = false, shift = action.shift))
                afterKey()
            }
            is KbAction.Ctrl -> {
                controller.sendText(action.letter.toString(), KeyMods(ctrl = true, alt = false, shift = false))
                afterKey()
            }
            is KbAction.Raw -> {
                controller.sendText(action.text)
                afterKey()
            }
            is KbAction.Mod -> tapMod(action.which)
            is KbAction.Layer -> layer = action.to
            KbAction.Gap -> Unit
        }
    }

    fun state(key: KbKey): ModState {
        val mod = (key.action as? KbAction.Mod)?.which ?: return ModState.OFF
        return when (mod) {
            StickyMod.SHIFT -> shift
            StickyMod.CTRL -> if (ctrlLocked) ModState.LOCKED else if (controller.ctrl) ModState.ONCE else ModState.OFF
            StickyMod.ALT -> if (altLocked) ModState.LOCKED else if (controller.alt) ModState.ONCE else ModState.OFF
        }
    }

    val ctrlArmed = controller.ctrl
    val upper = shift != ModState.OFF && !ctrlArmed
    Column(
        modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .padding(start = 3.dp, end = 3.dp, top = 2.dp, bottom = 4.dp),
        verticalArrangement = Arrangement.spacedBy(metrics.rowGap.dp),
    ) {
        val gap = metrics.keyGap.dp
        KeyRowOf(rows.special, metrics.slimHeight.dp, gap) { k -> KbKeyView(k, state(k), ctrlArmed, upper, slim = true, ::fire) }
        rows.rows.forEach { row ->
            val slim = TerminalKeyboardLayout.isSlim(row)
            val height = if (slim) metrics.slimHeight.dp else metrics.charHeight.dp
            KeyRowOf(row, height, gap) { k -> KbKeyView(k, state(k), ctrlArmed, upper, slim, ::fire) }
        }
    }
}

@Composable
private fun KeyRowOf(row: List<KbKey>, height: Dp, gap: Dp, content: @Composable (KbKey) -> Unit) {
    Row(Modifier.fillMaxWidth().height(height), horizontalArrangement = Arrangement.spacedBy(gap)) {
        row.forEach { k ->
            val below = k.below
            Box(Modifier.weight(k.weight).fillMaxSize()) {
                if (below != null) {
                    // ↑ over ↓: two half-height keys in one slot, like a laptop's arrow cluster.
                    Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Box(Modifier.weight(1f).fillMaxWidth()) { content(k.copy(below = null)) }
                        Box(Modifier.weight(1f).fillMaxWidth()) { content(below) }
                    }
                } else {
                    content(k)
                }
            }
        }
    }
}

@Composable
private fun KbKeyView(
    key: KbKey,
    mod: ModState,
    ctrlArmed: Boolean,
    upper: Boolean,
    slim: Boolean,
    fire: (KbAction) -> Unit,
) {
    if (key.action == KbAction.Gap) return
    val colors = MaterialTheme.colorScheme
    var pressed by remember { mutableStateOf(false) }
    val currentKey by rememberUpdatedState(key)
    val currentRun by rememberUpdatedState(fire)
    val density = LocalDensity.current
    val swipePx = with(density) { 18.dp.toPx() }
    val cursorStepPx = with(density) { 14.dp.toPx() }

    val letter = (key.action as? KbAction.Text)?.text?.singleOrNull()?.takeIf { it.isLetter() }
    val ctrlHint = if (ctrlArmed && letter != null) TerminalKeyboardLayout.CTRL_HINTS[letter.lowercaseChar()] else null
    val dimmed = ctrlArmed && letter != null && ctrlHint == null
    val label = if (letter != null && upper) key.label.uppercase() else key.label

    val background = when {
        mod == ModState.LOCKED -> colors.primary
        mod == ModState.ONCE -> colors.primary.copy(alpha = 0.22f)
        pressed -> colors.surfaceContainerHighest
        key.style == KbKeyStyle.FUNCTION -> colors.surfaceContainerHigh.copy(alpha = 0.7f)
        else -> colors.surfaceContainerHigh
    }
    val foreground = when (mod) {
        ModState.LOCKED -> colors.onPrimary
        ModState.ONCE -> colors.primary
        ModState.OFF -> colors.onSurface
    }

    Box(
        Modifier
            .fillMaxSize()
            .clip(KbKeyShape)
            .background(background)
            .alpha(if (dimmed) 0.45f else 1f)
            .semantics { contentDescription = key.label }
            .pointerInput(Unit) {
                awaitEachGesture {
                    val down = awaitFirstDown()
                    down.consume()
                    val k = currentKey
                    val hold = k.hold
                    pressed = true
                    try {
                        var done = false
                        var steps = 0
                        if (k.repeats) {
                            currentRun(k.action)
                            done = true
                        }
                        var wait = HOLD_MS
                        while (true) {
                            val event = withTimeoutOrNull(wait) { awaitPointerEvent() }
                            if (event == null) {
                                when {
                                    k.repeats -> { currentRun(k.action); wait = REPEAT_MS }
                                    !done && hold != null -> { currentRun(hold); done = true; wait = Long.MAX_VALUE }
                                    else -> { wait = Long.MAX_VALUE }
                                }
                                continue
                            }
                            val change = event.changes.firstOrNull { it.id == down.id } ?: break
                            if (!change.pressed) {
                                if (!done) currentRun(k.action)
                                break
                            }
                            val dx = change.position.x - down.position.x
                            val dy = change.position.y - down.position.y
                            if (k.cursorDrag) {
                                // Space bar trackpad: one arrow per step travelled.
                                val target = (dx / cursorStepPx).toInt()
                                while (steps < target) { steps++; currentRun(KbAction.Key(SpecialKey.RIGHT)); done = true }
                                while (steps > target) { steps--; currentRun(KbAction.Key(SpecialKey.LEFT)); done = true }
                            } else if (!done && hold != null && -dy > swipePx) {
                                currentRun(hold)
                                done = true
                                wait = Long.MAX_VALUE
                            }
                            change.consume()
                        }
                    } finally {
                        pressed = false
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        // The hold symbol, the label and the caption each get their own line, so they never
        // draw over each other on a narrow key. While Ctrl is armed its hint replaces both
        // extras, which keeps a letter key at two lines.
        val top = if (ctrlHint == null) key.holdLabel else null
        val bottom = ctrlHint ?: key.caption
        val mono = FontFamily.Monospace
        // Keys have a fixed height, so their text ignores the system font scale (as keyboard
        // apps do); a larger font setting would otherwise push the lines off the key.
        fun kbSp(size: Float) = (size / density.fontScale).sp
        val labelSize = kbSp(
            when {
                key.style == KbKeyStyle.CHAR -> if (slim || top != null) 15f else 17f
                label.length <= 2 -> 14f
                label.length <= 4 -> 12f
                else -> 11f
            },
        )
        val smallSize = kbSp(8f)
        val smallLine = kbSp(9f)
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
            top?.let {
                Text(
                    it,
                    color = colors.onSurfaceVariant,
                    fontFamily = mono,
                    fontSize = smallSize,
                    lineHeight = smallLine,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Clip,
                )
            }
            Text(
                label,
                color = foreground,
                fontFamily = mono,
                fontSize = labelSize,
                lineHeight = labelSize * 1.15f,
                fontWeight = if (key.style == KbKeyStyle.FUNCTION) FontWeight.SemiBold else FontWeight.Normal,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.Clip,
            )
            bottom?.let {
                Text(
                    it,
                    color = if (ctrlHint != null) colors.primary else colors.onSurfaceVariant,
                    fontSize = smallSize,
                    lineHeight = smallLine,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Clip,
                )
            }
        }
    }
}

/** Separates the scrolling suggestions from the fixed tool buttons, so chips never run under them. */
@Composable
fun KeyboardToolDivider() {
    VerticalDivider(Modifier.height(20.dp).padding(horizontal = 2.dp), color = MaterialTheme.colorScheme.outlineVariant)
}

/** An icon button at the right end of the suggestion strip while [TerminalKeyboard] is shown. */
@Composable
fun KeyboardTool(icon: ImageVector, label: String, onClick: () -> Unit) {
    Box(
        Modifier
            .size(width = 34.dp, height = AUTOCOMPLETE_STRIP_HEIGHT)
            .clip(KbKeyShape)
            .clickable(onClickLabel = label, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = label, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(20.dp))
    }
}
