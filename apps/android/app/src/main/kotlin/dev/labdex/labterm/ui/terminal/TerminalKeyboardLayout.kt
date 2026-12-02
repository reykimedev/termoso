package dev.labdex.labterm.ui.terminal

import dev.labdex.labterm.core.SpecialKey

/** Letter layout of Labterm's own terminal keyboard (stored as `keyboardLayout`). */
enum class KbLayout(val id: String) {
    US("us"),
    CH("ch"),
    ;

    companion object {
        fun of(id: String): KbLayout = entries.firstOrNull { it.id == id } ?: US
    }
}

/** What the keyboard shows below its fixed special-key row. */
enum class KbLayer { LETTERS, SYMBOLS, FUNCTIONS }

/** What a key does. Hold and swipe-up use a second action. */
sealed interface KbAction {
    /** Typed text; the keyboard's shift upper-cases single letters. */
    data class Text(val text: String) : KbAction

    data class Key(val key: SpecialKey, val shift: Boolean = false) : KbAction

    /** One-tap Ctrl+letter, whatever the sticky modifiers say. */
    data class Ctrl(val letter: Char) : KbAction

    /** Bytes sent as they are (tmux prefix chords). */
    data class Raw(val text: String) : KbAction

    data class Mod(val which: StickyMod) : KbAction

    data class Layer(val to: KbLayer) : KbAction

    /** Spacing only, so a shorter letter row sits centred under the longer one. */
    data object Gap : KbAction
}

enum class KbKeyStyle { CHAR, FUNCTION }

data class KbKey(
    val label: String,
    val action: KbAction,
    /** Sent on hold or swipe up; [holdLabel] is the small corner label. */
    val hold: KbAction? = null,
    val holdLabel: String? = null,
    val weight: Float = 1f,
    val style: KbKeyStyle = KbKeyStyle.CHAR,
    /** Small caption under the label (what a chord does). */
    val caption: String? = null,
    /** Repeats while held (backspace, arrows); such keys have no hold action. */
    val repeats: Boolean = false,
    /** Space bar: a sideways drag moves the cursor. */
    val cursorDrag: Boolean = false,
    /** Second key stacked under this one at half height (↑ over ↓). */
    val below: KbKey? = null,
)

/**
 * Key sizes in dp. Letter rows are [charHeight]; the special row and the 12-key number and
 * F-key rows are [slimHeight].
 */
data class KbMetrics(val charHeight: Int, val slimHeight: Int, val rowGap: Int, val keyGap: Int)

/** The rows the keyboard draws, top to bottom. */
data class KbRows(val special: List<KbKey>, val rows: List<List<KbKey>>)

object TerminalKeyboardLayout {
    // Shell symbols on the letters, in the same place for every layout so switching layout
    // doesn't move | \ { } $. The last entries only exist on the Swiss rows (ü ö ä).
    private val ROW1_SYMBOLS = listOf("`", "~", "|", "\\", "{", "}", "[", "]", "<", ">", "è")
    private val ROW2_SYMBOLS = listOf("@", "#", "$", "%", "^", "&", "*", "(", ")", "é", "à")
    private val ROW3_SYMBOLS = listOf("_", ":", ";", "'", "\"", "!", "?")

    private val LETTERS = mapOf(
        KbLayout.US to listOf("qwertyuiop", "asdfghjkl", "zxcvbnm"),
        KbLayout.CH to listOf("qwertzuiopü", "asdfghjklöä", "yxcvbnm"),
    )

    private val NUMBERS = listOf("1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "-", "=")
    val F_KEYS = listOf(
        SpecialKey.F1, SpecialKey.F2, SpecialKey.F3, SpecialKey.F4, SpecialKey.F5, SpecialKey.F6,
        SpecialKey.F7, SpecialKey.F8, SpecialKey.F9, SpecialKey.F10, SpecialKey.F11, SpecialKey.F12,
    )

    /** What Ctrl+letter does in a shell, shown on the letters while Ctrl is armed. */
    val CTRL_HINTS = mapOf(
        'a' to "home", 'b' to "tmux", 'c' to "intr", 'd' to "eof", 'e' to "end", 'k' to "kill→",
        'l' to "clear", 'r' to "search", 'u' to "kill", 'w' to "del wd", 'z' to "susp",
    )

    private fun fn(label: String, action: KbAction, weight: Float = 1f, hold: KbAction? = null, holdLabel: String? = null) =
        KbKey(label, action, hold = hold, holdLabel = holdLabel, weight = weight, style = KbKeyStyle.FUNCTION)

    private fun key(k: SpecialKey, label: String, shift: Boolean = false, repeats: Boolean = false) =
        KbKey(label, KbAction.Key(k, shift), style = KbKeyStyle.FUNCTION, repeats = repeats)

    private fun char(c: String, hold: String? = null) =
        KbKey(c, KbAction.Text(c), hold = hold?.let { KbAction.Text(it) }, holdLabel = hold)

    private fun letterRow(letters: String, symbols: List<String>): List<KbKey> =
        letters.mapIndexed { i, c -> char(c.toString(), symbols.getOrNull(i)) }

    fun rows(layout: KbLayout, layer: KbLayer, compact: Boolean): KbRows {
        val special = listOf(
            fn("esc", KbAction.Key(SpecialKey.ESCAPE), hold = KbAction.Text("`"), holdLabel = "`"),
            fn("tab", KbAction.Key(SpecialKey.TAB), hold = KbAction.Key(SpecialKey.TAB, shift = true), holdLabel = "⇧tab"),
            fn("ctrl", KbAction.Mod(StickyMod.CTRL)),
            fn("alt", KbAction.Mod(StickyMod.ALT)),
            key(SpecialKey.HOME, "home"),
            key(SpecialKey.END, "end"),
            key(SpecialKey.PAGE_UP, "pgup", repeats = true),
            key(SpecialKey.PAGE_DOWN, "pgdn", repeats = true),
            if (layer == KbLayer.FUNCTIONS) fn("abc", KbAction.Layer(KbLayer.LETTERS)) else fn("⋯", KbAction.Layer(KbLayer.FUNCTIONS)),
        )
        val rows = mutableListOf<List<KbKey>>()
        when (layer) {
            KbLayer.LETTERS -> {
                if (!compact) {
                    rows += NUMBERS.mapIndexed { i, n ->
                        KbKey(n, KbAction.Text(n), hold = KbAction.Key(F_KEYS[i]), holdLabel = "F${i + 1}")
                    }
                }
                val (r1, r2, r3) = LETTERS.getValue(layout)
                val gap = if (r2.length < r1.length) listOf(KbKey("", KbAction.Gap, weight = 0.5f)) else emptyList()
                rows += letterRow(r1, ROW1_SYMBOLS)
                rows += gap + letterRow(r2, ROW2_SYMBOLS) + gap
                rows += listOf(fn("⇧", KbAction.Mod(StickyMod.SHIFT), weight = 1.5f)) +
                    letterRow(r3, ROW3_SYMBOLS) +
                    KbKey("⌫", KbAction.Key(SpecialKey.BACKSPACE), weight = 1.5f, style = KbKeyStyle.FUNCTION, repeats = true)
            }
            KbLayer.SYMBOLS -> {
                rows += "1234567890".map { char(it.toString()) }
                rows += listOf("~", "|", "-", "/", "\\", "$", "&", "*", "(", ")").map { char(it) }
                rows += listOf("!", "@", "#", "%", "^", "_", "=", "+", ":", ";").map { char(it) }
                rows += listOf("`", "'", "\"", "<", ">", "[", "]", "{", "}", "?").map { char(it) } +
                    KbKey("⌫", KbAction.Key(SpecialKey.BACKSPACE), weight = 1.5f, style = KbKeyStyle.FUNCTION, repeats = true)
            }
            KbLayer.FUNCTIONS -> {
                rows += F_KEYS.mapIndexed { i, k -> key(k, "F${i + 1}") }
                rows += listOf(
                    key(SpecialKey.INSERT, "ins"),
                    key(SpecialKey.DELETE, "del", repeats = true),
                    key(SpecialKey.TAB, "⇧tab", shift = true),
                    ctrl('a', "home"),
                    ctrl('e', "end"),
                    ctrl('u', "kill"),
                )
                rows += listOf(ctrl('c', "intr"), ctrl('d', "eof"), ctrl('z', "susp"), ctrl('l', "clear"), ctrl('r', "search"), ctrl('w', "del wd"))
                rows += listOf("%" to "split |", "\"" to "split –", "o" to "next pane", "c" to "new win", "n" to "next win", "d" to "detach")
                    .map { (c, what) -> KbKey("^B $c", KbAction.Raw("\u0002$c"), style = KbKeyStyle.FUNCTION, caption = what) }
            }
        }
        rows += listOf(
            if (layer == KbLayer.SYMBOLS) fn("abc", KbAction.Layer(KbLayer.LETTERS), weight = 1.3f) else fn("?123", KbAction.Layer(KbLayer.SYMBOLS), weight = 1.3f),
            char("~"),
            char("/"),
            KbKey(
                if (layout == KbLayout.CH) "space · CH" else "space · US",
                KbAction.Text(" "),
                weight = 3f,
                style = KbKeyStyle.FUNCTION,
                cursorDrag = true,
            ),
            key(SpecialKey.LEFT, "←", repeats = true),
            key(SpecialKey.UP, "↑", repeats = true).copy(below = key(SpecialKey.DOWN, "↓", repeats = true)),
            key(SpecialKey.RIGHT, "→", repeats = true),
            KbKey("⏎", KbAction.Key(SpecialKey.ENTER), weight = 1.3f, style = KbKeyStyle.FUNCTION),
        )
        return KbRows(special, rows)
    }

    private fun ctrl(letter: Char, what: String) =
        KbKey("^${letter.uppercaseChar()}", KbAction.Ctrl(letter), style = KbKeyStyle.FUNCTION, caption = what)

    /**
     * Key sizes for a screen [screenHeightDp] tall. Keys stay at least 36 dp tall on a phone
     * held upright; a short screen (landscape) gets slimmer keys so the terminal keeps room.
     */
    fun metrics(screenHeightDp: Int): KbMetrics = when {
        screenHeightDp < 500 -> KbMetrics(charHeight = 30, slimHeight = 26, rowGap = 3, keyGap = 4)
        else -> KbMetrics(charHeight = 36, slimHeight = 30, rowGap = 4, keyGap = 4)
    }

    /** Total height of [rows] drawn with [m], without the keyboard's outer padding. */
    fun height(rows: KbRows, m: KbMetrics): Int {
        val heights = listOf(m.slimHeight) + rows.rows.map { if (isSlim(it)) m.slimHeight else m.charHeight }
        return heights.sum() + m.rowGap * (heights.size - 1)
    }

    /** The 12-key number and F-key rows are slimmer than the letter rows. */
    fun isSlim(row: List<KbKey>): Boolean = row.size >= 12

    /** Text a letter key types under the keyboard's own shift (Ctrl+letter stays lower case). */
    fun shifted(text: String, shift: Boolean): String =
        if (shift && text.length == 1 && text[0].isLetter()) text.uppercase() else text
}
