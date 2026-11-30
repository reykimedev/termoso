package dev.labdex.labterm.ui.components

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.em

/**
 * Initials centred in a tile. A plain Text inherits the theme's body line
 * height (24sp), which is taller than a small tile and pushes the letters off
 * centre; this trims the line box to the glyphs and sizes them in dp so the
 * system font scale cannot overflow the tile.
 */
@Composable
fun TileText(text: String, color: Color, fontSize: Dp, modifier: Modifier = Modifier, fontWeight: FontWeight = FontWeight.Bold) {
    val sp = with(LocalDensity.current) { fontSize.toSp() }
    Text(
        text,
        modifier = modifier,
        color = color,
        maxLines = 1,
        softWrap = false,
        style = TextStyle(fontSize = sp, fontWeight = fontWeight).centredInTile(),
    )
}

/** [style] with its line box trimmed to the glyphs and centred, for text inside a tile. */
fun TextStyle.centredInTile(): TextStyle = merge(
    TextStyle(
        lineHeight = 1.em,
        textAlign = TextAlign.Center,
        platformStyle = PlatformTextStyle(includeFontPadding = false),
        lineHeightStyle = LineHeightStyle(LineHeightStyle.Alignment.Center, LineHeightStyle.Trim.Both),
    ),
)
