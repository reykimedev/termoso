package dev.labdex.labterm.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R

/** Red "Admin" chip on sessions opened with "Connect as admin" and on admin credentials. */
@Composable
fun AdminChip(modifier: Modifier = Modifier) {
    val bg = MaterialTheme.colorScheme.error
    val fg = MaterialTheme.colorScheme.onError
    Row(
        modifier
            .background(bg, RoundedCornerShape(50))
            .padding(start = 4.dp, end = 7.dp, top = 1.dp, bottom = 1.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Icon(Icons.Filled.AdminPanelSettings, contentDescription = null, tint = fg, modifier = Modifier.size(12.dp))
        Text(
            stringResource(R.string.admin),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = fg,
        )
    }
}
