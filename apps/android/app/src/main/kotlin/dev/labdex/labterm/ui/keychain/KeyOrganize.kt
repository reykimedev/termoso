package dev.labdex.labterm.ui.keychain

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.KeyItem
import dev.labdex.labterm.core.KeyOrganizeDraft
import dev.labdex.labterm.core.TagItem
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.TileColors
import kotlinx.coroutines.launch

/** Built-in key uses, in display order; anything else is a label the user added. */
val KEY_USES = listOf("ssh", "git", "sign", "auto")

/** Display name of a use; custom uses show as typed. */
fun keyUseLabel(u: String): String = when (u) {
    "ssh" -> str(R.string.key_use_ssh)
    "git" -> str(R.string.key_use_git)
    "sign" -> str(R.string.key_use_sign)
    "auto" -> str(R.string.key_use_auto)
    else -> u
}

/** The same accents the desktop uses for the built-in uses. */
fun keyUseColor(u: String): Color? = when (u) {
    "ssh" -> Color(0xFFF59A23)
    "git" -> Color(0xFF5AA9FF)
    "sign" -> Color(0xFFA97BF5)
    "auto" -> Color(0xFF3ECF8E)
    else -> null
}

/** "SSH login, Signing" for a key row. */
fun keyUsesLine(k: KeyItem): String = k.uses.joinToString(", ") { keyUseLabel(it) }

/**
 * Uses, tags, colour and notes of a key: the same fields as the desktop's "Used for, tags and
 * notes" section. Rust validates and saves (`organizeKey`); this only collects the input.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun KeyOrganizeDialog(
    repo: VaultRepository,
    key: KeyItem,
    onNotify: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var uses by remember { mutableStateOf(key.uses) }
    var custom by remember { mutableStateOf("") }
    var tagIds by remember { mutableStateOf(key.tagIds.toSet()) }
    var color by remember { mutableStateOf(key.color) }
    var notes by remember { mutableStateOf(key.notes) }
    var tags by remember { mutableStateOf<List<TagItem>>(emptyList()) }
    var newTag by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    LaunchedEffect(key.vaultId) {
        runCatching { repo.read { tags(key.vaultId) } }
            .onSuccess { tags = it }
            .onFailure { onNotify(it.userMessage()) }
    }
    fun toggleUse(u: String) {
        uses = if (u in uses) uses - u else uses + u
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.key_organize)) },
        text = {
            Column(
                Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(stringResource(R.string.key_used_for), style = MaterialTheme.typography.labelLarge)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    (KEY_USES + uses.filter { it !in KEY_USES }).forEach { u ->
                        FilterChip(selected = u in uses, onClick = { toggleUse(u) }, label = { Text(keyUseLabel(u)) })
                    }
                }
                OutlinedTextField(
                    value = custom,
                    onValueChange = { custom = it.take(32) },
                    label = { Text(stringResource(R.string.key_custom_use)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    trailingIcon = {
                        IconButton(
                            enabled = custom.isNotBlank(),
                            onClick = {
                                val u = custom.trim()
                                if (u.isNotEmpty() && uses.none { it.equals(u, ignoreCase = true) }) uses = uses + u
                                custom = ""
                            },
                        ) { Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.add)) }
                    },
                )

                Text(stringResource(R.string.tags), style = MaterialTheme.typography.labelLarge)
                if (tags.isEmpty()) {
                    Text(stringResource(R.string.no_tags_yet), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                tags.sortedBy { it.label.lowercase() }.forEach { tag ->
                    Row(
                        Modifier.fillMaxWidth().clickable { tagIds = tagIds.toggle(tag.id) },
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(checked = tag.id in tagIds, onCheckedChange = { tagIds = tagIds.toggle(tag.id) })
                        Text(tag.label)
                    }
                }
                OutlinedTextField(
                    value = newTag,
                    onValueChange = { newTag = it },
                    label = { Text(stringResource(R.string.new_tag)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    trailingIcon = {
                        IconButton(
                            enabled = newTag.isNotBlank(),
                            onClick = {
                                val label = newTag.trim()
                                newTag = ""
                                scope.launch {
                                    runCatching { repo.write { createTag(key.vaultId, label) } }
                                        .onSuccess { t -> tags = tags + t; tagIds = tagIds + t.id }
                                        .onFailure { onNotify(it.userMessage()) }
                                }
                            },
                        ) { Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.add_tag)) }
                    },
                )

                Text(stringResource(R.string.key_colour), style = MaterialTheme.typography.labelLarge)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    ColourSwatch(null, color == null) { color = null }
                    TileColors.palette.forEach { c -> ColourSwatch(c, TileColors.normalize(color) == c) { color = c } }
                }

                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it.take(4000) },
                    label = { Text(stringResource(R.string.notes)) },
                    minLines = 2,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    busy = true
                    scope.launch {
                        runCatching {
                            repo.write {
                                organizeKey(
                                    key.id,
                                    KeyOrganizeDraft(
                                        uses = uses,
                                        tagIds = tagIds.toList(),
                                        color = color,
                                        icon = key.icon,
                                        notes = notes,
                                    ),
                                )
                            }
                        }
                            .onSuccess { onDismiss() }
                            .onFailure { onNotify(it.userMessage()) }
                        busy = false
                    }
                },
            ) { Text(stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun ColourSwatch(hex: String?, on: Boolean, onClick: () -> Unit) {
    val fill = TileColors.parse(hex)
    val label = hex ?: stringResource(R.string.icon_colour_none)
    Box(
        Modifier
            .size(32.dp)
            .clip(CircleShape)
            .then(if (fill != null) Modifier.background(fill) else Modifier.border(1.dp, MaterialTheme.colorScheme.outlineVariant, CircleShape))
            .then(if (on) Modifier.border(3.dp, MaterialTheme.colorScheme.primary, CircleShape) else Modifier)
            .clickable(onClickLabel = label, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        when {
            fill == null -> Icon(Icons.Filled.Block, contentDescription = label, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
            on -> Icon(Icons.Filled.Check, contentDescription = label, tint = Color.White, modifier = Modifier.size(18.dp))
        }
    }
}
