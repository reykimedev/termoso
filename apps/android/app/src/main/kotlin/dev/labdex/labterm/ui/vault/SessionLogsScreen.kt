package dev.labdex.labterm.ui.vault

import android.content.ClipData
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PushPin
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.outlined.PushPin
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.SessionLogCard
import dev.labdex.labterm.core.StyledLine
import dev.labdex.labterm.core.TerminalPalette
import dev.labdex.labterm.core.terminalThemes
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.IconTile
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SubScreen
import dev.labdex.labterm.ui.hosts.ConfirmDialog
import dev.labdex.labterm.ui.sftp.formatSize
import dev.labdex.labterm.ui.shell.ShellViewModel
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.launch

/** Terminal recordings of the selected vault, newest first. */
@Composable
fun SessionLogsScreen(shell: ShellViewModel, onBack: () -> Unit, onOpen: (String) -> Unit, teamId: String? = null) {
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val vaults by shell.vaults.collectAsStateWithLifecycle()
    val selectedId by shell.selectedVaultId.collectAsStateWithLifecycle()
    val vault = vaults.firstOrNull { it.id == selectedId }
    val scope = rememberCoroutineScope()
    var items by remember { mutableStateOf<List<SessionLogCard>>(emptyList()) }
    var confirm by remember { mutableStateOf<SessionLogCard?>(null) }
    val teamVaultIds = if (teamId != null) vaults.filter { it.teamId == teamId }.map { it.id }.toSet() else null
    LaunchedEffect(revision, vault, teamVaultIds) {
        val keep: (SessionLogCard) -> Boolean = when {
            teamVaultIds != null -> { l -> l.vaultId in teamVaultIds }
            vault != null -> { l -> l.vaultId == vault.id }
            else -> return@LaunchedEffect
        }
        runCatching { shell.repo.read { sessionLogs() } }
            .onSuccess { items = it.filter(keep) }
            .onFailure { shell.notify(it.userMessage()) }
    }

    SubScreen(if (teamId != null) stringResource(R.string.team_recordings) else if (vault != null) stringResource(R.string.recordings, vault.name) else stringResource(R.string.recordings_2), onBack) { padding ->
        if (items.isEmpty()) {
            Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                EmptyState(
                    title = stringResource(R.string.no_recordings),
                    hint = stringResource(R.string.turn_on_settings_terminal_record_sessions_or_enable),
                    icon = Icons.Filled.Videocam,
                )
            }
            return@SubScreen
        }
        LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp)) {
            item {
                SectionCard {
                    items.forEachIndexed { i, l ->
                        if (i > 0) RowDivider()
                        ListRow(
                            title = l.label.ifBlank { l.target },
                            subtitle = logSubtitle(l),
                            leading = { IconTile(Icons.Filled.Videocam) },
                            modifier = Modifier.clickable { onOpen(l.id) },
                        ) {
                            IconButton(onClick = {
                                scope.launch {
                                    runCatching { shell.repo.write { annotateSessionLog(l.id, !l.pinned, null) } }
                                        .onSuccess { updated -> items = items.map { if (it.id == updated.id) updated else it } }
                                        .onFailure { shell.notify(it.userMessage()) }
                                }
                            }) {
                                Icon(
                                    if (l.pinned) Icons.Filled.PushPin else Icons.Outlined.PushPin,
                                    contentDescription = stringResource(if (l.pinned) R.string.unpin_recording else R.string.pin_recording),
                                    tint = if (l.pinned) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (l.mine) {
                                IconButton(onClick = { confirm = l }) {
                                    Icon(Icons.Filled.Delete, contentDescription = stringResource(R.string.delete), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    confirm?.let { l ->
        ConfirmDialog(
            title = stringResource(R.string.delete_recording),
            text = stringResource(R.string.removes_it_from_this_device_and_from_every),
            confirm = stringResource(R.string.delete),
            onConfirm = {
                confirm = null
                scope.launch {
                    runCatching { shell.repo.write { deleteSessionLog(l.id) } }
                        .onFailure { shell.notify(it.userMessage()) }
                }
            },
            onDismiss = { confirm = null },
        )
    }
}

fun logSubtitle(l: SessionLogCard): String {
    val time = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(l.startedAt))
    val duration = l.endedAt?.let { end -> formatDuration((end - l.startedAt) / 1000) }
    val who = when {
        !l.mine -> l.author ?: str(R.string.teammate)
        else -> null
    }
    val state = if (l.completed) null else str(R.string.recording)
    val pinned = if (l.pinned) str(R.string.pinned) else null
    return listOfNotNull(l.protocol.uppercase(), time, duration, formatSize(l.bytes), who, state, pinned).joinToString(" · ")
}

fun formatDuration(secs: Long): String = when {
    secs < 60 -> str(R.string.duration_s, secs)
    secs < 3600 -> str(R.string.duration_m, secs / 60)
    else -> str(R.string.duration_h_m, secs / 3600, (secs % 3600) / 60)
}

/** One recording replayed through a terminal: colours and attributes kept, remote output only. */
@Composable
fun SessionLogScreen(shell: ShellViewModel, logId: String, onBack: () -> Unit) {
    val clipboard = LocalClipboard.current.nativeClipboard
    val settings by shell.repo.settings.collectAsStateWithLifecycle()
    var card by remember { mutableStateOf<SessionLogCard?>(null) }
    var view by remember { mutableStateOf<RecordingView?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(logId, settings.terminalTheme) {
        runCatching {
            shell.repo.read {
                card = sessionLogs().firstOrNull { it.id == logId }
                val themes = runCatching { terminalThemesAll(null) }.getOrDefault(terminalThemes())
                val theme = themes.firstOrNull { it.id == settings.terminalTheme || it.name == settings.terminalTheme }
                    ?: themes.first()
                RecordingView(theme.palette, sessionLogLines(logId, theme.palette))
            }
        }
            .onSuccess { view = it }
            .onFailure { error = it.userMessage() }
    }

    SubScreen(
        card?.let { it.label.ifBlank { it.target } } ?: stringResource(R.string.recording_2),
        onBack,
        actions = {
            view?.let { v ->
                IconButton(onClick = { clipboard.setPrimaryClip(ClipData.newPlainText(null, v.plainText())); shell.notify(str(R.string.copied_2)) }) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = stringResource(R.string.copy))
                }
            }
        },
    ) { padding ->
        val v = view
        when {
            error != null -> Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                EmptyState(title = stringResource(R.string.could_not_open_recording), hint = error ?: "", icon = Icons.Filled.Videocam)
            }
            v == null -> Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
                CircularProgressIndicator()
            }
            else -> Box(Modifier.fillMaxSize().padding(padding).background(rgb(v.palette.background))) {
                val lines = remember(v) { v.lines.map { styledLine(it, v.palette) } }
                SelectionContainer {
                    LazyColumn(
                        Modifier.fillMaxSize().horizontalScroll(rememberScrollState()),
                        contentPadding = PaddingValues(12.dp),
                    ) {
                        items(lines.size) { i ->
                            Text(
                                lines[i],
                                color = rgb(v.palette.foreground),
                                fontFamily = FontFamily.Monospace,
                                fontSize = 12.sp,
                                lineHeight = 16.sp,
                                softWrap = false,
                            )
                        }
                    }
                }
            }
        }
    }
}

/** A replayed recording and the palette its colours were resolved with. */
class RecordingView(val palette: TerminalPalette, val lines: List<StyledLine>) {
    fun plainText(): String = lines.joinToString("\n") { l -> l.spans.joinToString("") { it.text } }
}

private const val SPAN_BOLD = 1
private const val SPAN_ITALIC = 1 shl 1
private const val SPAN_UNDERLINE = 1 shl 2
private const val SPAN_STRIKEOUT = 1 shl 3

private fun rgb(v: UInt): Color = Color(0xFF000000.toInt() or v.toInt())

/** One replayed line as styled text; the default background is left to the screen. */
fun styledLine(line: StyledLine, palette: TerminalPalette): AnnotatedString = buildAnnotatedString {
    for (s in line.spans) {
        val f = s.flags.toInt()
        val decorations = buildList {
            if (f and SPAN_UNDERLINE != 0) add(TextDecoration.Underline)
            if (f and SPAN_STRIKEOUT != 0) add(TextDecoration.LineThrough)
        }
        val style = SpanStyle(
            color = rgb(s.fg),
            background = if (s.bg == palette.background) Color.Unspecified else rgb(s.bg),
            fontWeight = if (f and SPAN_BOLD != 0) FontWeight.Bold else null,
            fontStyle = if (f and SPAN_ITALIC != 0) FontStyle.Italic else null,
            textDecoration = if (decorations.isEmpty()) null else TextDecoration.combine(decorations),
        )
        withStyle(style) { append(s.text) }
    }
}
