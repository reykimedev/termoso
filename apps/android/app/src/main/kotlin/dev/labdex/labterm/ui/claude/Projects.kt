package dev.labdex.labterm.ui.claude

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import dev.labdex.labterm.R
import dev.labdex.labterm.core.ClaudeSessionItem
import dev.labdex.labterm.core.HostItem
import dev.labdex.labterm.core.ProjectDraft
import dev.labdex.labterm.core.ProjectItem
import dev.labdex.labterm.core.ProjectSessionsItem
import dev.labdex.labterm.core.ProjectsView
import dev.labdex.labterm.core.ProjectsViewListener
import dev.labdex.labterm.core.PromptRequest
import dev.labdex.labterm.core.claudeSessionAttachCommand
import dev.labdex.labterm.data.PendingPrompt
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.components.EmptyState
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.terminal.PromptDialog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// Claude Code projects (docs/CLAUDE_CODE.md): folders on hosts where Claude Code runs in tmux.
// The list lives on the Hosts screen's Projects tab; a project's screen lists its sessions and
// opens them in a normal terminal session by typing the tmux or `claude attach` command.

/** A session's state in a few words, and whether it waits for the user. */
@Composable
internal fun sessionStatus(s: ClaudeSessionItem): Pair<String, Boolean> = when {
    !s.claude && s.kind == "tmux" -> stringResource(R.string.claude_state_ended) to false
    s.needsYou -> stringResource(
        when (s.waitingFor) {
            "permission prompt" -> R.string.claude_state_approval
            "input needed" -> R.string.claude_state_answer
            else -> R.string.claude_state_you
        },
    ) to true
    s.status == "busy" || s.state == "working" -> stringResource(R.string.claude_state_working) to false
    s.state == "done" -> stringResource(R.string.claude_state_done) to false
    s.state == "failed" -> stringResource(R.string.claude_state_failed) to false
    s.state == "stopped" -> stringResource(R.string.claude_state_stopped) to false
    s.status == "idle" -> stringResource(R.string.claude_state_idle) to false
    else -> stringResource(R.string.claude_state_running) to false
}

/**
 * The Hosts screen's Projects tab: the vault's Claude Code projects, filtered
 * by [query]. A tap opens the project's sessions; the menu edits or removes.
 */
@Composable
fun ProjectsList(
    shell: ShellViewModel,
    query: String,
    padding: PaddingValues,
    editorOpen: Boolean,
    onEditorClosed: () -> Unit,
    onOpen: (String) -> Unit,
    onNew: () -> Unit,
) {
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    var projects by remember { mutableStateOf<List<ProjectItem>>(emptyList()) }
    var editing by remember { mutableStateOf<ProjectItem?>(null) }
    var deleting by remember { mutableStateOf<ProjectItem?>(null) }
    val scope = rememberCoroutineScope()
    LaunchedEffect(revision, vaultId) {
        val v = vaultId ?: return@LaunchedEffect
        runCatching { shell.repo.read { this.projects(v) } }
            .onSuccess { projects = it }
            .onFailure { shell.notify(it.userMessage()) }
    }
    if (editorOpen) ProjectEditDialog(shell, null, onClose = onEditorClosed)
    editing?.let { p -> ProjectEditDialog(shell, p, onClose = { editing = null }) }
    deleting?.let { p ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text(stringResource(R.string.project_delete_title, p.label)) },
            text = { Text(stringResource(R.string.project_delete_text)) },
            confirmButton = {
                TextButton(onClick = {
                    deleting = null
                    scope.launch {
                        runCatching { shell.repo.write { projectDelete(p.id) } }
                            .onFailure { shell.notify(it.userMessage()) }
                    }
                }) { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    val q = query.trim().lowercase()
    val shown = projects.filter { p ->
        q.isEmpty() || listOf(p.label, p.path, p.hostLabel ?: "").joinToString(" ").lowercase().contains(q)
    }
    if (shown.isEmpty()) {
        Box(Modifier.fillMaxSize().padding(padding), contentAlignment = Alignment.Center) {
            EmptyState(
                title = stringResource(if (q.isEmpty()) R.string.projects_none else R.string.projects_no_match),
                hint = if (q.isEmpty()) stringResource(R.string.projects_none_hint) else "",
                icon = Icons.Filled.Terminal,
                action = if (q.isEmpty()) {
                    { Button(onClick = onNew) { Text(stringResource(R.string.project_new)) } }
                } else {
                    null
                },
            )
        }
        return
    }
    LazyColumn(Modifier.fillMaxSize().padding(padding), contentPadding = PaddingValues(16.dp)) {
        item(key = "projects") {
            SectionCard {
                shown.forEachIndexed { i, p ->
                    if (i > 0) RowDivider()
                    var menu by remember(p.id) { mutableStateOf(false) }
                    ListRow(
                        title = p.label,
                        subtitle = "${p.hostLabel ?: stringResource(R.string.project_missing_host)} · ${p.path}",
                        leading = { Icon(Icons.Filled.Terminal, contentDescription = null, tint = MaterialTheme.colorScheme.primary) },
                        modifier = Modifier.clickable { onOpen(p.id) },
                        trailing = {
                            Box {
                                IconButton(onClick = { menu = true }) {
                                    Icon(Icons.Filled.MoreVert, contentDescription = stringResource(R.string.edit))
                                }
                                DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
                                    DropdownMenuItem(text = { Text(stringResource(R.string.edit)) }, onClick = { menu = false; editing = p })
                                    DropdownMenuItem(
                                        text = { Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error) },
                                        onClick = { menu = false; deleting = p },
                                    )
                                }
                            }
                        },
                    )
                }
            }
        }
    }
}

/** Add ([project] null) or edit a project: host, folder, name. */
@Composable
fun ProjectEditDialog(shell: ShellViewModel, project: ProjectItem?, onClose: () -> Unit) {
    val vaultId by shell.selectedVaultId.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    var hosts by remember { mutableStateOf<List<HostItem>>(emptyList()) }
    var hostId by remember { mutableStateOf(project?.hostId) }
    var path by remember { mutableStateOf(project?.path ?: "") }
    var label by remember { mutableStateOf(project?.label ?: "") }
    var hostMenu by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    LaunchedEffect(vaultId) {
        val v = project?.vaultId ?: vaultId ?: return@LaunchedEffect
        runCatching { shell.repo.read { this.hosts(v) } }
            .onSuccess { list -> hosts = list.filter { it.protocol == "ssh" } }
    }
    val host = hosts.firstOrNull { it.id == hostId }
    AlertDialog(
        onDismissRequest = onClose,
        title = { Text(stringResource(if (project == null) R.string.project_new else R.string.project_edit)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Box {
                    OutlinedTextField(
                        value = host?.let { it.label.ifBlank { it.address } } ?: "",
                        onValueChange = {},
                        readOnly = true,
                        label = { Text(stringResource(R.string.project_host)) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    // The read-only field swallows taps; this layer opens the menu.
                    Box(Modifier.matchParentSize().clickable { hostMenu = true })
                    DropdownMenu(expanded = hostMenu, onDismissRequest = { hostMenu = false }) {
                        hosts.forEach { h ->
                            DropdownMenuItem(
                                text = { Text(h.label.ifBlank { h.address }) },
                                onClick = { hostId = h.id; hostMenu = false },
                            )
                        }
                    }
                }
                OutlinedTextField(
                    value = path,
                    onValueChange = { path = it },
                    label = { Text(stringResource(R.string.project_folder)) },
                    placeholder = { Text("~/src/app") },
                    supportingText = { Text(stringResource(R.string.project_folder_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text(stringResource(R.string.project_name)) },
                    placeholder = { Text(stringResource(R.string.project_name_hint)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            TextButton(
                enabled = !saving && hostId != null && path.isNotBlank(),
                onClick = {
                    saving = true
                    scope.launch {
                        val draft = ProjectDraft(project?.id, label, hostId ?: "", path, project?.notes ?: "")
                        runCatching { shell.repo.write { projectSave(draft) } }
                            .onSuccess { onClose() }
                            .onFailure { shell.notify(it.userMessage()) }
                        saving = false
                    }
                },
            ) { Text(stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(onClick = onClose) { Text(stringResource(R.string.cancel)) } },
    )
}

/** Rust reader callbacks (SSH connecting, prompts) as flows for the UI. */
private class ProjectsBridge : ProjectsViewListener {
    private val _prompt = MutableStateFlow<PendingPrompt?>(null)
    val prompt: StateFlow<PendingPrompt?> = _prompt.asStateFlow()

    override fun onConnecting(detail: String) = Unit

    override fun onPrompt(promptId: ULong, request: PromptRequest) {
        _prompt.value = PendingPrompt(promptId, request)
    }

    fun answered(id: ULong) = _prompt.update { if (it?.id == id) null else it }
}

private const val POLL_MS = 10_000L

/**
 * One project's Claude Code sessions. Reads every 10 seconds only while the
 * screen is in front, keeps one SSH connection while open, and closes it on
 * leave. New session and a tap on a session open a terminal via [onRun].
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProjectScreen(
    shell: ShellViewModel,
    projectId: String,
    onBack: () -> Unit,
    /** Open a terminal on the host and type the command once it is connected. */
    onRun: (hostId: String, vaultId: String, command: String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val bridge = remember(projectId) { ProjectsBridge() }
    var project by remember { mutableStateOf<ProjectItem?>(null) }
    var view by remember(projectId) { mutableStateOf<ProjectsView?>(null) }
    var data by remember(projectId) { mutableStateOf<ProjectSessionsItem?>(null) }
    var error by remember(projectId) { mutableStateOf<String?>(null) }
    var reading by remember { mutableStateOf(false) }
    var refresh by remember { mutableIntStateOf(0) }
    var editing by remember { mutableStateOf(false) }
    val prompt by bridge.prompt.collectAsStateWithLifecycle()
    val revision by shell.repo.revision.collectAsStateWithLifecycle()
    val lifecycle = LocalLifecycleOwner.current.lifecycle

    LaunchedEffect(projectId, revision) {
        val vault = shell.selectedVaultId.value ?: return@LaunchedEffect
        runCatching { shell.repo.read { projects(vault) } }
            .onSuccess { all -> all.firstOrNull { it.id == projectId }?.let { project = it } ?: onBack() }
    }
    DisposableEffect(projectId) {
        CoroutineScope(Dispatchers.IO).launch {
            runCatching { shell.repo.read { projectsOpen(bridge) } }
                .onSuccess { v -> withContext(Dispatchers.Main) { view = v } }
                .onFailure { e -> withContext(Dispatchers.Main) { error = e.userMessage() } }
        }
        onDispose {
            val v = view
            view = null
            CoroutineScope(Dispatchers.IO).launch {
                v?.stop()
                v?.close()
            }
        }
    }
    LaunchedEffect(view, refresh) {
        val v = view ?: return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (true) {
                reading = true
                val r = withContext(Dispatchers.IO) { runCatching { v.sessions(projectId) } }
                reading = false
                r.onSuccess { data = it; error = null }.onFailure { error = it.userMessage() }
                delay(POLL_MS)
            }
        }
    }

    prompt?.let { p ->
        PromptDialog(p) { answer ->
            bridge.answered(p.id)
            scope.launch { withContext(Dispatchers.IO) { view?.answer(p.id, answer) } }
        }
    }
    if (editing) project?.let { ProjectEditDialog(shell, it, onClose = { editing = false }) }

    fun run(command: suspend () -> String) {
        val p = project ?: return
        scope.launch {
            runCatching { withContext(Dispatchers.IO) { command() } }
                .onSuccess { onRun(p.hostId, p.vaultId, it) }
                .onFailure { shell.notify(it.userMessage()) }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(project?.label ?: "", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(
                            listOfNotNull(project?.hostLabel, project?.path).joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = stringResource(R.string.back)) }
                },
                actions = {
                    IconButton(onClick = { refresh++ }, enabled = view != null && !reading) {
                        Icon(Icons.Filled.Refresh, contentDescription = stringResource(R.string.refresh))
                    }
                    IconButton(onClick = { editing = true }) {
                        Icon(Icons.Filled.Edit, contentDescription = stringResource(R.string.edit))
                    }
                },
            )
        },
    ) { padding ->
        val d = data
        val missing = when {
            d == null -> null
            d.tmux == null -> stringResource(R.string.claude_no_tmux)
            d.claude == null -> stringResource(R.string.claude_no_claude)
            else -> null
        }
        LazyColumn(
            Modifier.fillMaxSize().padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item(key = "intro") {
                Text(
                    stringResource(R.string.claude_intro),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            error?.let { e -> item(key = "error") { Text(e, color = MaterialTheme.colorScheme.error) } }
            missing?.let { m -> item(key = "missing") { Text(m, color = MaterialTheme.colorScheme.onSurfaceVariant) } }
            item(key = "start") {
                Button(
                    enabled = d != null && missing == null,
                    onClick = { run { shell.repo.read { projectStartCommand(projectId) } } },
                ) {
                    Icon(Icons.Filled.PlayArrow, contentDescription = null)
                    Text(stringResource(R.string.claude_new_session), Modifier.padding(start = 8.dp))
                }
            }
            when {
                d == null && error == null -> item(key = "loading") {
                    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                }
                d != null && d.sessions.isEmpty() && missing == null -> item(key = "none") {
                    Text(stringResource(R.string.claude_no_sessions), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                d != null && d.sessions.isNotEmpty() -> item(key = "sessions") {
                    SectionCard {
                        d.sessions.forEachIndexed { i, s ->
                            if (i > 0) RowDivider()
                            SessionRow(s) { run { claudeSessionAttachCommand(s) } }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SessionRow(s: ClaudeSessionItem, onOpen: () -> Unit) {
    val (status, needsYou) = sessionStatus(s)
    val canOpen = s.kind != "other"
    val title = s.name ?: if (s.kind == "other") stringResource(R.string.claude_other_terminal) else s.id
    val sub = listOfNotNull(
        if (s.attached > 0u) stringResource(R.string.claude_attached, s.attached.toInt()) else null,
        if (s.kind == "background") stringResource(R.string.claude_background) else null,
    ).joinToString(" · ")
    ListRow(
        title = title,
        subtitle = sub.ifBlank { null },
        modifier = if (canOpen) Modifier.clickable(onClick = onOpen) else Modifier,
        trailing = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                AssistChip(
                    onClick = { if (canOpen) onOpen() },
                    label = {
                        Text(
                            status,
                            color = if (needsYou) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    },
                )
            }
        },
    )
}
