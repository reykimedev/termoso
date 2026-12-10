package dev.labdex.labterm.ui.clusters

import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.ClusterView
import dev.labdex.labterm.core.KubeKindItem
import dev.labdex.labterm.core.ResourceListItem
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.ui.keychain.copyText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Kinds most people look for first; the rest follow by API group. */
private val COMMON = listOf(
    "pods", "deployments.apps", "statefulsets.apps", "daemonsets.apps", "services",
    "ingresses.networking.k8s.io", "configmaps", "secrets", "persistentvolumeclaims",
    "jobs.batch", "cronjobs.batch", "nodes", "namespaces", "events", "resourcequotas", "limitranges",
)

private fun KubeKindItem.fullName() = if (group.isEmpty()) name else "$name.$group"
private fun KubeKindItem.key() = "${fullName()}/$version"

private fun ordered(kinds: List<KubeKindItem>): List<KubeKindItem> {
    val common = COMMON.mapNotNull { id -> kinds.firstOrNull { it.fullName() == id } }
    val rest = kinds.filter { it !in common }.sortedWith(compareBy({ it.group.isNotEmpty() }, { it.group }, { it.kind }))
    return common + rest
}

private data class OpenObject(val kind: KubeKindItem, val namespace: String?, val name: String)

/**
 * The resources browser: pick any kind the cluster lists (CRDs included),
 * see its objects with kubectl's columns, tap one for its YAML. Reads on
 * demand only. Calls on [view] block, so they run on the IO dispatcher.
 */
@Composable
internal fun ResourcesBody(view: ClusterView?, refresh: Int, onReading: (Boolean) -> Unit) {
    var kinds by remember(view) { mutableStateOf<List<KubeKindItem>?>(null) }
    var kindKey by rememberSaveable { mutableStateOf<String?>(null) }
    var list by remember(view) { mutableStateOf<ResourceListItem?>(null) }
    var error by remember(view) { mutableStateOf<String?>(null) }
    var picking by remember { mutableStateOf(false) }
    var openObject by remember { mutableStateOf<OpenObject?>(null) }
    var retry by remember { mutableStateOf(0) }
    val kind = kinds?.firstOrNull { it.key() == kindKey }

    LaunchedEffect(view, retry) {
        val v = view ?: return@LaunchedEffect
        if (kinds != null) return@LaunchedEffect
        onReading(true)
        val r = withContext(Dispatchers.IO) { runCatching { v.kinds() } }
        onReading(false)
        r.onSuccess { k ->
            kinds = ordered(k)
            error = null
            if (k.none { it.key() == kindKey }) {
                kindKey = (k.firstOrNull { it.name == "pods" && it.group.isEmpty() } ?: k.firstOrNull())?.key()
            }
        }.onFailure { error = it.userMessage() }
    }
    LaunchedEffect(view, kind, refresh, retry) {
        val v = view ?: return@LaunchedEffect
        val k = kind ?: return@LaunchedEffect
        onReading(true)
        val r = withContext(Dispatchers.IO) { runCatching { v.listObjects(k) } }
        onReading(false)
        r.onSuccess { list = it; error = null }.onFailure { list = null; error = it.userMessage() }
    }

    val table = list?.table
    // A new kind starts with no filter and on page 1.
    val tableState = rememberDashTableState(kindKey)

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 24.dp)) {
        item(key = "kind") {
            Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Box {
                    OutlinedTextField(
                        value = kind?.let { "${it.kind} · ${it.fullName()}" } ?: stringResource(R.string.cluster_loading_kinds),
                        onValueChange = {},
                        readOnly = true,
                        label = { Text(stringResource(R.string.cluster_kind)) },
                        singleLine = true,
                        trailingIcon = { Icon(Icons.Filled.ArrowDropDown, contentDescription = null) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Box(Modifier.matchParentSize().clickable(enabled = kinds != null) { picking = true })
                }
                error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(onClick = { retry++ }) { Text(stringResource(R.string.cluster_try_again)) }
                }
                list?.notes?.forEach { n ->
                    Text(n, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        if (table != null && kind != null) {
            dashTable(table, tableState, open = emptySet(), onToggle = {}, onClick = { r ->
                val slash = r.id.indexOf('/')
                openObject = if (slash < 0) {
                    OpenObject(kind, null, r.id)
                } else {
                    OpenObject(kind, r.id.substring(0, slash), r.id.substring(slash + 1))
                }
            })
        }
    }

    if (picking) {
        KindPicker(kinds.orEmpty(), onPick = { kindKey = it.key(); list = null; picking = false }, onDismiss = { picking = false })
    }
    openObject?.let { o -> ObjectDialog(view, o) { openObject = null } }
}

@Composable
private fun KindPicker(kinds: List<KubeKindItem>, onPick: (KubeKindItem) -> Unit, onDismiss: () -> Unit) {
    var q by remember { mutableStateOf("") }
    val f = q.trim().lowercase()
    val shown = kinds.filter {
        f.isEmpty() || it.kind.lowercase().contains(f) || it.name.contains(f) || it.group.contains(f) || f in it.shortNames
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.cluster_kind)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = q,
                    onValueChange = { q = it },
                    placeholder = { Text(stringResource(R.string.cluster_find_kind)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                LazyColumn(Modifier.heightIn(max = 420.dp)) {
                    items(shown, key = { it.key() }) { k ->
                        Column(
                            Modifier
                                .fillMaxWidth()
                                .clickable { onPick(k) }
                                .padding(vertical = 8.dp),
                        ) {
                            Text(k.kind, style = MaterialTheme.typography.bodyLarge)
                            Text(
                                "${k.fullName()} · ${k.version}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

/** YAML of one object. A Secret's values stay "(hidden)" until "Show values". */
@Composable
private fun ObjectDialog(view: ClusterView?, o: OpenObject, onDismiss: () -> Unit) {
    val context = LocalContext.current
    var reveal by remember(o) { mutableStateOf(false) }
    var yaml by remember(o) { mutableStateOf<String?>(null) }
    var error by remember(o) { mutableStateOf<String?>(null) }
    val secret = o.kind.kind == "Secret" && o.kind.group.isEmpty()
    LaunchedEffect(view, o, reveal) {
        val v = view ?: return@LaunchedEffect
        yaml = null
        error = null
        withContext(Dispatchers.IO) { runCatching { v.objectYaml(o.kind, o.namespace, o.name, reveal) } }
            .onSuccess { yaml = it }
            .onFailure { error = it.userMessage() }
    }
    val copiedLabel = stringResource(R.string.cluster_yaml)
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(listOfNotNull(o.namespace, o.name).joinToString("/")) },
        text = {
            Column(Modifier.heightIn(max = 520.dp)) {
                Text(o.kind.kind, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                when {
                    error != null -> Text(error ?: "", color = MaterialTheme.colorScheme.error)
                    yaml == null -> Text(stringResource(R.string.dash_loading), color = MaterialTheme.colorScheme.onSurfaceVariant)
                    else -> SelectionContainer {
                        Text(
                            yaml ?: "",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier
                                .padding(top = 8.dp)
                                .verticalScroll(rememberScrollState())
                                .horizontalScroll(rememberScrollState()),
                        )
                    }
                }
            }
        },
        confirmButton = {
            Row {
                if (secret) {
                    TextButton(onClick = { reveal = !reveal }) {
                        Text(stringResource(if (reveal) R.string.cluster_hide_values else R.string.cluster_show_values))
                    }
                }
                TextButton(
                    onClick = { yaml?.let { copyText(context, copiedLabel, it, sensitive = secret && reveal) } },
                    enabled = yaml != null,
                ) { Text(stringResource(R.string.copy)) }
                TextButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
            }
        },
    )
}
