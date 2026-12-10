package dev.labdex.labterm.ui.keychain

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.SecretDraft
import dev.labdex.labterm.core.SecretItem
import dev.labdex.labterm.data.VaultRepository
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.FormField
import kotlinx.coroutines.launch

/** What keyd's `[[secret]]` rules accept: letters, digits, `.`, `_`, `-`, `@`. */
private val SECRET_NAME = Regex("^[A-Za-z0-9._@-]{1,128}$")

/** One line under a secret's name: expiry, then notes. Never the value. */
fun secretSubtitle(s: SecretItem): String = listOfNotNull(
    s.expiresOn?.let { d ->
        when {
            s.expired -> str(R.string.secret_expired_on, d)
            s.expiring -> str(R.string.secret_expires_soon, d)
            else -> str(R.string.secret_expires_on, d)
        }
    },
    s.notes.lineSequence().firstOrNull()?.takeIf { it.isNotBlank() },
).joinToString(" · ")

/**
 * New (`secret == null`) or edit a vault secret (docs/KEYD.md): the value labterm keyd hands to
 * automation. Editing with an empty value keeps the stored one.
 */
@Composable
fun SecretEditorDialog(
    repo: VaultRepository,
    vaultId: String,
    secret: SecretItem?,
    onNotify: (String) -> Unit,
    onDone: () -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf(secret?.name.orEmpty()) }
    var value by remember { mutableStateOf("") }
    var expires by remember { mutableStateOf(secret?.expiresOn.orEmpty()) }
    var notes by remember { mutableStateOf(secret?.notes.orEmpty()) }
    var busy by remember { mutableStateOf(false) }
    val nameOk = SECRET_NAME.matches(name.trim())
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(stringResource(if (secret == null) R.string.secret_new else R.string.secret_edit)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    stringResource(R.string.secret_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                FormField(name, { name = it }, stringResource(R.string.name), placeholder = "gitsync-token")
                if (name.isNotEmpty() && !nameOk) {
                    Text(
                        stringResource(R.string.secret_name_rule),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                FormField(
                    value,
                    { value = it },
                    stringResource(if (secret == null) R.string.secret_value else R.string.secret_new_value),
                    keyboard = KeyboardType.Password,
                    visual = PasswordVisualTransformation(),
                )
                FormField(expires, { expires = it }, stringResource(R.string.secret_expires_label), placeholder = "2027-01-31")
                FormField(notes, { notes = it }, stringResource(R.string.notes), singleLine = false)
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && nameOk && (secret != null || value.isNotEmpty()),
                onClick = {
                    busy = true
                    val draft = SecretDraft(
                        id = secret?.id,
                        vaultId = vaultId,
                        name = name.trim(),
                        value = value.ifEmpty { null },
                        expiresOn = expires.trim().ifEmpty { null },
                        notes = notes,
                    )
                    scope.launch {
                        runCatching { repo.write { saveSecret(draft) } }
                            .onSuccess { onNotify(str(R.string.secret_saved, it.name)); onDone() }
                            .onFailure { busy = false; onNotify(it.userMessage()) }
                    }
                },
            ) { Text(stringResource(R.string.save)) }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}
