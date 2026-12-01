package dev.labdex.labterm.ui.web

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.WebCertItem
import java.text.DateFormat
import java.util.Date

/**
 * A certificate before its key is pinned: who it is for, who signed it, how
 * long it is valid and its fingerprint, to compare with the host's.
 */
@Composable
fun CertDialog(cert: WebCertItem, source: String, onTrust: () -> Unit, onDismiss: () -> Unit) {
    val date = remember { DateFormat.getDateInstance() }
    val expired = remember(cert) { cert.notAfter * 1000 < System.currentTimeMillis() }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.web_cert_trust_title)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(source, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                CertRow(stringResource(R.string.web_cert_issued_to), cert.subject.ifBlank { "—" })
                if (cert.names.isNotEmpty()) CertRow(stringResource(R.string.web_cert_names), cert.names.joinToString(", "))
                CertRow(
                    stringResource(R.string.web_cert_issued_by),
                    if (cert.selfSigned) stringResource(R.string.web_cert_self_signed) else cert.issuer.ifBlank { "—" },
                )
                CertRow(
                    stringResource(R.string.web_cert_valid),
                    stringResource(
                        R.string.web_cert_valid_range,
                        date.format(Date(cert.notBefore * 1000)),
                        date.format(Date(cert.notAfter * 1000)),
                    ),
                )
                CertRow(stringResource(R.string.web_cert_fingerprint), cert.fingerprint, mono = true)
                if (expired) Text(stringResource(R.string.web_cert_expired), color = MaterialTheme.colorScheme.error)
                Text(
                    stringResource(R.string.web_cert_trust_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = onTrust) { Text(stringResource(R.string.web_cert_trust)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun CertRow(label: String, value: String, mono: Boolean = false) {
    Column {
        Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(
            value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = if (mono) FontFamily.Monospace else null,
        )
    }
}
