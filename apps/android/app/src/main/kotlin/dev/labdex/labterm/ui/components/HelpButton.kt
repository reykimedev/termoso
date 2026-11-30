package dev.labdex.labterm.ui.components

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R

/** Explanations behind the "?" buttons; the texts are in res/values/help.xml. */
enum class HelpTopic(@StringRes val title: Int, @StringRes val body: Int) {
    ACCOUNT_KEY_PIN(R.string.help_account_key_pin_title, R.string.help_account_key_pin_body),
    SSH_KEY_TOUCH(R.string.help_ssh_key_touch_title, R.string.help_ssh_key_touch_body),
    SSH_KEY_PIN(R.string.help_ssh_key_pin_title, R.string.help_ssh_key_pin_body),
    SSH_KEY_RESIDENT(R.string.help_ssh_key_resident_title, R.string.help_ssh_key_resident_body),
    UNLOCK_KEY(R.string.help_unlock_key_title, R.string.help_unlock_key_body),
    APP_LOCK(R.string.help_app_lock_title, R.string.help_app_lock_body),
    POST_QUANTUM(R.string.help_post_quantum_title, R.string.help_post_quantum_body),
    SSH_ID(R.string.help_ssh_id_title, R.string.help_ssh_id_body),
    VPN_NETWORK(R.string.help_vpn_network_title, R.string.help_vpn_network_body),
    VPN_SIGN_IN(R.string.help_vpn_sign_in_title, R.string.help_vpn_sign_in_body),
    ACCESS_RULES(R.string.help_access_rules_title, R.string.help_access_rules_body),
}

/** Small "?" that opens a short explanation of the setting next to it. */
@Composable
fun HelpButton(topic: HelpTopic, modifier: Modifier = Modifier) {
    var open by rememberSaveable { mutableStateOf(false) }
    val title = stringResource(topic.title)
    IconButton(onClick = { open = true }, modifier = modifier.size(32.dp)) {
        Icon(
            Icons.AutoMirrored.Outlined.HelpOutline,
            contentDescription = stringResource(R.string.help_for, title),
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(18.dp),
        )
    }
    if (open) {
        AlertDialog(
            onDismissRequest = { open = false },
            title = { Text(title) },
            text = { Text(stringResource(topic.body)) },
            confirmButton = { TextButton(onClick = { open = false }) { Text(stringResource(R.string.ok)) } },
        )
    }
}
