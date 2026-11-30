package dev.labdex.labterm.ui.keychain

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.TouchApp
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.labdex.labterm.R
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.HelpTopic
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SecretField
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.SwitchRow
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.core.Fido2Transport

/**
 * Create an OpenSSH `sk-*` key on a FIDO2 security key. The private scalar is
 * born inside the token and never leaves it; the vault stores only the public
 * key and the key handle.
 */
@Composable
fun Fido2GenerateScreen(shell: ShellViewModel, onClose: () -> Unit, onSaved: (String) -> Unit) {
    val fido2 = LocalFido2.current
    val initialVault by shell.selectedVaultId.collectAsStateWithLifecycle()
    val vm: Fido2GenerateViewModel = viewModel { Fido2GenerateViewModel(shell.repo, fido2, initialVault) }
    val s by vm.state.collectAsStateWithLifecycle()
    val devices by fido2.devices.collectAsStateWithLifecycle()
    val pending by fido2.usbPending.collectAsStateWithLifecycle()
    val device = s.device(devices)

    SecurityKeyListening(fido2)
    LaunchedEffect(s.error) { s.error?.let { shell.notify(it); vm.errorShown() } }
    LaunchedEffect(s.savedId) { s.savedId?.let(onSaved) }

    EditorScaffold(stringResource(R.string.new_fido2_key), s.working, s.canSave(devices), onClose, vm::generate) {
        VaultPicker(s.vaults, s.vaultId) { id -> vm.update { it.copy(vaultId = id) } }

        SectionLabel(stringResource(R.string.security_key))
        SecurityKeyPicker(
            devices = devices,
            selected = s.deviceId,
            pending = pending,
            hint = fido2.waitingHint(),
            onSelect = { id -> vm.update { it.copy(deviceId = id) } },
            onRefresh = fido2::refreshUsb,
        )

        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                FormField(s.label, { v -> vm.update { it.copy(label = v) } }, stringResource(R.string.label), placeholder = stringResource(R.string.yubikey_5))
                FormField(s.comment, { v -> vm.update { it.copy(comment = v) } }, stringResource(R.string.comment), placeholder = "user@host")
            }
        }

        SectionLabel(stringResource(R.string.algorithm))
        SectionCard {
            Row(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SkKind.entries.forEach { kind ->
                    FilterChip(
                        selected = s.kind == kind,
                        enabled = kind != SkKind.ED25519 || device?.ed25519 != false,
                        onClick = { vm.update { it.copy(kind = kind) } },
                        label = { Text(kind.label) },
                    )
                }
            }
            Text(
                if (s.kind == SkKind.ED25519 && device?.ed25519 == false) stringResource(R.string.this_security_key_cannot_do_ed25519_pick_ecdsa) else stringResource(s.kind.hint),
                style = MaterialTheme.typography.bodySmall,
                color = if (s.kind == SkKind.ED25519 && device?.ed25519 == false) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
            )
        }

        SectionLabel(stringResource(R.string.options))
        SectionCard {
            SwitchRow(
                title = stringResource(R.string.require_touch),
                help = HelpTopic.SSH_KEY_TOUCH,
                subtitle = stringResource(R.string.every_signature_needs_a_tap_on_the_key),
                checked = s.userPresence,
                onCheckedChange = { v -> vm.update { it.copy(userPresence = v) } },
            )
            RowDivider()
            SwitchRow(
                title = stringResource(R.string.require_pin_on_every_use),
                help = HelpTopic.SSH_KEY_PIN,
                subtitle = stringResource(R.string.user_verification_the_pin_is_asked_on_every),
                checked = s.userVerification,
                onCheckedChange = { v -> vm.update { it.copy(userVerification = v) } },
            )
            RowDivider()
            SwitchRow(
                title = stringResource(R.string.resident_key),
                help = HelpTopic.SSH_KEY_RESIDENT,
                subtitle = when {
                    device?.residentKeys == false -> stringResource(R.string.this_security_key_cannot_store_resident_keys)
                    else -> stringResource(R.string.stored_on_the_key_itself_can_be_loaded)
                },
                checked = s.resident && device?.residentKeys != false,
                onCheckedChange = { v -> vm.update { it.copy(resident = v) } },
                enabled = device?.residentKeys != false,
            )
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (s.resident) {
                    FormField(s.user, { v -> vm.update { it.copy(user = v) } }, stringResource(R.string.user_name_on_the_key), placeholder = "labterm")
                }
                FormField(s.application, { v -> vm.update { it.copy(application = v) } }, stringResource(R.string.application), placeholder = "ssh:")
                SecretField(
                    s.pin,
                    { v -> vm.update { it.copy(pin = v) } },
                    if (device?.pinSet == true || s.resident || s.userVerification) stringResource(R.string.security_key_pin) else stringResource(R.string.security_key_pin_if_set),
                )
            }
        }

        SectionLabel(stringResource(R.string.handle_passphrase))
        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SecretField(s.passphrase, { v -> vm.update { it.copy(passphrase = v) } }, stringResource(R.string.passphrase_optional))
                if (s.passphrase.isNotEmpty()) {
                    SecretField(s.confirm, { v -> vm.update { it.copy(confirm = v) } }, stringResource(R.string.confirm_passphrase))
                    if (s.passphraseMismatch) {
                        Text(stringResource(R.string.passphrases_do_not_match), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            if (s.passphrase.isNotEmpty()) {
                RowDivider()
                SwitchRow(
                    title = stringResource(R.string.remember_passphrase),
                    subtitle = stringResource(R.string.stored_encrypted_in_the_vault_so_connections_do),
                    checked = s.remember,
                    onCheckedChange = { v -> vm.update { it.copy(remember = v) } },
                )
            }
        }
        Text(
            stringResource(R.string.the_private_key_is_created_inside_the_security),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
    }

    if (s.working) TouchDialog(touch = s.touch, transportNfc = device?.transport == Fido2Transport.NFC)
}

/** Import the `ssh:` resident credentials already stored on a security key. */
@Composable
fun Fido2LoadScreen(shell: ShellViewModel, onClose: () -> Unit, onLoaded: (List<String>) -> Unit) {
    val fido2 = LocalFido2.current
    val initialVault by shell.selectedVaultId.collectAsStateWithLifecycle()
    val vm: Fido2LoadViewModel = viewModel { Fido2LoadViewModel(shell.repo, fido2, initialVault) }
    val s by vm.state.collectAsStateWithLifecycle()
    val devices by fido2.devices.collectAsStateWithLifecycle()
    val pending by fido2.usbPending.collectAsStateWithLifecycle()
    val device = s.device(devices)

    SecurityKeyListening(fido2)
    LaunchedEffect(s.error) { s.error?.let { shell.notify(it); vm.errorShown() } }
    LaunchedEffect(s.loaded) {
        val ids = s.loaded ?: return@LaunchedEffect
        if (ids.isEmpty()) shell.notify(str(R.string.no_new_ssh_keys_on_this_security_key))
        onLoaded(ids)
    }

    EditorScaffold(stringResource(R.string.load_from_security_key), s.working, s.canSave(devices), onClose, vm::load) {
        VaultPicker(s.vaults, s.vaultId) { id -> vm.update { it.copy(vaultId = id) } }

        SectionLabel(stringResource(R.string.security_key))
        SecurityKeyPicker(
            devices = devices,
            selected = s.deviceId,
            pending = pending,
            hint = fido2.waitingHint(),
            onSelect = { id -> vm.update { it.copy(deviceId = id) } },
            onRefresh = fido2::refreshUsb,
        )
        if (device != null && !device.residentKeys) {
            Text(
                stringResource(R.string.this_security_key_cannot_store_resident_keys_so),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(horizontal = 4.dp),
            )
        }

        SectionLabel("PIN")
        SectionCard {
            Column(Modifier.padding(16.dp)) {
                SecretField(s.pin, { v -> vm.update { it.copy(pin = v) } }, stringResource(R.string.security_key_pin))
            }
        }

        SectionLabel(stringResource(R.string.handle_passphrase))
        SectionCard {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                SecretField(s.passphrase, { v -> vm.update { it.copy(passphrase = v) } }, stringResource(R.string.passphrase_optional))
                if (s.passphrase.isNotEmpty()) {
                    SecretField(s.confirm, { v -> vm.update { it.copy(confirm = v) } }, stringResource(R.string.confirm_passphrase))
                    if (s.passphraseMismatch) {
                        Text(stringResource(R.string.passphrases_do_not_match), color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            if (s.passphrase.isNotEmpty()) {
                RowDivider()
                SwitchRow(
                    title = stringResource(R.string.remember_passphrase),
                    subtitle = stringResource(R.string.stored_encrypted_in_the_vault_so_connections_do),
                    checked = s.remember,
                    onCheckedChange = { v -> vm.update { it.copy(remember = v) } },
                )
            }
        }
        Text(
            stringResource(R.string.lists_the_resident_ssh_credentials_on_the_key),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 4.dp),
        )
    }

    if (s.working) TouchDialog(touch = s.touch, transportNfc = device?.transport == Fido2Transport.NFC)
}

/** Modal shown while Rust talks to the token; flips to "touch now" on the listener callback. */
@Composable
fun TouchDialog(touch: Boolean, transportNfc: Boolean, onCancel: (() -> Unit)? = null) {
    AlertDialog(
        onDismissRequest = {},
        confirmButton = {
            if (onCancel != null) TextButton(onClick = onCancel) { Text(stringResource(R.string.cancel)) }
        },
        icon = {
            if (touch) {
                Icon(Icons.Filled.TouchApp, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(32.dp))
            } else {
                CircularProgressIndicator(Modifier.size(28.dp), strokeWidth = 3.dp)
            }
        },
        title = { Text(if (touch) stringResource(R.string.touch_your_security_key) else stringResource(R.string.talking_to_the_security_key)) },
        text = {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                Text(
                    when {
                        touch && transportNfc -> stringResource(R.string.keep_the_key_against_the_back_of_the)
                        touch -> stringResource(R.string.tap_the_button_or_sensor_on_the_key)
                        transportNfc -> stringResource(R.string.hold_the_key_still_against_the_back_of)
                        else -> stringResource(R.string.do_not_unplug_the_key)
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
    )
}
