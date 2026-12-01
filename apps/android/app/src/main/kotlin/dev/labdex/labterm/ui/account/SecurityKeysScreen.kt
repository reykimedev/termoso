package dev.labdex.labterm.ui.account

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Pin
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Smartphone
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.labdex.labterm.R
import dev.labdex.labterm.data.AccountManager
import dev.labdex.labterm.data.Fido2Manager
import dev.labdex.labterm.data.ReauthCancelled
import dev.labdex.labterm.data.userMessage
import dev.labdex.labterm.str
import dev.labdex.labterm.ui.components.FormField
import dev.labdex.labterm.ui.components.HelpButton
import dev.labdex.labterm.ui.components.HelpTopic
import dev.labdex.labterm.ui.components.IconTile
import dev.labdex.labterm.ui.components.ListRow
import dev.labdex.labterm.ui.components.RowDivider
import dev.labdex.labterm.ui.components.SecretField
import dev.labdex.labterm.ui.components.SectionCard
import dev.labdex.labterm.ui.components.SectionLabel
import dev.labdex.labterm.ui.components.SubScreen
import dev.labdex.labterm.ui.keychain.LocalFido2
import dev.labdex.labterm.ui.keychain.SecurityKeyListening
import dev.labdex.labterm.ui.keychain.SecurityKeyPicker
import dev.labdex.labterm.ui.keychain.TouchDialog
import dev.labdex.labterm.ui.keychain.waitingHint
import dev.labdex.labterm.ui.shell.ShellViewModel
import dev.labdex.labterm.ui.theme.Danger
import dev.labdex.labterm.ui.theme.Warning as WarningColor
import dev.labdex.labterm.core.Fido2DeviceCard
import dev.labdex.labterm.core.Fido2Listener
import dev.labdex.labterm.core.Fido2Transport
import dev.labdex.labterm.core.MfaCard
import dev.labdex.labterm.core.MobileException
import dev.labdex.labterm.core.SecurityKeyCredential
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.DateTimeParseException
import java.time.format.FormatStyle

data class SecurityKeysState(
    val loading: Boolean = true,
    val card: MfaCard? = null,
    val loadError: String? = null,
    /** Registration form. */
    val name: String = "",
    val deviceId: String? = null,
    val pin: String = "",
    val working: Boolean = false,
    /** A makeCredential ceremony is running against the token (as opposed to a plain API call). */
    val ceremony: Boolean = false,
    val touch: Boolean = false,
    val error: String? = null,
) {
    fun device(devices: List<Fido2DeviceCard>): Fido2DeviceCard? =
        devices.firstOrNull { it.id == deviceId } ?: devices.singleOrNull()

    fun canRegister(devices: List<Fido2DeviceCard>): Boolean = !working && card != null && device(devices) != null
}

/**
 * Settings → Account → Security keys. Registration and removal go through
 * the Rust façade: the WebAuthn attestation is produced by the token over
 * USB/NFC and the server keeps only the public key; the PIN goes to Rust and
 * is cleared here as soon as the ceremony ends.
 */
class SecurityKeysViewModel(private val account: AccountManager, private val fido2: Fido2Manager) : ViewModel() {
    private val _state = MutableStateFlow(SecurityKeysState())
    val state: StateFlow<SecurityKeysState> = _state.asStateFlow()

    fun update(transform: (SecurityKeysState) -> SecurityKeysState) = _state.update(transform)

    fun errorShown() = _state.update { it.copy(error = null) }

    fun reload() {
        _state.update { it.copy(loading = it.card == null, loadError = null) }
        viewModelScope.launch {
            runCatching { account.mfaStatus() }
                .onSuccess { c -> _state.update { it.copy(loading = false, card = c) } }
                .onFailure { e -> _state.update { it.copy(loading = false, loadError = e.userMessage()) } }
        }
    }

    fun register() {
        val s = _state.value
        val device = s.device(fido2.devices.value) ?: return
        if (!s.canRegister(fido2.devices.value)) return
        val name = s.name.trim().ifBlank { device.product.ifBlank { str(R.string.security_key) } }
        _state.update { it.copy(working = true, ceremony = true, touch = false, error = null) }
        val listener = object : Fido2Listener {
            override fun onTouch() = _state.update { it.copy(touch = true) }
        }
        viewModelScope.launch {
            runCatching { account.registerSecurityKey(name, device.id, s.pin.takeIf { it.isNotEmpty() }, listener) }
                .onSuccess { added ->
                    _state.update {
                        it.copy(
                            working = false,
                            ceremony = false,
                            touch = false,
                            name = "",
                            pin = "",
                            card = it.card?.let { c -> c.copy(securityKeys = c.securityKeys + added) },
                        )
                    }
                    reload()
                }
                .onFailure { e ->
                    _state.update {
                        it.copy(
                            working = false,
                            ceremony = false,
                            touch = false,
                            pin = keepPin(e, it.pin),
                            error = e.takeUnless { it is ReauthCancelled }?.userMessage(),
                        )
                    }
                }
        }
    }

    suspend fun setKeysOnly(enabled: Boolean): Boolean {
        _state.update { it.copy(working = true, error = null) }
        return runCatching { account.setSecurityKeysOnly(enabled) }
            .onSuccess { c -> _state.update { it.copy(working = false, card = c) } }
            .onFailure { e -> _state.update { it.copy(working = false, error = e.takeUnless { it is ReauthCancelled }?.userMessage()) } }
            .isSuccess
    }

    suspend fun cancelRecovery(): Boolean {
        _state.update { it.copy(working = true, error = null) }
        return runCatching { account.cancelRecoveryWait() }
            .onSuccess {
                _state.update { s -> s.copy(working = false, card = s.card?.copy(recoveryReadyAt = null)) }
                reload()
            }
            .onFailure { e -> _state.update { it.copy(working = false, error = e.userMessage()) } }
            .isSuccess
    }

    suspend fun remove(id: String): Boolean {
        _state.update { it.copy(working = true, error = null) }
        return runCatching { account.removeSecurityKey(id) }
            .onSuccess {
                _state.update { s ->
                    s.copy(working = false, card = s.card?.let { c -> c.copy(securityKeys = c.securityKeys.filterNot { it.id == id }) })
                }
                reload()
            }
            .onFailure { e -> _state.update { it.copy(working = false, error = e.takeUnless { it is ReauthCancelled }?.userMessage()) } }
            .isSuccess
    }
}

@Composable
fun SecurityKeysScreen(shell: ShellViewModel, account: AccountManager, onBack: () -> Unit) {
    val fido2 = LocalFido2.current
    val vm: SecurityKeysViewModel = viewModel { SecurityKeysViewModel(account, fido2) }
    val s by vm.state.collectAsStateWithLifecycle()
    val devices by fido2.devices.collectAsStateWithLifecycle()
    val pending by fido2.usbPending.collectAsStateWithLifecycle()
    val device = s.device(devices)
    val scope = rememberCoroutineScope()
    val reauth by account.reauthRequest.collectAsStateWithLifecycle()
    var removing by remember { mutableStateOf<SecurityKeyCredential?>(null) }
    var confirmKeysOnly by remember { mutableStateOf<Boolean?>(null) }

    SecurityKeyListening(fido2)
    LaunchedEffect(Unit) { vm.reload() }
    LaunchedEffect(s.error) { s.error?.let { shell.notify(it); vm.errorShown() } }

    SubScreen(title = stringResource(R.string.security_keys), onBack = onBack) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp),
        ) {
            val card = s.card
            val keysOnly = card?.securityKeysOnly == true
            val hardware = card?.securityKeys?.count { !it.synced } ?: 0
            card?.recoveryReadyAt?.let { readyAt ->
                Spacer(Modifier.height(8.dp))
                SectionCard {
                    ListRow(
                        title = stringResource(R.string.recovery_waiting_title),
                        subtitle = stringResource(R.string.recovery_waiting_text, localDateTime(readyAt)),
                        titleColor = WarningColor,
                        leading = { IconTile(Icons.Filled.Warning) },
                    ) {
                        TextButton(
                            onClick = { scope.launch { if (vm.cancelRecovery()) shell.notify(str(R.string.recovery_cancelled)) } },
                            enabled = !s.working,
                        ) { Text(stringResource(R.string.recovery_cancel)) }
                    }
                }
            }
            SectionLabel(stringResource(R.string.registered_keys))
            SectionCard {
                when {
                    s.loading -> Box(Modifier.fillMaxWidth().padding(20.dp), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                    }
                    card == null -> ListRow(
                        title = stringResource(R.string.could_not_load_two_factor_settings),
                        subtitle = s.loadError,
                        titleColor = MaterialTheme.colorScheme.error,
                    ) {
                        TextButton(onClick = vm::reload) { Text(stringResource(R.string.retry)) }
                    }
                    card.securityKeys.isEmpty() -> ListRow(
                        title = stringResource(R.string.no_security_keys_yet),
                        subtitle = stringResource(R.string.register_a_fido2_key_below_and_sign_ins),
                        leading = { IconTile(Icons.Filled.Security) },
                    )
                    else -> card.securityKeys.forEachIndexed { i, k ->
                        if (i > 0) RowDivider()
                        // While the setting is on, the server keeps the last two hardware keys.
                        val kept = keysOnly && !k.synced && hardware <= MIN_KEYS
                        ListRow(
                            title = k.name,
                            subtitle = when {
                                k.synced && keysOnly -> stringResource(R.string.synced_passkey_refused)
                                kept -> stringResource(R.string.keys_only_kept)
                                else -> (if (k.synced) stringResource(R.string.synced_passkey) + " · " else "") +
                                    stringResource(R.string.added, relative(k.createdAt)) +
                                    (k.lastUsedAt?.let { stringResource(R.string.last_used, relative(it)) } ?: stringResource(R.string.never_used))
                            },
                            leading = { IconTile(if (k.synced) Icons.Filled.Smartphone else Icons.Filled.Security) },
                        ) {
                            IconButton(onClick = { removing = k }, enabled = !s.working && !kept) {
                                Icon(Icons.Filled.Delete, contentDescription = stringResource(R.string.remove_security_key), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
            if (card != null) {
                SectionLabel(stringResource(R.string.keys_only_title))
                SectionCard {
                    val missing = (MIN_KEYS - hardware).coerceAtLeast(0)
                    ListRow(
                        title = stringResource(if (keysOnly) R.string.on else R.string.off),
                        subtitle = when {
                            keysOnly -> stringResource(R.string.keys_only_on_hint)
                            missing > 0 -> pluralStringResource(R.plurals.keys_only_missing, missing)
                            else -> stringResource(R.string.keys_only_off_hint)
                        },
                        leading = { IconTile(Icons.Filled.Security, selected = keysOnly) },
                    ) {
                        TextButton(
                            onClick = { confirmKeysOnly = !keysOnly },
                            enabled = !s.working && (keysOnly || missing == 0),
                        ) { Text(stringResource(if (keysOnly) R.string.keys_only_turn_off else R.string.keys_only_turn_on)) }
                    }
                }
                SectionLabel(stringResource(R.string.other_factors))
                SectionCard {
                    ListRow(
                        title = stringResource(R.string.authenticator_app),
                        subtitle = when {
                            keysOnly -> stringResource(R.string.keys_only_factor_off)
                            card.totpEnabled -> stringResource(R.string.on)
                            else -> stringResource(R.string.off_set_it_up_in_the_web_cabinet)
                        },
                        leading = { IconTile(Icons.Filled.Smartphone, selected = card.totpEnabled) },
                    )
                    RowDivider()
                    ListRow(
                        title = stringResource(R.string.backup_codes),
                        subtitle = when {
                            keysOnly -> stringResource(R.string.keys_only_factor_off)
                            card.backupCodesRemaining == 0u && card.securityKeys.isEmpty() && !card.totpEnabled -> stringResource(R.string.issued_once_a_second_factor_is_on)
                            card.backupCodesRemaining == 0u -> stringResource(R.string.none_left_regenerate_them_in_the_web_cabinet)
                            else -> stringResource(R.string.unused, card.backupCodesRemaining)
                        },
                        leading = { IconTile(Icons.Filled.Pin) },
                    )
                }
            }

            SectionLabel(stringResource(R.string.add_a_security_key))
            SecurityKeyPicker(
                devices = devices,
                selected = s.deviceId,
                pending = pending,
                hint = fido2.waitingHint(),
                onSelect = { id -> vm.update { it.copy(deviceId = id) } },
                onRefresh = fido2::refreshUsb,
            )
            Spacer(Modifier.height(12.dp))
            SectionCard {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    FormField(
                        s.name,
                        { v -> vm.update { it.copy(name = v) } },
                        stringResource(R.string.name),
                        placeholder = device?.product?.ifBlank { null } ?: stringResource(R.string.yubikey_5_nfc),
                        enabled = !s.working,
                    )
                    SecretField(
                        s.pin,
                        { v -> vm.update { it.copy(pin = v) } },
                        if (device?.pinSet == false) stringResource(R.string.security_key_pin_none_set) else stringResource(R.string.security_key_pin),
                        enabled = !s.working,
                        leadingActions = { HelpButton(HelpTopic.ACCOUNT_KEY_PIN) },
                    )
                    Button(
                        onClick = vm::register,
                        enabled = s.canRegister(devices),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        if (s.working) {
                            CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                        } else {
                            Text(stringResource(R.string.register_this_key))
                        }
                    }
                }
            }
            Text(
                stringResource(R.string.the_key_creates_a_credential_for_this_server),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 12.dp),
            )
            Spacer(Modifier.height(16.dp))
        }
    }

    if (s.ceremony && reauth == null) TouchDialog(touch = s.touch, transportNfc = device?.transport == Fido2Transport.NFC)

    confirmKeysOnly?.let { enable ->
        AlertDialog(
            onDismissRequest = { confirmKeysOnly = null },
            title = { Text(stringResource(if (enable) R.string.keys_only_turn_on_title else R.string.keys_only_turn_off_title)) },
            text = { Text(stringResource(if (enable) R.string.keys_only_turn_on_text else R.string.keys_only_turn_off_text)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmKeysOnly = null
                    scope.launch {
                        if (vm.setKeysOnly(enable)) shell.notify(str(if (enable) R.string.keys_only_is_on else R.string.keys_only_is_off))
                    }
                }) {
                    Text(
                        stringResource(if (enable) R.string.keys_only_turn_on else R.string.keys_only_turn_off),
                        color = if (enable) MaterialTheme.colorScheme.primary else Danger,
                    )
                }
            },
            dismissButton = { TextButton(onClick = { confirmKeysOnly = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }

    removing?.let { k ->
        val last = s.card?.let { it.securityKeys.size == 1 && !it.totpEnabled } == true
        AlertDialog(
            onDismissRequest = { removing = null },
            title = { Text(stringResource(R.string.remove, k.name)) },
            text = {
                Text(
                    if (last) {
                        stringResource(R.string.this_is_your_only_second_factor_removing_it)
                    } else {
                        stringResource(R.string.this_key_can_no_longer_confirm_sign_ins)
                    },
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    removing = null
                    scope.launch { if (vm.remove(k.id)) shell.notify(str(R.string.removed, k.name)) }
                }) { Text(stringResource(R.string.remove_2), color = Danger) }
            },
            dismissButton = { TextButton(onClick = { removing = null }) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

/** Hardware keys needed before "security keys only" can be turned on, and kept while it is on. */
private const val MIN_KEYS = 2

/** RFC 3339 → the local date and time, as the system writes it. */
private fun localDateTime(iso: String): String =
    try {
        OffsetDateTime.parse(iso)
            .atZoneSameInstant(ZoneId.systemDefault())
            .format(DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT))
    } catch (_: DateTimeParseException) {
        iso
    }

/** A wrong PIN is cleared so it cannot be resent by accident; any other failure keeps the form intact. */
private fun keepPin(e: Throwable, pin: String): String =
    if (e is MobileException.SecurityKey && e.kind.startsWith("fido2_pin")) "" else pin
