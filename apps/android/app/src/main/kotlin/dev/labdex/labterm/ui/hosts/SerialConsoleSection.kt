package dev.labdex.labterm.ui.hosts

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuAnchorType
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.labdex.labterm.R
import dev.labdex.labterm.core.SerialDraft
import dev.labdex.labterm.core.defaultSerialLine
import dev.labdex.labterm.core.serialBaudRates
import dev.labdex.labterm.data.serial.UsbSerial
import dev.labdex.labterm.ui.components.SectionCard

/** A blank console for "+ Add serial console": 115200 8N1, any adapter. */
fun emptySerialDraft() = SerialDraft(
    line = defaultSerialLine(),
    usbVendorId = null,
    usbProductId = null,
    usbSerialNumber = null,
    portLabel = null,
)

private const val ANY = "any"

private fun cableKey(vid: Int, pid: Int, serial: String?) = "%04x:%04x:%s".format(vid, pid, serial ?: "")

/**
 * A host's serial console: the cable (by USB ids, so every phone and
 * computer finds it again) and the line settings, which sync with the host.
 */
@Composable
fun SerialConsoleSection(console: SerialDraft, onChange: (SerialDraft) -> Unit) {
    val context = LocalContext.current
    val adapters = remember { UsbSerial.adapters(context) }
    val saved = if (console.usbVendorId != null && console.usbProductId != null) {
        cableKey(console.usbVendorId!!.toInt(), console.usbProductId!!.toInt(), console.usbSerialNumber)
    } else {
        ANY
    }
    val options = adapters.distinctBy { cableKey(it.vendorId, it.productId, it.serialNumber) }
        .map { a -> cableKey(a.vendorId, a.productId, a.serialNumber) to a }
    val missing = saved != ANY && options.none { it.first == saved }
    val savedName = console.portLabel ?: "USB %04x:%04x".format(console.usbVendorId?.toInt() ?: 0, console.usbProductId?.toInt() ?: 0)
    val line = console.line

    SectionCard {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                stringResource(R.string.serial_section_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            ConsolePicker(
                label = stringResource(R.string.serial_cable),
                value = saved,
                options = buildList {
                    add(ANY to stringResource(R.string.serial_any_adapter))
                    if (missing) add(saved to savedName)
                    options.forEach { (k, a) -> add(k to (a.serialNumber?.let { "${a.name} ($it)" } ?: a.name)) }
                },
            ) { key ->
                val a = options.firstOrNull { it.first == key }?.second
                onChange(
                    if (a == null) {
                        console.copy(usbVendorId = null, usbProductId = null, usbSerialNumber = null, portLabel = null)
                    } else {
                        console.copy(
                            usbVendorId = a.vendorId.toUShort(),
                            usbProductId = a.productId.toUShort(),
                            usbSerialNumber = a.serialNumber,
                            portLabel = a.name,
                        )
                    },
                )
            }
            if (missing) {
                Text(
                    stringResource(R.string.serial_cable_missing_here),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            ConsolePicker(
                label = stringResource(R.string.baud_rate),
                value = line.baudRate.toString(),
                options = (listOf(line.baudRate) + serialBaudRates()).distinct().map { it.toString() to it.toString() },
            ) { onChange(console.copy(line = line.copy(baudRate = it.toUInt()))) }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ConsolePicker(
                    label = stringResource(R.string.data_bits),
                    value = line.dataBits.toString(),
                    options = listOf("8", "7", "6", "5").map { it to it },
                    modifier = Modifier.weight(1f),
                ) { onChange(console.copy(line = line.copy(dataBits = it.toUByte()))) }
                ConsolePicker(
                    label = stringResource(R.string.stop_bits),
                    value = line.stopBits.toString(),
                    options = listOf("1", "2").map { it to it },
                    modifier = Modifier.weight(1f),
                ) { onChange(console.copy(line = line.copy(stopBits = it.toUByte()))) }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                // A saved console offers what the desktop can open too (no mark/space).
                ConsolePicker(
                    label = stringResource(R.string.parity),
                    value = line.parity,
                    options = listOf(
                        "none" to stringResource(R.string.parity_none),
                        "odd" to stringResource(R.string.parity_odd),
                        "even" to stringResource(R.string.parity_even),
                    ),
                    modifier = Modifier.weight(1f),
                ) { onChange(console.copy(line = line.copy(parity = it))) }
                ConsolePicker(
                    label = stringResource(R.string.flow_control),
                    value = line.flowControl,
                    options = listOf(
                        "none" to stringResource(R.string.flow_none),
                        "hardware" to stringResource(R.string.flow_hardware),
                        "software" to stringResource(R.string.flow_software),
                    ),
                    modifier = Modifier.weight(1f),
                ) { onChange(console.copy(line = line.copy(flowControl = it))) }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ConsolePicker(
    label: String,
    value: String,
    options: List<Pair<String, String>>,
    modifier: Modifier = Modifier,
    onPick: (String) -> Unit,
) {
    var open by remember { mutableStateOf(false) }
    ExposedDropdownMenuBox(expanded = open, onExpandedChange = { open = it }, modifier = modifier) {
        OutlinedTextField(
            value = options.firstOrNull { it.first == value }?.second ?: value,
            onValueChange = {},
            readOnly = true,
            label = { Text(label) },
            trailingIcon = { ExposedDropdownMenuDefaults.TrailingIcon(expanded = open) },
            modifier = Modifier
                .fillMaxWidth()
                .menuAnchor(ExposedDropdownMenuAnchorType.PrimaryNotEditable),
            singleLine = true,
        )
        ExposedDropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            options.forEach { (key, text) ->
                DropdownMenuItem(text = { Text(text) }, onClick = { onPick(key); open = false })
            }
        }
    }
}
