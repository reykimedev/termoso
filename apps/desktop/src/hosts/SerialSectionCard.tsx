import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import { Box, IconButton, MenuItem, Stack, TextField, Tooltip } from "@mui/material";
import { Field, SectionCard, ToolIconButton } from "@/components/ui";
import { useSerialPorts } from "@/ipc/hooks";
import {
  SERIAL_BAUD_RATES,
  SERIAL_CHARSETS,
  portName,
  type HostSerial,
  type SerialLine,
  type SerialPortInfo,
} from "@/ipc/types";
import { monoFontFamily } from "@/theme/theme";
import { tr } from "@/i18n";

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";

/** `0403:6001` */
const hex4 = (n: number) => n.toString(16).padStart(4, "0");
const cableKey = (vid: number, pid: number, serial: string | null) =>
  `${hex4(vid)}:${hex4(pid)}:${serial ?? ""}`;
const ANY = "any";

/** A USB port as the cable picker shows it. */
function cableLabel(p: SerialPortInfo) {
  const name = portName(p) ?? `USB ${hex4(p.vendorId ?? 0)}:${hex4(p.productId ?? 0)}`;
  return p.serialNumber ? `${name} (${p.serialNumber})` : name;
}

/**
 * A host's serial console: which cable it is on and the line settings. The
 * cable is saved by USB ids, never by port name, so it is found again on
 * every computer and phone; "Any port" asks each time.
 */
export function SerialSectionCard({
  value,
  onChange,
  onRemove,
  disabled,
}: {
  value: HostSerial;
  onChange: (next: HostSerial) => void;
  onRemove: () => void;
  disabled?: boolean;
}) {
  const ports = useSerialPorts(!IS_WEB);
  const usb = (ports.data ?? []).filter(
    (p) => p.kind === "usb" && p.vendorId != null && p.productId != null,
  );
  const saved =
    value.usbVendorId !== null && value.usbProductId !== null
      ? cableKey(value.usbVendorId, value.usbProductId, value.usbSerialNumber)
      : ANY;
  const options = usb.map((p) => ({
    key: cableKey(p.vendorId ?? 0, p.productId ?? 0, p.serialNumber),
    label: cableLabel(p),
    port: p,
  }));
  const savedMissing = saved !== ANY && !options.some((o) => o.key === saved);

  const pickCable = (key: string) => {
    if (key === ANY) {
      onChange({
        ...value,
        usbVendorId: null,
        usbProductId: null,
        usbSerialNumber: null,
        portLabel: null,
      });
      return;
    }
    const o = options.find((x) => x.key === key);
    if (!o) return;
    onChange({
      ...value,
      usbVendorId: o.port.vendorId ?? null,
      usbProductId: o.port.productId ?? null,
      usbSerialNumber: o.port.serialNumber,
      portLabel: portName(o.port),
    });
  };
  const setLine = <K extends keyof SerialLine>(k: K, v: SerialLine[K]) =>
    onChange({ ...value, line: { ...value.line, [k]: v } });

  const bauds = SERIAL_BAUD_RATES.includes(
    value.line.baudRate as (typeof SERIAL_BAUD_RATES)[number],
  )
    ? [...SERIAL_BAUD_RATES]
    : [value.line.baudRate, ...SERIAL_BAUD_RATES];
  const charsets = SERIAL_CHARSETS.some((c) => c.value === value.line.charset)
    ? SERIAL_CHARSETS
    : [{ value: value.line.charset, label: value.line.charset || "UTF-8" }, ...SERIAL_CHARSETS];

  return (
    <SectionCard
      title={tr("Serial console")}
      description={tr(
        "Line settings sync to all your devices. Each computer or phone finds the cable by its USB ids.",
      )}
      action={
        <Tooltip title={tr("Remove serial console")}>
          <IconButton
            size="small"
            aria-label={tr("Remove serial console")}
            onClick={onRemove}
            disabled={disabled}
          >
            <CloseRoundedIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      }
    >
      <Field
        label={tr("Cable")}
        hint={
          IS_WEB
            ? tr("Pick the cable in Labterm on your computer or Android phone.")
            : savedMissing
              ? tr("The saved cable is not plugged into this computer.")
              : usb.length === 0
                ? tr("No USB serial cable found. Plug one in and rescan.")
                : undefined
        }
      >
        <Box sx={{ display: "flex", gap: 1, alignItems: "center" }}>
          <TextField
            select
            fullWidth
            disabled={disabled}
            value={saved}
            onChange={(e) => pickCable(e.target.value)}
          >
            <MenuItem value={ANY}>{tr("Any port (ask when opening)")}</MenuItem>
            {savedMissing && (
              <MenuItem value={saved}>
                {value.portLabel ??
                  `USB ${hex4(value.usbVendorId ?? 0)}:${hex4(value.usbProductId ?? 0)}`}
                {value.usbSerialNumber ? ` (${value.usbSerialNumber})` : ""}
              </MenuItem>
            )}
            {options.map((o) => (
              <MenuItem key={o.key} value={o.key}>
                {o.label}
                <Box
                  component="span"
                  sx={{ ml: 1, color: "text.secondary", fontFamily: monoFontFamily }}
                >
                  {o.port.path}
                </Box>
              </MenuItem>
            ))}
          </TextField>
          {!IS_WEB && (
            <ToolIconButton
              title={tr("Rescan devices")}
              disabled={ports.isFetching}
              onClick={() => void ports.refetch()}
            >
              <RefreshRoundedIcon fontSize="small" />
            </ToolIconButton>
          )}
        </Box>
      </Field>
      <Stack direction="row" spacing={1.5}>
        <Field label={tr("Baud rate")} sx={{ flex: 1 }}>
          <TextField
            select
            disabled={disabled}
            value={value.line.baudRate}
            onChange={(e) => setLine("baudRate", Number(e.target.value))}
            slotProps={{ input: { sx: { fontFamily: monoFontFamily } } }}
          >
            {bauds.map((b) => (
              <MenuItem key={b} value={b} sx={{ fontFamily: monoFontFamily }}>
                {b}
              </MenuItem>
            ))}
          </TextField>
        </Field>
        <Field label={tr("Data bits")} sx={{ width: 96 }}>
          <TextField
            select
            disabled={disabled}
            value={value.line.dataBits}
            onChange={(e) => setLine("dataBits", Number(e.target.value) as SerialLine["dataBits"])}
          >
            {([8, 7, 6, 5] as const).map((b) => (
              <MenuItem key={b} value={b}>
                {b}
              </MenuItem>
            ))}
          </TextField>
        </Field>
        <Field label={tr("Stop bits")} sx={{ width: 96 }}>
          <TextField
            select
            disabled={disabled}
            value={value.line.stopBits}
            onChange={(e) => setLine("stopBits", Number(e.target.value) as SerialLine["stopBits"])}
          >
            {([1, 2] as const).map((b) => (
              <MenuItem key={b} value={b}>
                {b}
              </MenuItem>
            ))}
          </TextField>
        </Field>
      </Stack>
      <Stack direction="row" spacing={1.5}>
        <Field label={tr("Parity")} sx={{ flex: 1 }}>
          <TextField
            select
            disabled={disabled}
            value={value.line.parity}
            onChange={(e) => setLine("parity", e.target.value as SerialLine["parity"])}
          >
            <MenuItem value="none">{tr("None")}</MenuItem>
            <MenuItem value="even">{tr("Even")}</MenuItem>
            <MenuItem value="odd">{tr("Odd")}</MenuItem>
          </TextField>
        </Field>
        <Field label={tr("Flow Control")} sx={{ flex: 1 }}>
          <TextField
            select
            disabled={disabled}
            value={value.line.flowControl}
            onChange={(e) => setLine("flowControl", e.target.value as SerialLine["flowControl"])}
          >
            <MenuItem value="none">{tr("None")}</MenuItem>
            <MenuItem value="software">XON/XOFF</MenuItem>
            <MenuItem value="hardware">RTS/CTS</MenuItem>
          </TextField>
        </Field>
        <Field label={tr("Charset")} sx={{ flex: 1 }}>
          <TextField
            select
            disabled={disabled}
            value={value.line.charset}
            onChange={(e) => setLine("charset", e.target.value)}
          >
            {charsets.map((c) => (
              <MenuItem key={c.value} value={c.value}>
                {c.label}
              </MenuItem>
            ))}
          </TextField>
        </Field>
      </Stack>
    </SectionCard>
  );
}
