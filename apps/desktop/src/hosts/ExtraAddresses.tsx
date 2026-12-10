import { Box, Button, Chip, TextField } from "@mui/material";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import { ToolIconButton } from "@/components/ui";
import { tr } from "@/i18n";
import { monoFontFamily } from "@/theme/theme";

/** Most other addresses a host can have (`labterm_core::net::MAX_EXTRA_ADDRESSES`). */
export const MAX_EXTRA_ADDRESSES = 8;

/** What an address entry is, read from its text: `IPv4`, `IPv6` or `Name`. */
export function addressKind(a: string): "IPv4" | "IPv6" | "Name" | null {
  const s = a.trim().replace(/^\[(.*)\]$/, "$1");
  if (!s) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return "IPv4";
  if (s.includes(":")) return "IPv6";
  return "Name";
}

/**
 * The host's other addresses: one row each, with the kind read from the text, and an "Add
 * address" button. Connecting races them with the main address; the host key is still checked
 * against the main address's pins.
 */
export function ExtraAddresses({
  value,
  onChange,
  disabled,
}: {
  value: string[];
  onChange: (v: string[]) => void;
  disabled?: boolean;
}) {
  const setAt = (i: number, v: string) => onChange(value.map((x, j) => (j === i ? v : x)));
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
      {value.map((a, i) => {
        const kind = addressKind(a);
        return (
          <Box key={i} sx={{ display: "flex", alignItems: "center", gap: 1 }}>
            <TextField
              size="small"
              value={a}
              disabled={disabled}
              onChange={(e) => setAt(i, e.target.value)}
              placeholder={tr("Other IP or hostname")}
              slotProps={{ input: { sx: { fontFamily: monoFontFamily } } }}
              sx={{ flex: 1 }}
            />
            {kind && <Chip size="small" label={tr(kind)} sx={{ minWidth: 56 }} />}
            <ToolIconButton
              title={tr("Remove address")}
              disabled={disabled}
              onClick={() => onChange(value.filter((_, j) => j !== i))}
            >
              <CloseRoundedIcon fontSize="small" />
            </ToolIconButton>
          </Box>
        );
      })}
      {!disabled && value.length < MAX_EXTRA_ADDRESSES && (
        <Box>
          <Button
            size="small"
            startIcon={<AddRoundedIcon fontSize="small" />}
            onClick={() => onChange([...value, ""])}
          >
            {tr("Add address")}
          </Button>
        </Box>
      )}
    </Box>
  );
}
