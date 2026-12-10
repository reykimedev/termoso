import { MenuItem, TextField } from "@mui/material";
import { Field } from "@/components/ui";
import { useIdentities } from "@/ipc/hooks";
import type { Uuid } from "@/ipc/types";
import { tr } from "@/i18n";

/**
 * The team's admin credential for this host: only "Connect as admin" uses it
 * (a member's own admin credential in My credentials wins over it).
 */
export function AdminCredentialField({
  vaultId,
  value,
  onChange,
}: {
  vaultId: Uuid;
  value: Uuid | null;
  onChange: (id: Uuid | null) => void;
}) {
  const identities = useIdentities(vaultId);
  const admins = (identities.data ?? []).filter((i) => i.isAdmin);
  if (admins.length === 0 && value === null) return null;
  const missing = value !== null && !admins.some((i) => i.id === value);
  return (
    <Field
      label={tr("Admin credential")}
      hint={tr(
        "Used only by “Connect as admin” in the host menu; Connect keeps the credentials above.",
      )}
    >
      <TextField
        select
        value={value ?? ""}
        onChange={(e) => onChange(e.target.value === "" ? null : e.target.value)}
        slotProps={{ htmlInput: { "aria-label": tr("Admin credential") } }}
      >
        <MenuItem value="">
          <em>{tr("None")}</em>
        </MenuItem>
        {missing && (
          <MenuItem value={value} disabled>
            {tr("No longer an admin credential")}
          </MenuItem>
        )}
        {admins.map((i) => (
          <MenuItem key={i.id} value={i.id}>
            {i.username ? `${i.label} · ${i.username}` : i.label}
          </MenuItem>
        ))}
      </TextField>
    </Field>
  );
}
