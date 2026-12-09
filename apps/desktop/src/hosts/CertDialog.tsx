import { useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Stack,
  Typography,
} from "@mui/material";
import type { CertInfo } from "@/ipc/types";
import { tr } from "@/i18n";

const date = (secs: number) => new Date(secs * 1000).toLocaleDateString();

function Row({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <Stack spacing={0.25}>
      <Typography variant="caption" color="text.secondary">
        {label}
      </Typography>
      <Typography
        variant="body2"
        sx={{
          wordBreak: "break-all",
          fontFamily: mono ? "monospace" : undefined,
          fontSize: mono ? 12 : undefined,
        }}
      >
        {value}
      </Typography>
    </Stack>
  );
}

/**
 * A certificate before its key is pinned: who it is for, who signed it,
 * how long it is valid and its fingerprint, to compare with the host's.
 */
export function CertDialog({
  cert,
  source,
  busy,
  note,
  onTrust,
  onClose,
}: {
  cert: CertInfo;
  /** Where it came from: read over SSH, or pasted. */
  source: string;
  busy?: boolean;
  /** What trusting it does; defaults to the web link wording. */
  note?: string;
  onTrust: () => void;
  onClose: () => void;
}) {
  // Checked once when the dialog opens.
  const [expired] = useState(() => cert.notAfter * 1000 < Date.now());
  return (
    <Dialog open onClose={onClose} maxWidth="sm" fullWidth>
      <DialogTitle>{tr("Trust this certificate?")}</DialogTitle>
      <DialogContent>
        <Stack spacing={1.5}>
          <Typography variant="body2" color="text.secondary">
            {source}
          </Typography>
          <Row label={tr("Issued to")} value={cert.subject || "—"} />
          {cert.names.length > 0 && <Row label={tr("Names")} value={cert.names.join(", ")} />}
          <Row
            label={tr("Issued by")}
            value={cert.selfSigned ? tr("Itself (self-signed)") : cert.issuer || "—"}
          />
          <Row
            label={tr("Valid")}
            value={tr("{from} to {to}", { from: date(cert.notBefore), to: date(cert.notAfter) })}
          />
          <Row label={tr("SHA-256 fingerprint")} value={cert.fingerprint} mono />
          {expired && <Alert severity="warning">{tr("This certificate has expired.")}</Alert>}
          <Typography variant="caption" color="text.secondary">
            {note ??
              tr(
                "Labterm then trusts this server key on this link's port, also after a renewal with the same key. Other sites and ports are not affected.",
              )}
          </Typography>
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose}>{tr("Cancel")}</Button>
        <Button variant="contained" disabled={busy} onClick={onTrust}>
          {tr("Trust")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
