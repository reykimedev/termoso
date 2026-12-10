// Vault secrets (docs/KEYD.md, section 3): named values such as a Git hosting token that
// `labterm keyd` hands to automation hosts. The list never holds a value; Copy fetches it.
import { useState } from "react";
import {
  Box,
  Button,
  Chip,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useSnackbar } from "@/components/Snackbar";
import { Field, SectionTitle } from "@/components/ui";
import { tr } from "@/i18n";
import * as ipc from "@/ipc/commands";
import { errorMessage, type SecretCard, type SecretForm, type Uuid } from "@/ipc/types";

/** Letters, digits, `.`, `_`, `-`, `@`; what keyd's `[[secret]]` rules accept. */
export function validSecretName(name: string): boolean {
  return /^[A-Za-z0-9._@-]{1,128}$/.test(name);
}

export function SecretsSection({
  vaultId,
  readOnly,
  query,
}: {
  vaultId: Uuid;
  readOnly: boolean;
  query: string;
}) {
  const snackbar = useSnackbar();
  const qc = useQueryClient();
  const secrets = useQuery({
    queryKey: ["secrets", vaultId],
    queryFn: () => ipc.secretsList(vaultId),
  });
  const [editing, setEditing] = useState<SecretCard | "new" | null>(null);
  const [deleting, setDeleting] = useState<SecretCard | null>(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["secrets", vaultId] });

  const save = useMutation({
    mutationFn: (form: SecretForm) => ipc.secretsSave(form),
    onSuccess: (s) => {
      refresh();
      setEditing(null);
      snackbar.saved(tr("Saved {name}", { name: s.name }));
    },
  });
  const remove = useMutation({
    mutationFn: (id: Uuid) => ipc.secretsDelete(id),
    onSuccess: () => {
      refresh();
      setDeleting(null);
    },
    onError: (e) => snackbar.error(errorMessage(e)),
  });
  const copy = async (s: SecretCard) => {
    try {
      await navigator.clipboard.writeText(await ipc.secretsReveal(s.id));
      snackbar.notify(tr("Copied {name}", { name: s.name }));
    } catch (e) {
      snackbar.error(errorMessage(e));
    }
  };

  const q = query.trim().toLowerCase();
  const list = (secrets.data ?? []).filter(
    (s) => !q || s.name.toLowerCase().includes(q) || s.notes.toLowerCase().includes(q),
  );
  if (q && list.length === 0) return null;

  return (
    <Box>
      <SectionTitle
        trailing={
          <Button
            size="small"
            variant="text"
            startIcon={<AddRoundedIcon />}
            disabled={readOnly}
            onClick={() => {
              save.reset();
              setEditing("new");
            }}
          >
            {tr("New secret")}
          </Button>
        }
      >
        {tr("Secrets")}
      </SectionTitle>
      {secrets.error ? (
        <Typography variant="body2" color="error">
          {errorMessage(secrets.error)}
        </Typography>
      ) : list.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          {tr(
            "A secret is a named value, such as a token, that an automation host running labterm keyd can hand to a service.",
          )}
        </Typography>
      ) : (
        <Stack spacing={0.5}>
          {list.map((s) => (
            <Stack
              key={s.id}
              direction="row"
              spacing={1}
              sx={{
                alignItems: "center",
                px: 1.5,
                py: 0.75,
                borderRadius: 1,
                bgcolor: "surface.high",
              }}
            >
              <Box sx={{ flex: 1, minWidth: 0 }}>
                <Typography variant="body2" sx={{ fontFamily: "monospace" }} noWrap>
                  {s.name}
                </Typography>
                {s.notes && (
                  <Typography variant="caption" color="text.secondary" noWrap component="div">
                    {s.notes}
                  </Typography>
                )}
              </Box>
              {s.expires_on && (
                <Chip
                  size="small"
                  color={s.expired ? "error" : s.expiring ? "warning" : "default"}
                  label={
                    s.expired
                      ? tr("Expired {date}", { date: s.expires_on })
                      : tr("Expires {date}", { date: s.expires_on })
                  }
                />
              )}
              <Tooltip title={tr("Copy value")}>
                <IconButton size="small" onClick={() => void copy(s)}>
                  <ContentCopyRoundedIcon fontSize="small" />
                </IconButton>
              </Tooltip>
              <Tooltip title={tr("Edit")}>
                <span>
                  <IconButton
                    size="small"
                    disabled={readOnly}
                    onClick={() => {
                      save.reset();
                      setEditing(s);
                    }}
                  >
                    <EditOutlinedIcon fontSize="small" />
                  </IconButton>
                </span>
              </Tooltip>
              <Tooltip title={tr("Delete")}>
                <span>
                  <IconButton size="small" disabled={readOnly} onClick={() => setDeleting(s)}>
                    <DeleteOutlineRoundedIcon fontSize="small" />
                  </IconButton>
                </span>
              </Tooltip>
            </Stack>
          ))}
        </Stack>
      )}

      {editing && (
        <SecretDialog
          vaultId={vaultId}
          card={editing === "new" ? null : editing}
          busy={save.isPending}
          error={save.error ? errorMessage(save.error) : null}
          onCancel={() => setEditing(null)}
          onSave={(form) => save.mutate(form)}
        />
      )}
      <ConfirmDialog
        open={!!deleting}
        title={tr("Delete secret")}
        confirmLabel={tr("Delete")}
        danger
        busy={remove.isPending}
        onCancel={() => setDeleting(null)}
        onConfirm={() => deleting && remove.mutate(deleting.id)}
      >
        {tr(
          "Delete {name}? Automation hosts that use it stop getting it at their next refresh. Rotate the value at its source too.",
          { name: deleting?.name ?? "" },
        )}
      </ConfirmDialog>
    </Box>
  );
}

function SecretDialog({
  vaultId,
  card,
  busy,
  error,
  onCancel,
  onSave,
}: {
  vaultId: Uuid;
  card: SecretCard | null;
  busy: boolean;
  error: string | null;
  onCancel: () => void;
  onSave: (form: SecretForm) => void;
}) {
  const [name, setName] = useState(card?.name ?? "");
  const [value, setValue] = useState("");
  const [expires, setExpires] = useState(card?.expires_on ?? "");
  const [notes, setNotes] = useState(card?.notes ?? "");
  const badName = name.length > 0 && !validSecretName(name.trim());
  const canSave = validSecretName(name.trim()) && (card !== null || value.length > 0);

  return (
    <Dialog open onClose={busy ? undefined : onCancel} maxWidth="sm" fullWidth>
      <DialogTitle>{card ? tr("Edit secret") : tr("New secret")}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ mt: 0.5 }}>
          <Field label={tr("Name")}>
            <TextField
              autoFocus
              value={name}
              placeholder="gitsync-token"
              onChange={(e) => setName(e.target.value)}
              error={badName}
              helperText={
                badName
                  ? tr("Letters, digits, dots, dashes, underscores or @, at most 128.")
                  : tr("Automation hosts name the secret this way in keyd.toml.")
              }
            />
          </Field>
          <Field label={card ? tr("New value (empty keeps the current one)") : tr("Value")}>
            <TextField
              type="password"
              autoComplete="new-password"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              multiline={false}
            />
          </Field>
          <Field label={tr("Expires on (optional)")}>
            <TextField
              type="date"
              value={expires}
              onChange={(e) => setExpires(e.target.value)}
              helperText={tr("labterm keyd warns 14 days ahead.")}
            />
          </Field>
          <Field label={tr("Notes")}>
            <TextField
              multiline
              minRows={2}
              value={notes}
              placeholder={tr("Where it comes from and how to rotate it")}
              onChange={(e) => setNotes(e.target.value)}
            />
          </Field>
          {error && (
            <Typography variant="body2" color="error">
              {error}
            </Typography>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onCancel} disabled={busy}>
          {tr("Cancel")}
        </Button>
        <Button
          variant="contained"
          disabled={!canSave || busy}
          onClick={() =>
            onSave({
              id: card?.id ?? null,
              vault_id: vaultId,
              name: name.trim(),
              value: value.length > 0 ? value : null,
              expires_on: expires || null,
              notes,
            })
          }
        >
          {tr("Save")}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
