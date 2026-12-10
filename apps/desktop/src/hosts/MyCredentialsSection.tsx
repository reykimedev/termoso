import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  Alert,
  Box,
  Button,
  Chip,
  FormControlLabel,
  ListSubheader,
  MenuItem,
  Switch,
  TextField,
  Typography,
} from "@mui/material";
import { Field, SectionCard } from "@/components/ui";
import { useSnackbar } from "@/components/Snackbar";
import * as ipc from "@/ipc/commands";
import { keys, useIdentities, useOverlayFor, useSshKeys, useVaults } from "@/ipc/hooks";
import { errorMessage, type OverlayCard, type OverlayScope, type Uuid } from "@/ipc/types";
import { tr } from "@/i18n";

/**
 * "Use my own credentials" for a team host, group, tag or the whole team
 * vault. The link and the credentials stay in the member's personal (or
 * local) vault; the team never sees them. Shown only in team vaults.
 */
export function MyCredentialsSection({
  vaultId,
  scope,
  targetId,
  teamUsername,
  memberAdmin = false,
}: {
  /** The team vault the host, group or tag is in. */
  vaultId: Uuid;
  scope: OverlayScope;
  targetId: Uuid | null;
  /** The login the team set (prefills the username when you pick a bare key). */
  teamUsername?: string;
  /** Scope `credential`: the member credential is an admin login. */
  memberAdmin?: boolean;
}) {
  const vaults = useVaults();
  const team = vaults.data?.find((v) => v.id === vaultId);
  const own =
    vaults.data?.find((v) => v.kind === "personal" && v.unlocked) ??
    vaults.data?.find((v) => v.kind === "local");
  const overlay = useOverlayFor(vaultId, scope, targetId);
  if (team?.kind !== "team" || !own || overlay.isLoading) return null;
  return (
    <OverlayEditor
      key={overlay.data?.id ?? "new"}
      ownVaultId={overlay.data?.vaultId ?? own.id}
      teamVaultId={vaultId}
      scope={scope}
      targetId={targetId}
      teamUsername={teamUsername ?? ""}
      memberAdmin={memberAdmin}
      current={overlay.data ?? null}
    />
  );
}

function OverlayEditor({
  ownVaultId,
  teamVaultId,
  scope,
  targetId,
  teamUsername,
  memberAdmin,
  current,
}: {
  ownVaultId: Uuid;
  teamVaultId: Uuid;
  scope: OverlayScope;
  targetId: Uuid | null;
  teamUsername: string;
  memberAdmin: boolean;
  current: OverlayCard | null;
}) {
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const identities = useIdentities(ownVaultId);
  const sshKeys = useSshKeys(ownVaultId);
  const [identityId, setIdentityId] = useState<Uuid | null>(current?.identityId ?? null);
  const [adminId, setAdminId] = useState<Uuid | null>(current?.adminIdentityId ?? null);
  /** A bare personal key picked instead of a credential: saved as a credential on Save. */
  const [keyId, setKeyId] = useState<Uuid | null>(null);
  const [username, setUsername] = useState(teamUsername);
  const [oidcKeyId, setOidcKeyId] = useState<Uuid | null>(current?.oidcKeyId ?? null);
  const [agentForwarding, setAgentForwarding] = useState(current?.agentForwarding ?? false);
  const [forwardX11, setForwardX11] = useState(current?.forwardX11 ?? false);
  const [busy, setBusy] = useState(false);

  const keysOnly = scope !== "host";
  // A link fills in one team login: an admin login takes only admin credentials.
  const link = scope === "credential";
  const usable = (identities.data ?? []).filter(
    (i) => !keysOnly || i.sshKeyId !== null || i.hasCertificate || i.sshId,
  );
  // Plain Connect never logs in as admin, so admin credentials have their own picker.
  const choices = link
    ? usable.filter((i) => i.isAdmin === memberAdmin)
    : usable.filter((i) => !i.isAdmin || i.id === identityId);
  const adminChoices = link ? [] : usable.filter((i) => i.isAdmin);
  const opkssh = (sshKeys.data ?? []).filter((k) => k.opkssh);
  // Plain keys of yours that no credential wraps yet: offered too, so your keys show up here.
  const wrapped = new Set((identities.data ?? []).map((i) => i.sshKeyId));
  const bareKeys =
    link && memberAdmin ? [] : (sshKeys.data ?? []).filter((k) => !k.opkssh && !wrapped.has(k.id));
  const pickedKey = bareKeys.find((k) => k.id === keyId) ?? null;
  const nothingOwn =
    choices.length === 0 &&
    adminChoices.length === 0 &&
    bareKeys.length === 0 &&
    opkssh.length === 0;
  const dirty =
    keyId !== null ||
    identityId !== (current?.identityId ?? null) ||
    adminId !== (current?.adminIdentityId ?? null) ||
    oidcKeyId !== (current?.oidcKeyId ?? null) ||
    agentForwarding !== (current?.agentForwarding ?? false) ||
    forwardX11 !== (current?.forwardX11 ?? false);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: keys.overlays });
  };
  const run = async (fn: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await fn();
      refresh();
      snackbar.notify(done);
    } catch (e) {
      snackbar.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const save = () =>
    run(
      async () => {
        let useIdentity = identityId;
        if (pickedKey) {
          // Wrap the key in a credential of your own vault; the overlay links credentials.
          const user = username.trim();
          const made = await ipc.identitySave({
            id: null,
            vaultId: ownVaultId,
            label: user ? `${pickedKey.label} (${user})` : pickedKey.label,
            username: user,
            password: null,
            totpSecret: null,
            sshKeyId: pickedKey.id,
            sshCertificateId: null,
            sshId: false,
            sshIdKeyType: null,
          });
          void qc.invalidateQueries({ queryKey: ["identities"] });
          useIdentity = made.id;
          setIdentityId(made.id);
          setKeyId(null);
        }
        return ipc.overlaySave({
          id: current?.id ?? null,
          vaultId: ownVaultId,
          targetVaultId: teamVaultId,
          scope,
          targetId,
          identityId: useIdentity,
          adminIdentityId: adminId,
          oidcKeyId,
          agentForwarding,
          forwardX11,
        });
      },
      link ? tr("Your credential is linked") : tr("Your own credentials are linked"),
    );
  const remove = () =>
    current &&
    run(
      () => ipc.overlayDelete(current.id),
      link ? tr("Unlinked") : tr("Back to the team's credentials"),
    );
  const confirm = () =>
    current && run(() => ipc.overlayConfirm(current.id), tr("Your credentials are used again"));

  const description = {
    host: tr("Connect to this team host with your own credentials instead of the team's."),
    group: tr("Connect to every host in this group with your own key."),
    tag: tr("Connect to every host with this tag with your own key."),
    vault: tr("Connect to every host in this team vault with your own key."),
    credential: tr("Use your own key wherever the team uses this login."),
  }[scope];

  return (
    <SectionCard
      title={link ? tr("My linked credential") : tr("My own credentials")}
      description={description}
      tone={current?.paused ? "warning" : undefined}
      action={
        <Chip
          size="small"
          color={current?.paused ? "warning" : current ? "primary" : "default"}
          variant={current ? "filled" : "outlined"}
          label={
            current?.paused
              ? tr("Paused")
              : link
                ? current
                  ? tr("Linked")
                  : tr("Not linked")
                : current
                  ? tr("Yours in use")
                  : tr("Team credentials in use")
          }
        />
      }
    >
      {current?.paused && (
        <Alert
          severity="warning"
          action={
            <Button color="inherit" size="small" disabled={busy} onClick={confirm}>
              {tr("Use them again")}
            </Button>
          }
        >
          {tr(
            "The team changed this host's address since you linked your credentials (was {address}). They are not used until you confirm.",
            { address: current.pinnedAddress ?? "?" },
          )}
        </Alert>
      )}
      {nothingOwn ? (
        <Typography variant="body2" color="text.secondary">
          {tr(
            "Your personal vault has no keys or credentials yet. Add one in the Keychain of your personal vault, then pick it here.",
          )}
        </Typography>
      ) : (
        <Field
          label={tr("Credentials")}
          hint={
            link && memberAdmin
              ? tr("This is an admin login: only your credentials marked admin are offered.")
              : keysOnly
                ? tr(
                    "Only credentials with a key are offered: the team decides which hosts are in it.",
                  )
                : tr("From your personal vault. Team admins can't see or change them.")
          }
        >
          <TextField
            select
            value={keyId ? `key:${keyId}` : (identityId ?? "")}
            onChange={(e) => {
              const v = e.target.value;
              if (v.startsWith("key:")) {
                setKeyId(v.slice(4));
                setIdentityId(null);
              } else {
                setKeyId(null);
                setIdentityId(v === "" ? null : v);
              }
            }}
            slotProps={{ select: { displayEmpty: true } }}
          >
            <MenuItem value="">
              <em>{link ? tr("None (not linked)") : tr("None (use the team's)")}</em>
            </MenuItem>
            {choices.length > 0 && <ListSubheader>{tr("Your credentials")}</ListSubheader>}
            {choices.map((i) => (
              <MenuItem key={i.id} value={i.id}>
                {i.label}
                {i.username ? ` (${i.username})` : ""}
              </MenuItem>
            ))}
            {bareKeys.length > 0 && <ListSubheader>{tr("Your keys")}</ListSubheader>}
            {bareKeys.map((k) => (
              <MenuItem key={k.id} value={`key:${k.id}`}>
                {k.label}
              </MenuItem>
            ))}
          </TextField>
        </Field>
      )}
      {pickedKey && (
        <Field
          label={tr("Username")}
          hint={
            link
              ? tr(
                  "Saved with the key as a new credential in your personal vault. Leave it empty to use the team's login name.",
                )
              : tr("Saved with the key as a new credential in your personal vault.")
          }
        >
          <TextField
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder={teamUsername || "root"}
          />
        </Field>
      )}
      {(adminChoices.length > 0 || adminId !== null) && (
        <Field
          label={tr("Admin credential")}
          hint={tr("Used only by “Connect as admin”; it wins over the team's admin credential.")}
        >
          <TextField
            select
            value={adminId ?? ""}
            onChange={(e) => setAdminId(e.target.value === "" ? null : e.target.value)}
            slotProps={{ htmlInput: { "aria-label": tr("Admin credential") } }}
          >
            <MenuItem value="">
              <em>{tr("None (use the team's)")}</em>
            </MenuItem>
            {adminChoices.map((i) => (
              <MenuItem key={i.id} value={i.id}>
                {i.label}
                {i.username ? ` (${i.username})` : ""}
              </MenuItem>
            ))}
          </TextField>
        </Field>
      )}
      {opkssh.length > 0 && (
        <Field label={tr("OpenID key (opkssh)")}>
          <TextField
            select
            value={oidcKeyId ?? ""}
            onChange={(e) => setOidcKeyId(e.target.value === "" ? null : e.target.value)}
          >
            <MenuItem value="">
              <em>{tr("None")}</em>
            </MenuItem>
            {opkssh.map((k) => (
              <MenuItem key={k.id} value={k.id}>
                {k.label}
              </MenuItem>
            ))}
          </TextField>
        </Field>
      )}
      <Box sx={{ display: "flex", flexWrap: "wrap", gap: 2 }}>
        <FormControlLabel
          control={<Switch checked={agentForwarding} onChange={(_, v) => setAgentForwarding(v)} />}
          label={tr("Agent forwarding")}
        />
        <FormControlLabel
          control={<Switch checked={forwardX11} onChange={(_, v) => setForwardX11(v)} />}
          label={tr("X11 forwarding")}
        />
      </Box>
      <Typography variant="caption" color="text.secondary">
        {tr("The team's forwarding settings don't apply to your own credentials.")}
      </Typography>
      <Box sx={{ display: "flex", gap: 1, justifyContent: "flex-end" }}>
        {current && (
          <Button color="inherit" disabled={busy} onClick={remove}>
            {link ? tr("Unlink") : tr("Use team credentials")}
          </Button>
        )}
        <Button
          variant="contained"
          disabled={
            busy ||
            !dirty ||
            (identityId === null && keyId === null && oidcKeyId === null && adminId === null)
          }
          onClick={save}
        >
          {current ? tr("Save") : link ? tr("Link") : tr("Use my credentials")}
        </Button>
      </Box>
    </SectionCard>
  );
}
