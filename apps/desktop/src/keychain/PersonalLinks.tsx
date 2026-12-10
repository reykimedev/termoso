import { useState, type ReactElement } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Alert, Box, Button, Chip, MenuItem, Stack, TextField, Typography } from "@mui/material";
import AddLinkRoundedIcon from "@mui/icons-material/AddLinkRounded";
import BadgeRoundedIcon from "@mui/icons-material/BadgeRounded";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import DnsRoundedIcon from "@mui/icons-material/DnsRounded";
import FolderRoundedIcon from "@mui/icons-material/FolderRounded";
import LocalOfferRoundedIcon from "@mui/icons-material/LocalOfferRounded";
import ShieldRoundedIcon from "@mui/icons-material/ShieldRounded";
import {
  CardGrid,
  EntityCard,
  IconTile,
  SectionTitle,
  SidePanel,
  ToolIconButton,
  type TileTone,
} from "@/components/ui";
import { sizes } from "@/theme/theme";
import { useSnackbar } from "@/components/Snackbar";
import { MyCredentialsSection } from "@/hosts/MyCredentialsSection";
import * as ipc from "@/ipc/commands";
import { keys, useOverlays, useVaults } from "@/ipc/hooks";
import { errorMessage, type OverlayCard, type OverlayScope, type Uuid } from "@/ipc/types";
import { tr } from "@/i18n";

const scopeName = (s: OverlayScope) =>
  ({
    host: tr("Host"),
    group: tr("Group"),
    tag: tr("Tag"),
    vault: tr("Whole vault"),
    credential: tr("Team login"),
  })[s];

const scopeIcon = (s: OverlayScope) =>
  ({
    host: <DnsRoundedIcon />,
    group: <FolderRoundedIcon />,
    tag: <LocalOfferRoundedIcon />,
    vault: <ShieldRoundedIcon />,
    credential: <BadgeRoundedIcon />,
  })[s];

/** What the link points at, for its card title. */
const linkTitle = (o: OverlayCard) =>
  o.scope === "vault"
    ? (o.targetVaultName ?? tr("Unknown team vault"))
    : (o.targetLabel ?? tr("Removed {what}", { what: scopeName(o.scope).toLowerCase() }));

const linkTone = (o: OverlayCard): TileTone =>
  o.paused ? "warning" : !o.linked ? "neutral" : "accent";

/** Which credentials of yours the link uses, or that it has none. */
const linkUses = (o: OverlayCard) =>
  [o.identityLabel, o.adminIdentityLabel && `${o.adminIdentityLabel} (admin)`, o.oidcKeyLabel]
    .filter(Boolean)
    .join(", ") || tr("No credentials picked");

/**
 * "My credentials on team hosts": links from the member's own vault to team hosts, groups, tags,
 * logins or whole team vaults. In the own vault the Keychain lists all of them; in a team vault
 * only the ones into that vault. A click opens the link in the side panel.
 */
export function PersonalLinks({
  vaultId,
  vaultKind,
  dense,
  selectedId,
  onOpen,
  onNew,
}: {
  vaultId: Uuid;
  vaultKind: string;
  dense: boolean;
  selectedId: Uuid | null;
  onOpen: (id: Uuid) => void;
  onNew: () => void;
}) {
  const overlays = useOverlays();
  const vaults = useVaults();
  const teams = (vaults.data ?? []).filter((v) => v.kind === "team" && v.unlocked);
  const inTeam = vaultKind === "team";
  const links = (overlays.data ?? []).filter((o) => !inTeam || o.targetVaultId === vaultId);
  if (links.length === 0 && (inTeam || teams.length === 0)) return null;

  const cards: ReactElement[] = links.map((o) => (
    <EntityCard
      key={o.id}
      dense={dense}
      tile={
        <IconTile size={dense ? sizes.tileSmall : sizes.tile} tone={linkTone(o)}>
          {scopeIcon(o.scope)}
        </IconTile>
      }
      title={linkTitle(o)}
      subtitle={[
        o.scope === "vault" ? null : (o.targetVaultName ?? tr("Unknown team vault")),
        scopeName(o.scope),
        linkUses(o),
      ]
        .filter(Boolean)
        .join(" · ")}
      trailing={
        o.paused ? (
          <Chip size="small" color="warning" label={tr("Paused")} />
        ) : !o.linked ? (
          <Chip size="small" variant="outlined" label={tr("Not linked")} />
        ) : undefined
      }
      selected={selectedId === o.id}
      onClick={() => onOpen(o.id)}
    />
  ));

  return (
    <Box>
      <SectionTitle
        trailing={
          !inTeam && teams.length > 0 ? (
            <Button size="small" variant="text" startIcon={<AddLinkRoundedIcon />} onClick={onNew}>
              {tr("Use my key for a team vault")}
            </Button>
          ) : undefined
        }
      >
        {inTeam ? tr("My own credentials in this vault") : tr("My credentials on team hosts")}
      </SectionTitle>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>
        {inTeam
          ? tr("Hosts here that you connect to with credentials from your own vault.")
          : tr(
              "Links from your vault to team hosts, groups and tags: you connect with your own credentials, and the team never sees them.",
            )}
      </Typography>
      {cards.length > 0 &&
        (dense ? <Stack spacing={1}>{cards}</Stack> : <CardGrid min={300}>{cards}</CardGrid>)}
    </Box>
  );
}

/**
 * One link in the side panel: the same editor as the host's "My own credentials" section, or,
 * when the team host, group or vault is gone or locked, why and a way to remove the link.
 * With `link` null it starts a whole-vault link: pick the team vault first.
 */
export function PersonalLinkPanel({
  link,
  onClose,
}: {
  link: OverlayCard | null;
  onClose: () => void;
}) {
  const vaults = useVaults();
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const teams = (vaults.data ?? []).filter((v) => v.kind === "team" && v.unlocked);
  const [teamId, setTeamId] = useState<string>("");
  const [busy, setBusy] = useState(false);

  const remove = async () => {
    if (!link) return;
    setBusy(true);
    try {
      await ipc.overlayDelete(link.id);
      void qc.invalidateQueries({ queryKey: keys.overlays });
      snackbar.notify(tr("Link removed"));
      onClose();
    } catch (e) {
      snackbar.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const teamOpen = link ? teams.some((v) => v.id === link.targetVaultId) : teamId !== "";

  return (
    <SidePanel
      title={link ? linkTitle(link) : tr("Use my key for a team vault")}
      subtitle={
        link
          ? [link.scope === "vault" ? null : link.targetVaultName, scopeName(link.scope)]
              .filter(Boolean)
              .join(" · ")
          : tr("Every host in the vault, unless a host, group or tag link says otherwise")
      }
      onClose={onClose}
      actions={
        link ? (
          <ToolIconButton title={tr("Remove link")} disabled={busy} onClick={() => void remove()}>
            <DeleteOutlineRoundedIcon fontSize="small" />
          </ToolIconButton>
        ) : undefined
      }
    >
      <Stack spacing={2}>
        {!link && (
          <TextField
            select
            size="small"
            label={tr("Team vault")}
            value={teamId}
            sx={{ mt: 1 }}
            onChange={(e) => setTeamId(e.target.value)}
          >
            {teams.map((v) => (
              <MenuItem key={v.id} value={v.id}>
                {v.name}
              </MenuItem>
            ))}
          </TextField>
        )}
        {link && !teamOpen && (
          <Alert severity="info">
            {tr(
              "The team vault is locked or you are no longer a member. The link comes back when you rejoin; remove it if you no longer need it.",
            )}
          </Alert>
        )}
        {link && teamOpen && !link.linked && (
          <Alert severity="info">
            {tr(
              "The team removed this {what}. The link stays so it comes back if the team restores it; remove it if you no longer need it.",
              { what: scopeName(link.scope).toLowerCase() },
            )}
          </Alert>
        )}
        {link && teamOpen && link.linked && (
          <MyCredentialsSection
            key={link.id}
            vaultId={link.targetVaultId}
            scope={link.scope}
            targetId={link.targetId}
          />
        )}
        {!link && teamId !== "" && (
          <MyCredentialsSection key={teamId} vaultId={teamId} scope="vault" targetId={null} />
        )}
        {link && (!teamOpen || !link.linked) && (
          <Button
            color="error"
            variant="outlined"
            startIcon={<DeleteOutlineRoundedIcon />}
            disabled={busy}
            onClick={() => void remove()}
            sx={{ alignSelf: "flex-start" }}
          >
            {tr("Remove link")}
          </Button>
        )}
      </Stack>
    </SidePanel>
  );
}
