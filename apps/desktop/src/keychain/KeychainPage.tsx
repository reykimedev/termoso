import { useOpenFileRequests } from "@/app/navigation";
import { isKeyFile } from "@/app/deepLinks";
import { useEffect, useMemo, useState, type MouseEvent, type ReactElement } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Stack,
  ToggleButton,
  ToggleButtonGroup,
  Typography,
} from "@mui/material";
import KeyRoundedIcon from "@mui/icons-material/KeyRounded";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import AutoFixHighRoundedIcon from "@mui/icons-material/AutoFixHighRounded";
import DnsOutlinedIcon from "@mui/icons-material/DnsOutlined";
import BadgeOutlinedIcon from "@mui/icons-material/BadgeOutlined";
import WorkspacePremiumOutlinedIcon from "@mui/icons-material/WorkspacePremiumOutlined";
import UsbRoundedIcon from "@mui/icons-material/UsbRounded";
import SearchRoundedIcon from "@mui/icons-material/SearchRounded";
import GridViewRoundedIcon from "@mui/icons-material/GridViewRounded";
import ViewListRoundedIcon from "@mui/icons-material/ViewListRounded";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import LockOutlinedIcon from "@mui/icons-material/LockOutlined";
import LockResetRoundedIcon from "@mui/icons-material/LockResetRounded";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import FileDownloadRoundedIcon from "@mui/icons-material/FileDownloadRounded";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import DnsRoundedIcon from "@mui/icons-material/DnsRounded";
import DriveFileMoveOutlinedIcon from "@mui/icons-material/DriveFileMoveOutlined";
import LibraryAddOutlinedIcon from "@mui/icons-material/LibraryAddOutlined";
import ExpandMoreRoundedIcon from "@mui/icons-material/ExpandMoreRounded";
import ContentPasteRoundedIcon from "@mui/icons-material/ContentPasteRounded";
import PersonOutlineRoundedIcon from "@mui/icons-material/PersonOutlineRounded";
import CheckRoundedIcon from "@mui/icons-material/CheckRounded";
import FingerprintRoundedIcon from "@mui/icons-material/FingerprintRounded";
import LabelOutlinedIcon from "@mui/icons-material/LabelOutlined";
import PaletteOutlinedIcon from "@mui/icons-material/PaletteOutlined";
import WarningAmberRoundedIcon from "@mui/icons-material/WarningAmberRounded";
import VpnKeyOutlinedIcon from "@mui/icons-material/VpnKeyOutlined";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { save as saveFile } from "@tauri-apps/plugin-dialog";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { EmptyState } from "@/components/EmptyState";
import { PersonalLinkPanel, PersonalLinks } from "./PersonalLinks";
import { SecretsSection } from "./SecretsSection";
import {
  KeychainTransferDialog,
  keychainWhat,
  type KeychainTransferRequest,
} from "./KeychainTransferDialog";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import SelectAllRoundedIcon from "@mui/icons-material/SelectAllRounded";
import LinkRoundedIcon from "@mui/icons-material/LinkRounded";
import ChecklistRoundedIcon from "@mui/icons-material/ChecklistRounded";
import { LinkToTeamDialog } from "./LinkToTeamDialog";
import { Page } from "@/components/PageHeader";
import {
  ActionMenu,
  CardGrid,
  EntityCard,
  Loading,
  SearchField,
  SectionTitle,
  Toolbar,
  ToolIconButton,
  type MenuAction,
} from "@/components/ui";
import { useSnackbar } from "@/components/Snackbar";
import * as ipc from "@/ipc/commands";
import { ImportFromHostDialog } from "./ImportFromHostDialog";
import {
  useHosts,
  useIdentities,
  useKeychainView,
  useOverlays,
  useSaveSettings,
  useSettings,
  useSshKeys,
  useTags,
  useVaults,
} from "@/ipc/hooks";
import { TagDot } from "@/hosts/TagChip";
import { KeyMeta, KeyOrganizeSection, keyUseColor, keyUseLabel } from "./KeyOrganize";
import { goToSettings } from "@/app/navigation";
import { useActiveVault, ViewOnlyChip } from "@/app/vault";
import {
  errorMessage,
  type HostsView,
  type IdentityCard,
  type ItemAccess,
  type KeyCard,
  type KeyGroup,
  type KeyGroupBy,
  KEY_USES,
} from "@/ipc/types";
import { sizes } from "@/theme/theme";
import {
  ExportKeyDialog,
  ExportToHostDialog,
  PassphraseDialog,
  SetupOpksshDialog,
} from "./KeyDialogs";
import { OidcProvidersPanel, OpksshEditPanel, OpksshKeyPanel } from "./OpksshPanels";
import {
  AgentKeyPanel,
  EditKeyPanel,
  Fido2Panel,
  GenerateKeyPanel,
  IdentityPanel,
  IdentityTile,
  KeyTile,
  NewKeyPanel,
} from "./KeychainPanels";
import { certificateState, filterIdentities, identitySubtitle, keyTypeLabel } from "./model";
import { tr, trn, trx } from "@/i18n";
import { requirePerm } from "@/team/perms";
import { useScrollMemory } from "@/lib/scrollMemory";
import { AdminChip } from "@/components/AdminChip";

type Panel =
  | { kind: "none" }
  | { kind: "newKey"; certificate: boolean; file?: string }
  | { kind: "generate" }
  | { kind: "editKey"; id: string }
  | { kind: "identity"; id: string | null }
  | { kind: "fido2" }
  | { kind: "agent" }
  | { kind: "opkssh" }
  | { kind: "oidcProviders"; back?: Panel }
  | { kind: "link"; id: string | null };

type Dialog =
  | { kind: "none" }
  | { kind: "passphrase"; card: KeyCard }
  | { kind: "export"; card: KeyCard }
  | { kind: "exportToHost"; card: KeyCard }
  | { kind: "importFromHost" }
  | { kind: "setupOpkssh"; card: KeyCard }
  | { kind: "deleteKey"; card: KeyCard }
  | { kind: "deleteIdentity"; card: IdentityCard };

type Ctx =
  | { kind: "key"; card: KeyCard; left: number; top: number }
  | { kind: "identity"; card: IdentityCard; left: number; top: number };

async function copy(text: string) {
  await navigator.clipboard.writeText(text);
}

export function KeychainPage() {
  const vault = useActiveVault();
  return <KeychainBody key={vault.data?.id ?? ""} vault={vault} />;
}

/** Keyed by vault id so panels, dialogs and search reset when the vault changes. */
function KeychainBody({ vault }: { vault: ReturnType<typeof useActiveVault> }) {
  const snackbar = useSnackbar();
  const qc = useQueryClient();
  const vaultId = vault.data?.id ?? null;
  const scrollRef = useScrollMemory(`keychain:${vaultId}`);
  const vaultName = vault.data?.name ?? tr("Vault");
  const readOnly = vault.readOnly;
  const sshKeys = useSshKeys(vaultId);
  const identities = useIdentities(vaultId);
  const hosts = useHosts(vaultId);
  const overlays = useOverlays();
  const settings = useSettings();
  const saveSettings = useSaveSettings();

  const [panel, setPanel] = useState<Panel>({ kind: "none" });
  useOpenFileRequests(isKeyFile, (file) => setPanel({ kind: "newKey", certificate: false, file }));
  const [dialog, setDialog] = useState<Dialog>({ kind: "none" });
  const [ctx, setCtx] = useState<Ctx | null>(null);
  const [searchOpen, setSearchOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [addAnchor, setAddAnchor] = useState<HTMLElement | null>(null);
  const [groupBy, setGroupByState] = useState<KeyGroupBy>(readGroupBy);
  const setGroupBy = (g: KeyGroupBy | null) => {
    if (!g) return;
    setGroupByState(g);
    localStorage.setItem(GROUP_BY_KEY, g);
  };
  const [useFilter, setUseFilter] = useState<string | null>(null);
  /** Multi-selection for Move/Copy to vault: "k:<id>" for keys, "i:<id>" for credentials. */
  const [checked, setChecked] = useState<ReadonlySet<string>>(() => new Set());
  const [transfer, setTransfer] = useState<KeychainTransferRequest | null>(null);
  /** Select mode: plain clicks select, so the selection bar is easy to find. */
  const [selecting, setSelecting] = useState(false);
  const [linking, setLinking] = useState<{ keys: KeyCard[]; identities: IdentityCard[] } | null>(
    null,
  );
  const allVaults = useVaults();
  // Your own keys can fill a team's member credentials once you are in a team.
  const canLinkToTeam =
    (vault.data?.kind === "personal" || vault.data?.kind === "local") &&
    (allVaults.data ?? []).some((v) => v.kind === "team" && v.unlocked);

  const localOnly = vault.data?.kind === "personal" && settings.data?.syncCredentials === false;
  const view: HostsView = settings.data?.keychainView ?? "grid";
  const setView = (v: HostsView | null) => {
    if (!v || !settings.data) return;
    saveSettings.mutate(
      { ...settings.data, keychainView: v },
      { onError: (e) => snackbar.error(errorMessage(e)) },
    );
  };

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["sshKeys"] });
    void qc.invalidateQueries({ queryKey: ["identities"] });
    void qc.invalidateQueries({ queryKey: ["hosts"] });
  };
  const closeDialog = () => setDialog({ kind: "none" });
  const closePanel = () => setPanel({ kind: "none" });

  /** Card / menu actions: errors go to the snackbar. */
  const op = useMutation({
    mutationFn: async (job: () => Promise<string | null>) => job(),
    onSuccess: (msg) => {
      refresh();
      closeDialog();
      if (msg) snackbar.notify(msg);
    },
    onError: (e) => snackbar.error(errorMessage(e)),
  });
  const run = (job: () => Promise<string | null>) => op.mutate(job);

  /** Panel saves: errors stay inline in the panel (wrong passphrase, bad certificate…). */
  const panelOp = useMutation({
    mutationFn: async (job: () => Promise<{ msg: string | null; next: Panel }>) => job(),
    onSuccess: ({ msg, next }) => {
      refresh();
      setPanel(next);
      if (msg) snackbar.notify(msg);
    },
  });
  const panelError = panelOp.isError ? errorMessage(panelOp.error) : null;
  const runPanel = (job: () => Promise<{ msg: string | null; next: Panel }>) => panelOp.mutate(job);
  const openPanel = (p: Panel) => {
    panelOp.reset();
    setPanel(p);
  };

  const exportKey = async (
    card: KeyCard,
    args: {
      mode: "file" | "clipboard";
      passphrase: string | null;
      exportPassphrase: string | null;
    },
  ) => {
    if (!requirePerm(card.vaultId, "keys.export")) return null;
    if (args.mode === "clipboard") {
      const text = await ipc.keyExport({
        id: card.id,
        passphrase: args.passphrase,
        exportPassphrase: args.exportPassphrase,
      });
      await copy(text);
      return tr("Private key copied to clipboard");
    }
    const path = await saveFile({
      title: tr("Export private key"),
      defaultPath: card.label.replace(/[^\w.-]+/g, "_"),
    });
    if (path === null) return null;
    await ipc.keyExportFile({
      id: card.id,
      path,
      passphrase: args.passphrase,
      exportPassphrase: args.exportPassphrase,
    });
    return tr("Saved to {path}", { path });
  };

  const loading = vault.isPending || sshKeys.isPending || identities.isPending;
  const loadError = vault.error ?? sshKeys.error ?? identities.error;
  const keyList = useMemo(() => sshKeys.data ?? [], [sshKeys.data]);
  const idList = useMemo(() => identities.data ?? [], [identities.data]);
  const keyView = useKeychainView(vaultId, query, groupBy);
  const keyById = useMemo(() => new Map(keyList.map((k) => [k.id, k])), [keyList]);
  /** Groups from the core, narrowed to the use chip picked above the list. */
  const keyGroups = useMemo(
    () =>
      (keyView.data?.groups ?? [])
        .map((g) => ({
          ...g,
          cards: g.ids.flatMap((id) => {
            const k = keyById.get(id);
            return k && (useFilter === null || k.uses.includes(useFilter)) ? [k] : [];
          }),
        }))
        .filter((g) => g.cards.length > 0),
    [keyView.data, keyById, useFilter],
  );
  const shownKeys = useMemo(() => keyGroups.flatMap((g) => g.cards), [keyGroups]);
  const tags = useTags(vaultId);
  const tagById = useMemo(() => new Map((tags.data ?? []).map((t) => [t.id, t])), [tags.data]);
  const shownIds = useMemo(() => filterIdentities(idList, query), [idList, query]);
  const editing =
    panel.kind === "editKey" ? (keyList.find((k) => k.id === panel.id) ?? null) : null;
  const providersBack = panel.kind === "oidcProviders" ? panel.back : undefined;
  const editingLink =
    panel.kind === "link" && panel.id !== null
      ? ((overlays.data ?? []).find((o) => o.id === panel.id) ?? null)
      : null;
  const editingIdentity =
    panel.kind === "identity" && panel.id !== null
      ? (idList.find((i) => i.id === panel.id) ?? null)
      : null;

  const selKeys = useMemo(
    () => keyList.filter((k) => checked.has(`k:${k.id}`)),
    [keyList, checked],
  );
  const selIds = useMemo(() => idList.filter((i) => checked.has(`i:${i.id}`)), [idList, checked]);
  const selCount = selKeys.length + selIds.length;
  const toggle = (id: string) =>
    setChecked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  const clearSelection = () => {
    setChecked(new Set());
    setSelecting(false);
  };
  const selectAll = () =>
    setChecked(
      new Set([...shownKeys.map((k) => `k:${k.id}`), ...shownIds.map((i) => `i:${i.id}`)]),
    );
  useEffect(() => {
    if (selCount === 0 && !selecting) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setChecked(new Set());
        setSelecting(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selCount, selecting]);
  /** Ctrl/Cmd/Shift-click selects; while a selection exists, a plain click adds to it. */
  const selectClick = (e: MouseEvent<HTMLElement>, id: string) => {
    if (e.ctrlKey || e.metaKey || e.shiftKey || selCount > 0 || selecting) {
      toggle(id);
      return true;
    }
    return false;
  };

  /** Move/Copy to vault: the whole selection when the clicked item is part of it. */
  const openTransfer = (id: string, card: KeyCard | IdentityCard, mode: "move" | "copy") => {
    if (checked.has(id) && selCount > 1) {
      setTransfer({ keys: selKeys, identities: selIds, mode });
    } else if (id.startsWith("k:")) {
      setTransfer({ keys: [card as KeyCard], identities: [], mode });
    } else {
      setTransfer({ keys: [], identities: [card as IdentityCard], mode });
    }
  };
  const transferActions = (id: string, card: KeyCard | IdentityCard): MenuAction[] => {
    const many = checked.has(id) && selCount > 1;
    const link: MenuAction[] = canLinkToTeam
      ? [
          {
            label: many
              ? tr("Link {n} items to team credentials…", { n: selCount })
              : tr("Link to team credential…"),
            icon: <LinkRoundedIcon fontSize="small" />,
            onClick: () =>
              setLinking(
                many
                  ? { keys: selKeys, identities: selIds }
                  : id.startsWith("k:")
                    ? { keys: [card as KeyCard], identities: [] }
                    : { keys: [], identities: [card as IdentityCard] },
              ),
          },
        ]
      : [];
    return [
      ...link,
      {
        label: many ? tr("Move {n} items to vault…", { n: selCount }) : tr("Move to vault…"),
        icon: <DriveFileMoveOutlinedIcon fontSize="small" />,
        disabled: readOnly || (!many && !!card.access),
        onClick: () => openTransfer(id, card, "move"),
      },
      {
        label: many ? tr("Copy {n} items to vault…", { n: selCount }) : tr("Copy to vault…"),
        icon: <LibraryAddOutlinedIcon fontSize="small" />,
        disabled: !many && secretsClosed(card),
        onClick: () => openTransfer(id, card, "copy"),
      },
    ];
  };

  /** Turn one use on or off from the key menu. */
  const toggleUse = (card: KeyCard, u: string) =>
    run(async () => {
      const on = card.uses.includes(u);
      await ipc.keyOrganize(card.id, {
        uses: on ? card.uses.filter((x) => x !== u) : [...card.uses, u],
        tagIds: card.tagIds,
        color: card.color,
        icon: card.icon,
        notes: card.notes,
      });
      return null;
    });

  /** The key menu, the same on every client: Use, Organize, Key, Vault. */
  const keyMenu = (card: KeyCard, inPanel: boolean): MenuAction[] => {
    const locked = readOnly || !!card.access;
    const useItems: MenuAction[] = [
      ...(KEY_USES as readonly string[]),
      ...card.uses.filter((u) => !(KEY_USES as readonly string[]).includes(u)),
    ].map((u) => ({
      label: keyUseLabel(u),
      icon: card.uses.includes(u) ? (
        <CheckRoundedIcon fontSize="small" />
      ) : (
        <Box sx={{ width: 20 }} />
      ),
      disabled: locked,
      onClick: () => toggleUse(card, u),
    }));
    return [
      ...(inPanel
        ? []
        : [
            {
              label: tr("Edit"),
              icon: <EditOutlinedIcon fontSize="small" />,
              onClick: () => openPanel({ kind: "editKey", id: card.id }),
            },
          ]),
      ...(card.opkssh
        ? [
            {
              label: tr("Set up opkssh on host…"),
              icon: <DnsRoundedIcon fontSize="small" />,
              onClick: () => setDialog({ kind: "setupOpkssh", card }),
              divider: true,
            },
          ]
        : [
            {
              label: tr("Copy public key"),
              icon: <ContentCopyRoundedIcon fontSize="small" />,
              disabled: card.unreadable,
              onClick: () =>
                run(async () => {
                  await copy(await ipc.keyPublic(card.id));
                  return tr("Public key copied");
                }),
            },
            {
              label: tr("Copy fingerprint"),
              icon: <FingerprintRoundedIcon fontSize="small" />,
              disabled: !card.fingerprint,
              onClick: () =>
                run(async () => {
                  await copy(card.fingerprint);
                  return tr("Fingerprint copied");
                }),
            },
            {
              label: tr("Export to host…"),
              icon: <DnsRoundedIcon fontSize="small" />,
              disabled: card.unreadable,
              onClick: () => setDialog({ kind: "exportToHost", card }),
              divider: true,
            },
          ]),
      {
        label: tr("Used for"),
        icon: <LabelOutlinedIcon fontSize="small" />,
        items: useItems,
      },
      {
        label: tr("Tags, colour and notes…"),
        icon: <PaletteOutlinedIcon fontSize="small" />,
        onClick: () => openPanel({ kind: "editKey", id: card.id }),
        divider: card.opkssh || card.agentBacked,
      },
      ...(card.opkssh
        ? []
        : [
            {
              label: card.certificate ? tr("Replace certificate…") : tr("Attach certificate…"),
              icon: <WorkspacePremiumOutlinedIcon fontSize="small" />,
              disabled: locked,
              onClick: () => openPanel({ kind: "editKey", id: card.id }),
              divider: card.agentBacked,
            },
          ]),
      ...(card.agentBacked || card.opkssh
        ? []
        : [
            {
              label: tr("Change passphrase…"),
              icon: <LockResetRoundedIcon fontSize="small" />,
              disabled: card.unreadable || locked,
              onClick: () => setDialog({ kind: "passphrase", card }),
            },
            {
              label: tr("Export private key…"),
              icon: <FileDownloadRoundedIcon fontSize="small" />,
              disabled: card.unreadable || secretsClosed(card),
              onClick: () => setDialog({ kind: "export", card }),
              divider: true,
            },
          ]),
      ...transferActions(`k:${card.id}`, card),
      ...(inPanel
        ? []
        : [
            {
              label: tr("Select several"),
              icon: <SelectAllRoundedIcon fontSize="small" />,
              onClick: () => toggle(`k:${card.id}`),
            },
          ]),
      {
        label: tr("Remove…"),
        icon: <DeleteOutlineRoundedIcon fontSize="small" />,
        danger: true,
        disabled: locked,
        onClick: () => setDialog({ kind: "deleteKey", card }),
      },
    ];
  };

  const identityMenu = (card: IdentityCard, inPanel: boolean): MenuAction[] => [
    ...(inPanel
      ? []
      : [
          {
            label: tr("Edit"),
            icon: <EditOutlinedIcon fontSize="small" />,
            onClick: () => openPanel({ kind: "identity", id: card.id }),
            divider: true,
          },
        ]),
    ...transferActions(`i:${card.id}`, card),
    {
      label: tr("Remove"),
      icon: <DeleteOutlineRoundedIcon fontSize="small" />,
      danger: true,
      disabled: readOnly || !!card.access,
      onClick: () => setDialog({ kind: "deleteIdentity", card }),
    },
  ];

  const onKeyContext = (e: MouseEvent<HTMLElement>, card: KeyCard) => {
    e.preventDefault();
    setCtx({ kind: "key", card, left: e.clientX, top: e.clientY });
  };
  const onIdContext = (e: MouseEvent<HTMLElement>, card: IdentityCard) => {
    e.preventDefault();
    setCtx({ kind: "identity", card, left: e.clientX, top: e.clientY });
  };

  const keyTrailing = (k: KeyCard) => {
    const cs = certificateState(k.certificate, k.certificateUnreadable);
    const certLabel =
      cs === "valid"
        ? tr("Certificate")
        : cs === "expired"
          ? tr("Certificate expired")
          : cs === "not_yet"
            ? tr("Certificate not yet valid")
            : tr("Certificate unreadable");
    return (
      <>
        {k.unreadable && <WarningAmberRoundedIcon fontSize="small" color="warning" />}
        {cs &&
          (view === "list" ? (
            <Chip
              size="small"
              variant="outlined"
              color={cs === "valid" ? "success" : "warning"}
              icon={<WorkspacePremiumOutlinedIcon />}
              label={certLabel}
            />
          ) : (
            <WorkspacePremiumOutlinedIcon
              fontSize="small"
              color={cs === "valid" ? "success" : "warning"}
              titleAccess={certLabel}
            />
          ))}
        {k.encrypted && (
          <LockOutlinedIcon
            fontSize="small"
            sx={{ color: "text.disabled" }}
            titleAccess={k.hasPassphrase ? tr("Passphrase remembered") : tr("Asks for passphrase")}
          />
        )}
      </>
    );
  };

  const keyCard = (k: KeyCard) => (
    <EntityCard
      key={k.id}
      dense={view === "list"}
      tile={<KeyTile card={k} size={view === "list" ? sizes.tileSmall : sizes.tile} />}
      title={k.label}
      subtitle={
        <>
          {keyTypeLabel(k)}
          {k.agentBacked && " · " + tr("SSH agent")}
          {k.fingerprint && ` · ${shortFingerprint(k.fingerprint)}`}
          {k.usedBy > 0 && " · " + trn(k.usedBy, "used once", "used {count} times")}
          {k.comment && view === "list" && (
            <Typography component="span" variant="caption" color="text.secondary" sx={{ ml: 1 }}>
              {k.comment}
            </Typography>
          )}
        </>
      }
      meta={<KeyMeta card={k} tags={tagById} />}
      trailing={keyTrailing(k)}
      actions={
        <ToolIconButton
          title={tr("Edit")}
          onClick={(e) => {
            e.stopPropagation();
            openPanel({ kind: "editKey", id: k.id });
          }}
        >
          <EditOutlinedIcon fontSize="small" />
        </ToolIconButton>
      }
      selected={checked.has(`k:${k.id}`) || (panel.kind === "editKey" && panel.id === k.id)}
      onClick={(e) => {
        if (!selectClick(e, `k:${k.id}`)) openPanel({ kind: "editKey", id: k.id });
      }}
      onContextMenu={(e) => onKeyContext(e, k)}
    />
  );

  const identityCard = (i: IdentityCard) => (
    <EntityCard
      key={i.id}
      dense={view === "list"}
      tile={<IdentityTile size={view === "list" ? sizes.tileSmall : sizes.tile} />}
      title={i.label}
      subtitle={identitySubtitle(i)}
      trailing={i.isAdmin ? <AdminChip /> : undefined}
      actions={
        <ToolIconButton
          title={tr("Edit")}
          onClick={(e) => {
            e.stopPropagation();
            openPanel({ kind: "identity", id: i.id });
          }}
        >
          <EditOutlinedIcon fontSize="small" />
        </ToolIconButton>
      }
      selected={checked.has(`i:${i.id}`) || (panel.kind === "identity" && panel.id === i.id)}
      onClick={(e) => {
        if (!selectClick(e, `i:${i.id}`)) openPanel({ kind: "identity", id: i.id });
      }}
      onContextMenu={(e) => onIdContext(e, i)}
    />
  );

  const wrap = (cards: ReactElement[]) =>
    view === "grid" ? <CardGrid min={300}>{cards}</CardGrid> : <Stack spacing={1}>{cards}</Stack>;

  const heading = (label: string): MenuAction => ({
    label: (
      <Typography variant="overline" color="text.secondary" sx={{ lineHeight: 1.6 }}>
        {label}
      </Typography>
    ),
    disabled: true,
  });
  /** One Add menu: Create, Import, Credential. */
  const addItems: MenuAction[] = [
    heading(tr("Create")),
    {
      label: tr("Generate key"),
      icon: <AutoFixHighRoundedIcon fontSize="small" />,
      onClick: () => openPanel({ kind: "generate" }),
    },
    {
      label: tr("Key on a security key (FIDO2)"),
      icon: <UsbRoundedIcon fontSize="small" />,
      onClick: () => openPanel({ kind: "fido2" }),
    },
    {
      label: tr("OpenID key (opkssh)"),
      icon: <BadgeOutlinedIcon fontSize="small" />,
      onClick: () => openPanel({ kind: "opkssh" }),
      divider: true,
    },
    heading(tr("Import")),
    {
      label: tr("Paste or pick a file"),
      icon: <ContentPasteRoundedIcon fontSize="small" />,
      onClick: () => openPanel({ kind: "newKey", certificate: false }),
    },
    ...(IS_WEB
      ? []
      : [
          {
            label: tr("From the SSH agent"),
            icon: <VpnKeyOutlinedIcon fontSize="small" />,
            onClick: () => openPanel({ kind: "agent" }),
          },
          {
            label: tr("From a security key (resident keys)"),
            icon: <UsbRoundedIcon fontSize="small" />,
            onClick: () => openPanel({ kind: "fido2" }),
          },
        ]),
    {
      label: tr("From a host (~/.ssh)"),
      icon: <DnsOutlinedIcon fontSize="small" />,
      onClick: () => {
        if (!requirePerm(vaultId, "keys.generate")) return;
        setDialog({ kind: "importFromHost" });
      },
      divider: true,
    },
    {
      label: tr("New credential"),
      icon: <PersonOutlineRoundedIcon fontSize="small" />,
      onClick: () => openPanel({ kind: "identity", id: null }),
    },
  ];

  const empty = keyList.length === 0 && idList.length === 0;

  return (
    <Box sx={{ display: "flex", flex: 1, minHeight: 0 }}>
      <Page>
        <Toolbar
          trailing={
            <>
              {searchOpen ? (
                <SearchField
                  autoFocus
                  value={query}
                  onChange={setQuery}
                  placeholder={tr("Search (use: tag: type:)")}
                />
              ) : null}
              <ToolIconButton
                title={tr("Select (move, copy or link several)")}
                active={selecting || selCount > 0}
                disabled={empty}
                onClick={() => (selecting || selCount > 0 ? clearSelection() : setSelecting(true))}
              >
                <ChecklistRoundedIcon fontSize="small" />
              </ToolIconButton>
              <ToolIconButton
                title={tr("Search")}
                active={searchOpen}
                onClick={() => {
                  if (searchOpen) setQuery("");
                  setSearchOpen((v) => !v);
                }}
              >
                <SearchRoundedIcon fontSize="small" />
              </ToolIconButton>
              <ToggleButtonGroup
                exclusive
                value={view}
                onChange={(_e, v: HostsView | null) => setView(v)}
              >
                <ToggleButton value="grid" aria-label={tr("Grid view")}>
                  <GridViewRoundedIcon sx={{ fontSize: 18 }} />
                </ToggleButton>
                <ToggleButton value="list" aria-label={tr("List view")}>
                  <ViewListRoundedIcon sx={{ fontSize: 18 }} />
                </ToggleButton>
              </ToggleButtonGroup>
            </>
          }
        >
          <Button
            variant="contained"
            startIcon={<AddRoundedIcon />}
            endIcon={<ExpandMoreRoundedIcon />}
            disabled={!vaultId || readOnly}
            onClick={(e) => setAddAnchor(e.currentTarget)}
          >
            {tr("Add")}
          </Button>
          <ActionMenu anchor={addAnchor} onClose={() => setAddAnchor(null)} items={addItems} />
          {readOnly && <ViewOnlyChip sx={{ ml: 1 }} />}
        </Toolbar>

        {(selCount > 0 || selecting) && (
          <Box
            role="toolbar"
            aria-label={tr("Selection")}
            sx={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              gap: 1,
              "& .MuiButton-root": { whiteSpace: "nowrap" },
              px: 3,
              py: 0.75,
              bgcolor: "surface.high",
              borderBottom: 1,
              borderColor: "divider",
            }}
          >
            <Typography variant="body2" sx={{ fontWeight: 600, mr: 1 }}>
              {selCount > 0
                ? tr("{what} selected", { what: keychainWhat(selKeys.length, selIds.length) })
                : tr("Click keys and credentials to select them")}
            </Typography>
            {canLinkToTeam && (
              <Button
                size="small"
                variant="tonal"
                startIcon={<LinkRoundedIcon />}
                disabled={selCount === 0}
                onClick={() => setLinking({ keys: selKeys, identities: selIds })}
              >
                {tr("Link to team credential…")}
              </Button>
            )}
            <Button
              size="small"
              variant="tonal"
              startIcon={<DriveFileMoveOutlinedIcon />}
              disabled={readOnly || selCount === 0}
              onClick={() => setTransfer({ keys: selKeys, identities: selIds, mode: "move" })}
            >
              {tr("Move to vault…")}
            </Button>
            <Button
              size="small"
              variant="text"
              color="inherit"
              startIcon={<LibraryAddOutlinedIcon />}
              disabled={selCount === 0}
              onClick={() => setTransfer({ keys: selKeys, identities: selIds, mode: "copy" })}
            >
              {tr("Copy to vault…")}
            </Button>
            <Box sx={{ flex: 1 }} />
            <ToolIconButton title={tr("Select all")} onClick={selectAll}>
              <SelectAllRoundedIcon fontSize="small" />
            </ToolIconButton>
            <ToolIconButton title={tr("Clear selection (Esc)")} onClick={clearSelection}>
              <CloseRoundedIcon fontSize="small" />
            </ToolIconButton>
          </Box>
        )}
        {!empty && (
          <Box
            sx={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              gap: 0.75,
              px: 3,
              py: 1,
              borderBottom: 1,
              borderColor: "divider",
            }}
          >
            <Chip
              size="small"
              label={tr("All {count}", { count: keyList.length })}
              color={useFilter === null ? "primary" : "default"}
              variant={useFilter === null ? "filled" : "outlined"}
              onClick={() => setUseFilter(null)}
            />
            {(keyView.data?.uses ?? [])
              .filter((u) => u.count > 0)
              .map((u) => (
                <Chip
                  key={u.value}
                  size="small"
                  label={`${keyUseLabel(u.value)} ${u.count}`}
                  color={useFilter === u.value ? "primary" : "default"}
                  variant={useFilter === u.value ? "filled" : "outlined"}
                  icon={<TagDot color={keyUseColor(u.value)} />}
                  onClick={() => setUseFilter(useFilter === u.value ? null : u.value)}
                  sx={{ "& .MuiChip-icon": { ml: "8px", mr: "-4px" } }}
                />
              ))}
            <Box sx={{ flex: 1 }} />
            <Typography variant="caption" color="text.secondary">
              {tr("Group by")}
            </Typography>
            <ToggleButtonGroup
              exclusive
              size="small"
              value={groupBy}
              onChange={(_e, g: KeyGroupBy | null) => setGroupBy(g)}
            >
              <ToggleButton value="use">{tr("Use")}</ToggleButton>
              <ToggleButton value="tag">{tr("Tag")}</ToggleButton>
              <ToggleButton value="type">{tr("Type")}</ToggleButton>
              <ToggleButton value="none">{tr("None")}</ToggleButton>
            </ToggleButtonGroup>
          </Box>
        )}
        <Box ref={scrollRef} sx={{ flex: 1, minHeight: 0, overflowY: "auto", px: 3, py: 2 }}>
          {localOnly && (
            <Alert
              severity="info"
              icon={<LockOutlinedIcon fontSize="inherit" />}
              sx={{ mb: 2 }}
              action={
                <Button size="small" color="inherit" onClick={() => goToSettings("account")}>
                  {tr("Change")}
                </Button>
              }
            >
              {tr(
                "Keys and credentials in this vault stay on this device: sync of keys and credentials is off, so they are not uploaded and are deleted when you sign out.",
              )}
            </Alert>
          )}
          {loading ? (
            <Loading />
          ) : loadError ? (
            <EmptyState
              title={tr("Could not open the keychain")}
              description={errorMessage(loadError)}
            />
          ) : empty ? (
            <EmptyState
              icon={<KeyRoundedIcon />}
              title={tr("No keys yet")}
              description={tr(
                "Paste or drop a private key (OpenSSH, PEM, PuTTY .ppk), generate a new one, or attach a certificate. Everything is stored encrypted with your master key.",
              )}
              action={
                <Stack direction="row" spacing={1}>
                  <Button
                    variant="contained"
                    onClick={() => openPanel({ kind: "newKey", certificate: false })}
                  >
                    {tr("New key")}
                  </Button>
                  <Button variant="tonal" onClick={() => openPanel({ kind: "generate" })}>
                    {tr("Generate key")}
                  </Button>
                </Stack>
              }
            />
          ) : (
            <Stack spacing={3}>
              {(shownKeys.length > 0 || (!query && useFilter === null)) &&
                (shownKeys.length === 0 ? (
                  <Box>
                    <SectionTitle>{tr("Keys")}</SectionTitle>
                    <Typography variant="body2" color="text.secondary">
                      {tr("No keys yet. Use Add above to generate or import one.")}
                    </Typography>
                  </Box>
                ) : (
                  keyGroups.map((g) => (
                    <Box key={g.key}>
                      <SectionTitle>
                        <Box
                          component="span"
                          sx={{ display: "inline-flex", alignItems: "center", gap: 1 }}
                        >
                          <Box
                            component="span"
                            sx={{
                              width: 10,
                              height: 10,
                              borderRadius: 0.75,
                              bgcolor: g.color ?? groupAccent(g.key) ?? "text.disabled",
                            }}
                          />
                          {groupTitle(g)}
                          <Typography component="span" variant="caption" color="text.disabled">
                            {g.cards.length}
                          </Typography>
                        </Box>
                      </SectionTitle>
                      {wrap(g.cards.map(keyCard))}
                    </Box>
                  ))
                ))}
              {(shownIds.length > 0 || !query) && (
                <Box>
                  <SectionTitle>{tr("Credentials")}</SectionTitle>
                  {shownIds.length === 0 ? (
                    <Typography variant="body2" color="text.secondary">
                      {tr(
                        "A credential bundles a username with a password, key or certificate so several hosts can share it.",
                      )}{" "}
                      <Button
                        size="small"
                        variant="text"
                        onClick={() => openPanel({ kind: "identity", id: null })}
                      >
                        {tr("New credential")}
                      </Button>
                    </Typography>
                  ) : (
                    wrap(shownIds.map(identityCard))
                  )}
                </Box>
              )}
              {!query && vaultId && (
                <PersonalLinks
                  vaultId={vaultId}
                  vaultKind={vault.data?.kind ?? "local"}
                  dense={view === "list"}
                  selectedId={panel.kind === "link" ? panel.id : null}
                  onOpen={(id) => openPanel({ kind: "link", id })}
                  onNew={() => openPanel({ kind: "link", id: null })}
                />
              )}
              {query && shownKeys.length === 0 && shownIds.length === 0 && (
                <EmptyState
                  compact
                  title={tr("Nothing matches")}
                  description={tr("No key or credential matches “{query}”.", { query })}
                />
              )}
            </Stack>
          )}
          {vaultId && !loading && !loadError && (
            <Box sx={{ mt: 3 }}>
              <SecretsSection vaultId={vaultId} readOnly={readOnly} query={query} />
            </Box>
          )}
        </Box>
      </Page>

      {vaultId && panel.kind === "newKey" && (
        <NewKeyPanel
          key={panel.certificate ? "cert" : "key"}
          vaultId={vaultId}
          vaultName={vaultName}
          focusCertificate={panel.certificate}
          initialFile={panel.file ?? null}
          busy={panelOp.isPending}
          error={panelError}
          onClose={closePanel}
          onImport={(form) =>
            runPanel(async () => {
              const k = await ipc.keyImport(form);
              return {
                msg: tr("Imported {label}", { label: k.label }),
                next: { kind: "editKey", id: k.id },
              };
            })
          }
          onImportFile={(args) =>
            runPanel(async () => {
              const k = await ipc.keyImportFile(args);
              return {
                msg: tr("Imported {label}", { label: k.label }),
                next: { kind: "editKey", id: k.id },
              };
            })
          }
        />
      )}
      {vaultId && panel.kind === "agent" && (
        <AgentKeyPanel
          vaultId={vaultId}
          vaultName={vaultName}
          existing={keyList}
          busy={panelOp.isPending}
          error={panelError}
          onClose={closePanel}
          onImport={(form) =>
            runPanel(async () => {
              const k = await ipc.keyImportAgent(form);
              return {
                msg: tr("Added {label}", { label: k.label }),
                next: { kind: "editKey", id: k.id },
              };
            })
          }
          onImportFile={(form) =>
            runPanel(async () => {
              const k = await ipc.keyImportAgentFile(form);
              return {
                msg: tr("Added {label}", { label: k.label }),
                next: { kind: "editKey", id: k.id },
              };
            })
          }
        />
      )}
      {vaultId && panel.kind === "generate" && (
        <GenerateKeyPanel
          vaultId={vaultId}
          vaultName={vaultName}
          busy={panelOp.isPending}
          error={panelError}
          onClose={closePanel}
          onGenerate={(form) => {
            if (!requirePerm(form.vaultId, "keys.generate")) return;
            return runPanel(async () => {
              const k = await ipc.keyGenerate(form);
              return {
                msg: tr("Generated {label}", { label: k.label }),
                next: { kind: "editKey", id: k.id },
              };
            });
          }}
        />
      )}
      {vaultId && panel.kind === "opkssh" && (
        <OpksshKeyPanel
          vaultId={vaultId}
          vaultName={vaultName}
          busy={panelOp.isPending}
          error={panelError}
          onClose={closePanel}
          onManageProviders={() => openPanel({ kind: "oidcProviders", back: panel })}
          onCreate={(form) => {
            if (!requirePerm(form.vaultId, "keys.generate")) return;
            return runPanel(async () => {
              const k = await ipc.keyCreateOpkssh(form);
              return {
                msg: tr("Created {label}", { label: k.label }),
                next: { kind: "editKey", id: k.id },
              };
            });
          }}
        />
      )}
      {panel.kind === "link" && (panel.id === null || editingLink) && (
        <PersonalLinkPanel key={panel.id ?? "new"} link={editingLink} onClose={closePanel} />
      )}
      {vaultId && panel.kind === "oidcProviders" && (
        <OidcProvidersPanel
          vaultId={vaultId}
          vaultName={vaultName}
          readOnly={readOnly}
          onBack={providersBack ? () => openPanel(providersBack) : undefined}
          onClose={closePanel}
        />
      )}
      {panel.kind === "editKey" && editing?.opkssh && (
        <OpksshEditPanel
          key={editing.id}
          card={editing}
          vaultName={withAccess(vaultName, editing)}
          busy={panelOp.isPending || op.isPending}
          readOnly={readOnly || !!editing.access}
          error={panelError}
          menu={keyMenu(editing, true)}
          organize={
            <KeyOrganizeSection
              key={editing.id}
              card={editing}
              readOnly={readOnly || !!editing.access}
            />
          }
          onClose={closePanel}
          onRename={(label) =>
            runPanel(async () => {
              await ipc.keyRename(editing.id, label);
              return { msg: tr("Key renamed"), next: panel };
            })
          }
          onSaveOidc={(oidc) =>
            runPanel(async () => {
              await ipc.keySetOidc(editing.id, oidc);
              return { msg: tr("Saved"), next: panel };
            })
          }
          onSetupHost={() => setDialog({ kind: "setupOpkssh", card: editing })}
          onManageProviders={() => openPanel({ kind: "oidcProviders", back: panel })}
        />
      )}
      {panel.kind === "editKey" && editing && !editing.opkssh && (
        <EditKeyPanel
          key={editing.id}
          card={editing}
          vaultName={withAccess(vaultName, editing)}
          busy={panelOp.isPending || op.isPending}
          readOnly={readOnly || !!editing.access}
          error={panelError}
          menu={keyMenu(editing, true)}
          organize={
            <KeyOrganizeSection
              key={editing.id}
              card={editing}
              readOnly={readOnly || !!editing.access}
            />
          }
          onClose={closePanel}
          onRename={(label) =>
            runPanel(async () => {
              await ipc.keyRename(editing.id, label);
              return { msg: tr("Key renamed"), next: panel };
            })
          }
          onSetCertificate={(text) =>
            runPanel(async () => {
              await ipc.keySetCertificate(editing.id, text);
              return {
                msg: text === null ? tr("Certificate removed") : tr("Certificate attached"),
                next: panel,
              };
            })
          }
          onSetCertificateFile={(path) =>
            runPanel(async () => {
              await ipc.keySetCertificateFile(editing.id, path);
              return { msg: tr("Certificate attached"), next: panel };
            })
          }
          onExportToHost={() => {
            if (!requirePerm(editing.vaultId, "keys.export")) return;
            setDialog({ kind: "exportToHost", card: editing });
          }}
          exportClosed={secretsClosed(editing)}
          onExportPrivate={() => setDialog({ kind: "export", card: editing })}
          onChangePassphrase={() => setDialog({ kind: "passphrase", card: editing })}
        />
      )}
      {vaultId && panel.kind === "identity" && (panel.id === null || editingIdentity) && (
        <IdentityPanel
          key={panel.id ?? "new"}
          vaultId={vaultId}
          vaultName={editingIdentity ? withAccess(vaultName, editingIdentity) : vaultName}
          initial={editingIdentity}
          keys={keyList}
          busy={panelOp.isPending}
          readOnly={readOnly || !!editingIdentity?.access}
          canMarkAdmin={vault.data?.kind !== "team" || vault.data.role === "manager"}
          teamVault={vault.data?.kind === "team"}
          error={panelError}
          menu={editingIdentity ? identityMenu(editingIdentity, true) : []}
          onClose={closePanel}
          onNewKey={() => openPanel({ kind: "newKey", certificate: false })}
          onNewFido2={() => openPanel({ kind: "fido2" })}
          onSave={(form) =>
            runPanel(async () => {
              const saved = await ipc.identitySave(form);
              return {
                msg: form.id
                  ? tr("Credential saved")
                  : tr("Credential {label} created", { label: saved.label }),
                next: { kind: "identity", id: saved.id },
              };
            })
          }
        />
      )}
      {vaultId && panel.kind === "fido2" && (
        <Fido2Panel
          vaultId={vaultId}
          vaultName={vaultName}
          busy={panelOp.isPending}
          error={panelError}
          onClose={closePanel}
          onGenerate={(form) =>
            runPanel(async () => {
              const k = await ipc.fido2Generate(form);
              return {
                msg: tr("Generated {label}", { label: k.label }),
                next: { kind: "editKey", id: k.id },
              };
            })
          }
          onLoadResident={(form) =>
            runPanel(async () => {
              const keys = await ipc.fido2LoadResident(form);
              const first = keys[0];
              return {
                msg:
                  keys.length === 0
                    ? tr("No new resident keys on this device")
                    : trn(keys.length, "Loaded {count} key", "Loaded {count} keys"),
                next: first ? { kind: "editKey", id: first.id } : { kind: "none" },
              };
            })
          }
        />
      )}

      <ActionMenu
        anchor={null}
        position={ctx ? { left: ctx.left, top: ctx.top } : null}
        onClose={() => setCtx(null)}
        items={
          ctx === null
            ? []
            : ctx.kind === "key"
              ? keyMenu(ctx.card, false)
              : identityMenu(ctx.card, false)
        }
      />

      {vaultId && linking && (
        <LinkToTeamDialog
          open
          ownVaultId={vaultId}
          keys={linking.keys}
          identities={linking.identities}
          onClose={() => setLinking(null)}
          onDone={clearSelection}
        />
      )}

      {vaultId && (
        <KeychainTransferDialog
          request={transfer}
          vaultId={vaultId}
          readOnly={readOnly}
          onClose={() => setTransfer(null)}
          onDone={() => {
            closePanel();
            clearSelection();
          }}
        />
      )}

      {dialog.kind === "passphrase" && (
        <PassphraseDialog
          open
          card={dialog.card}
          busy={op.isPending}
          onCancel={closeDialog}
          onConfirm={(args) => {
            const id = dialog.card.id;
            run(async () => {
              await ipc.keyChangePassphrase({ id, ...args });
              return tr("Passphrase updated");
            });
          }}
        />
      )}
      {dialog.kind === "export" && (
        <ExportKeyDialog
          open
          card={dialog.card}
          busy={op.isPending}
          onCancel={closeDialog}
          onConfirm={(args) => {
            const card = dialog.card;
            run(() => exportKey(card, args));
          }}
        />
      )}
      {dialog.kind === "setupOpkssh" && (
        <SetupOpksshDialog
          open
          card={dialog.card}
          hosts={hosts.data ?? []}
          busy={op.isPending}
          onCancel={closeDialog}
          onConfirm={(card, host, principal, identity) => {
            run(async () => {
              const r = await ipc.keySetupOpksshOnHost({
                id: card.id,
                hostId: host.id,
                principal,
                identity,
              });
              return tr("opkssh ready on {target}: {identity} may log in as {principal}", {
                target: r.target,
                identity: r.identity,
                principal: r.principal,
              });
            });
          }}
        />
      )}
      {vaultId && dialog.kind === "importFromHost" && (
        <ImportFromHostDialog
          vaultId={vaultId}
          vaultName={vaultName}
          hosts={hosts.data ?? []}
          onClose={closeDialog}
          onImported={(msg) => {
            refresh();
            snackbar.notify(msg);
          }}
        />
      )}
      {dialog.kind === "exportToHost" && (
        <ExportToHostDialog
          open
          card={dialog.card}
          hosts={hosts.data ?? []}
          busy={op.isPending}
          onCancel={closeDialog}
          onConfirm={(targets) => {
            const card = dialog.card;
            run(async () => {
              const only = targets.length === 1 ? targets[0] : undefined;
              if (only) {
                const r = await ipc.keyExportToHost(card.id, only.id);
                return r.outcome === "added"
                  ? tr("{label} added to authorized_keys on {target}", {
                      label: card.label,
                      target: r.target,
                    })
                  : tr("{label} is already authorized on {target}", {
                      label: card.label,
                      target: r.target,
                    });
              }
              let added = 0;
              let present = 0;
              const failed: string[] = [];
              for (const h of targets) {
                try {
                  const r = await ipc.keyExportToHost(card.id, h.id);
                  if (r.outcome === "added") added += 1;
                  else present += 1;
                } catch (e) {
                  failed.push(`${h.label}: ${errorMessage(e)}`);
                }
              }
              const summary = tr("{label}: added on {added}, already present on {present}", {
                label: card.label,
                added,
                present,
              });
              if (failed.length) {
                throw new Error(`${summary}. ${tr("Failed")}: ${failed.join("; ")}`);
              }
              return summary;
            });
          }}
        />
      )}
      {dialog.kind === "deleteKey" && (
        <ConfirmDialog
          open
          title={tr("Remove key?")}
          confirmLabel={tr("Remove")}
          danger
          busy={op.isPending}
          onCancel={closeDialog}
          onConfirm={() => {
            const card = dialog.card;
            run(async () => {
              await ipc.keyDelete(card.id);
              if (panel.kind === "editKey" && panel.id === card.id) closePanel();
              return tr("Removed {label}", { label: card.label });
            });
          }}
        >
          {trx(
            dialog.card.certificate
              ? "{key} and its certificate will be removed from the vault"
              : "{key} will be removed from the vault",
            { key: <b>{dialog.card.label}</b> },
          )}
          {dialog.card.usedBy > 0 &&
            " " +
              trn(
                dialog.card.usedBy,
                "and detached from {count} host / credential",
                "and detached from {count} hosts / credentials",
              )}
          . {tr("This cannot be undone.")}
        </ConfirmDialog>
      )}
      {dialog.kind === "deleteIdentity" && (
        <ConfirmDialog
          open
          title={tr("Remove credential?")}
          confirmLabel={tr("Remove")}
          danger
          busy={op.isPending}
          onCancel={closeDialog}
          onConfirm={() => {
            const card = dialog.card;
            run(async () => {
              await ipc.identityDelete(card.id);
              if (panel.kind === "identity" && panel.id === card.id) closePanel();
              return tr("Removed {label}", { label: card.label });
            });
          }}
        >
          {trx("Hosts using {identity} will fall back to inline credentials.", {
            identity: <b>{dialog.card.label}</b>,
          })}
        </ConfirmDialog>
      )}
    </Box>
  );
}

/** A team rule lets the member connect with the item but not read its secrets. */
function secretsClosed(card: { access: ItemAccess | null }): boolean {
  return card.access === "connect";
}

/** Panel subtitle with the limit a team rule sets. */
function withAccess(vaultName: string, card: { access: ItemAccess | null }): string {
  if (card.access === "connect") return `${vaultName} · ${tr("Connect only")}`;
  if (card.access === "read") return `${vaultName} · ${tr("Read only")}`;
  return vaultName;
}

const IS_WEB = import.meta.env.VITE_LABTERM_WEB === "1";
const GROUP_BY_KEY = "labterm.keychain.groupBy";

/** Group by is remembered per device, like the grid / list switch. */
function readGroupBy(): KeyGroupBy {
  const v = localStorage.getItem(GROUP_BY_KEY);
  return v === "tag" || v === "type" || v === "none" ? v : "use";
}

/** `SHA256:4mK1…q9Zx`: enough to tell keys apart on a card. */
function shortFingerprint(fp: string): string {
  const body = fp.replace(/^SHA256:/, "");
  return body.length > 10 ? `SHA256:${body.slice(0, 4)}…${body.slice(-4)}` : fp;
}

function groupAccent(key: string): string | null {
  return key.startsWith("use:") ? keyUseColor(key.slice(4)) : null;
}

/** Group headings are English from the core; built-in ones go through `tr`. */
function groupTitle(g: KeyGroup): string {
  if (g.key.startsWith("use:")) return keyUseLabel(g.key.slice(4));
  switch (g.key) {
    case "tag:":
      return tr("No tag");
    case "type:security_key":
      return tr("Security keys");
    case "type:openid":
      return tr("OpenID keys");
    case "type:agent":
      return tr("SSH agent keys");
    case "type:stored":
      return tr("Keys in the vault");
    case "none":
      return tr("Keys");
    default:
      return g.title;
  }
}
