// The terminal side panel's Claude Code tab (docs/CLAUDE_CODE.md, issue #346, step 1).
// Claude Code runs on the host inside tmux; this panel lists projects (saved host folders) and
// the sessions working in them, and opens them in a terminal tab. Approvals happen in Claude
// Code's own terminal UI. Labterm stores no Claude credential and none of the conversation.

import { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Collapse,
  IconButton,
  MenuItem,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import ExpandMoreRoundedIcon from "@mui/icons-material/ExpandMoreRounded";
import ChevronRightRoundedIcon from "@mui/icons-material/ChevronRightRounded";
import EditOutlinedIcon from "@mui/icons-material/EditOutlined";
import DeleteOutlineRoundedIcon from "@mui/icons-material/DeleteOutlineRounded";
import PlayArrowRoundedIcon from "@mui/icons-material/PlayArrowRounded";
import LoginRoundedIcon from "@mui/icons-material/LoginRounded";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import { useHosts } from "@/ipc/hooks";
import type { ClaudeSession, ProjectCard, ProjectForm, Uuid } from "@/ipc/types";
import { errorMessage } from "@/ipc/types";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useSnackbar } from "@/components/Snackbar";
import { Loading, Mono } from "@/components/ui";
import { monoFontFamily } from "@/theme/theme";
import { openTerminalRunning, type Pane } from "@/terminal/store";
import { tr } from "@/i18n";

export const projectsKey = ["projects"] as const;
const sessionsKey = (id: Uuid) => ["project-sessions", id] as const;
/** Session states change while Claude works; the list refreshes this often while shown. */
const REFRESH_MS = 10_000;

/** What a session is doing, in a few words, and whether it needs the user. */
export function sessionStatus(s: ClaudeSession): { label: string; needsYou: boolean } {
  if (!s.claude && s.kind === "tmux") return { label: tr("Claude Code ended"), needsYou: false };
  if (s.status === "waiting" || s.state === "blocked") {
    const why =
      s.waiting_for === "permission prompt"
        ? tr("waiting for approval")
        : s.waiting_for === "input needed"
          ? tr("waiting for an answer")
          : tr("waiting for you");
    return { label: why, needsYou: true };
  }
  if (s.status === "busy" || s.state === "working")
    return { label: tr("working"), needsYou: false };
  if (s.state === "done") return { label: tr("done"), needsYou: false };
  if (s.state === "failed") return { label: tr("failed"), needsYou: false };
  if (s.state === "stopped") return { label: tr("stopped"), needsYou: false };
  if (s.status === "idle") return { label: tr("idle"), needsYou: false };
  return { label: tr("running"), needsYou: false };
}

function sessionTitle(s: ClaudeSession): string {
  if (s.name) return s.name;
  if (s.kind === "other") return tr("Claude Code in another terminal");
  return s.id;
}

function since(ms: number | null): string {
  if (ms === null) return "";
  const min = Math.max(0, Math.round((Date.now() - ms) / 60_000));
  if (min < 1) return tr("just now");
  if (min < 60) return tr("{n} min ago", { n: min });
  const h = Math.round(min / 60);
  if (h < 48) return tr("{n} h ago", { n: h });
  return tr("{n} days ago", { n: Math.round(h / 24) });
}

function openOn(p: ProjectCard, command: string) {
  openTerminalRunning({ kind: "host", host_id: p.host_id, vault_id: p.vault_id }, command);
}

export function ClaudeCodePanel({ pane }: { pane: Pane }) {
  const projects = useQuery({ queryKey: projectsKey, queryFn: () => ipc.projectsList(null) });
  const [editing, setEditing] = useState<ProjectCard | "new" | null>(null);
  const [deleting, setDeleting] = useState<ProjectCard | null>(null);
  const qc = useQueryClient();
  const snack = useSnackbar();
  const del = useMutation({
    mutationFn: (id: Uuid) => ipc.projectDelete(id),
    onSuccess: () => {
      setDeleting(null);
      void qc.invalidateQueries({ queryKey: projectsKey });
    },
    onError: (e) => snack.error(errorMessage(e)),
  });

  // The panel keeps one SSH connection per host while it is open.
  useEffect(() => () => void ipc.projectsClose().catch(() => undefined), []);

  const [here, elsewhere] = useMemo(() => {
    const all = projects.data ?? [];
    return [
      all.filter((p) => p.host_id === pane.hostId),
      all.filter((p) => p.host_id !== pane.hostId),
    ];
  }, [projects.data, pane.hostId]);

  if (projects.isPending) return <Loading pt={4} />;
  if (projects.isError) {
    return (
      <Box sx={{ p: 1.5 }}>
        <Alert severity="error">{errorMessage(projects.error)}</Alert>
      </Box>
    );
  }

  return (
    <Stack sx={{ p: 1.5, gap: 1.5 }}>
      <Stack direction="row" sx={{ alignItems: "center", gap: 1 }}>
        <TerminalRoundedIcon color="primary" />
        <Typography variant="subtitle2" sx={{ flex: 1 }}>
          {tr("Claude Code")}
        </Typography>
        <Button size="small" startIcon={<AddRoundedIcon />} onClick={() => setEditing("new")}>
          {tr("Project")}
        </Button>
      </Stack>
      <Typography variant="body2" color="text.secondary">
        {tr(
          "Claude Code runs on the host in tmux, so a session keeps going when you close Labterm. Approvals happen in its own terminal.",
        )}
      </Typography>

      {editing !== null && (
        <ProjectEditor
          project={editing === "new" ? null : editing}
          pane={pane}
          onDone={() => setEditing(null)}
        />
      )}

      {here.length + elsewhere.length === 0 && editing === null && (
        <Typography variant="body2" color="text.secondary">
          {tr("No projects yet. A project is a folder on a host where you run Claude Code.")}
        </Typography>
      )}

      {here.length > 0 && (
        <Section title={tr("On this host")}>
          {here.map((p) => (
            <ProjectRow
              key={p.id}
              project={p}
              initiallyOpen
              onEdit={() => setEditing(p)}
              onDelete={() => setDeleting(p)}
            />
          ))}
        </Section>
      )}
      {elsewhere.length > 0 && (
        <Section title={tr("Other hosts")}>
          {elsewhere.map((p) => (
            <ProjectRow
              key={p.id}
              project={p}
              initiallyOpen={false}
              onEdit={() => setEditing(p)}
              onDelete={() => setDeleting(p)}
            />
          ))}
        </Section>
      )}

      <ConfirmDialog
        open={deleting !== null}
        title={tr("Remove project?")}
        confirmLabel={tr("Remove")}
        danger
        busy={del.isPending}
        onCancel={() => setDeleting(null)}
        onConfirm={() => deleting && del.mutate(deleting.id)}
      >
        {tr(
          "Labterm forgets {name}. The folder and Claude Code's sessions on the host stay as they are.",
          { name: deleting?.label ?? "" },
        )}
      </ConfirmDialog>
    </Stack>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Stack sx={{ gap: 0.75 }}>
      <Typography variant="caption" color="text.secondary">
        {title}
      </Typography>
      {children}
    </Stack>
  );
}

function ProjectRow({
  project,
  initiallyOpen,
  onEdit,
  onDelete,
}: {
  project: ProjectCard;
  initiallyOpen: boolean;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const [open, setOpen] = useState(initiallyOpen);
  const snack = useSnackbar();
  const sessions = useQuery({
    queryKey: sessionsKey(project.id),
    queryFn: () => ipc.projectSessions(project.id),
    enabled: open,
    refetchInterval: open ? REFRESH_MS : false,
    retry: false,
  });
  const start = useMutation({
    mutationFn: () => ipc.projectStartCommand(project.id),
    onSuccess: (cmd) => {
      openOn(project, cmd);
      setTimeout(() => void sessions.refetch(), 4000);
    },
    onError: (e) => snack.error(errorMessage(e)),
  });
  const attach = useMutation({
    mutationFn: (s: ClaudeSession) => ipc.projectAttachCommand(s),
    onSuccess: (cmd) => openOn(project, cmd),
    onError: (e) => snack.error(errorMessage(e)),
  });

  const data = sessions.data;
  const missing =
    data && !data.tmux
      ? tr("tmux is not installed on this host.")
      : data && !data.claude
        ? tr("Claude Code is not installed on this host (or not on the PATH).")
        : null;
  const waiting = data?.sessions.filter((s) => sessionStatus(s).needsYou).length ?? 0;

  return (
    <Box sx={{ borderRadius: 1.5, bgcolor: "surface.highest", overflow: "hidden" }}>
      <Stack direction="row" sx={{ alignItems: "center", gap: 0.5, pl: 0.5, pr: 0.5, py: 0.5 }}>
        <IconButton
          size="small"
          aria-label={open ? tr("Collapse") : tr("Expand")}
          onClick={() => setOpen((o) => !o)}
        >
          {open ? <ExpandMoreRoundedIcon /> : <ChevronRightRoundedIcon />}
        </IconButton>
        <Box sx={{ flex: 1, minWidth: 0 }}>
          <Typography variant="body2" noWrap sx={{ fontWeight: 600 }}>
            {project.label}
          </Typography>
          <Typography variant="caption" color="text.secondary" noWrap component="div">
            {project.host_label ?? tr("(missing host)")} · <Mono>{project.path}</Mono>
          </Typography>
        </Box>
        {waiting > 0 && <Chip size="small" color="warning" label={waiting} />}
        <Tooltip title={tr("Edit project")}>
          <IconButton size="small" onClick={onEdit} aria-label={tr("Edit project")}>
            <EditOutlinedIcon fontSize="small" />
          </IconButton>
        </Tooltip>
        <Tooltip title={tr("Remove project")}>
          <IconButton size="small" onClick={onDelete} aria-label={tr("Remove project")}>
            <DeleteOutlineRoundedIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      </Stack>
      <Collapse in={open} unmountOnExit>
        <Stack sx={{ gap: 0.75, px: 1.25, pb: 1.25 }}>
          {sessions.isPending && <Loading pt={1} />}
          {sessions.isError && (
            <Alert
              severity="error"
              action={
                <IconButton size="small" onClick={() => void sessions.refetch()}>
                  <RefreshRoundedIcon fontSize="small" />
                </IconButton>
              }
            >
              {errorMessage(sessions.error)}
            </Alert>
          )}
          {missing && <Alert severity="info">{missing}</Alert>}
          {data?.sessions.map((s) => (
            <SessionRow
              key={`${s.kind}:${s.id}`}
              session={s}
              busy={attach.isPending}
              onAttach={() => attach.mutate(s)}
            />
          ))}
          {data?.sessions.length === 0 && !missing && (
            <Typography variant="body2" color="text.secondary">
              {tr("No Claude Code session in this folder.")}
            </Typography>
          )}
          <Stack direction="row" sx={{ gap: 1 }}>
            <Button
              size="small"
              variant="contained"
              startIcon={<PlayArrowRoundedIcon />}
              disabled={start.isPending || !data || missing !== null}
              onClick={() => start.mutate()}
            >
              {tr("New session")}
            </Button>
            <Button
              size="small"
              startIcon={<RefreshRoundedIcon />}
              disabled={sessions.isFetching}
              onClick={() => void sessions.refetch()}
            >
              {tr("Refresh")}
            </Button>
          </Stack>
        </Stack>
      </Collapse>
    </Box>
  );
}

function SessionRow({
  session,
  busy,
  onAttach,
}: {
  session: ClaudeSession;
  busy: boolean;
  onAttach: () => void;
}) {
  const st = sessionStatus(session);
  const canOpen = session.kind !== "other";
  return (
    <Stack
      direction="row"
      sx={{ alignItems: "center", gap: 1, p: 0.75, borderRadius: 1, bgcolor: "surface.high" }}
    >
      <Box sx={{ flex: 1, minWidth: 0 }}>
        <Typography variant="body2" noWrap>
          {sessionTitle(session)}
        </Typography>
        <Typography variant="caption" color="text.secondary" component="div" noWrap>
          {[
            since(session.started_ms),
            session.attached > 0 ? tr("open in {n} terminal(s)", { n: session.attached }) : "",
            session.kind === "background" ? tr("background session") : "",
          ]
            .filter(Boolean)
            .join(" · ")}
        </Typography>
      </Box>
      <Chip
        size="small"
        variant={st.needsYou ? "filled" : "outlined"}
        color={st.needsYou ? "warning" : "default"}
        label={st.label}
      />
      {canOpen && (
        <Tooltip title={tr("Open in a terminal")}>
          <span>
            <IconButton size="small" disabled={busy} onClick={onAttach} aria-label={tr("Attach")}>
              <LoginRoundedIcon fontSize="small" />
            </IconButton>
          </span>
        </Tooltip>
      )}
    </Stack>
  );
}

function ProjectEditor({
  project,
  pane,
  onDone,
}: {
  project: ProjectCard | null;
  pane: Pane;
  onDone: () => void;
}) {
  const hosts = useHosts(null);
  const qc = useQueryClient();
  const snack = useSnackbar();
  const [form, setForm] = useState<ProjectForm>(() =>
    project
      ? {
          id: project.id,
          label: project.label,
          host_id: project.host_id,
          path: project.path,
          icon: project.icon,
          color: project.color,
          notes: project.notes,
        }
      : {
          id: null,
          label: "",
          host_id: pane.hostId,
          path: pane.hostId ? (pane.cwd ?? "") : "",
          icon: null,
          color: null,
          notes: "",
        },
  );
  const save = useMutation({
    mutationFn: () => ipc.projectSave(form),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: projectsKey });
      onDone();
    },
    onError: (e) => snack.error(errorMessage(e)),
  });
  const sshHosts = (hosts.data ?? []).filter((h) => h.protocol === "ssh");
  return (
    <Stack sx={{ gap: 1.25, p: 1.25, borderRadius: 1.5, bgcolor: "surface.highest" }}>
      <Typography variant="subtitle2">
        {project ? tr("Edit project") : tr("New project")}
      </Typography>
      <TextField
        select
        size="small"
        label={tr("Host")}
        value={form.host_id ?? ""}
        onChange={(e) => setForm({ ...form, host_id: e.target.value || null })}
      >
        {sshHosts.map((h) => (
          <MenuItem key={h.id} value={h.id}>
            {h.label || h.address}
          </MenuItem>
        ))}
      </TextField>
      <TextField
        size="small"
        label={tr("Folder")}
        placeholder="~/src/app"
        value={form.path}
        onChange={(e) => setForm({ ...form, path: e.target.value })}
        helperText={tr("Absolute, or starting with ~/. Claude Code starts here.")}
        slotProps={{ htmlInput: { style: { fontFamily: monoFontFamily } } }}
      />
      <TextField
        size="small"
        label={tr("Name")}
        placeholder={tr("The folder's name")}
        value={form.label}
        onChange={(e) => setForm({ ...form, label: e.target.value })}
      />
      <Stack direction="row" sx={{ gap: 1, justifyContent: "flex-end" }}>
        <Button size="small" onClick={onDone}>
          {tr("Cancel")}
        </Button>
        <Button
          size="small"
          variant="contained"
          disabled={save.isPending || !form.host_id || form.path.trim() === ""}
          onClick={() => save.mutate()}
        >
          {tr("Save")}
        </Button>
      </Stack>
    </Stack>
  );
}
