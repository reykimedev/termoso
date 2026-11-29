// The terminal side panel's Files tab: the remote files of the focused session, over SFTP on the
// session's own SSH connection. Downloads go to the Downloads folder; the SFTP tab stays the place
// for two panes, host-to-host copies, sync, WebDAV and S3.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { downloadDir } from "@tauri-apps/api/path";
import { Box, Button, CircularProgress, Stack, Typography } from "@mui/material";
import OpenInNewRoundedIcon from "@mui/icons-material/OpenInNewRounded";
import UploadFileRoundedIcon from "@mui/icons-material/UploadFileRounded";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import * as ipc from "@/ipc/commands";
import type { FsEntry } from "@/ipc/types";
import { errorMessage } from "@/ipc/types";
import { useSettings } from "@/ipc/hooks";
import { goToSftp } from "@/app/navigation";
import { useSnackbar } from "@/components/Snackbar";
import { ToolIconButton } from "@/components/ui";
import { FilePane } from "@/sftp/FilePane";
import { OpenWithDialog, extensionOf } from "@/sftp/OpenWithDialog";
import { TransfersPanel } from "@/sftp/TransfersPanel";
import { dropTargetAt, stageDrop, stageFiles, statPaths } from "@/sftp/drop";
import {
  connCapabilities,
  editingPaths,
  openEdit,
  openSftpForSession,
  reconnectSftp,
  setActiveSftp,
  useSftp,
} from "@/sftp/store";
import { useTransferQueue } from "@/sftp/useTransferQueue";
import type { Pane } from "./store";
import { tr } from "@/i18n";

/** Where downloads land: the OS Downloads folder, or the app's own default (the browser). */
async function downloadsFolder(): Promise<string> {
  // The browser build has no Downloads path (it hands files to the browser), or a mock that answers nothing.
  const dir: string | null = await downloadDir().catch(() => null);
  return dir ?? ipc.localHome();
}

export function FilesPanel({ pane }: { pane: Pane }) {
  const canSftp = pane.protocol === "ssh" && pane.status === "connected";
  if (!canSftp) {
    return (
      <Typography variant="body2" color="text.secondary" sx={{ p: 1.5 }}>
        {pane.protocol !== null && pane.protocol !== "ssh"
          ? tr("Files are available for SSH sessions.")
          : tr("Files show up here once the SSH session is connected.")}
      </Typography>
    );
  }
  return <SessionFiles key={pane.id} pane={pane} />;
}

function SessionFiles({ pane }: { pane: Pane }) {
  const snack = useSnackbar();
  const settings = useSettings();
  const { enqueue, conflictDialog } = useTransferQueue();
  // The newest connection on this session, whatever its state: an error stays on screen with
  // Retry instead of being replaced by a new attempt on every render.
  const conn = useSftp((s) => {
    for (let i = s.order.length - 1; i >= 0; i--) {
      const c = s.conns[s.order[i] ?? ""];
      if (c?.target.kind === "session" && c.target.session_id === pane.id) return c;
    }
    return undefined;
  });
  const edits = useSftp((s) => s.edits);
  const editing = useMemo(
    () => (conn ? editingPaths(Object.values(edits), conn.id) : undefined),
    [edits, conn],
  );
  const [downloads, setDownloads] = useState<string | null>(null);
  /** Remounts the pane in `start` (the shell's directory) when asked to follow it. */
  const [view, setView] = useState({ start: pane.cwd, n: 0 });
  const [path, setPath] = useState<string | null>(null);
  const [openWith, setOpenWith] = useState<FsEntry | null>(null);
  const picker = useRef<HTMLInputElement>(null);

  const missing = conn === undefined;
  useEffect(() => {
    if (missing) openSftpForSession(pane.id, pane.title, pane.hostId, null);
  }, [missing, pane.id, pane.title, pane.hostId]);

  useEffect(() => {
    let alive = true;
    void downloadsFolder()
      .then((dir) => alive && setDownloads(dir))
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  const open = conn?.status === "open" ? conn : undefined;
  const onPath = useCallback((p: string) => setPath(p), []);

  const upload = (entries: FsEntry[], dest: string, staging?: string) => {
    if (!open || entries.length === 0) {
      if (staging) void ipc.dropAbort(staging).catch(() => undefined);
      return;
    }
    enqueue(
      { sftpId: open.id, toSftpId: null, direction: "upload", entries, dest, temp: !!staging },
      staging,
    );
  };

  /** Upload what a drop or the file picker staged into `dest` (the current directory by default). */
  const uploadStaged = (
    staged: Promise<{ dir: string | null; entries: FsEntry[] } | null>,
    dest: string | null = path,
  ) => {
    if (!dest) return;
    staged
      .then((s) => s && upload(s.entries, dest, s.dir ?? undefined))
      .catch((e: unknown) => snack.error(errorMessage(e)));
  };

  const download = (entries: FsEntry[]) => {
    if (!open || !downloads || entries.length === 0) return;
    enqueue({
      sftpId: open.id,
      toSftpId: null,
      direction: "download",
      entries,
      dest: downloads,
      temp: false,
    });
  };

  // Native (OS) drops carry real paths; the pane marks its drop zones with `session`.
  const onPaths = useRef<(paths: string[], dest: string) => void>(() => undefined);
  useEffect(() => {
    onPaths.current = (paths, dest) => {
      statPaths(paths)
        .then((entries) => upload(entries, dest))
        .catch((e: unknown) => snack.error(errorMessage(e)));
    };
  });
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let alive = true;
    void getCurrentWebview()
      .onDragDropEvent((e) => {
        if (e.payload.type !== "drop" || e.payload.paths.length === 0) return;
        const { x, y } = e.payload.position.toLogical(window.devicePixelRatio);
        const target = dropTargetAt(x, y);
        if (target?.side === "session") onPaths.current(e.payload.paths, target.dest);
      })
      .then((off) => {
        if (alive) unlisten = off;
        else off();
      })
      .catch(() => undefined);
    return () => {
      alive = false;
      unlisten?.();
    };
  }, []);

  const assoc = settings.data?.sftpOpenWith ?? {};
  const openEntry = (entry: FsEntry, app: string | null) => {
    if (!open) return;
    openEdit(open.id, entry.path, app).catch((e: unknown) => snack.error(errorMessage(e)));
  };

  if (!conn || conn.status === "connecting") {
    return (
      <Stack sx={{ alignItems: "center", gap: 1, p: 3 }}>
        <CircularProgress size={20} />
        <Typography variant="caption" color="text.secondary">
          {tr("Opening files…")}
        </Typography>
      </Stack>
    );
  }
  if (!open) {
    return (
      <Stack sx={{ gap: 1, p: 1.5, alignItems: "flex-start" }}>
        <Typography variant="body2" color="text.secondary">
          {conn.message ?? tr("Connection closed")}
        </Typography>
        <Button size="small" variant="tonal" onClick={() => reconnectSftp(conn.id)}>
          {tr("Retry")}
        </Button>
      </Stack>
    );
  }

  return (
    <Box sx={{ display: "flex", flexDirection: "column", height: "100%", minHeight: 0 }}>
      <Box sx={{ flex: 1, minHeight: 0, display: "flex" }}>
        <FilePane
          key={`${open.id}:${view.n}`}
          paneKey="session"
          side="remote"
          compact
          title={open.title}
          headerExtra={
            <>
              <ToolIconButton
                title={
                  pane.cwd
                    ? tr("Go to the shell's directory")
                    : tr("The shell does not report its directory")
                }
                disabled={!pane.cwd}
                onClick={() => setView((v) => ({ start: pane.cwd, n: v.n + 1 }))}
              >
                <TerminalRoundedIcon sx={{ fontSize: 16 }} />
              </ToolIconButton>
              <ToolIconButton title={tr("Upload files")} onClick={() => picker.current?.click()}>
                <UploadFileRoundedIcon sx={{ fontSize: 16 }} />
              </ToolIconButton>
              <ToolIconButton
                title={tr("Open in the SFTP tab")}
                onClick={() => {
                  setActiveSftp(open.id);
                  goToSftp();
                }}
              >
                <OpenInNewRoundedIcon sx={{ fontSize: 16 }} />
              </ToolIconButton>
            </>
          }
          sftpId={open.id}
          capabilities={connCapabilities(open)}
          initialPath={view.start}
          oppositePath={downloads}
          transferLabel={tr("Download")}
          onPathChange={onPath}
          onTransfer={download}
          onReceive={() => undefined}
          onReceiveFiles={(dt, dest) => uploadStaged(stageDrop(dt), dest)}
          onOpen={(entry, mode) =>
            mode === "with"
              ? setOpenWith(entry)
              : openEntry(entry, assoc[extensionOf(entry.name)] ?? null)
          }
          editing={editing}
        />
      </Box>
      <input
        ref={picker}
        type="file"
        multiple
        hidden
        onChange={(e) => {
          const files = Array.from(e.target.files ?? []);
          e.target.value = "";
          if (files.length > 0) uploadStaged(stageFiles(files));
        }}
      />
      <TransfersPanel />
      {conflictDialog}
      <OpenWithDialog
        key={openWith?.path ?? ""}
        entry={openWith}
        onCancel={() => setOpenWith(null)}
        onConfirm={(app) => {
          if (openWith) openEntry(openWith, app);
          setOpenWith(null);
        }}
      />
    </Box>
  );
}
