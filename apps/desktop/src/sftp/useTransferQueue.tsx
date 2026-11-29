// The transfer queue behind the file panes: probes each destination, asks about files that
// already exist (one conflict dialog at a time) and starts the transfers. Shared by the SFTP tab
// and the terminal's Files panel.

import { useRef, useState } from "react";
import * as ipc from "@/ipc/commands";
import type { Conflict, Direction, FsEntry, Uuid } from "@/ipc/types";
import { errorMessage } from "@/ipc/types";
import { useSnackbar } from "@/components/Snackbar";
import { ConflictDialog, type ConflictDecision, type ConflictPrompt } from "./ConflictDialog";
import { joinPath } from "./format";
import { connCapabilities, sftpStore, startTransfer } from "./store";

interface Planned {
  entry: FsEntry;
  local: string;
  remote: string;
  existing: FsEntry | null;
}

export interface Batch {
  sftpId: Uuid;
  toSftpId: Uuid | null;
  direction: Direction;
  entries: FsEntry[];
  dest: string;
  temp: boolean;
}

export function useTransferQueue() {
  const [prompt, setPrompt] = useState<ConflictPrompt | null>(null);
  const snack = useSnackbar();
  /** Batches wait for each other so only one conflict dialog is up at a time. */
  const queue = useRef(Promise.resolve());

  const ask = (p: Omit<ConflictPrompt, "resolve">) =>
    new Promise<ConflictDecision | null>((resolve) => {
      setPrompt({
        ...p,
        resolve: (d) => {
          setPrompt(null);
          resolve(d);
        },
      });
    });

  const runBatch = async (b: Batch) => {
    const items: Planned[] = await Promise.all(
      b.entries.map(async (entry) => {
        // Upload: local source → remote destination. Download and relay: the
        // source is `remote`, the destination `local` (a path on the other remote for relays).
        const local = b.direction === "upload" ? entry.path : joinPath(b.dest, entry.name);
        const remote = b.direction === "upload" ? joinPath(b.dest, entry.name) : entry.path;
        const existing = await ipc
          .transferProbe({
            sftpId: b.sftpId,
            toSftpId: b.toSftpId,
            direction: b.direction,
            local,
            remote,
          })
          .catch(() => null);
        return { entry, local, remote, existing };
      }),
    );
    const conflicts = items.flatMap((i) =>
      i.existing ? [{ entry: i.entry, existing: i.existing }] : [],
    );
    const decisions = new Map<string, Conflict>();
    let forAll: Conflict | null = null;
    const destConn = sftpStore.get().conns[b.toSftpId ?? b.sftpId];
    for (const [i, c] of conflicts.entries()) {
      if (forAll) {
        decisions.set(c.entry.path, forAll);
        continue;
      }
      const d = await ask({
        direction: b.direction,
        incoming: c.entry,
        existing: c.existing,
        dest: b.dest,
        resumeUpload: connCapabilities(destConn).resumeUpload,
        remaining: conflicts.length - i - 1,
      });
      if (!d) return false;
      decisions.set(c.entry.path, d.conflict);
      if (d.all) forAll = d.conflict;
    }
    for (const it of items) {
      await startTransfer({
        sftpId: b.sftpId,
        toSftpId: b.toSftpId,
        direction: b.direction,
        local: it.local,
        remote: it.remote,
        conflict: decisions.get(it.entry.path) ?? "replace",
        temp: b.temp,
      });
    }
    return true;
  };

  const enqueue = (batch: Batch, staging?: string) => {
    queue.current = queue.current
      .then(() => runBatch(batch))
      .then(async (started) => {
        if (!started && staging) await ipc.dropAbort(staging);
      })
      .catch((err: unknown) => {
        snack.error(errorMessage(err));
        if (staging) void ipc.dropAbort(staging).catch(() => undefined);
      });
  };

  return { enqueue, conflictDialog: <ConflictDialog prompt={prompt} /> };
}
