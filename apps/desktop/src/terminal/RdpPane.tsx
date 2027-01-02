import { useCallback, useEffect, useRef, useState, type SyntheticEvent } from "react";
import { Box, Button, Chip, Stack, TextField, Tooltip, Typography } from "@mui/material";
import KeyboardRoundedIcon from "@mui/icons-material/KeyboardRounded";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import { readText as readNativeClipboard } from "@tauri-apps/plugin-clipboard-manager";
import * as ipc from "@/ipc/commands";
import { errorMessage, type CertInfo, type RdpOp, type Uuid } from "@/ipc/types";
import { CertDialog } from "@/hosts/CertDialog";
import { copyToClipboard } from "@/lib/clipboard";
import { tr } from "@/i18n";
import { closePane, patchRdpPane, setActivePane, useTerminal } from "./store";
import { CTRL_ALT_DEL, isRdpButton, scancode, toDesktop, wheelUnits } from "./rdpKeys";
import { CopyErrorButton } from "@/components/CopyErrorButton";

// A host's remote desktop. The session runs in the app (src-tauri/src/rdp.rs);
// this pane draws the screen updates it sends on a canvas and sends keys,
// mouse, size and clipboard text back. Nothing of it is recorded.

/** Bytes before the pixels of a screen update: kind, then six u16. */
const HEADER = 16;
/** Wait this long after the pane stops changing size before resizing the desktop. */
const RESIZE_DELAY_MS = 400;

type Phase =
  | { kind: "waiting" }
  | { kind: "login"; username: string; address: string }
  | { kind: "connecting"; via: string; address: string }
  | { kind: "connected"; via: string; address: string; security: string }
  | { kind: "closed"; error: string | null };

/** Size of `el` in device pixels, and the scale (100 = 1:1) to report. */
function deviceSize(el: HTMLElement) {
  const dpr = window.devicePixelRatio || 1;
  return {
    width: Math.max(1, Math.round(el.clientWidth * dpr)),
    height: Math.max(1, Math.round(el.clientHeight * dpr)),
    scale: Math.round(dpr * 100),
  };
}

/** A CSS cursor from the server's pointer bitmap. */
function cursorFrom(width: number, height: number, hx: number, hy: number, b64: string): string {
  const bytes = Uint8ClampedArray.from(atob(b64), (c) => c.charCodeAt(0));
  if (bytes.length !== width * height * 4) return "default";
  const c = document.createElement("canvas");
  c.width = width;
  c.height = height;
  c.getContext("2d")?.putImageData(new ImageData(bytes, width, height), 0, 0);
  return `url(${c.toDataURL()}) ${hx} ${hy}, default`;
}

export function RdpPane({ paneId }: { paneId: Uuid }) {
  const pane = useTerminal((s) => s.panes[paneId]);
  const target = pane?.target.kind === "rdp" ? pane.target : null;
  const boxRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [phase, setPhase] = useState<Phase>({ kind: "waiting" });
  const [attempt, setAttempt] = useState(0);
  const [cert, setCert] = useState<CertInfo | null>(null);
  const [cursor, setCursor] = useState("default");
  const [password, setPassword] = useState("");
  const [username, setUsername] = useState("");
  const login = useRef<{ username: string | null; password: string | null }>({
    username: null,
    password: null,
  });
  const desk = useRef({ width: 0, height: 0 });
  const queue = useRef<RdpOp[]>([]);
  const flushing = useRef(0);
  const lastClipboard = useRef<string | null>(null);
  const connected = phase.kind === "connected";

  const draw = useCallback((data: ArrayBuffer) => {
    const canvas = canvasRef.current;
    if (!canvas || data.byteLength < HEADER) return;
    const v = new DataView(data);
    if (v.getUint8(0) !== 1) return;
    const u16 = (o: number) => v.getUint16(o, true);
    const width = u16(4);
    const height = u16(6);
    const x = u16(8);
    const y = u16(10);
    const w = u16(12);
    const h = u16(14);
    if (data.byteLength !== HEADER + w * h * 4 || w === 0 || h === 0) return;
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
      desk.current = { width, height };
    }
    canvas
      .getContext("2d")
      ?.putImageData(new ImageData(new Uint8ClampedArray(data, HEADER, w * h * 4), w, h), x, y);
  }, []);

  // Connect once the pane has a size; again for a retry or after a login.
  useEffect(() => {
    if (!target) return;
    let cancelled = false;
    let frame = 0;
    const open = () => {
      const el = boxRef.current;
      if (!el || el.clientWidth < 2 || el.clientHeight < 2) {
        frame = requestAnimationFrame(open);
        return;
      }
      patchRdpPane(paneId, { status: "connecting", message: null });
      ipc
        .rdpOpen(
          paneId,
          target.host_id,
          target.vault_id ?? null,
          deviceSize(el),
          login.current,
          draw,
        )
        .then((o) => {
          if (cancelled) return;
          login.current.password = null;
          if (o.needsPassword) {
            setUsername(o.username);
            setPhase({ kind: "login", username: o.username, address: o.address });
            patchRdpPane(paneId, { status: "connecting", subtitle: o.address });
            return;
          }
          setPhase({ kind: "connecting", via: o.via, address: o.address });
          patchRdpPane(paneId, { subtitle: `${o.address} · ${o.via}` });
        })
        .catch((e: unknown) => {
          if (cancelled) return;
          login.current.password = null;
          const message = errorMessage(e);
          setPhase({ kind: "closed", error: message });
          patchRdpPane(paneId, { status: "error", message });
        });
    };
    open();
    return () => {
      cancelled = true;
      cancelAnimationFrame(frame);
    };
    // Re-run only for a retry; the target never changes for a pane.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paneId, attempt]);

  useEffect(() => {
    const off = ipc.onRdpEvent((e) => {
      if (e.paneId !== paneId) return;
      switch (e.kind) {
        case "certificate":
          setCert(e.info);
          break;
        case "connected":
          desk.current = { width: e.width, height: e.height };
          setPhase((p) =>
            p.kind === "connecting" ? { ...p, kind: "connected", security: e.security } : p,
          );
          patchRdpPane(paneId, { status: "connected", message: null });
          canvasRef.current?.focus();
          break;
        case "resized":
          desk.current = { width: e.width, height: e.height };
          break;
        case "pointer":
          setCursor(
            e.pointer === "hidden"
              ? "none"
              : e.pointer === "bitmap" && e.rgba
                ? cursorFrom(e.width, e.height, e.hotspotX, e.hotspotY, e.rgba)
                : "default",
          );
          break;
        case "clipboard":
          lastClipboard.current = e.text;
          void copyToClipboard(e.text).catch(() => undefined);
          break;
        case "closed":
          setCert(null);
          setPhase({ kind: "closed", error: e.error });
          patchRdpPane(paneId, {
            status: e.error ? "error" : "closed",
            message: e.error,
          });
          break;
      }
    });
    return () => {
      void off.then((f) => f());
    };
  }, [paneId]);

  // Follow the pane's size (the server ignores it for a fixed desktop size).
  useEffect(() => {
    const el = boxRef.current;
    if (!el || !connected) return;
    let timer = 0;
    let last = "";
    const ro = new ResizeObserver(() => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        if (el.clientWidth < 2 || el.clientHeight < 2) return;
        const s = deviceSize(el);
        const key = `${s.width}x${s.height}@${s.scale}`;
        if (key === last) return;
        last = key;
        void ipc.rdpResize(paneId, s.width, s.height, s.scale).catch(() => undefined);
      }, RESIZE_DELAY_MS);
    });
    ro.observe(el);
    return () => {
      window.clearTimeout(timer);
      ro.disconnect();
    };
  }, [connected, paneId]);

  const send = useCallback(
    (ops: RdpOp[]) => {
      queue.current.push(...ops);
      if (flushing.current) return;
      // One message per frame: mouse moves come much faster than that.
      flushing.current = requestAnimationFrame(() => {
        flushing.current = 0;
        const batch = queue.current.splice(0);
        // Keep only the last move between two other events.
        const ops2 = batch.filter((op, i) => op.t !== "move" || batch[i + 1]?.t !== "move");
        if (ops2.length) void ipc.rdpInput(paneId, ops2).catch(() => undefined);
      });
    },
    [paneId],
  );

  /** This device's clipboard text, offered to the remote side when it changed. */
  const offerClipboard = useCallback(async () => {
    const text = await readNativeClipboard().catch(() => "");
    if (!text || text === lastClipboard.current) return;
    lastClipboard.current = text;
    await ipc.rdpClipboard(paneId, text).catch(() => undefined);
  }, [paneId]);

  const point = (e: { clientX: number; clientY: number }) => {
    const c = canvasRef.current;
    if (!c || !desk.current.width) return null;
    const r = c.getBoundingClientRect();
    return toDesktop(e.clientX - r.left, e.clientY - r.top, r, desk.current);
  };

  const onKey = (e: React.KeyboardEvent, down: boolean) => {
    if (!connected) return;
    e.preventDefault();
    e.stopPropagation();
    const code = scancode(e.code);
    if (code !== null) send([{ t: "key", code, down }]);
    else if (e.key.length === 1) send([{ t: "unicode", ch: e.key, down }]);
  };

  const submitLogin = (e: SyntheticEvent) => {
    e.preventDefault();
    login.current = { username: username.trim() || null, password };
    setPassword("");
    setPhase({ kind: "waiting" });
    setAttempt((n) => n + 1);
  };

  const trust = (accept: boolean) => {
    setCert(null);
    void ipc.rdpTrust(paneId, accept).catch(() => undefined);
  };

  if (!target) return null;
  return (
    <Stack
      sx={{ flex: 1, minWidth: 0, minHeight: 0, bgcolor: "background.default" }}
      onMouseDown={() => setActivePane(paneId)}
    >
      <Stack
        direction="row"
        spacing={1}
        sx={{ alignItems: "center", px: 1, py: 0.5, borderBottom: 1, borderColor: "divider" }}
      >
        <Typography variant="body2" noWrap sx={{ flex: 1, minWidth: 0 }} color="text.secondary">
          {phase.kind === "connected" || phase.kind === "connecting"
            ? `${phase.address} · ${phase.via}`
            : phase.kind === "login"
              ? phase.address
              : ""}
        </Typography>
        {phase.kind === "connected" && (
          <Chip size="small" variant="outlined" label={phase.security.toUpperCase()} />
        )}
        <Tooltip title={tr("Send Ctrl+Alt+Del")}>
          <span>
            <Button
              size="small"
              startIcon={<KeyboardRoundedIcon />}
              disabled={!connected}
              onClick={() => send(CTRL_ALT_DEL.map((k) => ({ t: "key" as const, ...k })))}
            >
              {tr("Ctrl+Alt+Del")}
            </Button>
          </span>
        </Tooltip>
        {phase.kind === "closed" && (
          <Button
            size="small"
            startIcon={<RefreshRoundedIcon />}
            onClick={() => {
              setPhase({ kind: "waiting" });
              setAttempt((n) => n + 1);
            }}
          >
            {tr("Reconnect")}
          </Button>
        )}
      </Stack>
      <Box
        ref={boxRef}
        sx={{ flex: 1, minHeight: 0, position: "relative", overflow: "hidden", bgcolor: "#000" }}
      >
        <canvas
          ref={canvasRef}
          tabIndex={0}
          aria-label={tr("Remote desktop")}
          style={{
            width: "100%",
            height: "100%",
            objectFit: "contain",
            display: connected ? "block" : "none",
            outline: "none",
            cursor,
          }}
          onKeyDown={(e) => onKey(e, true)}
          onKeyUp={(e) => onKey(e, false)}
          onFocus={() => void offerClipboard()}
          onBlur={() => send([{ t: "releaseAll" }])}
          onContextMenu={(e) => e.preventDefault()}
          onMouseMove={(e) => {
            const p = point(e);
            if (p) send([{ t: "move", ...p }]);
          }}
          onMouseDown={(e) => {
            canvasRef.current?.focus();
            const p = point(e);
            if (!p || !isRdpButton(e.button)) return;
            e.preventDefault();
            send([
              { t: "move", ...p },
              { t: "button", button: e.button, down: true },
            ]);
          }}
          onMouseUp={(e) => {
            if (!isRdpButton(e.button)) return;
            e.preventDefault();
            send([{ t: "button", button: e.button, down: false }]);
          }}
          onWheel={(e) => {
            const ops: RdpOp[] = [];
            const v = wheelUnits(e.deltaY, e.deltaMode);
            const h = wheelUnits(-e.deltaX, e.deltaMode);
            if (v) ops.push({ t: "wheel", vertical: true, units: v });
            if (h) ops.push({ t: "wheel", vertical: false, units: h });
            if (ops.length) send(ops);
          }}
        />
        {!connected && (
          <Stack
            spacing={1.5}
            sx={{
              position: "absolute",
              inset: 0,
              alignItems: "center",
              justifyContent: "center",
              p: 3,
              color: "text.primary",
              bgcolor: "background.default",
            }}
          >
            {phase.kind === "login" ? (
              <Stack
                component="form"
                spacing={1.5}
                sx={{ width: "100%", maxWidth: 340 }}
                onSubmit={submitLogin}
              >
                <Typography variant="subtitle1">
                  {tr("Sign in to {address}", { address: phase.address })}
                </Typography>
                <TextField
                  size="small"
                  label={tr("Username")}
                  value={username}
                  autoComplete="off"
                  onChange={(e) => setUsername(e.target.value)}
                />
                <TextField
                  size="small"
                  type="password"
                  label={tr("Password")}
                  value={password}
                  autoFocus
                  autoComplete="off"
                  onChange={(e) => setPassword(e.target.value)}
                />
                <Typography variant="caption" color="text.secondary">
                  {tr("Used for this connection only. Save a login in the host's RDP section.")}
                </Typography>
                <Stack direction="row" spacing={1} sx={{ justifyContent: "flex-end" }}>
                  <Button size="small" onClick={() => void closePane(paneId)}>
                    {tr("Cancel")}
                  </Button>
                  <Button size="small" variant="contained" type="submit" disabled={!password}>
                    {tr("Connect")}
                  </Button>
                </Stack>
              </Stack>
            ) : phase.kind === "closed" ? (
              <>
                <Typography
                  variant="body2"
                  color={phase.error ? "error" : "text.secondary"}
                  sx={{ textAlign: "center", maxWidth: 520, userSelect: "text" }}
                >
                  {phase.error ?? tr("The remote desktop was closed.")}
                </Typography>
                <Stack direction="row" spacing={1}>
                  <Button
                    size="small"
                    variant="contained"
                    onClick={() => {
                      setPhase({ kind: "waiting" });
                      setAttempt((n) => n + 1);
                    }}
                  >
                    {tr("Try again")}
                  </Button>
                  {phase.error && <CopyErrorButton text={phase.error} />}
                  <Button size="small" onClick={() => void closePane(paneId)}>
                    {tr("Close")}
                  </Button>
                </Stack>
              </>
            ) : (
              <Typography variant="body2" color="text.secondary">
                {tr("Connecting…")}
              </Typography>
            )}
          </Stack>
        )}
      </Box>
      {cert && (
        <CertDialog
          cert={cert}
          source={tr(
            "First connection to this remote desktop. Compare the fingerprint with the server's before you trust it; a changed certificate later stops the connection.",
          )}
          note={tr(
            "Labterm then trusts this server key for this host's remote desktop, also after a renewal with the same key.",
          )}
          onTrust={() => trust(true)}
          onClose={() => trust(false)}
        />
      )}
    </Stack>
  );
}
