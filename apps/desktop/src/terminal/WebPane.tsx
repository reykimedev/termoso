import { useEffect, useRef, useState } from "react";
import { Alert, Box, Button, Chip, IconButton, Stack, Tooltip, Typography } from "@mui/material";
import ArrowBackRoundedIcon from "@mui/icons-material/ArrowBackRounded";
import ArrowForwardRoundedIcon from "@mui/icons-material/ArrowForwardRounded";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import HomeRoundedIcon from "@mui/icons-material/HomeRounded";
import LockRoundedIcon from "@mui/icons-material/LockRounded";
import LockOpenRoundedIcon from "@mui/icons-material/LockOpenRounded";
import { openUrl } from "@tauri-apps/plugin-opener";
import * as ipc from "@/ipc/commands";
import { errorMessage, type CertInfo, type Uuid, type WebBounds } from "@/ipc/types";
import { CertDialog } from "@/hosts/CertDialog";
import { tr } from "@/i18n";
import { useSnackbar } from "@/components/Snackbar";
import { closePane, patchWebPane, setActivePane, useTerminal } from "./store";
import { CopyErrorButton } from "@/components/CopyErrorButton";

// The page itself is a native web view laid over this pane (see
// src-tauri/src/web.rs). It can't be part of the DOM, so this component keeps
// it on top of its placeholder: same bounds, hidden while the pane is off
// screen or while one of the app's dialogs or menus would sit under it.

/** Elements that would end up behind the native web view. */
// Settings is a page over the content area, not a dialog, but covers the pane just the same.
const OVERLAYS =
  ".MuiModal-root, .MuiPopover-root, .MuiPopper-root[role=tooltip], .labterm-settings-page";

function boundsOf(el: HTMLElement): WebBounds | null {
  if (!el.isConnected) return null;
  const r = el.getBoundingClientRect();
  if (r.width < 2 || r.height < 2) return null;
  return { x: r.left, y: r.top, width: r.width, height: r.height };
}

const same = (a: WebBounds | null, b: WebBounds | null) =>
  a === b ||
  (!!a &&
    !!b &&
    Math.abs(a.x - b.x) < 0.5 &&
    Math.abs(a.y - b.y) < 0.5 &&
    Math.abs(a.width - b.width) < 0.5 &&
    Math.abs(a.height - b.height) < 0.5);

export function WebPane({ paneId }: { paneId: Uuid }) {
  const pane = useTerminal((s) => s.panes[paneId]);
  const placeRef = useRef<HTMLDivElement>(null);
  const [url, setUrl] = useState<string | null>(null);
  const [via, setVia] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [opened, setOpened] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  /** The page's certificate the device refused and no pin names. */
  const [refused, setRefused] = useState<{ url: string; port: number } | null>(null);
  const [cert, setCert] = useState<CertInfo | null>(null);
  const [reading, setReading] = useState(false);
  const snackbar = useSnackbar();
  const target = pane?.target.kind === "web" ? pane.target : null;

  // Open (or take over, after a move between windows) the web view once the
  // placeholder has a size.
  useEffect(() => {
    if (!target) return;
    let cancelled = false;
    let frame = 0;
    const tryOpen = () => {
      const el = placeRef.current;
      const b = el ? boundsOf(el) : null;
      if (!b) {
        frame = requestAnimationFrame(tryOpen);
        return;
      }
      setError(null);
      ipc
        .webOpen(
          paneId,
          {
            itemId: target.item_id,
            hostId: target.host_id,
            vaultId: target.vault_id,
            scheme: target.scheme,
            port: target.port,
          },
          b,
        )
        .then((o) => {
          if (cancelled) return;
          setUrl(o.url);
          setVia(o.via);
          setOpened(true);
          patchWebPane(paneId, { title: o.label, subtitle: o.url, status: "connected" });
        })
        .catch((e: unknown) => {
          if (cancelled) return;
          const message = errorMessage(e);
          setError(message);
          patchWebPane(paneId, { status: "error", message });
        });
    };
    tryOpen();
    return () => {
      cancelled = true;
      cancelAnimationFrame(frame);
    };
    // Re-run only for a retry; the target never changes for a pane.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paneId, attempt]);

  // Follow the placeholder every frame: layouts, splits, sidebar and window
  // size all move it, and only changes reach the native side.
  useEffect(() => {
    if (!opened) return;
    let frame = 0;
    let last: WebBounds | null = null;
    let shown: boolean | null = null;
    const tick = () => {
      const el = placeRef.current;
      const b = el ? boundsOf(el) : null;
      const covered = document.querySelector(OVERLAYS) !== null;
      const visible = !!b && !covered;
      if (visible !== shown || (visible && !same(b, last))) {
        shown = visible;
        last = b;
        void ipc.webBounds(paneId, b ?? { x: 0, y: 0, width: 1, height: 1 }, visible);
      }
      frame = requestAnimationFrame(tick);
    };
    tick();
    return () => {
      cancelAnimationFrame(frame);
      // Hidden, not closed: the pane may be moving to another window. Closing
      // goes through closePane.
      ipc.webBounds(paneId, { x: 0, y: 0, width: 1, height: 1 }, false).catch(() => undefined);
    };
  }, [opened, paneId]);

  useEffect(() => {
    const off = ipc.onWebEvent((e) => {
      if (e.paneId !== paneId) return;
      if (e.kind === "navigated") {
        setUrl(e.url);
        setLoading(e.loading);
        if (!e.loading) setRefused((r) => (r && r.url !== e.url ? null : r));
      } else if (e.kind === "cert_refused") {
        setRefused({ url: e.url, port: e.port });
      } else if (e.kind === "title") {
        if (e.title.trim()) patchWebPane(paneId, { title: e.title.trim() });
      } else {
        snackbar.notify(tr("This page wants to open {url}", { url: e.url }), "info", {
          label: tr("Open in browser"),
          onClick: () => void openUrl(e.url).catch(() => undefined),
        });
      }
    });
    return () => {
      void off.then((u) => u());
    };
  }, [paneId, snackbar]);

  const readCert = () => {
    if (!refused) return;
    setReading(true);
    ipc
      .webCertRead(paneId, refused.port)
      .then(setCert)
      .catch((e: unknown) => snackbar.error(errorMessage(e)))
      .finally(() => setReading(false));
  };
  const trust = () => {
    if (!refused || !cert) return;
    ipc
      .webCertTrust(paneId, refused.port, cert.pin)
      .then(() => {
        setCert(null);
        setRefused(null);
      })
      .catch((e: unknown) => snackbar.error(errorMessage(e)));
  };

  if (!target) return null;
  const secure = url?.startsWith("https://") ?? target.scheme === "https";

  return (
    <Stack sx={{ flex: 1, minWidth: 0, minHeight: 0 }} onMouseDown={() => setActivePane(paneId)}>
      <Stack
        direction="row"

        spacing={0.5}
        sx={{
          alignItems: "center",
          px: 1,
          py: 0.5,
          borderBottom: 1,
          borderColor: "divider",
          minWidth: 0,
        }}
      >
        <Tooltip title={tr("Back")}>
          <span>
            <IconButton
              size="small"
              disabled={!opened}
              onClick={() => void ipc.webNav(paneId, "back")}
            >
              <ArrowBackRoundedIcon fontSize="small" />
            </IconButton>
          </span>
        </Tooltip>
        <Tooltip title={tr("Forward")}>
          <span>
            <IconButton
              size="small"
              disabled={!opened}
              onClick={() => void ipc.webNav(paneId, "forward")}
            >
              <ArrowForwardRoundedIcon fontSize="small" />
            </IconButton>
          </span>
        </Tooltip>
        <Tooltip title={tr("Reload")}>
          <span>
            <IconButton
              size="small"
              disabled={!opened}
              onClick={() => void ipc.webNav(paneId, "reload")}
            >
              <RefreshRoundedIcon fontSize="small" />
            </IconButton>
          </span>
        </Tooltip>
        <Tooltip title={tr("Start page of this link")}>
          <span>
            <IconButton
              size="small"
              disabled={!opened}
              onClick={() => void ipc.webNav(paneId, "home")}
            >
              <HomeRoundedIcon fontSize="small" />
            </IconButton>
          </span>
        </Tooltip>
        <Stack
          direction="row"

          spacing={0.75}
          sx={{
            alignItems: "center",
            flex: 1,
            minWidth: 0,
            px: 1,
            py: 0.25,
            border: 1,
            borderColor: "divider",
            borderRadius: 1,
          }}
        >
          {secure ? (
            <LockRoundedIcon fontSize="inherit" color="success" />
          ) : (
            <LockOpenRoundedIcon fontSize="inherit" color="warning" />
          )}
          <Typography
            variant="body2"
            noWrap
            sx={{ fontFamily: "monospace", fontSize: 12, opacity: loading ? 0.6 : 1 }}
            title={url ?? ""}
          >
            {url ?? `${target.scheme}://…:${target.port}`}
          </Typography>
        </Stack>
        {via && (
          <Tooltip title={tr("How this tab reaches the host")}>
            <Chip size="small" variant="outlined" label={via} />
          </Tooltip>
        )}
      </Stack>
      {refused && (
        <Alert
          severity="warning"
          sx={{ borderRadius: 0, py: 0 }}
          action={
            <Stack direction="row" spacing={0.5}>
              <Button size="small" color="inherit" disabled={reading} onClick={readCert}>
                {reading ? tr("Reading…") : tr("Read certificate over SSH")}
              </Button>
              <Button size="small" color="inherit" onClick={() => setRefused(null)}>
                {tr("Dismiss")}
              </Button>
            </Stack>
          }
        >
          {tr(
            "This site's certificate isn't trusted on this device. Read it over the host's SSH connection to check and pin it, or paste it in the link.",
          )}
        </Alert>
      )}
      {cert && (
        <CertDialog
          cert={cert}
          source={tr("Read over the host's SSH connection, whose host key Labterm checked.")}
          onTrust={trust}
          onClose={() => setCert(null)}
        />
      )}
      <Box ref={placeRef} sx={{ flex: 1, minHeight: 0, position: "relative" }}>
        {error && (
          <Stack
            spacing={1.5}

            sx={{ alignItems: "center", justifyContent: "center", height: "100%", p: 3 }}
          >
            <Typography
              variant="body2"
              color="error"
              sx={{ textAlign: "center", maxWidth: 520, userSelect: "text" }}
            >
              {error}
            </Typography>
            <Stack direction="row" spacing={1}>
              <Button size="small" variant="contained" onClick={() => setAttempt((n) => n + 1)}>
                {tr("Try again")}
              </Button>
              <CopyErrorButton text={error} />
              <Button size="small" onClick={() => void closePane(paneId)}>
                {tr("Close")}
              </Button>
            </Stack>
          </Stack>
        )}
      </Box>
    </Stack>
  );
}
