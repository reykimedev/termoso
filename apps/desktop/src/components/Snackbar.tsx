import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { Alert, Button, Snackbar, type AlertColor } from "@mui/material";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import { tr } from "@/i18n";

/** A button on the notice, e.g. "Save host"; clicking it dismisses the notice. */
export interface ToastAction {
  label: string;
  onClick: () => void;
}

interface Toast {
  message: string;
  severity: AlertColor;
  action?: ToastAction;
  /** A short "Saved" confirmation: hides sooner. */
  brief?: boolean;
}

interface SnackbarApi {
  notify: (message: string, severity?: AlertColor, action?: ToastAction) => void;
  error: (message: string) => void;
  /** Confirms an autosave or a quiet save: "Saved", or `message`. Same feedback everywhere. */
  saved: (message?: string) => void;
}

const Ctx = createContext<SnackbarApi | null>(null);

let mounted: ((message: string, severity: AlertColor, action?: ToastAction) => void) | null = null;

/** Show a toast from outside React (commands, event handlers). */
export function toast(message: string, severity: AlertColor = "success") {
  mounted?.(message, severity);
}

export function SnackbarProvider({ children }: { children: ReactNode }) {
  const [current, setCurrent] = useState<Toast | null>(null);
  const notify = useCallback(
    (message: string, severity: AlertColor = "success", action?: ToastAction) => {
      setCurrent({ message, severity, action });
    },
    [],
  );
  useEffect(() => {
    mounted = notify;
    return () => {
      mounted = null;
    };
  }, [notify]);
  const api = useMemo<SnackbarApi>(
    () => ({
      notify,
      error: (m) => notify(m, "error"),
      saved: (m) => setCurrent({ message: m ?? tr("Saved"), severity: "success", brief: true }),
    }),
    [notify],
  );
  return (
    <Ctx.Provider value={api}>
      {children}
      <Snackbar
        open={current !== null}
        // Errors stay until closed, so there is time to read and copy them.
        autoHideDuration={
          current?.severity === "error"
            ? null
            : current?.action
              ? 9000
              : current?.brief
                ? 2000
                : 4500
        }
        onClose={(_, reason) => {
          // A click elsewhere must not drop an error before it was read.
          if (reason === "clickaway" && current?.severity === "error") return;
          setCurrent(null);
        }}
        anchorOrigin={{ vertical: "bottom", horizontal: "center" }}
      >
        <Alert
          variant="filled"
          severity={current?.severity ?? "info"}
          onClose={() => setCurrent(null)}
          action={
            current?.action ? (
              <Button
                color="inherit"
                size="small"
                onClick={() => {
                  current.action?.onClick();
                  setCurrent(null);
                }}
              >
                {current.action.label}
              </Button>
            ) : current?.severity === "error" ? (
              <CopyButton key={current.message} text={current.message} />
            ) : undefined
          }
          sx={{ minWidth: 280, maxWidth: 720, userSelect: "text", whiteSpace: "pre-wrap" }}
        >
          {current?.message}
        </Alert>
      </Snackbar>
    </Ctx.Provider>
  );
}

/** "Copy" on an error notice: the message goes to the clipboard for a bug report. */
function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      color="inherit"
      size="small"
      startIcon={<ContentCopyRoundedIcon fontSize="small" />}
      onClick={() => {
        void navigator.clipboard.writeText(text).then(() => setCopied(true));
      }}
    >
      {copied ? tr("Copied") : tr("Copy")}
    </Button>
  );
}

export function useSnackbar(): SnackbarApi {
  const api = useContext(Ctx);
  if (!api) throw new Error(tr("SnackbarProvider missing"));
  return api;
}
