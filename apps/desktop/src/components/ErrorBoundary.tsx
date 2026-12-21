import { Component, type ErrorInfo, type ReactNode } from "react";
import { Box, Button, Stack, Typography } from "@mui/material";
import ErrorOutlineRoundedIcon from "@mui/icons-material/ErrorOutlineRounded";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import { tr } from "@/i18n";

interface Props {
  children: ReactNode;
  /** A change (e.g. the page shown) clears the error, so leaving a broken page works. */
  resetKey?: unknown;
  /** "page": inside the shell, the sidebar stays usable. "app": the whole window. */
  scope?: "page" | "app";
}

interface State {
  error: Error | null;
  componentStack: string;
  copied: boolean;
}

/** The text "Copy details" puts on the clipboard: message, stack and where in the UI it broke. */
export function errorDetails(error: Error, componentStack = ""): string {
  const parts = [`${error.name}: ${error.message}`];
  if (error.stack) parts.push(error.stack);
  if (componentStack.trim()) parts.push(`Component stack:${componentStack}`);
  parts.push(`User agent: ${navigator.userAgent}`);
  return parts.join("\n\n");
}

/**
 * A render error used to unmount the whole React tree and leave a blank, frozen window
 * with nothing to copy. This shows the error instead, with Copy details, Try again and Reload.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null, componentStack: "", copied: false };

  static getDerivedStateFromError(error: unknown): Partial<State> {
    return { error: error instanceof Error ? error : new Error(String(error)), copied: false };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    this.setState({ componentStack: info.componentStack ?? "" });
    console.error("render error", error, info.componentStack);
  }

  componentDidUpdate(prev: Props) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) this.reset();
  }

  reset = () => this.setState({ error: null, componentStack: "", copied: false });

  copy = async () => {
    if (!this.state.error) return;
    try {
      await navigator.clipboard.writeText(
        errorDetails(this.state.error, this.state.componentStack),
      );
      this.setState({ copied: true });
    } catch {
      // No clipboard access: the details below are selectable.
    }
  };

  render() {
    const { error, componentStack, copied } = this.state;
    if (!error) return this.props.children;
    const app = this.props.scope === "app";
    return (
      <Box
        role="alert"
        sx={{
          flex: 1,
          minHeight: 0,
          height: app ? "100%" : undefined,
          overflowY: "auto",
          p: 4,
          display: "flex",
          justifyContent: "center",
          bgcolor: app ? "background.default" : undefined,
          color: "text.primary",
        }}
      >
        <Box sx={{ width: "100%", maxWidth: 820 }}>
          <Stack direction="row" spacing={1.5} sx={{ alignItems: "center", mb: 1 }}>
            <ErrorOutlineRoundedIcon color="error" />
            <Typography variant="h6">
              {app ? tr("Labterm ran into an error") : tr("This page ran into an error")}
            </Typography>
          </Stack>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
            {app
              ? tr("Copy the details for a bug report, then try again or reload the app.")
              : tr(
                  "The rest of the app still works. Copy the details for a bug report, then try again or pick another page.",
                )}
          </Typography>
          <Stack direction="row" spacing={1} sx={{ mb: 2 }}>
            <Button
              variant="contained"
              startIcon={<ContentCopyRoundedIcon />}
              onClick={() => void this.copy()}
            >
              {copied ? tr("Copied") : tr("Copy details")}
            </Button>
            <Button startIcon={<RefreshRoundedIcon />} onClick={this.reset}>
              {tr("Try again")}
            </Button>
            <Button onClick={() => window.location.reload()}>{tr("Reload app")}</Button>
          </Stack>
          <Box
            component="pre"
            sx={{
              m: 0,
              p: 2,
              borderRadius: 1,
              bgcolor: "surface.high",
              fontFamily: "monospace",
              fontSize: 12,
              whiteSpace: "pre-wrap",
              wordBreak: "break-word",
              userSelect: "text",
              maxHeight: 420,
              overflow: "auto",
            }}
          >
            {errorDetails(error, componentStack)}
          </Box>
        </Box>
      </Box>
    );
  }
}
