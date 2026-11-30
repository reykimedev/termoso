import { useEffect, useState, type ReactNode } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControlLabel,
  MenuItem,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import type { HostKeyInfo, PromptAnswer, PromptEvent } from "@/ipc/types";
import { useHosts, useIdentities } from "@/ipc/hooks";
import { useTerminal } from "@/terminal/store";
import { Field } from "@/components/ui";
import { answerPrompt, usePrompts } from "./store";
import { tr, trn, trx } from "@/i18n";

/**
 * Shows prompts as dialogs — except those of a terminal pane that is still on
 * its connection view, which answers them inline (see `InlinePrompt`).
 */
export function PromptHost() {
  const panes = useTerminal((s) => s.panes);
  const queue = usePrompts((s) => s.queue);
  const current =
    queue.find((p) => {
      const pane = panes[p.session_id];
      return !(pane?.status === "connecting" && !pane.reconnecting);
    }) ?? null;
  if (!current) return null;
  return (
    <PromptDialog key={current.id} prompt={current} onAnswer={(a) => answerPrompt(current.id, a)} />
  );
}

/** The same prompt rendered as a card inside a pane's connection view. */
export function InlinePrompt({ prompt }: { prompt: PromptEvent }) {
  return (
    <PromptDialog
      key={prompt.id}
      inline
      prompt={prompt}
      onAnswer={(a) => answerPrompt(prompt.id, a)}
    />
  );
}

/** Dialog chrome or (inline) a plain card: title, body, action row. */
/** Marks the row of answer buttons; arrows move between them (see `useArrowNav`). */
export const PROMPT_ACTIONS_ATTR = "data-prompt-actions";
/** Marks the connection view's Cancel button, one arrow-down below the answers. */
export const PROMPT_CANCEL_ATTR = "data-prompt-cancel";

/**
 * Keyboard movement for a prompt's buttons: ←/→ step through Reject · Connect
 * once · Trust & connect, ↓ drops to Cancel and ↑ goes back. Enter/Space then
 * press whichever is focused; a prompt can mark its safe default button with
 * `data-prompt-default`, which is where ↑ from Cancel lands.
 */
function useArrowNav() {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.altKey || e.metaKey || e.shiftKey) return;
      const el = document.activeElement;
      if (!(el instanceof HTMLElement)) return;
      const row = el.closest<HTMLElement>(`[${PROMPT_ACTIONS_ATTR}]`);
      const onCancel = el.hasAttribute(PROMPT_CANCEL_ATTR);
      if (!row && !onCancel) return;
      const buttons = row
        ? Array.from(row.querySelectorAll<HTMLElement>("button:not(:disabled)"))
        : [];
      const i = buttons.indexOf(el);
      let next: HTMLElement | undefined;
      if (row && (e.key === "ArrowLeft" || e.key === "ArrowRight")) {
        const step = e.key === "ArrowRight" ? 1 : -1;
        next = buttons[Math.min(buttons.length - 1, Math.max(0, i + step))];
      } else if (row && e.key === "ArrowDown") {
        next = document.querySelector<HTMLElement>(`[${PROMPT_CANCEL_ATTR}]`) ?? undefined;
      } else if (onCancel && e.key === "ArrowUp") {
        const row = document.querySelector<HTMLElement>(`[${PROMPT_ACTIONS_ATTR}]`);
        next =
          row?.querySelector<HTMLElement>("[data-prompt-default]:not(:disabled)") ??
          row?.querySelector<HTMLElement>("button.MuiButton-contained:not(:disabled)") ??
          undefined;
      } else {
        return;
      }
      e.preventDefault();
      next?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
}

function PromptFrame({
  inline,
  title,
  onClose,
  maxWidth,
  actions,
  children,
}: {
  inline?: boolean;
  title: ReactNode;
  onClose: () => void;
  maxWidth: "xs" | "sm";
  actions: ReactNode;
  children: ReactNode;
}) {
  useArrowNav();
  if (inline) {
    return (
      <Stack
        spacing={1.5}
        sx={{
          p: 2,
          borderRadius: 2,
          bgcolor: "surface.high",
          border: 1,
          borderColor: "border.light",
        }}
      >
        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
          {title}
        </Typography>
        {children}
        <Stack
          direction="row"
          spacing={1}
          {...{ [PROMPT_ACTIONS_ATTR]: "" }}
          sx={{ alignItems: "center", pt: 0.5 }}
        >
          {actions}
        </Stack>
      </Stack>
    );
  }
  return (
    <Dialog open onClose={onClose} maxWidth={maxWidth} fullWidth>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>{children}</DialogContent>
      <DialogActions {...{ [PROMPT_ACTIONS_ATTR]: "" }} sx={{ px: 3, pb: 2 }}>
        {actions}
      </DialogActions>
    </Dialog>
  );
}

function PromptDialog({
  prompt,
  inline,
  onAnswer,
}: {
  prompt: PromptEvent;
  inline?: boolean;
  onAnswer: (a: PromptAnswer) => void;
}) {
  const cancel = () => onAnswer({ kind: "cancel" });
  switch (prompt.kind) {
    case "host_key":
      return <HostKeyPrompt prompt={prompt} inline={inline} onAnswer={onAnswer} />;
    case "certificate":
      return <CertificatePrompt prompt={prompt} inline={inline} onAnswer={onAnswer} />;
    case "username":
      return (
        <SecretPrompt
          inline={inline}
          title={tr("Username for {host}", { host: prompt.host })}
          target={prompt.target}
          label={tr("Username")}
          visible
          rememberLabel={tr("Save to this host in the vault")}
          warning={prompt.retry ? tr("Enter a username to continue.") : null}
          onAnswer={onAnswer}
          onCancel={cancel}
        />
      );
    case "password":
      return <PasswordPrompt prompt={prompt} inline={inline} onAnswer={onAnswer} />;
    case "passphrase":
      return (
        <SecretPrompt
          inline={inline}
          title={tr("Key passphrase")}
          target={prompt.target}
          label={tr("Passphrase for {key_label}", { key_label: prompt.key_label })}
          onAnswer={onAnswer}
          onCancel={cancel}
        />
      );
    case "pin":
      return (
        <SecretPrompt
          inline={inline}
          title={tr("Please enter PIN for key")}
          target={prompt.target}
          label={tr("PIN for {key_label}", { key_label: prompt.key_label })}
          numeric
          rememberLabel={null}
          warning={
            prompt.retry
              ? prompt.retries === null
                ? tr("Wrong PIN. Try again.")
                : trn(
                    prompt.retries,
                    "Wrong PIN. {count} attempt left before the key locks.",
                    "Wrong PIN. {count} attempts left before the key locks.",
                  )
              : null
          }
          onAnswer={onAnswer}
          onCancel={cancel}
        />
      );
    case "agent_sign":
      return <AgentSignPrompt prompt={prompt} inline={inline} onAnswer={onAnswer} />;
    case "security_key":
      return <SecurityKeyPrompt prompt={prompt} inline={inline} onAnswer={onAnswer} />;
    case "interactive":
      return <InteractivePrompt prompt={prompt} inline={inline} onAnswer={onAnswer} />;
  }
}

function KeyBlock({ info, tone }: { info: HostKeyInfo; tone?: "old" | "new" }) {
  return (
    <Box
      sx={{
        p: 1.25,
        borderRadius: 1,
        bgcolor: "background.default",
        border: 1,
        borderColor: tone === "old" ? "error.main" : tone === "new" ? "warning.main" : "divider",
        fontFamily: "monospace",
        fontSize: 12,
        userSelect: "text",
        wordBreak: "break-all",
      }}
    >
      <Typography sx={{ display: "block" }} variant="caption" color="text.secondary">
        {tone === "old"
          ? tr("Previously trusted")
          : tone === "new"
            ? tr("Presented now")
            : info.key_type}
        {tone ? ` · ${info.key_type}` : ""}
      </Typography>
      {info.fingerprint}
    </Box>
  );
}

function AgentSignPrompt({
  prompt,
  inline,
  onAnswer,
}: {
  prompt: Extract<PromptEvent, { kind: "agent_sign" }>;
  inline?: boolean;
  onAnswer: (a: PromptAnswer) => void;
}) {
  return (
    <PromptFrame
      inline={inline}
      title={tr("Allow SSH key use?")}
      onClose={() => onAnswer({ kind: "cancel" })}
      maxWidth="xs"
      actions={
        <>
          <Button color="inherit" onClick={() => onAnswer({ kind: "cancel" })}>
            {tr("Deny")}
          </Button>
          <Box sx={{ flex: 1 }} />
          <Button variant="contained" autoFocus onClick={() => onAnswer({ kind: "confirm" })}>
            {tr("Allow")}
          </Button>
        </>
      }
    >
      <Stack spacing={1.5}>
        <Typography variant="body2">
          {prompt.process
            ? trx("{process} asks the Labterm SSH agent to sign with {key}.", {
                process: <b>{prompt.process}</b>,
                key: <b>{prompt.key_label}</b>,
              })
            : trx("A local program asks the Labterm SSH agent to sign with {key}.", {
                key: <b>{prompt.key_label}</b>,
              })}
        </Typography>
        <Typography variant="caption" color="text.secondary" sx={{ fontFamily: "monospace" }}>
          {prompt.fingerprint}
        </Typography>
        <Typography variant="caption" color="text.secondary">
          {tr("The private key stays in Labterm; only the signature is handed over.")}
        </Typography>
      </Stack>
    </PromptFrame>
  );
}

function SecurityKeyPrompt({
  prompt,
  inline,
  onAnswer,
}: {
  prompt: Extract<PromptEvent, { kind: "security_key" }>;
  inline?: boolean;
  onAnswer: (a: PromptAnswer) => void;
}) {
  return (
    <PromptFrame
      inline={inline}
      title={tr("Use security key")}
      onClose={() => onAnswer({ kind: "cancel" })}
      maxWidth="xs"
      actions={
        <>
          <Button color="inherit" onClick={() => onAnswer({ kind: "cancel" })}>
            {tr("Cancel")}
          </Button>
          <Box sx={{ flex: 1 }} />
          <Button variant="contained" autoFocus onClick={() => onAnswer({ kind: "confirm" })}>
            {tr("Use security key")}
          </Button>
        </>
      }
    >
      <Typography variant="body2">
        {prompt.key_label
          ? trx("Sign in with {key}. Your browser then asks for the security key.", {
              key: <b>{prompt.key_label}</b>,
            })
          : tr("Sign in with your security key. Your browser then asks for it.")}
      </Typography>
    </PromptFrame>
  );
}

function HostKeyPrompt({
  prompt,
  inline,
  onAnswer,
}: {
  prompt: Extract<PromptEvent, { kind: "host_key" }>;
  inline?: boolean;
  onAnswer: (a: PromptAnswer) => void;
}) {
  const v = prompt.verdict;
  const changed = v.status === "changed";
  const [verified, setVerified] = useState(false);
  const decide = (decision: "reject" | "accept_once" | "accept_and_save") =>
    onAnswer({ kind: "host_key", decision });
  return (
    <PromptFrame
      inline={inline}
      title={changed ? tr("Host key has changed") : tr("Unknown host")}
      onClose={() => decide("reject")}
      maxWidth="sm"
      actions={
        <>
          <Button color="inherit" onClick={() => decide("reject")}>
            {tr("Reject")}
          </Button>
          <Box sx={{ flex: 1 }} />
          <Button
            color={changed ? "error" : "primary"}
            // Enter connects without saving: pinning a fingerprint stays an explicit
            // click on "Trust & connect". A changed key (possible MITM) has no default.
            autoFocus={!changed}
            data-prompt-default=""
            onClick={() => decide("accept_once")}
          >
            {tr("Connect once")}
          </Button>
          <Button
            variant="contained"
            color={changed ? "error" : "primary"}
            disabled={changed && !verified}
            onClick={() => decide("accept_and_save")}
          >
            {changed ? tr("Replace & connect") : tr("Trust & connect")}
          </Button>
        </>
      }
    >
      <Stack spacing={1.5}>
        {changed ? (
          <Alert severity="error" variant="outlined">
            {trx(
              "The identity of {target} differs from the key saved earlier. This can mean the server was reinstalled — or that someone is intercepting the connection.",
              { target: <b>{prompt.target}</b> },
            )}
          </Alert>
        ) : (
          <Typography variant="body2">
            {trx(
              "The authenticity of {target} cannot be established. Verify the fingerprint with the server owner before trusting it.",
              { target: <b>{prompt.target}</b> },
            )}
          </Typography>
        )}
        {v.status === "unknown" && <KeyBlock info={v.key} />}
        {v.status === "changed" && (
          <>
            <KeyBlock info={v.old} tone="old" />
            <KeyBlock info={v.new} tone="new" />
            <FormControlLabel
              control={
                <Checkbox
                  size="small"
                  checked={verified}
                  onChange={(e) => setVerified(e.target.checked)}
                />
              }
              label={
                <Typography variant="body2">
                  {tr("I verified the new fingerprint with the server owner")}
                </Typography>
              }
            />
          </>
        )}
      </Stack>
    </PromptFrame>
  );
}

function CertificatePrompt({
  prompt,
  inline,
  onAnswer,
}: {
  prompt: Extract<PromptEvent, { kind: "certificate" }>;
  inline?: boolean;
  onAnswer: (a: PromptAnswer) => void;
}) {
  const decide = (decision: "reject" | "accept_once" | "accept_and_save") =>
    onAnswer({ kind: "host_key", decision });
  return (
    <PromptFrame
      inline={inline}
      title={tr("Untrusted certificate")}
      onClose={() => decide("reject")}
      maxWidth="sm"
      actions={
        <>
          <Button color="inherit" onClick={() => decide("reject")}>
            {tr("Reject")}
          </Button>
          <Box sx={{ flex: 1 }} />
          <Button onClick={() => decide("accept_once")}>{tr("Connect once")}</Button>
          <Button variant="contained" onClick={() => decide("accept_and_save")}>
            {tr("Trust & connect")}
          </Button>
        </>
      }
    >
      <Stack spacing={1.5}>
        <Typography variant="body2">
          {trx(
            "The certificate presented by {host} is not signed by a trusted authority (self-signed or private CA). Verify the fingerprint with the server owner before trusting it.",
            { host: <b>{prompt.host}</b> },
          )}
        </Typography>
        <KeyBlock
          info={{
            host: prompt.host,
            key_type: "SHA-256",
            fingerprint: prompt.fingerprint,
            public_key: "",
          }}
        />
      </Stack>
    </PromptFrame>
  );
}

/**
 * Password for an SSH login. When the stored credentials failed, the field can
 * be swapped for any identity from the keychain; for a saved host the choice
 * can be kept as the host's identity.
 */
function PasswordPrompt({
  prompt,
  inline,
  onAnswer,
}: {
  prompt: Extract<PromptEvent, { kind: "password" }>;
  inline?: boolean;
  onAnswer: (a: PromptAnswer) => void;
}) {
  const [value, setValue] = useState("");
  const [remember, setRemember] = useState(false);
  const [identityId, setIdentityId] = useState("");
  // Only the host's own vault is offered, like the host editor: an identity from
  // another vault must not end up referenced by this host. Quick connections have
  // no vault, so they get no picker.
  const hostId = useTerminal((s) => s.panes[prompt.session_id]?.hostId ?? null);
  const hosts = useHosts(null);
  const vaultId = hostId ? (hosts.data?.find((h) => h.id === hostId)?.vaultId ?? null) : null;
  const identities = useIdentities(vaultId);
  const list = vaultId ? (identities.data ?? []) : [];
  const savedHost = vaultId !== null;
  const chosen = list.some((i) => i.id === identityId);
  const cancel = () => onAnswer({ kind: "cancel" });
  const submit = () =>
    chosen
      ? onAnswer({ kind: "identity", id: identityId, remember: remember && savedHost })
      : onAnswer({ kind: "secret", value, remember });
  return (
    <PromptFrame
      inline={inline}
      title={tr("Password for {username}", { username: prompt.username })}
      onClose={cancel}
      maxWidth="xs"
      actions={
        <>
          <Button color="inherit" onClick={cancel}>
            {tr("Cancel")}
          </Button>
          <Button variant="contained" onClick={submit}>
            {tr("Continue")}
          </Button>
        </>
      }
    >
      <Stack
        component="form"
        spacing={1.5}
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Typography variant="body2" color="text.secondary">
          {prompt.target}
        </Typography>
        {prompt.retry && (
          <Alert severity="warning">{tr("Authentication failed. Try again.")}</Alert>
        )}
        <Field label={tr("Password")}>
          <TextField
            autoFocus
            type="password"
            value={value}
            disabled={chosen}
            onChange={(e) => setValue(e.target.value)}
            fullWidth
            autoComplete="off"
          />
        </Field>
        {list.length > 0 && (
          <Field label={tr("Or sign in with a credential from your keychain")}>
            <TextField
              select
              fullWidth
              value={identityId}
              onChange={(e) => setIdentityId(e.target.value)}
              slotProps={{ select: { displayEmpty: true } }}
            >
              <MenuItem value="">
                <em>{tr("None, use the password above")}</em>
              </MenuItem>
              {list.map((i) => (
                <MenuItem key={i.id} value={i.id}>
                  <Box sx={{ minWidth: 0 }}>
                    <Typography variant="body2" noWrap>
                      {i.label || i.username}
                    </Typography>
                    <Typography variant="caption" color="text.secondary" noWrap>
                      {[i.username, i.sshKeyLabel, i.hasPassword ? tr("password") : null]
                        .filter(Boolean)
                        .join(" · ")}
                    </Typography>
                  </Box>
                </MenuItem>
              ))}
            </TextField>
          </Field>
        )}
        {(!chosen || savedHost) && (
          <FormControlLabel
            control={
              <Checkbox checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            }
            label={
              chosen
                ? tr("Use this credential for this host from now on")
                : tr("Save to this host in the vault")
            }
          />
        )}
      </Stack>
    </PromptFrame>
  );
}

function SecretPrompt({
  title,
  target,
  label,
  warning,
  numeric,
  visible,
  rememberLabel = "Save to this host in the vault",
  inline,
  onAnswer,
  onCancel,
}: {
  inline?: boolean;
  title: string;
  target: string;
  label: string;
  warning?: string | null;
  numeric?: boolean;
  /** Plain text field (a username, not a secret). */
  visible?: boolean;
  /** `null` hides the remember checkbox (the secret is used once, never stored). */
  rememberLabel?: string | null;
  onAnswer: (a: PromptAnswer) => void;
  onCancel: () => void;
}) {
  const [value, setValue] = useState("");
  const [remember, setRemember] = useState(false);
  const submit = () => onAnswer({ kind: "secret", value, remember });
  return (
    <PromptFrame
      inline={inline}
      title={title}
      onClose={onCancel}
      maxWidth="xs"
      actions={
        <>
          <Button color="inherit" onClick={onCancel}>
            {tr("Cancel")}
          </Button>
          <Button variant="contained" onClick={submit}>
            {tr("Continue")}
          </Button>
        </>
      }
    >
      <Stack
        component="form"
        spacing={1.5}
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Typography variant="body2" color="text.secondary">
          {target}
        </Typography>
        {warning && <Alert severity="warning">{warning}</Alert>}
        <Field label={label}>
          <TextField
            autoFocus
            type={visible ? "text" : "password"}
            value={value}
            onChange={(e) => setValue(e.target.value)}
            fullWidth
            autoComplete="off"
            inputMode={numeric ? "numeric" : undefined}
          />
        </Field>
        {rememberLabel !== null && (
          <FormControlLabel
            control={
              <Checkbox checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            }
            label={rememberLabel}
          />
        )}
      </Stack>
    </PromptFrame>
  );
}

function InteractivePrompt({
  prompt,
  inline,
  onAnswer,
}: {
  prompt: Extract<PromptEvent, { kind: "interactive" }>;
  inline?: boolean;
  onAnswer: (a: PromptAnswer) => void;
}) {
  const [answers, setAnswers] = useState<string[]>(() => prompt.questions.map(() => ""));
  const submit = () => onAnswer({ kind: "interactive", answers });
  const cancel = () => onAnswer({ kind: "cancel" });
  return (
    <PromptFrame
      inline={inline}
      title={prompt.name || tr("Authentication")}
      onClose={cancel}
      maxWidth="xs"
      actions={
        <>
          <Button color="inherit" onClick={cancel}>
            {tr("Cancel")}
          </Button>
          <Button variant="contained" onClick={submit}>
            {tr("Continue")}
          </Button>
        </>
      }
    >
      <Stack
        component="form"
        spacing={1.5}
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Typography variant="body2" color="text.secondary">
          {prompt.target}
        </Typography>
        {prompt.instructions && (
          <Typography variant="body2" sx={{ whiteSpace: "pre-wrap" }}>
            {prompt.instructions}
          </Typography>
        )}
        {prompt.questions.map((q, i) => (
          <Field label={q.prompt.replace(/:\s*$/, "")}>
            <TextField
              key={i}
              autoFocus={i === 0}
              type={q.echo ? "text" : "password"}
              value={answers[i] ?? ""}
              onChange={(e) => setAnswers((a) => a.map((v, j) => (j === i ? e.target.value : v)))}
              fullWidth
              autoComplete="off"
            />
          </Field>
        ))}
      </Stack>
    </PromptFrame>
  );
}
