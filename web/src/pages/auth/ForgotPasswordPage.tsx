import { useState, type SubmitEvent } from "react";
import { tr, trx } from "@/i18n";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Link,
  Stack,
  TextField,
  Typography,
} from "@mui/material";
import { Link as RouterLink, useNavigate } from "react-router";
import { ApiError, errorMessage } from "@/api/client";
import { authApi } from "@/api/endpoints";
import { formatDateTime } from "@/components/format";
import { recoverAccount } from "@/auth/flows";
import { monoFontFamily } from "@/theme/theme";
import { AuthTitle, PasswordField, passwordProblem } from "./common";
import { useServerInfo } from "@/api/hooks";
import { Turnstile } from "@/components/Turnstile";

export function ForgotPasswordPage() {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [phrase, setPhrase] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const info = useServerInfo();
  const siteKey = info.data?.turnstile_site_key ?? null;
  const [captcha, setCaptcha] = useState<string | null>(null);
  const [captchaRound, setCaptchaRound] = useState(0);
  // Security-keys-only accounts: the phrase works only after a waiting period.
  const [readyAt, setReadyAt] = useState<string | null>(null);
  const [cancelOpen, setCancelOpen] = useState(false);

  const words = phrase.trim().split(/\s+/).filter(Boolean);
  const phraseOk = words.length === 24;
  const pwProblem = password.length > 0 ? passwordProblem(password) : null;
  const mismatch = confirm.length > 0 && confirm !== password;

  const submit = async (e: SubmitEvent) => {
    e.preventDefault();
    if (!phraseOk || pwProblem || mismatch) return;
    setBusy(true);
    setError(null);
    try {
      const out = await recoverAccount(
        email,
        words.join(" ").toLowerCase(),
        password,
        captcha ?? undefined,
      );
      void navigate("/signup/recovery-key", {
        replace: true,
        state: {
          phrase: out.recoveryPhrase,
          email: out.session.user.email,
          title: tr("Your new recovery key"),
          next: "/account",
        },
      });
    } catch (err) {
      const waiting =
        err instanceof ApiError && err.code === "recovery_waiting"
          ? (err.details as { ready_at?: string } | null)?.ready_at
          : undefined;
      if (waiting) setReadyAt(waiting);
      else setError(errorMessage(err));
      setCaptcha(null);
      setCaptchaRound((n) => n + 1);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit}>
      <AuthTitle
        title={tr("Reset your password")}
        subtitle={tr(
          "Labterm cannot email you a reset link: your data is encrypted with keys only you hold. Use your 24-word recovery key instead.",
        )}
      />
      <Stack spacing={2}>
        {error && <Alert severity="error">{error}</Alert>}
        {readyAt && (
          <Alert severity="info">
            {tr(
              "This account signs in with security keys only, so the recovery key works from {when} on. Come back then and enter it again. We emailed a code to cancel this, in case it wasn't you.",
              { when: formatDateTime(readyAt) },
            )}
          </Alert>
        )}
        <TextField
          label={tr("Email")}
          type="email"
          autoComplete="username"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          disabled={busy}
        />
        <TextField
          label={tr("Recovery key (24 words)")}
          multiline
          minRows={3}
          required
          value={phrase}
          onChange={(e) => setPhrase(e.target.value)}
          helperText={tr("{count}/24 words", { count: words.length })}
          error={phrase.length > 0 && words.length > 24}
          slotProps={{ input: { sx: { fontFamily: monoFontFamily, fontSize: "0.875rem" } } }}
          disabled={busy}
        />
        <PasswordField
          label={tr("New password")}
          autoComplete="new-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          error={pwProblem !== null}
          helperText={pwProblem ?? undefined}
          disabled={busy}
        />
        <PasswordField
          label={tr("Confirm new password")}
          autoComplete="new-password"
          required
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          error={mismatch}
          helperText={mismatch ? tr("Passwords do not match") : undefined}
          disabled={busy}
        />
        <Alert severity="info">
          {tr("All other sessions will be signed out and a new recovery key will be generated.")}
        </Alert>
        {siteKey && <Turnstile key={captchaRound} siteKey={siteKey} onToken={setCaptcha} />}
        <Button
          type="submit"
          variant="contained"
          size="large"
          disabled={busy || !phraseOk || (siteKey !== null && captcha === null)}
        >
          {busy ? tr("Resetting…") : tr("Reset password")}
        </Button>
        <Typography variant="body2" color="text.secondary" sx={{ textAlign: "center" }}>
          <Link component={RouterLink} to="/login">
            {tr("Back to sign in")}
          </Link>
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ textAlign: "center" }}>
          <Link component="button" type="button" onClick={() => setCancelOpen(true)}>
            {tr("Got an email about a recovery you didn't start?")}
          </Link>
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ textAlign: "center" }}>
          {trx("Lost the recovery key too?  {v1}  — the old encrypted data cannot be recovered.", {
            v1: (
              <Link component={RouterLink} to="/start-over">
                {tr("Start over with an empty vault")}
              </Link>
            ),
          })}
        </Typography>
      </Stack>
      {/* Mounted only while open, so each opening starts from the typed email. */}
      {cancelOpen && (
        <CancelRecoveryDialog open email={email} onClose={() => setCancelOpen(false)} />
      )}
    </form>
  );
}

/** Cancel a waiting recovery with the code from the email, without signing in. */
function CancelRecoveryDialog({
  open,
  email: initialEmail,
  onClose,
}: {
  open: boolean;
  email: string;
  onClose: () => void;
}) {
  const [email, setEmail] = useState(initialEmail);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const cancel = async () => {
    setBusy(true);
    setError(null);
    try {
      await authApi.recoveryCancel(email.trim(), code.trim());
      setDone(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open={open} onClose={busy ? undefined : onClose} maxWidth="xs" fullWidth>
      <DialogTitle>{tr("Cancel a recovery")}</DialogTitle>
      <DialogContent sx={{ display: "grid", gap: 2 }}>
        {done ? (
          <Alert severity="success">
            {tr("The recovery was cancelled. Your password and keys are unchanged.")}
          </Alert>
        ) : (
          <>
            {error && <Alert severity="error">{error}</Alert>}
            <DialogContentText>
              {tr(
                "Enter the code from the email to stop the waiting recovery. You can also cancel it from any signed-in device.",
              )}
            </DialogContentText>
            <TextField
              label={tr("Email")}
              type="email"
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              disabled={busy}
            />
            <TextField
              autoFocus
              label={tr("Code from the email")}
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              disabled={busy}
            />
          </>
        )}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2 }}>
        <Button onClick={onClose} color="inherit" disabled={busy}>
          {done ? tr("Close") : tr("Back")}
        </Button>
        {!done && (
          <Button
            variant="contained"
            color="error"
            disabled={busy || email.trim() === "" || code.trim() === ""}
            onClick={() => void cancel()}
          >
            {tr("Cancel recovery")}
          </Button>
        )}
      </DialogActions>
    </Dialog>
  );
}
