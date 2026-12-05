// The terminal side panel's Agent tab: Claude works on the focused session's host through its SSH
// connection. It reads files and runs commands; every command waits for the user's answer here.
// The key is the member's own Claude API key from their personal vault (issue #323, step 1).

import { useEffect, useRef, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  IconButton,
  MenuItem,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import SmartToyOutlinedIcon from "@mui/icons-material/SmartToyOutlined";
import SendRoundedIcon from "@mui/icons-material/SendRounded";
import StopRoundedIcon from "@mui/icons-material/StopRounded";
import AddCommentOutlinedIcon from "@mui/icons-material/AddCommentOutlined";
import TerminalRoundedIcon from "@mui/icons-material/TerminalRounded";
import DescriptionOutlinedIcon from "@mui/icons-material/DescriptionOutlined";
import BlockRoundedIcon from "@mui/icons-material/BlockRounded";
import ExpandMoreRoundedIcon from "@mui/icons-material/ExpandMoreRounded";
import ExpandLessRoundedIcon from "@mui/icons-material/ExpandLessRounded";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import * as ipc from "@/ipc/commands";
import type { AgentAnswer, AgentCall, AiKeyCard } from "@/ipc/types";
import { errorMessage } from "@/ipc/types";
import { EmptyState } from "@/components/EmptyState";
import { useSnackbar } from "@/components/Snackbar";
import { Loading, Mono } from "@/components/ui";
import { monoFontFamily } from "@/theme/theme";
import type { Pane } from "@/terminal/store";
import { tr } from "@/i18n";
import {
  addUserText,
  dropView,
  newView,
  onEvent,
  setView,
  useAgentView,
  waitingCall,
  type AgentItem,
  type AgentView,
} from "./store";

let listening = false;
function listenOnce() {
  if (listening) return;
  listening = true;
  void ipc.onAiAgentEvent(onEvent);
}

const keysKey = ["ai-keys"] as const;

export function AgentPanel({ pane }: { pane: Pane }) {
  listenOnce();
  const view = useAgentView(pane.id);
  if (pane.protocol !== "ssh") {
    return (
      <Typography variant="body2" color="text.secondary" sx={{ p: 1.5 }}>
        {tr("The Agent works on SSH sessions.")}
      </Typography>
    );
  }
  if (view) return <Conversation view={view} />;
  if (pane.status !== "connected") {
    return (
      <Typography variant="body2" color="text.secondary" sx={{ p: 1.5 }}>
        {tr("The Agent can start once the SSH session is connected.")}
      </Typography>
    );
  }
  return <StartForm pane={pane} />;
}

/* ------------------------------------------------------------------ start */

function StartForm({ pane }: { pane: Pane }) {
  const snack = useSnackbar();
  const keys = useQuery({ queryKey: keysKey, queryFn: ipc.aiKeysList });
  const models = useQuery({ queryKey: ["ai-agent-models"], queryFn: ipc.aiAgentModels });
  const [folder, setFolder] = useState(pane.cwd ?? "");
  const [keyId, setKeyId] = useState<string>("");
  const [model, setModel] = useState<string>("");
  const start = useMutation({
    mutationFn: () =>
      ipc.aiAgentStart({
        sessionId: pane.id,
        folder: folder.trim() === "" ? null : folder.trim(),
        keyId: keyId === "" ? null : keyId,
        model: model === "" ? null : model,
      }),
    onSuccess: (s) => setView(newView(pane.id, s)),
    onError: (e) => snack.error(errorMessage(e)),
  });

  if (keys.isPending || models.isPending) return <Loading pt={4} />;
  if (keys.isError) {
    return (
      <Box sx={{ p: 1.5 }}>
        <Alert severity="error">{errorMessage(keys.error)}</Alert>
      </Box>
    );
  }
  const list = keys.data;
  if (list.length === 0) return <KeyForm />;
  // Empty strings mean "not chosen": the default key, then the key's own model, then the app's.
  const chosenKey = keyId !== "" ? keyId : ((list.find((k) => k.default) ?? list[0])?.id ?? "");
  const keyModel = list.find((k) => k.id === chosenKey)?.model ?? null;
  const shownModel = model !== "" ? model : (keyModel ?? models.data?.defaultModel ?? "");
  return (
    <Stack sx={{ p: 1.5, gap: 1.5 }}>
      <Stack direction="row" sx={{ alignItems: "center", gap: 1 }}>
        <SmartToyOutlinedIcon color="primary" />
        <Typography variant="subtitle2">{tr("Agent on this host")}</Typography>
      </Stack>
      <Typography variant="body2" color="text.secondary">
        {tr(
          "Claude reads files and runs commands on this host through this connection. Every command waits for your OK. Nothing is installed on the host.",
        )}
      </Typography>
      <TextField
        size="small"
        label={tr("Folder")}
        placeholder="~"
        value={folder}
        onChange={(e) => setFolder(e.target.value)}
        helperText={tr("Where the Agent works. Empty means your home folder.")}
        slotProps={{ htmlInput: { style: { fontFamily: monoFontFamily } } }}
      />
      <TextField
        select
        size="small"
        label={tr("Model")}
        value={shownModel}
        onChange={(e) => setModel(e.target.value)}
      >
        {(models.data?.models ?? []).map((m) => (
          <MenuItem key={m.id} value={m.id}>
            {m.label}
          </MenuItem>
        ))}
      </TextField>
      {list.length > 1 && (
        <TextField
          select
          size="small"
          label={tr("API key")}
          value={chosenKey}
          onChange={(e) => setKeyId(e.target.value)}
        >
          {list.map((k) => (
            <MenuItem key={k.id} value={k.id}>
              {k.label} ···{k.hint}
            </MenuItem>
          ))}
        </TextField>
      )}
      <Button
        variant="contained"
        startIcon={<SmartToyOutlinedIcon />}
        disabled={start.isPending}
        onClick={() => start.mutate()}
      >
        {tr("Start Agent")}
      </Button>
      <KeyList keys={list} />
    </Stack>
  );
}

function KeyList({ keys }: { keys: AiKeyCard[] }) {
  const [adding, setAdding] = useState(false);
  const qc = useQueryClient();
  const snack = useSnackbar();
  const del = useMutation({
    mutationFn: (id: string) => ipc.aiKeysDelete(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keysKey }),
    onError: (e) => snack.error(errorMessage(e)),
  });
  return (
    <Stack sx={{ gap: 0.5, pt: 1 }}>
      <Typography variant="caption" color="text.secondary">
        {tr("API keys in your personal vault")}
      </Typography>
      {keys.map((k) => (
        <Stack key={k.id} direction="row" sx={{ alignItems: "center", gap: 1 }}>
          <Typography variant="body2" sx={{ flex: 1 }} noWrap>
            {k.label} <Mono>···{k.hint}</Mono>
            {k.default ? ` · ${tr("default")}` : ""}
          </Typography>
          <Button size="small" color="error" onClick={() => del.mutate(k.id)}>
            {tr("Remove")}
          </Button>
        </Stack>
      ))}
      {adding ? (
        <KeyForm onDone={() => setAdding(false)} />
      ) : (
        <Button size="small" sx={{ alignSelf: "flex-start" }} onClick={() => setAdding(true)}>
          {tr("Add API key")}
        </Button>
      )}
    </Stack>
  );
}

function KeyForm({ onDone }: { onDone?: () => void }) {
  const qc = useQueryClient();
  const snack = useSnackbar();
  const [label, setLabel] = useState("Claude");
  const [key, setKey] = useState("");
  const save = useMutation({
    mutationFn: () => ipc.aiKeysSave({ label: label.trim() || "Claude", api_key: key.trim() }),
    onSuccess: () => {
      setKey("");
      void qc.invalidateQueries({ queryKey: keysKey });
      onDone?.();
    },
    onError: (e) => snack.error(errorMessage(e)),
  });
  const form = (
    <Stack sx={{ gap: 1.25 }}>
      <TextField
        size="small"
        label={tr("Name")}
        value={label}
        onChange={(e) => setLabel(e.target.value)}
      />
      <TextField
        size="small"
        type="password"
        label={tr("Claude API key")}
        value={key}
        autoComplete="off"
        onChange={(e) => setKey(e.target.value)}
      />
      <Button
        variant="tonal"
        disabled={!key.trim() || save.isPending}
        onClick={() => save.mutate()}
      >
        {tr("Save key")}
      </Button>
    </Stack>
  );
  if (onDone) return form;
  return (
    <Stack sx={{ p: 1.5, gap: 1.5 }}>
      <EmptyState
        compact
        icon={<SmartToyOutlinedIcon />}
        title={tr("Add your Claude API key")}
        description={tr(
          "The Agent uses your own key from the Claude Console, billed per token by Anthropic. It is stored in your personal vault and never shared with a team.",
        )}
      />
      {form}
    </Stack>
  );
}

/* ----------------------------------------------------------- conversation */

function Conversation({ view }: { view: AgentView }) {
  const snack = useSnackbar();
  const [text, setText] = useState("");
  const end = useRef<HTMLDivElement>(null);
  const busy = view.state !== "idle";
  const waiting = waitingCall(view);

  useEffect(() => {
    end.current?.scrollIntoView({ block: "end" });
  }, [view.items]);

  const send = () => {
    const t = text.trim();
    if (!t || busy) return;
    addUserText(view.sessionId, t);
    setText("");
    ipc.aiAgentPrompt(view.agentId, t).catch((e: unknown) => snack.error(errorMessage(e)));
  };
  const stop = () => {
    ipc.aiAgentStop(view.agentId).catch((e: unknown) => snack.error(errorMessage(e)));
  };
  const restart = () => {
    void ipc.aiAgentClose(view.agentId).catch(() => undefined);
    dropView(view.sessionId);
  };

  return (
    <Stack sx={{ height: "100%", minHeight: 0 }}>
      <Stack direction="row" sx={{ alignItems: "center", gap: 0.75, px: 1.5, py: 0.75 }}>
        <Tooltip title={view.folder}>
          <Typography variant="caption" color="text.secondary" noWrap sx={{ flex: 1 }}>
            {view.host} · <Mono>{view.folder}</Mono>
          </Typography>
        </Tooltip>
        <Chip size="small" label={view.model.replace(/^claude-/, "")} />
        <Tooltip title={tr("New conversation")}>
          <IconButton size="small" aria-label={tr("New conversation")} onClick={restart}>
            <AddCommentOutlinedIcon sx={{ fontSize: 18 }} />
          </IconButton>
        </Tooltip>
      </Stack>
      <Box sx={{ flex: 1, minHeight: 0, overflow: "auto", px: 1.5, pb: 1 }}>
        {view.items.length === 0 && (
          <Typography variant="body2" color="text.secondary" sx={{ py: 2 }}>
            {tr(
              "Ask about this host or the folder: what runs here, why a service fails, what changed in the repo.",
            )}
          </Typography>
        )}
        <Stack sx={{ gap: 1 }}>
          {view.items.map((it, i) => (
            <Item key={i} item={it} agentId={view.agentId} />
          ))}
        </Stack>
        {busy && !waiting && (
          <Typography variant="caption" color="text.secondary" sx={{ display: "block", pt: 1 }}>
            {view.state === "model" ? tr("Claude is working…") : tr("Running on the host…")}
          </Typography>
        )}
        <div ref={end} />
      </Box>
      <Stack direction="row" sx={{ gap: 0.75, p: 1, alignItems: "flex-end" }}>
        <TextField
          size="small"
          fullWidth
          multiline
          maxRows={6}
          placeholder={tr("Ask the Agent…")}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              send();
            }
          }}
        />
        {busy ? (
          <Tooltip title={tr("Stop")}>
            <IconButton aria-label={tr("Stop")} onClick={stop}>
              <StopRoundedIcon />
            </IconButton>
          </Tooltip>
        ) : (
          <Tooltip title={tr("Send")}>
            <span>
              <IconButton aria-label={tr("Send")} disabled={!text.trim()} onClick={send}>
                <SendRoundedIcon />
              </IconButton>
            </span>
          </Tooltip>
        )}
      </Stack>
    </Stack>
  );
}

function Item({ item, agentId }: { item: AgentItem; agentId: string }) {
  switch (item.kind) {
    case "user":
      return (
        <Box
          sx={{
            alignSelf: "flex-end",
            maxWidth: "90%",
            bgcolor: "surface.highest",
            borderRadius: 2,
            px: 1.25,
            py: 0.75,
          }}
        >
          <Typography variant="body2" sx={{ whiteSpace: "pre-wrap" }}>
            {item.text}
          </Typography>
        </Box>
      );
    case "text":
      return (
        <Typography variant="body2" sx={{ whiteSpace: "pre-wrap", wordBreak: "break-word" }}>
          {item.text}
        </Typography>
      );
    case "thinking":
      return <Thinking text={item.text} />;
    case "notice":
      return (
        <Alert severity={item.tone === "error" ? "error" : "info"} sx={{ py: 0 }}>
          {item.text}
        </Alert>
      );
    case "call":
      return <CallCard call={item.call} running={item.running} agentId={agentId} />;
  }
}

function Thinking({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  return (
    <Box>
      <Button
        size="small"
        color="inherit"
        sx={{ color: "text.secondary", px: 0.5 }}
        endIcon={open ? <ExpandLessRoundedIcon /> : <ExpandMoreRoundedIcon />}
        onClick={() => setOpen(!open)}
      >
        {tr("Thinking")}
      </Button>
      {open && (
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ display: "block", whiteSpace: "pre-wrap", pl: 0.5 }}
        >
          {text}
        </Typography>
      )}
    </Box>
  );
}

function CallCard({
  call,
  running,
  agentId,
}: {
  call: AgentCall;
  running: boolean;
  agentId: string;
}) {
  const snack = useSnackbar();
  const [open, setOpen] = useState(false);
  const asking = call.decision.kind === "ask" && !call.result;
  const denied = call.decision.kind === "deny";
  const command = call.plan?.op === "exec" ? call.plan.command : null;
  const answer = (a: AgentAnswer) =>
    ipc.aiAgentAnswer(agentId, call.id, a).catch((e: unknown) => snack.error(errorMessage(e)));
  const icon = denied ? (
    <BlockRoundedIcon sx={{ fontSize: 16 }} color="error" />
  ) : call.kind === "command" ? (
    <TerminalRoundedIcon sx={{ fontSize: 16 }} />
  ) : (
    <DescriptionOutlinedIcon sx={{ fontSize: 16 }} />
  );
  return (
    <Box
      sx={{
        border: 1,
        borderColor: asking ? "warning.main" : "divider",
        borderRadius: 1.5,
        px: 1,
        py: 0.75,
      }}
    >
      <Stack
        direction="row"
        sx={{ alignItems: "center", gap: 0.75, cursor: call.result ? "pointer" : "default" }}
        onClick={() => call.result && setOpen(!open)}
      >
        {icon}
        <Typography variant="body2" noWrap sx={{ flex: 1 }}>
          {call.summary}
        </Typography>
        {running && <Chip size="small" label={tr("running")} />}
        {call.result?.is_error && !denied && (
          <Chip size="small" color="error" label={tr("failed")} />
        )}
      </Stack>
      {asking && command && (
        <Stack sx={{ gap: 1, pt: 0.75 }}>
          <Box
            component="pre"
            sx={{
              m: 0,
              p: 1,
              borderRadius: 1,
              bgcolor: "surface.highest",
              fontFamily: monoFontFamily,
              fontSize: 12,
              whiteSpace: "pre-wrap",
              wordBreak: "break-all",
            }}
          >
            {command}
          </Box>
          <Stack direction="row" sx={{ gap: 0.75, flexWrap: "wrap" }}>
            <Button size="small" variant="contained" onClick={() => void answer("once")}>
              {tr("Run once")}
            </Button>
            <Button size="small" variant="tonal" onClick={() => void answer("session")}>
              {tr("Always in this chat")}
            </Button>
            <Button size="small" color="error" onClick={() => void answer("deny")}>
              {tr("Deny")}
            </Button>
          </Stack>
        </Stack>
      )}
      {denied && call.decision.kind === "deny" && (
        <Typography variant="caption" color="text.secondary" sx={{ display: "block", pt: 0.5 }}>
          {call.decision.reason}
        </Typography>
      )}
      {open && call.result && (
        <Box
          component="pre"
          sx={{
            m: 0,
            mt: 0.75,
            p: 1,
            maxHeight: 240,
            overflow: "auto",
            borderRadius: 1,
            bgcolor: "surface.highest",
            fontFamily: monoFontFamily,
            fontSize: 11,
            whiteSpace: "pre-wrap",
            wordBreak: "break-all",
          }}
        >
          {call.result.content}
        </Box>
      )}
    </Box>
  );
}
