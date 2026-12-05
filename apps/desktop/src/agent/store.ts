// Agent tab state, per terminal session. Kept outside React so the transcript survives switching
// side-panel tabs. The Rust (or wasm) side runs the loop; this only follows its events.

import type {
  AgentCall,
  AgentEvent,
  AgentStarted,
  AgentState,
  AgentToolResult,
  AgentUsage,
  Uuid,
} from "@/ipc/types";
import { createStore, omit, useStore } from "@/lib/store";

export type AgentItem =
  | { kind: "user"; text: string }
  /** Text or summarized thinking of a response; `key` is response number and block index. */
  | { kind: "text" | "thinking"; key: string; text: string }
  | { kind: "call"; call: AgentCall; running: boolean }
  | { kind: "notice"; tone: "error" | "info"; text: string };

export interface AgentView {
  agentId: Uuid;
  sessionId: Uuid;
  folder: string;
  model: string;
  effort: string;
  host: string;
  state: AgentState;
  /** Counts model calls, so block indexes of different responses don't collide. */
  response: number;
  items: AgentItem[];
  usage: AgentUsage;
}

interface AgentsState {
  /** By terminal session id. */
  bySession: Record<string, AgentView>;
}

export const agentStore = createStore<AgentsState>({ bySession: {} });

const ZERO: AgentUsage = {
  input_tokens: 0,
  output_tokens: 0,
  cache_read_input_tokens: 0,
  cache_creation_input_tokens: 0,
};

export function newView(sessionId: Uuid, s: AgentStarted): AgentView {
  return {
    ...s,
    sessionId,
    state: "idle",
    response: 0,
    items: [],
    usage: ZERO,
  };
}

function patchCall(
  items: AgentItem[],
  id: string,
  f: (c: { call: AgentCall; running: boolean }) => { call: AgentCall; running: boolean },
): AgentItem[] {
  return items.map((it) =>
    it.kind === "call" && it.call.id === id ? { kind: "call", ...f(it) } : it,
  );
}

/** Fold one event into the view. Pure, for tests. */
export function apply(v: AgentView, e: AgentEvent): AgentView {
  switch (e.type) {
    case "state":
      return {
        ...v,
        state: e.state,
        response: e.state === "model" && v.state !== "model" ? v.response + 1 : v.response,
      };
    case "delta": {
      const d = e.delta;
      if (d.type !== "text" && d.type !== "thinking") return v;
      const key = `${v.response}:${d.index}`;
      const at = v.items.findIndex((it) => it.kind === d.type && it.key === key);
      if (at < 0) return { ...v, items: [...v.items, { kind: d.type, key, text: d.text }] };
      const items = v.items.slice();
      const it = items[at] as { kind: "text" | "thinking"; key: string; text: string };
      items[at] = { ...it, text: it.text + d.text };
      return { ...v, items };
    }
    case "call":
      return { ...v, items: [...v.items, { kind: "call", call: e.call, running: false }] };
    case "running":
      return {
        ...v,
        items: patchCall(v.items, e.id, ({ call }) => ({
          call: { ...call, decision: { kind: "allow" } },
          running: true,
        })),
      };
    case "result":
      return { ...v, items: patchCall(v.items, e.id, ({ call }) => resultOf(call, e.result)) };
    case "done":
      return { ...v, usage: e.usage };
    case "refused":
      return {
        ...v,
        items: [
          ...v.items,
          {
            kind: "notice",
            tone: "info",
            text: "Claude declined to answer this. Try asking another way.",
          },
        ],
      };
    case "error":
      return { ...v, items: [...v.items, { kind: "notice", tone: "error", text: e.message }] };
  }
}

function resultOf(call: AgentCall, result: AgentToolResult): { call: AgentCall; running: boolean } {
  // A result for a call that still asked means the user (or Stop) denied it.
  const decision =
    call.decision.kind === "ask"
      ? { kind: "deny" as const, reason: result.content }
      : call.decision;
  return { call: { ...call, decision, result }, running: false };
}

export function onEvent(e: AgentEvent) {
  agentStore.set((s) => {
    const entry = Object.entries(s.bySession).find(([, v]) => v.agentId === e.agentId);
    if (!entry) return s;
    const [sid, v] = entry;
    return { bySession: { ...s.bySession, [sid]: apply(v, e) } };
  });
}

export function setView(v: AgentView) {
  agentStore.set((s) => ({ bySession: { ...s.bySession, [v.sessionId]: v } }));
}

export function addUserText(sessionId: Uuid, text: string) {
  agentStore.set((s) => {
    const v = s.bySession[sessionId];
    if (!v) return s;
    return {
      bySession: {
        ...s.bySession,
        [sessionId]: { ...v, items: [...v.items, { kind: "user", text }] },
      },
    };
  });
}

export function dropView(sessionId: Uuid) {
  agentStore.set((s) => ({ bySession: omit(s.bySession, sessionId) }));
}

export const useAgentView = (sessionId: Uuid): AgentView | undefined =>
  useStore(agentStore, (s) => s.bySession[sessionId]);

/** The call that waits for the user, if any. */
export function waitingCall(v: AgentView): AgentCall | undefined {
  for (const it of v.items) {
    if (it.kind === "call" && it.call.decision.kind === "ask" && !it.call.result) return it.call;
  }
  return undefined;
}
