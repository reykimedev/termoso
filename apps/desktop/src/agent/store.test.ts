import { describe, expect, it } from "vitest";
import type { AgentCall } from "@/ipc/types";
import { apply, newView, waitingCall } from "./store";

const view = () =>
  newView("s1", {
    agentId: "a1",
    folder: "/srv/app",
    model: "claude-opus-5-5",
    effort: "medium",
    host: "web1",
  });

const call = (over: Partial<AgentCall> = {}): AgentCall => ({
  id: "t1",
  tool: "run_command",
  summary: "Run: ls",
  kind: "command",
  decision: { kind: "ask" },
  plan: { op: "exec", command: "cd '/srv/app' && ls", timeout_secs: 120, max_output: 65536 },
  result: null,
  ...over,
});

describe("agent store", () => {
  it("joins text deltas per response and block", () => {
    let v = apply(view(), { agentId: "a1", type: "state", state: "model" });
    v = apply(v, { agentId: "a1", type: "delta", delta: { type: "text", index: 0, text: "Hel" } });
    v = apply(v, { agentId: "a1", type: "delta", delta: { type: "text", index: 0, text: "lo" } });
    v = apply(v, { agentId: "a1", type: "state", state: "idle" });
    v = apply(v, { agentId: "a1", type: "state", state: "model" });
    v = apply(v, {
      agentId: "a1",
      type: "delta",
      delta: { type: "text", index: 0, text: "Again" },
    });
    expect(v.items).toEqual([
      { kind: "text", key: "1:0", text: "Hello" },
      { kind: "text", key: "2:0", text: "Again" },
    ]);
  });

  it("tracks a command from asking to its result", () => {
    let v = apply(view(), { agentId: "a1", type: "call", call: call() });
    expect(waitingCall(v)?.id).toBe("t1");
    v = apply(v, { agentId: "a1", type: "running", id: "t1" });
    expect(waitingCall(v)).toBeUndefined();
    v = apply(v, {
      agentId: "a1",
      type: "result",
      id: "t1",
      result: { content: "Exit code 0\n", is_error: false },
    });
    const it0 = v.items[0];
    expect(it0?.kind === "call" && it0.call.decision.kind).toBe("allow");
    expect(it0?.kind === "call" && it0.running).toBe(false);
  });

  it("marks a call denied when its result comes while it still asked", () => {
    let v = apply(view(), { agentId: "a1", type: "call", call: call() });
    v = apply(v, {
      agentId: "a1",
      type: "result",
      id: "t1",
      result: { content: "Denied.", is_error: true },
    });
    const it0 = v.items[0];
    expect(it0?.kind === "call" && it0.call.decision.kind).toBe("deny");
  });
});
