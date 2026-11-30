import { describe, expect, it } from "vitest";
import type { SnippetCard } from "@/ipc/types";
import { agentOf, agentSnippetLabel, CODING_AGENTS, selectedAgent } from "./codingAgents";

const snippet = (id: string, script: string) => ({ id, script }) as SnippetCard;

describe("coding agents", () => {
  it("matches a snippet whose whole script is an agent command", () => {
    expect(agentOf(snippet("a", "claude"))?.name).toBe("Claude Code");
    expect(agentOf(snippet("a", "  gemini\n"))?.id).toBe("gemini");
    expect(agentOf(snippet("a", "claude --resume"))).toBeUndefined();
    expect(agentOf(undefined)).toBeUndefined();
  });

  it("finds the host's agent through its startup snippet", () => {
    const list = [snippet("s1", "uptime"), snippet("s2", "codex")];
    expect(selectedAgent(list, "s2")?.id).toBe("codex");
    expect(selectedAgent(list, "s1")).toBeUndefined();
    expect(selectedAgent(list, null)).toBeUndefined();
  });

  it("names snippets like Android does", () => {
    expect(CODING_AGENTS.map((a) => a.id)).toEqual([
      "claude",
      "gemini",
      "codex",
      "opencode",
      "aider",
    ]);
    expect(agentSnippetLabel({ id: "x", name: "Claude Code", command: "claude" })).toBe(
      "Start Claude Code",
    );
  });
});
