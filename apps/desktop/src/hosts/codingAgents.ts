import type { SnippetCard } from "@/ipc/types";

/** A CLI coding agent that can be started automatically when a host connects. */
export interface CodingAgent {
  id: string;
  name: string;
  command: string;
}

/**
 * Presets for the "AI coding agent" picker in the host editor. Picking one creates (or reuses) a
 * startup snippet with the agent's launch command. Same list and snippet shape as Android's
 * `CodingAgents.kt`, so a host set up on one client shows the same agent on the other.
 */
export const CODING_AGENTS: CodingAgent[] = [
  { id: "claude", name: "Claude Code", command: "claude" },
  { id: "gemini", name: "Gemini CLI", command: "gemini" },
  { id: "codex", name: "Codex CLI", command: "codex" },
  { id: "opencode", name: "OpenCode", command: "opencode" },
  { id: "aider", name: "Aider", command: "aider" },
];

/** The preset a snippet launches, if its script is exactly one of the agent commands. */
export function agentOf(snippet: SnippetCard | undefined): CodingAgent | undefined {
  const script = snippet?.script.trim();
  return script ? CODING_AGENTS.find((a) => a.command === script) : undefined;
}

/** The preset selected for a host through its startup snippet. */
export function selectedAgent(
  snippets: SnippetCard[],
  startupSnippetId: string | null,
): CodingAgent | undefined {
  return agentOf(snippets.find((s) => s.id === startupSnippetId));
}

/** Label of the snippet created for an agent (Android uses the same, untranslated). */
export function agentSnippetLabel(agent: CodingAgent): string {
  return `Start ${agent.name}`;
}
