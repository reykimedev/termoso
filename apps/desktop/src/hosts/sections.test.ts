import { describe, expect, it } from "vitest";
import { connectProtocols, emptyHostForm, hostProtocols } from "@/ipc/types";

const card = (protocol: string, telnetPort: number | null = null) =>
  ({ protocol, telnetPort, useMosh: false }) as Parameters<typeof connectProtocols>[0];

describe("hosts without sections", () => {
  it("have no terminal to open", () => {
    expect(hostProtocols(card("none"))).toEqual([]);
    expect(connectProtocols(card("none"))).toEqual([]);
  });

  it("leave the other protocols as they were", () => {
    expect(hostProtocols(card("ssh"))).toEqual(["ssh"]);
    expect(hostProtocols(card("ssh", 23))).toEqual(["ssh", "telnet"]);
    expect(hostProtocols(card("telnet", 23))).toEqual(["telnet"]);
    expect(hostProtocols(card("web"))).toEqual([]);
  });

  it("keep SSH on forms made for discovered or linked hosts", () => {
    // Only the host editor starts without SSH; LAN, tailnet and ssh:// links add SSH hosts.
    expect(emptyHostForm("22222222-2222-2222-2222-222222222222", null).ssh).toBe(true);
  });
});
