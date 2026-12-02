import { describe, expect, it } from "vitest";
import { hostOfPeer, peerDraft } from "./VpnDetailsPanel";
import type { VpnNetwork, VpnPeer } from "@/ipc/types";

const peer = (fqdn: string, ip: string): VpnPeer => ({
  fqdn,
  ip,
  connected: true,
  relayed: false,
  latencyMs: 0,
  handshake: 0,
  routes: [],
});
const net = { id: "net-1", vaultId: "vault-1" } as VpnNetwork;

describe("Add as host from a VPN peer", () => {
  it("drafts the DNS name as address and its first label as the label", () => {
    expect(peerDraft(peer("nas.netbird.example.com.", "100.64.0.7"), net)).toEqual({
      vaultId: "vault-1",
      label: "nas",
      address: "nas.netbird.example.com",
      transportId: "net-1",
    });
  });

  it("falls back to the address when the peer has no DNS name", () => {
    expect(peerDraft(peer("", "100.64.0.7"), net)).toMatchObject({
      label: "100.64.0.7",
      address: "100.64.0.7",
    });
  });

  it("finds a host that already points at the peer by name or address", () => {
    const hosts = [
      { id: "h1", label: "NAS", address: "NAS.netbird.example.com" },
      { id: "h2", label: "Pi", address: "100.64.0.9" },
    ];
    expect(hostOfPeer(peer("nas.netbird.example.com.", "100.64.0.7"), hosts)?.id).toBe("h1");
    expect(hostOfPeer(peer("pi.netbird.example.com", "100.64.0.9"), hosts)?.id).toBe("h2");
    expect(hostOfPeer(peer("web.netbird.example.com", "100.64.0.8"), hosts)).toBeUndefined();
  });
});
