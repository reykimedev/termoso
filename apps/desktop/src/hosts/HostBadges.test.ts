import { describe, expect, it } from "vitest";
import type { HostCard } from "@/ipc/types";
import { credentialSource, hostFacts, vpnProviderName } from "./HostBadges";

const card = (over: Partial<HostCard>) => ({ useMosh: false, ...over }) as HostCard;
const none = {
  auth: null,
  overlay: false,
  overlayPaused: false,
  jump: false,
  gateway: false,
  proxy: false,
  hostKeyTrusted: null,
  adminLogin: false,
};

describe("credentialSource", () => {
  const c = {
    label: "YubiKey",
    vaultId: "v",
    vaultName: "Mike",
    vaultKind: "personal" as const,
    memberLabel: "Ops login",
  };

  it("names the credential, its vault and the team login it fills in", () => {
    expect(credentialSource(c)).toBe("YubiKey (Personal) via Ops login");
    expect(credentialSource({ ...c, vaultKind: "team", vaultName: "Lab", memberLabel: null })).toBe(
      "YubiKey (Lab)",
    );
    expect(credentialSource({ ...c, label: null, vaultKind: "local", memberLabel: null })).toBe(
      "Set on the host (This device)",
    );
  });

  it("adds the source to the auth fact and warns while a team login is not linked", () => {
    const linked = hostFacts(card({ badges: { ...none, auth: "key", credential: c } }));
    expect(linked[0]?.label).toBe("SSH key · YubiKey (Personal) via Ops login");
    const unlinked = hostFacts(
      card({
        badges: {
          ...none,
          credential: { ...c, label: "Ops login", vaultKind: "team" },
          credentialUnlinked: true,
        },
      }),
    );
    expect(unlinked.map((f) => f.key)).toEqual(["link"]);
    expect(unlinked[0]?.warn).toBe(true);
    expect(unlinked[0]?.label).toBe("Link your credential for Ops login");
  });
});

describe("hostFacts", () => {
  it("is empty for a card without badges (older backend)", () => {
    expect(hostFacts(card({}))).toEqual([]);
  });

  it("lists auth, overlay, untrusted key and route in the Android order", () => {
    const facts = hostFacts(
      card({
        useMosh: true,
        badges: {
          ...none,
          auth: "key",
          overlay: true,
          hostKeyTrusted: false,
          jump: true,
          proxy: true,
        },
      }),
    );
    expect(facts.map((f) => f.key)).toEqual([
      "auth",
      "overlay",
      "hostKey",
      "jump",
      "proxy",
      "mosh",
    ]);
    expect(facts.find((f) => f.key === "hostKey")?.warn).toBe(true);
  });

  it("shows a paused overlay instead of an active one", () => {
    const facts = hostFacts(card({ badges: { ...none, overlay: true, overlayPaused: true } }));
    expect(facts).toHaveLength(1);
    expect(facts[0]?.warn).toBe(true);
  });
});

describe("vpnProviderName", () => {
  it("names known providers and passes others through", () => {
    expect(vpnProviderName("netbird")).toBe("NetBird");
    expect(vpnProviderName("wireguard")).toBe("wireguard");
  });
});
