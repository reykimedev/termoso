import { describe, expect, it } from "vitest";
import { addressKind } from "./ExtraAddresses";

describe("addressKind", () => {
  it("reads the kind from the text", () => {
    expect(addressKind("192.0.2.7")).toBe("IPv4");
    expect(addressKind("[2001:db8::7]")).toBe("IPv6");
    expect(addressKind("fe80::1%eth0")).toBe("IPv6");
    expect(addressKind(" nas.example.com ")).toBe("Name");
    expect(addressKind("  ")).toBeNull();
  });
});
