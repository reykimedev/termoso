import { describe, expect, it } from "vitest";
import {
  consolePorts,
  emptyHostSerial,
  hostProtocols,
  type HostSerial,
  type SerialPortInfo,
} from "@/ipc/types";

const port = (path: string, vendorId: number, productId: number, serialNumber: string | null) =>
  ({
    path,
    kind: "usb",
    manufacturer: null,
    product: null,
    serialNumber,
    vendorId,
    productId,
  }) satisfies SerialPortInfo;

const ports = [
  port("/dev/ttyUSB0", 0x0403, 0x6001, "A1"),
  port("/dev/ttyUSB1", 0x0403, 0x6001, "B2"),
  port("/dev/ttyACM0", 0x2341, 0x0043, null),
];

const cable = (serial: string | null): HostSerial => ({
  ...emptyHostSerial(),
  usbVendorId: 0x0403,
  usbProductId: 0x6001,
  usbSerialNumber: serial,
});

describe("consolePorts", () => {
  it("asks for a port when no cable is saved", () => {
    expect(consolePorts(ports, emptyHostSerial())).toEqual([]);
  });

  it("finds every cable of the saved model without a serial number", () => {
    expect(consolePorts(ports, cable(null)).map((p) => p.path)).toEqual([
      "/dev/ttyUSB0",
      "/dev/ttyUSB1",
    ]);
  });

  it("tells cables of one model apart by serial number", () => {
    expect(consolePorts(ports, cable(" B2 ")).map((p) => p.path)).toEqual(["/dev/ttyUSB1"]);
    expect(consolePorts(ports, cable("C3"))).toEqual([]);
  });

  it("does not offer a console-only host as a terminal for Connect all", () => {
    expect(hostProtocols({ protocol: "serial", telnetPort: null })).toEqual([]);
  });
});
