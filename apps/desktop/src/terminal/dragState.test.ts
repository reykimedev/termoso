import { describe, expect, it } from "vitest";
import { tabDropZone } from "./dragState";

describe("tabDropZone", () => {
  it("reorders on the outer quarters and tiles in the middle", () => {
    expect(tabDropZone(5, 160)).toBe("before");
    expect(tabDropZone(39, 160)).toBe("before");
    expect(tabDropZone(41, 160)).toBe("into");
    expect(tabDropZone(80, 160)).toBe("into");
    expect(tabDropZone(119, 160)).toBe("into");
    expect(tabDropZone(121, 160)).toBe("after");
    expect(tabDropZone(158, 160)).toBe("after");
  });
});
