import { describe, expect, it } from "vitest";
import { applyScroll, rememberScroll, savedScroll, type Scroller } from "./scrollMemory";

const page = (scrollHeight: number, clientHeight = 500): Scroller => ({
  scrollTop: 0,
  scrollHeight,
  clientHeight,
});

describe("scroll memory", () => {
  it("starts a page it has never seen at the top", () => {
    expect(savedScroll("never-opened")).toBe(0);
  });

  it("keeps the position per page and forgets the top", () => {
    rememberScroll("tools", 340);
    rememberScroll("other", 10);
    expect(savedScroll("tools")).toBe(340);
    rememberScroll("tools", 0);
    expect(savedScroll("tools")).toBe(0);
    expect(savedScroll("other")).toBe(10);
  });

  it("restores the position once the content is tall enough", () => {
    const el = page(2000);
    expect(applyScroll(el, 900)).toBe(true);
    expect(el.scrollTop).toBe(900);
  });

  it("goes as far as it can while the list is still loading, and says it is not there yet", () => {
    const el = page(800);
    expect(applyScroll(el, 900)).toBe(false);
    expect(el.scrollTop).toBe(300);
  });

  it("puts a page at the top when there is nothing saved", () => {
    const el = { ...page(2000), scrollTop: 640 };
    expect(applyScroll(el, 0)).toBe(true);
    expect(el.scrollTop).toBe(0);
  });
});
