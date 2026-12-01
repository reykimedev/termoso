// Where each page was scrolled, so going back to a page lands where the user left it.
// Section pages unmount when another section opens, which would otherwise start them at
// the top again. A key never seen before starts at the top, like any newly opened page.

import { useLayoutEffect, useRef } from "react";

export interface Scroller {
  scrollTop: number;
  readonly scrollHeight: number;
  readonly clientHeight: number;
}

/** For this app session only: a restart starts every page at the top. */
const saved = new Map<string, number>();

export function rememberScroll(key: string, top: number) {
  if (top > 0) saved.set(key, top);
  else saved.delete(key);
}

export function savedScroll(key: string): number {
  return saved.get(key) ?? 0;
}

/** Scrolls as close to `target` as the content allows; true once it is there. */
export function applyScroll(el: Scroller, target: number): boolean {
  const max = Math.max(0, el.scrollHeight - el.clientHeight);
  el.scrollTop = Math.min(target, max);
  return max >= target;
}

// Lists load after the page mounts, so the saved spot may not exist yet: keep trying
// for a moment, and give up as soon as the user scrolls or clicks themselves.
const RESTORE_MS = 2000;
const USER_INPUT = ["wheel", "pointerdown", "keydown", "touchstart"] as const;

/** Ref for a page's scroll container that keeps its position per `key`. */
export function useScrollMemory<T extends HTMLElement = HTMLDivElement>(key: string) {
  const ref = useRef<T>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const target = savedScroll(key);
    // The same container can show another page (a host group), which starts at the top.
    let restoring = !applyScroll(el, target);
    let frame = 0;
    const started = performance.now();
    const stop = () => {
      restoring = false;
      cancelAnimationFrame(frame);
    };
    const retry = () => {
      if (!restoring) return;
      if (applyScroll(el, target) || performance.now() - started > RESTORE_MS) stop();
      else frame = requestAnimationFrame(retry);
    };
    if (restoring) frame = requestAnimationFrame(retry);
    const onScroll = () => {
      // Our own steps while restoring are not where the user wants to be.
      if (!restoring) rememberScroll(key, el.scrollTop);
    };
    el.addEventListener("scroll", onScroll, { passive: true });
    for (const type of USER_INPUT) el.addEventListener(type, stop, { passive: true });
    return () => {
      stop();
      el.removeEventListener("scroll", onScroll);
      for (const type of USER_INPUT) el.removeEventListener(type, stop);
    };
  }, [key]);
  return ref;
}
