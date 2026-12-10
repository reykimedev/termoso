import { useEffect, useState } from "react";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import { ActionMenu } from "@/components/ui";
import { copyToClipboard } from "@/lib/clipboard";
import { tr } from "@/i18n";

/** Text selected in the page (not in a field or the terminal) under the right-clicked node. */
export function selectedTextAt(target: EventTarget | null): string {
  const sel = window.getSelection();
  if (!sel || sel.isCollapsed || !(target instanceof Node)) return "";
  const text = sel.toString();
  if (!text.trim() || !sel.containsNode(target, true)) return "";
  return text.trimEnd();
}

function isField(t: EventTarget | null): boolean {
  return (
    t instanceof HTMLInputElement ||
    t instanceof HTMLTextAreaElement ||
    (t instanceof HTMLElement && t.isContentEditable)
  );
}

/**
 * Replaces the webview's native context menu (Back/Forward/Reload…), which never makes sense
 * in the app, with a Copy menu when the click is on selected text, also on cards that have
 * their own menu. Fields keep the native menu for cut/copy/paste.
 */
export function SelectionMenu() {
  const [menu, setMenu] = useState<{ left: number; top: number; text: string } | null>(null);
  useEffect(() => {
    // Capture phase: a right click on selected text copies it, even on a card with its own menu.
    const onSelected = (e: globalThis.MouseEvent) => {
      if (isField(e.target)) return;
      const text = selectedTextAt(e.target);
      if (!text) return;
      e.preventDefault();
      e.stopPropagation();
      setMenu({ left: e.clientX, top: e.clientY, text });
    };
    const onOther = (e: globalThis.MouseEvent) => {
      if (e.defaultPrevented || isField(e.target)) return;
      if (!import.meta.env.DEV) e.preventDefault();
    };
    document.addEventListener("contextmenu", onSelected, true);
    document.addEventListener("contextmenu", onOther);
    return () => {
      document.removeEventListener("contextmenu", onSelected, true);
      document.removeEventListener("contextmenu", onOther);
    };
  }, []);
  return (
    <ActionMenu
      anchor={null}
      position={menu}
      onClose={() => setMenu(null)}
      items={
        menu
          ? [
              {
                label: tr("Copy"),
                icon: <ContentCopyRoundedIcon fontSize="small" />,
                onClick: () => void copyToClipboard(menu.text),
              },
            ]
          : []
      }
    />
  );
}
