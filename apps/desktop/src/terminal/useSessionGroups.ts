import { useEffect, useMemo } from "react";
import { useHosts } from "@/ipc/hooks";
import { sessionGroups, type SessionGroup } from "./sessionGroups";
import { paneHostInfo, setHostInfo, useTerminal } from "./store";

/** The groups the open sessions fall into, kept current with the host list. */
export function useSessionGroups(): SessionGroup[] {
  const tabs = useTerminal((s) => s.tabs);
  const panes = useTerminal((s) => s.panes);
  const tabGroups = useTerminal((s) => s.tabGroups);
  const hosts = useHosts(null);
  // Tags and host groups come from the saved hosts; the command window is not
  // always mounted, so keep them current here too.
  const info = useMemo(
    () => new Map((hosts.data ?? []).map((h) => [h.id, { tags: h.tags, groupPath: h.groupPath }])),
    [hosts.data],
  );
  useEffect(() => setHostInfo(info), [info]);
  return useMemo(() => {
    setHostInfo(info);
    const s = { tabs, panes } as Parameters<typeof paneHostInfo>[1];
    return sessionGroups(tabs, tabGroups, (id) => paneHostInfo(id, s));
  }, [tabs, panes, tabGroups, info]);
}
