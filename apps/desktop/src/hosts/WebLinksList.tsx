import { useMemo } from "react";
import {
  Box,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  ListSubheader,
} from "@mui/material";
import LanguageRoundedIcon from "@mui/icons-material/LanguageRounded";
import { EmptyState } from "@/components/EmptyState";
import type { HostCard, WebLinkView } from "@/ipc/types";
import { tr } from "@/i18n";
import { HostAvatar } from "./HostAvatar";
import { openWebLink } from "./open";

interface Row {
  host: HostCard;
  link: WebLinkView;
}

/** How a link is reached, shown next to its URL. */
function way(h: HostCard, l: WebLinkView): string | null {
  if (h.webVia) return tr("via {host}", { host: h.webVia });
  if (l.viaSsh) return tr("through SSH");
  return h.vpn?.label ?? null;
}

/**
 * The Hosts page's Web links view: the links of these hosts (own and
 * inherited) like bookmarks, grouped by host group; a click opens the tab.
 * `query` also matches a link's label and URL. Links are edited on their
 * host, group or tag.
 */
export function WebLinksList({ hosts, query }: { hosts: HostCard[]; query: string }) {
  const q = query.trim().toLowerCase();
  const groups = useMemo(() => {
    const rows: Row[] = hosts.flatMap((host) =>
      (host.webLinks ?? []).map((link) => ({ host, link })),
    );
    const hit = (r: Row) =>
      !q ||
      [r.host.label, r.host.address, r.link.label, r.link.url, ...r.host.groupPath, ...r.host.tags]
        .join(" ")
        .toLowerCase()
        .includes(q);
    const byGroup = new Map<string, Row[]>();
    for (const r of rows.filter(hit)) {
      const key = r.host.groupPath.join(" / ");
      byGroup.set(key, [...(byGroup.get(key) ?? []), r]);
    }
    return [...byGroup.entries()].sort(([a], [b]) =>
      // Hosts without a group first, as on the Hosts page.
      a === "" ? -1 : b === "" ? 1 : a.localeCompare(b),
    );
  }, [hosts, q]);

  if (groups.length === 0)
    return (
      <EmptyState
        icon={<LanguageRoundedIcon />}
        title={q ? tr("No web links match") : tr("No web links here yet")}
        description={
          q
            ? undefined
            : tr("Add web UIs on a host, group or tag under Web links, or add a web-only host.")
        }
      />
    );
  return (
    <Box>
      {groups.map(([group, rows]) => (
        <List
          key={group}
          dense
          subheader={
            <ListSubheader disableSticky sx={{ bgcolor: "transparent", px: 0 }}>
              {group || tr("No group")}
            </ListSubheader>
          }
        >
          {rows.map(({ host, link }) => {
            const via = way(host, link);
            return (
              <ListItemButton
                key={`${host.id}-${link.scheme}-${link.port}`}
                onClick={() => openWebLink(host, link)}
                sx={{ borderRadius: 1 }}
              >
                <ListItemIcon sx={{ minWidth: 44 }}>
                  <HostAvatar host={host} size={32} />
                </ListItemIcon>
                <ListItemText
                  primary={`${host.label || host.address} · ${link.label}`}
                  secondary={via ? `${link.url} · ${via}` : link.url}
                  slotProps={{ secondary: { noWrap: true } }}
                />
              </ListItemButton>
            );
          })}
        </List>
      ))}
    </Box>
  );
}
