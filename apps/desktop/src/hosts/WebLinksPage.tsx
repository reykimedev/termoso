import { useDeferredValue, useMemo, useState } from "react";
import {
  Box,
  List,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  ListSubheader,
  Typography,
} from "@mui/material";
import LanguageRoundedIcon from "@mui/icons-material/LanguageRounded";
import { useActiveVault } from "@/app/vault";
import { EmptyState } from "@/components/EmptyState";
import { Page, PageBody } from "@/components/PageHeader";
import { Loading, SearchField, Toolbar } from "@/components/ui";
import { useHosts } from "@/ipc/hooks";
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
 * Every web link in the vault in one place, like bookmarks: grouped by host
 * group, searchable, one click opens the tab. Links are edited on their
 * host, group or tag.
 */
export function WebLinksPage() {
  const vault = useActiveVault();
  const hosts = useHosts(vault.data?.id ?? null);
  const [search, setSearch] = useState("");
  const q = useDeferredValue(search).trim().toLowerCase();

  const groups = useMemo(() => {
    const rows: Row[] = (hosts.data ?? []).flatMap((host) =>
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
  }, [hosts.data, q]);

  return (
    <Page>
      <Toolbar
        trailing={<SearchField value={search} onChange={setSearch} placeholder={tr("Search")} />}
      >
        <Typography variant="subtitle2">{tr("Web links")}</Typography>
      </Toolbar>
      <PageBody>
        {hosts.isLoading ? (
          <Loading />
        ) : groups.length === 0 ? (
          <EmptyState
            icon={<LanguageRoundedIcon />}
            title={q ? tr("No web links match") : tr("No web links yet")}
            description={
              q
                ? undefined
                : tr("Add web UIs on a host, group or tag under Web links, or add a web-only host.")
            }
          />
        ) : (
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
        )}
      </PageBody>
    </Page>
  );
}
