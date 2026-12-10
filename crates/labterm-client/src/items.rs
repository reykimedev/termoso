//! One list of every vault item that lives in groups: hosts, web links (items and web-only
//! hosts) and clusters.
//!
//! The Items page on every client draws [`list`] instead of merging host and cluster lists
//! itself, so filters, search and order match everywhere. Each card says what it is; the
//! clients pick the tile, the primary action (connect, open, dashboard) and the menu per kind.

use std::collections::{HashMap, HashSet};

use labterm_core::acl::{Access, VaultRules};
use labterm_core::model::{Cluster, Entity, Group, Host, Tag, WebLinkItem};
use labterm_core::store::Store;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::hosts;
use crate::{clusters, webitems};

/// What an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    /// A host with a terminal or file section (SSH, Telnet, serial, WebDAV, S3) or none yet.
    Host,
    /// A host that only has a Web section: opens in the browser tab.
    Web,
    /// A Kubernetes cluster: opens its dashboard.
    Cluster,
}

impl ItemKind {
    /// The word typed filters use (`is:host`, `is:web`, `is:cluster`).
    pub fn parse(word: &str) -> Option<Self> {
        match word.to_ascii_lowercase().as_str() {
            "host" | "hosts" => Some(Self::Host),
            "web" | "link" | "links" => Some(Self::Web),
            "cluster" | "clusters" | "kube" | "kubernetes" => Some(Self::Cluster),
            _ => None,
        }
    }
}

/// An item as the list shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemCard {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub kind: ItemKind,
    /// The vault kind behind it (`host`, `web_link`, `cluster`): a Web row
    /// is a `web_link` item, or a web-only host until the migration ran.
    #[serde(default)]
    pub entity_kind: String,
    pub label: String,
    /// The host's address, or the cluster's API server or kubectl host.
    pub subtitle: String,
    pub icon: Option<String>,
    pub color: Option<String>,
    /// `None` = top level (also for a group that no longer exists).
    pub group_id: Option<Uuid>,
    pub tag_ids: Vec<Uuid>,
    pub sort_order: i32,
}

/// Which groups a list covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Items directly in this group (`None` = top level).
    #[default]
    Here,
    /// Items in this group and every group below it.
    Below,
    /// The whole vault.
    Vault,
}

/// What to list.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemQuery {
    /// The open group (`None` = top level).
    #[serde(default)]
    pub group_id: Option<Uuid>,
    #[serde(default)]
    pub scope: Scope,
    /// Kinds to show; empty = all.
    #[serde(default)]
    pub kinds: Vec<ItemKind>,
    /// Every one of these tags must be on the item.
    #[serde(default)]
    pub tag_ids: Vec<Uuid>,
    /// Words to find in the label, address, notes, tags and each kind's own fields.
    #[serde(default)]
    pub text: String,
}

/// A search box's text split into typed filters and plain words.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSearch {
    /// From `is:`.
    pub kinds: Vec<ItemKind>,
    /// From `tag:`.
    pub tag_ids: Vec<Uuid>,
    /// From `in:`: search below this group.
    pub group_id: Option<Uuid>,
    /// What's left, to match as text.
    pub text: String,
    /// Typed filters that name no kind, tag or group (shown as a hint, matched as nothing).
    pub unknown: Vec<String>,
}

/// Split `input` into `is:`, `tag:` and `in:` filters and plain words. Tag and group names
/// match case-insensitively in `vault_id`; quotes keep spaces in a name (`in:"core net"`).
pub fn parse_search(store: &Store, vault_id: Uuid, input: &str) -> Result<ParsedSearch> {
    let mut out = ParsedSearch::default();
    let mut words = Vec::new();
    let tags: Vec<Entity<Tag>> = store.list(Some(vault_id))?;
    let groups: Vec<Entity<Group>> = store.list(Some(vault_id))?;
    for token in tokens(input) {
        let Some((key, value)) = token.split_once(':') else {
            words.push(token);
            continue;
        };
        let value = value.trim_matches('"');
        let found = match key.to_ascii_lowercase().as_str() {
            "is" => ItemKind::parse(value).map(|k| {
                if !out.kinds.contains(&k) {
                    out.kinds.push(k);
                }
            }),
            "tag" => tags
                .iter()
                .find(|t| t.data.label.eq_ignore_ascii_case(value))
                .map(|t| out.tag_ids.push(t.id)),
            "in" => groups
                .iter()
                .find(|g| g.data.label.eq_ignore_ascii_case(value))
                .map(|g| out.group_id = Some(g.id)),
            // `user@host:22` and URLs are words, not filters.
            _ => {
                words.push(token);
                continue;
            }
        };
        if found.is_none() {
            out.unknown.push(token);
        }
    }
    out.text = words.join(" ");
    Ok(out)
}

/// Whitespace-separated tokens; a double-quoted part keeps its spaces.
fn tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in input.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The items of `vault_id` that match `q`, in one order across kinds: manual order, then label.
/// Items hidden by a vault policy are left out.
pub fn list(store: &Store, vault_id: Uuid, q: &ItemQuery) -> Result<Vec<ItemCard>> {
    let rules = VaultRules::load(store, vault_id)?;
    let groups: Vec<Entity<Group>> = store.list(Some(vault_id))?;
    let live: HashSet<Uuid> = groups.iter().map(|g| g.id).collect();
    let in_scope: Option<HashSet<Option<Uuid>>> = match q.scope {
        Scope::Vault => None,
        Scope::Here => Some(HashSet::from([q.group_id])),
        Scope::Below => q
            .group_id
            .map(|root| subtree(&groups, root).into_iter().map(Some).collect()),
    };
    let tag_labels: HashMap<Uuid, String> = store
        .list::<Tag>(Some(vault_id))?
        .into_iter()
        .map(|t| (t.id, t.data.label.to_lowercase()))
        .collect();
    let words: Vec<String> = q
        .text
        .split_whitespace()
        .map(|w| w.to_lowercase())
        .collect();

    let mut out = Vec::new();
    for h in store.list::<Host>(Some(vault_id))? {
        if !rules.host_visible(&h) {
            continue;
        }
        let tag_ids = store.host_tag_ids(&h)?;
        let d = &h.data;
        let kind = if hosts::is_web_only(d) {
            ItemKind::Web
        } else {
            ItemKind::Host
        };
        let mut hay = vec![d.label.clone(), d.address.clone(), d.notes.clone()];
        hay.extend(d.os_name.clone());
        hay.extend(
            d.web_links
                .iter()
                .flat_map(|l| [l.label.clone(), l.path.clone()]),
        );
        out.push((
            ItemCard {
                id: h.id,
                vault_id,
                kind,
                entity_kind: "host".into(),
                label: d.label.clone(),
                subtitle: d.address.clone(),
                icon: d.icon.clone(),
                color: d.color.clone(),
                group_id: d.group_id.filter(|g| live.contains(g)),
                tag_ids,
                sort_order: d.sort_order,
            },
            hay,
        ));
    }
    for c in store.list::<Cluster>(Some(vault_id))? {
        let d = &c.data;
        // Clusters follow their group's rule until they carry rules of their own.
        if rules.group(d.group_id) == Some(Access::None) {
            continue;
        }
        let card = clusters::get(store, c.id)?;
        let subtitle = match &card.host_label {
            Some(h) if d.source == labterm_core::model::CLUSTER_SOURCE_KUBECTL => {
                format!("kubectl on {h}")
            }
            _ => d.server.clone(),
        };
        let mut hay = vec![
            d.label.clone(),
            d.server.clone(),
            d.notes.clone(),
            subtitle.clone(),
        ];
        hay.extend(d.context.clone());
        hay.extend(d.namespaces.iter().cloned());
        out.push((
            ItemCard {
                id: c.id,
                vault_id,
                kind: ItemKind::Cluster,
                entity_kind: "cluster".into(),
                label: d.label.clone(),
                subtitle,
                icon: d.icon.clone(),
                color: d.color.clone(),
                group_id: card.group_id,
                tag_ids: d.tag_ids.clone(),
                sort_order: d.sort_order,
            },
            hay,
        ));
    }
    for w in store.list::<WebLinkItem>(Some(vault_id))? {
        let d = &w.data;
        // Like clusters: the group's rule, until items carry rules of their own.
        if rules.group(d.group_id) == Some(Access::None) {
            continue;
        }
        let card = webitems::get(store, w.id)?;
        let mut hay = vec![d.label.clone(), d.url.clone(), d.notes.clone()];
        hay.extend(card.routes.iter().map(|r| r.label.clone()));
        out.push((
            ItemCard {
                id: w.id,
                vault_id,
                kind: ItemKind::Web,
                entity_kind: "web_link".into(),
                label: card.label.clone(),
                subtitle: card.url.clone(),
                icon: d.icon.clone(),
                color: d.color.clone(),
                group_id: card.group_id,
                tag_ids: d.tag_ids.clone(),
                sort_order: d.sort_order,
            },
            hay,
        ));
    }

    let mut out: Vec<ItemCard> = out
        .into_iter()
        .filter(|(i, hay)| {
            in_scope.as_ref().is_none_or(|s| s.contains(&i.group_id))
                && (q.kinds.is_empty() || q.kinds.contains(&i.kind))
                && q.tag_ids.iter().all(|t| i.tag_ids.contains(t))
                && words.iter().all(|w| {
                    hay.iter().any(|s| s.to_lowercase().contains(w))
                        || i.tag_ids
                            .iter()
                            .any(|t| tag_labels.get(t).is_some_and(|l| l.contains(w)))
                })
        })
        .map(|(i, _)| i)
        .collect();
    out.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(out)
}

/// `root` and every group below it. Each group shows once, so a parent cycle from a sync
/// conflict ends the walk.
fn subtree(groups: &[Entity<Group>], root: Uuid) -> Vec<Uuid> {
    let mut seen = HashSet::from([root]);
    let mut out = vec![root];
    let mut next = 0;
    while let Some(&id) = out.get(next) {
        next += 1;
        for c in groups.iter().filter(|c| c.data.parent_id == Some(id)) {
            if seen.insert(c.id) {
                out.push(c.id);
            }
        }
    }
    out
}

/// Move hosts, web links and clusters, in any mix, into a group (or to the top level) of their vault.
/// Refused as a whole, before anything changes, when one can't go there.
pub fn move_to_group(store: &Store, ids: &[Uuid], group_id: Option<Uuid>) -> Result<()> {
    let group = match group_id {
        Some(g) => Some(store.require::<Group>(g)?),
        None => None,
    };
    let mut host_ids = Vec::new();
    let mut moves = Vec::new();
    let mut links = Vec::new();
    for id in ids {
        let row = store
            .row(*id)?
            .ok_or_else(|| ClientError::not_found(format!("item {id}")))?;
        if let Some(g) = &group
            && g.vault_id != row.vault_id
        {
            return Err(ClientError::invalid("group belongs to another vault"));
        }
        match row.kind.as_str() {
            "host" => host_ids.push(*id),
            "cluster" => {
                clusters::check_group(store, group_id)?;
                moves.push(store.require::<Cluster>(*id)?);
            }
            "web_link" => {
                webitems::check_group(store, group_id)?;
                links.push(store.require::<WebLinkItem>(*id)?);
            }
            other => {
                return Err(ClientError::invalid(format!(
                    "a {other} can't go into a group"
                )));
            }
        }
    }
    hosts::move_hosts(store, &host_ids, group_id)?;
    for mut c in moves {
        if c.data.group_id != group_id {
            c.data.group_id = group_id;
            store.update(c.id, &c.data)?;
        }
    }
    for mut w in links {
        if w.data.group_id != group_id {
            w.data.group_id = group_id;
            store.update(w.id, &w.data)?;
        }
    }
    Ok(())
}

/// Set the manual order: `ids` (hosts, web links and clusters, in any mix) get 0, 1, 2… in this order.
pub fn reorder(store: &Store, ids: &[Uuid]) -> Result<()> {
    for (i, id) in ids.iter().enumerate() {
        let order = i32::try_from(i).unwrap_or(i32::MAX);
        let Some(row) = store.row(*id)? else {
            continue;
        };
        match row.kind.as_str() {
            "host" => {
                let mut h = store.require::<Host>(*id)?;
                if h.data.sort_order != order {
                    h.data.sort_order = order;
                    store.update(h.id, &h.data)?;
                }
            }
            "cluster" => {
                let mut c = store.require::<Cluster>(*id)?;
                if c.data.sort_order != order {
                    c.data.sort_order = order;
                    store.update(c.id, &c.data)?;
                }
            }
            "web_link" => {
                let mut w = store.require::<WebLinkItem>(*id)?;
                if w.data.sort_order != order {
                    w.data.sort_order = order;
                    store.update(w.id, &w.data)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::model::{CLUSTER_SOURCE_API, HostWeb};

    use super::*;

    fn store() -> Store {
        Store::open_in_memory(SymmetricKey::generate()).expect("store")
    }

    fn group(s: &Store, v: Uuid, label: &str, parent: Option<Uuid>) -> Uuid {
        s.insert(
            v,
            &Group {
                label: label.into(),
                parent_id: parent,
                ..Group::default()
            },
        )
        .unwrap()
    }

    fn host(s: &Store, v: Uuid, label: &str, g: Option<Uuid>, order: i32) -> Uuid {
        s.insert(
            v,
            &Host {
                label: label.into(),
                address: format!("{label}.example.com"),
                group_id: g,
                sort_order: order,
                ..Host::default()
            },
        )
        .unwrap()
    }

    fn cluster(s: &Store, v: Uuid, label: &str, g: Option<Uuid>, order: i32) -> Uuid {
        s.insert(
            v,
            &Cluster {
                label: label.into(),
                source: CLUSTER_SOURCE_API.into(),
                server: "https://k8s.example.com:6443".into(),
                group_id: g,
                sort_order: order,
                ..Cluster::default()
            },
        )
        .unwrap()
    }

    fn labels(items: &[ItemCard]) -> Vec<&str> {
        items.iter().map(|i| i.label.as_str()).collect()
    }

    #[test]
    fn one_list_mixes_kinds_in_manual_order() {
        let s = store();
        let v = s.local_vault().unwrap().id;
        let g = group(&s, v, "lab", None);
        host(&s, v, "db", Some(g), 2);
        cluster(&s, v, "k3s", Some(g), 1);
        let web = s
            .insert(
                v,
                &Host {
                    label: "nas".into(),
                    address: "192.0.2.5".into(),
                    group_id: Some(g),
                    sort_order: 3,
                    web: Some(HostWeb::default()),
                    ..Host::default()
                },
            )
            .unwrap();
        host(&s, v, "top", None, 0);

        let q = ItemQuery {
            group_id: Some(g),
            ..ItemQuery::default()
        };
        let items = list(&s, v, &q).unwrap();
        assert_eq!(labels(&items), ["k3s", "db", "nas"]);
        assert_eq!(items[0].kind, ItemKind::Cluster);
        assert_eq!(items[1].kind, ItemKind::Host);
        assert_eq!(
            items.iter().find(|i| i.id == web).unwrap().kind,
            ItemKind::Web
        );

        let top = list(&s, v, &ItemQuery::default()).unwrap();
        assert_eq!(labels(&top), ["top"]);
    }

    #[test]
    fn kinds_tags_scope_and_text_filter() {
        let s = store();
        let v = s.local_vault().unwrap().id;
        let root = group(&s, v, "lab", None);
        let child = group(&s, v, "core net", Some(root));
        host(&s, v, "router", Some(child), 0);
        let c = cluster(&s, v, "prod", Some(child), 0);
        let tag = s
            .insert(
                v,
                &Tag {
                    label: "Prod".into(),
                    ..Tag::default()
                },
            )
            .unwrap();
        let mut e = s.require::<Cluster>(c).unwrap();
        e.data.tag_ids = vec![tag];
        e.data.namespaces = vec!["monitoring".into()];
        s.update(c, &e.data).unwrap();

        let below = |kinds: Vec<ItemKind>, text: &str| ItemQuery {
            group_id: Some(root),
            scope: Scope::Below,
            kinds,
            text: text.into(),
            ..ItemQuery::default()
        };
        assert_eq!(
            labels(&list(&s, v, &below(vec![], "")).unwrap()),
            ["prod", "router"]
        );
        assert_eq!(
            labels(&list(&s, v, &below(vec![ItemKind::Host], "")).unwrap()),
            ["router"]
        );
        assert_eq!(
            labels(&list(&s, v, &below(vec![], "monitor")).unwrap()),
            ["prod"]
        );
        assert_eq!(
            labels(&list(&s, v, &below(vec![], "prod")).unwrap()),
            ["prod"]
        );
        assert_eq!(
            labels(&list(&s, v, &below(vec![], "router.example")).unwrap()),
            ["router"]
        );
        let tagged = ItemQuery {
            scope: Scope::Vault,
            tag_ids: vec![tag],
            ..ItemQuery::default()
        };
        assert_eq!(labels(&list(&s, v, &tagged).unwrap()), ["prod"]);
    }

    #[test]
    fn typed_filters_parse() {
        let s = store();
        let v = s.local_vault().unwrap().id;
        let g = group(&s, v, "core net", None);
        let tag = s
            .insert(
                v,
                &Tag {
                    label: "prod".into(),
                    ..Tag::default()
                },
            )
            .unwrap();
        let p = parse_search(
            &s,
            v,
            r#"is:cluster tag:PROD in:"core net" root@db.example.com:22 is:nope"#,
        )
        .unwrap();
        assert_eq!(p.kinds, [ItemKind::Cluster]);
        assert_eq!(p.tag_ids, [tag]);
        assert_eq!(p.group_id, Some(g));
        assert_eq!(p.text, "root@db.example.com:22");
        assert_eq!(p.unknown, ["is:nope"]);
    }

    #[test]
    fn orphaned_cluster_shows_at_top_level() {
        let s = store();
        let v = s.local_vault().unwrap().id;
        let gone = Uuid::new_v4();
        cluster(&s, v, "k3s", Some(gone), 0);
        let top = list(&s, v, &ItemQuery::default()).unwrap();
        assert_eq!(labels(&top), ["k3s"]);
        assert_eq!(top[0].group_id, None);
    }

    #[test]
    fn move_and_reorder_mixed_items() {
        let s = store();
        let v = s.local_vault().unwrap().id;
        let g = group(&s, v, "lab", None);
        let h = host(&s, v, "db", None, 0);
        let c = cluster(&s, v, "k3s", None, 0);
        move_to_group(&s, &[h, c], Some(g)).unwrap();
        assert_eq!(s.require::<Host>(h).unwrap().data.group_id, Some(g));
        assert_eq!(s.require::<Cluster>(c).unwrap().data.group_id, Some(g));

        reorder(&s, &[c, h]).unwrap();
        let q = ItemQuery {
            group_id: Some(g),
            ..ItemQuery::default()
        };
        assert_eq!(labels(&list(&s, v, &q).unwrap()), ["k3s", "db"]);
        reorder(&s, &[h, c]).unwrap();
        assert_eq!(labels(&list(&s, v, &q).unwrap()), ["db", "k3s"]);

        // A group can't be moved this way.
        assert!(move_to_group(&s, &[g], None).is_err());

        // Web link items join the same list, order and moves.
        let w = s
            .insert(
                v,
                &WebLinkItem {
                    label: "grafana".into(),
                    url: "https://grafana.example.com/".into(),
                    ..WebLinkItem::default()
                },
            )
            .unwrap();
        move_to_group(&s, &[w], Some(g)).unwrap();
        reorder(&s, &[w, h, c]).unwrap();
        let items = list(&s, v, &q).unwrap();
        assert_eq!(labels(&items), ["grafana", "db", "k3s"]);
        assert_eq!(items[0].kind, ItemKind::Web);
        assert_eq!(items[0].entity_kind, "web_link");
        assert_eq!(items[0].subtitle, "https://grafana.example.com/");
    }
}
