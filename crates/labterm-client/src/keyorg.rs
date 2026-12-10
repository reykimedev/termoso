//! Organising keys: what a key is for (uses), the vault's tags, a colour and
//! an icon, plus the search tokens and grouping every client's Keychain
//! shows.
//!
//! Uses are a short built-in list the app acts on ([`KEY_USES`]) plus labels
//! the user adds, which only filter and group. A key without uses is an SSH
//! login key, as every key was before uses existed.

use std::collections::{BTreeMap, HashSet};

use labterm_core::acl::ItemUse;
use labterm_core::model::{Entity, SshKey, Tag};
use labterm_core::store::Store;
use labterm_proto::entities::{KEY_USE_AUTO, KEY_USE_GIT, KEY_USE_SIGN, KEY_USE_SSH, KEY_USES};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};
use crate::keychain::KeyCard;

/// Most uses one key may carry.
pub const MAX_USES: usize = 8;
/// Longest custom use label, in characters.
pub const MAX_USE_LEN: usize = 32;
/// Longest notes, in characters.
pub const MAX_NOTES_LEN: usize = 4000;

/// Display name of a use: the built-in ones get their English name, custom
/// labels are shown as typed.
pub fn use_label(u: &str) -> String {
    match u {
        KEY_USE_SSH => "SSH login".into(),
        KEY_USE_GIT => "Git hosting".into(),
        KEY_USE_SIGN => "Signing".into(),
        KEY_USE_AUTO => "Automation".into(),
        other => other.to_string(),
    }
}

/// Whether `u` is one of the built-in uses.
pub fn is_builtin(u: &str) -> bool {
    KEY_USES.contains(&u)
}

/// Stored uses as clients show them: never empty.
pub fn effective_uses(stored: &[String]) -> Vec<String> {
    if stored.is_empty() {
        vec![KEY_USE_SSH.to_string()]
    } else {
        stored.to_vec()
    }
}

/// The key is offered in host and credential pickers.
pub fn for_login(stored: &[String]) -> bool {
    stored.is_empty() || stored.iter().any(|u| u == KEY_USE_SSH)
}

/// Uses as stored: built-in names matched case-insensitively (and by their
/// display name), custom labels trimmed, duplicates dropped, order kept.
/// Exactly `["ssh"]` is stored as empty, the default.
pub fn clean_uses(uses: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for raw in uses {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        let lower = t.to_lowercase();
        let value = KEY_USES
            .iter()
            .find(|b| **b == lower || use_label(b).to_lowercase() == lower)
            .map(|b| b.to_string())
            .unwrap_or_else(|| t.to_string());
        if !is_builtin(&value) {
            if value.chars().count() > MAX_USE_LEN {
                return Err(ClientError::invalid(format!(
                    "a use can be at most {MAX_USE_LEN} characters"
                )));
            }
            if value.chars().any(char::is_control) {
                return Err(ClientError::invalid(
                    "a use can't contain control characters",
                ));
            }
        }
        if seen.insert(value.to_lowercase()) {
            out.push(value);
        }
    }
    if out.len() > MAX_USES {
        return Err(ClientError::invalid(format!(
            "a key can have at most {MAX_USES} uses"
        )));
    }
    if out.len() == 1 && out[0] == KEY_USE_SSH {
        out.clear();
    }
    Ok(out)
}

/// What the Keychain's organise section saves.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyOrganizeForm {
    #[serde(default)]
    pub uses: Vec<String>,
    #[serde(default)]
    pub tag_ids: Vec<Uuid>,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub notes: String,
}

/// Save a key's uses, tags, colour, icon and notes.
pub fn organize(store: &Store, id: Uuid, form: &KeyOrganizeForm) -> Result<KeyCard> {
    let mut e = store.require::<SshKey>(id)?;
    crate::keychain::guard(store, e.vault_id, id, ItemUse::Edit)?;
    let uses = clean_uses(&form.uses)?;
    let mut tag_ids = Vec::new();
    for t in &form.tag_ids {
        let tag = store
            .get::<Tag>(*t)?
            .ok_or_else(|| ClientError::invalid("that tag no longer exists"))?;
        if tag.vault_id != e.vault_id {
            return Err(ClientError::invalid("the tag is in another vault"));
        }
        if !tag_ids.contains(t) {
            tag_ids.push(*t);
        }
    }
    let notes = form.notes.trim_end().to_string();
    if notes.chars().count() > MAX_NOTES_LEN {
        return Err(ClientError::invalid(format!(
            "notes can be at most {MAX_NOTES_LEN} characters"
        )));
    }
    e.data.uses = uses;
    e.data.tag_ids = tag_ids;
    e.data.color = crate::hosts::clean_color(form.color.clone())?;
    e.data.icon = crate::hosts::clean_icon(&form.icon)?;
    e.data.notes = notes;
    store.update(id, &e.data)?;
    crate::keychain::key_card(store, id)
}

/// Tag deletion and merging: drop `from` tags from every key of the vault, or
/// replace them with `to`.
pub(crate) fn retag(store: &Store, vault_id: Uuid, from: &[Uuid], to: Option<Uuid>) -> Result<()> {
    let keys: Vec<Entity<SshKey>> = store.list(Some(vault_id))?;
    for mut k in keys {
        if !k.data.tag_ids.iter().any(|t| from.contains(t)) {
            continue;
        }
        let mut ids: Vec<Uuid> = k
            .data
            .tag_ids
            .iter()
            .filter_map(|t| if from.contains(t) { to } else { Some(*t) })
            .collect();
        let mut seen = HashSet::new();
        ids.retain(|t| seen.insert(*t));
        k.data.tag_ids = ids;
        store.update(k.id, &k.data)?;
    }
    Ok(())
}

/// The kind of a key, as its type badge shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    /// FIDO2 security key (`sk-*`).
    SecurityKey,
    /// OpenID (opkssh) key.
    Openid,
    /// The system SSH agent signs.
    Agent,
    /// Private key stored in the vault.
    Stored,
}

/// The kind of a key card.
pub fn kind_of(k: &KeyCard) -> KeyKind {
    if k.opkssh {
        KeyKind::Openid
    } else if k.agent_backed {
        KeyKind::Agent
    } else if k.key_type.starts_with("sk-") {
        KeyKind::SecurityKey
    } else {
        KeyKind::Stored
    }
}

/// Short type badge: `ED`, `SK`, `OID`, `AG`, `RSA`, `P256`, `P384`, `P521`.
pub fn type_badge(k: &KeyCard) -> String {
    match kind_of(k) {
        KeyKind::SecurityKey => "SK".into(),
        KeyKind::Openid => "OID".into(),
        KeyKind::Agent => "AG".into(),
        KeyKind::Stored => {
            let t = k.key_type.to_lowercase();
            if t.contains("ed25519") {
                "ED".into()
            } else if t.contains("rsa") {
                "RSA".into()
            } else if t.contains("nistp256") {
                "P256".into()
            } else if t.contains("nistp384") {
                "P384".into()
            } else if t.contains("nistp521") {
                "P521".into()
            } else if t.contains("ecdsa") {
                "EC".into()
            } else {
                "KEY".into()
            }
        }
    }
}

/// One parsed Keychain search.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeySearch {
    /// `use:<name>`: built-in name or display name, or a custom label.
    pub uses: Vec<String>,
    /// `tag:<label>` (case-insensitive label).
    pub tags: Vec<String>,
    /// `type:<ed25519|rsa|ecdsa|sk|openid|agent>`.
    pub types: Vec<String>,
    /// Remaining words; each must match label, comment, fingerprint, type,
    /// certificate key id or principal, a use or a tag.
    pub words: Vec<String>,
}

/// Parse `use:git tag:work deploy` into tokens. `#work` is a tag too.
pub fn parse_search(query: &str) -> KeySearch {
    let mut s = KeySearch::default();
    for w in query.split_whitespace() {
        let lower = w.to_lowercase();
        if let Some(v) = lower.strip_prefix("use:").filter(|v| !v.is_empty()) {
            s.uses.push(v.to_string());
        } else if let Some(v) = lower.strip_prefix("tag:").filter(|v| !v.is_empty()) {
            s.tags.push(v.to_string());
        } else if let Some(v) = lower.strip_prefix('#').filter(|v| !v.is_empty()) {
            s.tags.push(v.to_string());
        } else if let Some(v) = lower.strip_prefix("type:").filter(|v| !v.is_empty()) {
            s.types.push(v.to_string());
        } else {
            s.words.push(lower);
        }
    }
    s
}

fn use_matches(u: &str, want: &str) -> bool {
    let u = u.to_lowercase();
    u == want
        || use_label(&u).to_lowercase() == want
        || use_label(&u).to_lowercase().starts_with(want)
}

fn type_matches(k: &KeyCard, want: &str) -> bool {
    let t = k.key_type.to_lowercase();
    match want {
        "sk" | "fido2" | "security" | "securitykey" => kind_of(k) == KeyKind::SecurityKey,
        "openid" | "opkssh" | "oid" => kind_of(k) == KeyKind::Openid,
        "agent" => kind_of(k) == KeyKind::Agent,
        "ed25519" | "ed" => t.contains("ed25519"),
        "rsa" => t.contains("rsa"),
        "ecdsa" | "ec" => t.contains("ecdsa"),
        "p256" => t.contains("nistp256"),
        "p384" => t.contains("nistp384"),
        "p521" => t.contains("nistp521"),
        other => t.contains(other),
    }
}

/// Keys matching `query`, in their order. `tags` gives tag labels by id.
pub fn filter(keys: &[KeyCard], query: &str, tags: &BTreeMap<Uuid, String>) -> Vec<KeyCard> {
    let q = parse_search(query);
    keys.iter()
        .filter(|k| {
            let tag_labels: Vec<String> = k
                .tag_ids
                .iter()
                .filter_map(|t| tags.get(t))
                .map(|l| l.to_lowercase())
                .collect();
            q.uses
                .iter()
                .all(|w| k.uses.iter().any(|u| use_matches(u, w)))
                && q.tags.iter().all(|w| tag_labels.iter().any(|l| l == w))
                && q.types.iter().all(|w| type_matches(k, w))
                && q.words.iter().all(|w| {
                    k.label.to_lowercase().contains(w)
                        || k.comment.to_lowercase().contains(w)
                        || k.fingerprint.to_lowercase().contains(w)
                        || k.key_type.to_lowercase().contains(w)
                        || k.notes.to_lowercase().contains(w)
                        || k.uses.iter().any(|u| use_matches(u, w))
                        || tag_labels.iter().any(|l| l.contains(w))
                        || k.certificate.as_ref().is_some_and(|c| {
                            c.key_id.to_lowercase().contains(w)
                                || c.principals.iter().any(|p| p.to_lowercase().contains(w))
                        })
                })
        })
        .cloned()
        .collect()
}

/// How the Keychain groups keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    /// By first use (default).
    #[default]
    Use,
    /// By first tag.
    Tag,
    /// By kind: security keys, OpenID, agent, stored.
    Type,
    /// One list.
    None,
}

/// One group of the Keychain list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyGroup {
    /// Stable key: `use:ssh`, `tag:<id>`, `type:openid`, `none`, `tag:`
    /// (keys without tags).
    pub key: String,
    /// Heading, English.
    pub title: String,
    /// Tag colour for tag groups.
    pub color: Option<String>,
    /// Key ids in list order.
    pub ids: Vec<Uuid>,
}

/// Group `keys` (already filtered and sorted). A key shows once, under its
/// first use or first tag. Empty groups are left out.
pub fn group(
    keys: &[KeyCard],
    by: GroupBy,
    tags: &[(Uuid, String, Option<String>)],
) -> Vec<KeyGroup> {
    let mut out: Vec<KeyGroup> = Vec::new();
    let mut push = |key: String, title: String, color: Option<String>, id: Uuid| match out
        .iter_mut()
        .find(|g| g.key == key)
    {
        Some(g) => g.ids.push(id),
        None => out.push(KeyGroup {
            key,
            title,
            color,
            ids: vec![id],
        }),
    };
    match by {
        GroupBy::None => {
            for k in keys {
                push("none".into(), "Keys".into(), None, k.id);
            }
        }
        GroupBy::Use => {
            for k in keys {
                let u = k
                    .uses
                    .first()
                    .cloned()
                    .unwrap_or_else(|| KEY_USE_SSH.into());
                push(format!("use:{u}"), use_label(&u), None, k.id);
            }
            // Built-in uses first in their own order, then custom A to Z.
            out.sort_by_key(|g| {
                let u = g.key.trim_start_matches("use:").to_string();
                match KEY_USES.iter().position(|b| *b == u) {
                    Some(i) => (0, i, String::new()),
                    None => (1, 0, u.to_lowercase()),
                }
            });
        }
        GroupBy::Tag => {
            for k in keys {
                let first = k
                    .tag_ids
                    .iter()
                    .find_map(|t| tags.iter().find(|(id, _, _)| id == t));
                match first {
                    Some((id, label, color)) => push(
                        format!("tag:{id}"),
                        format!("#{label}"),
                        color.clone(),
                        k.id,
                    ),
                    None => push("tag:".into(), "No tag".into(), None, k.id),
                }
            }
            out.sort_by_key(|g| (g.key == "tag:", g.title.to_lowercase()));
        }
        GroupBy::Type => {
            for k in keys {
                let (key, title) = match kind_of(k) {
                    KeyKind::SecurityKey => ("type:security_key", "Security keys"),
                    KeyKind::Openid => ("type:openid", "OpenID keys"),
                    KeyKind::Agent => ("type:agent", "SSH agent keys"),
                    KeyKind::Stored => ("type:stored", "Keys in the vault"),
                };
                push(key.into(), title.into(), None, k.id);
            }
            out.sort_by_key(|g| match g.key.as_str() {
                "type:security_key" => 0,
                "type:openid" => 1,
                "type:agent" => 2,
                _ => 3,
            });
        }
    }
    out
}

/// One filter chip: a use and how many keys carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UseCount {
    /// Stored value (`ssh`, `git`, … or the custom label).
    pub value: String,
    /// Display name.
    pub label: String,
    pub count: usize,
    pub builtin: bool,
}

/// Every use in a vault's keys with its count, built-ins first (always
/// listed, even at zero), then custom labels A to Z: the filter chips.
pub fn use_counts(keys: &[KeyCard]) -> Vec<UseCount> {
    let mut custom: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut out: Vec<UseCount> = KEY_USES
        .iter()
        .map(|b| UseCount {
            value: b.to_string(),
            label: use_label(b),
            count: keys
                .iter()
                .filter(|k| k.uses.iter().any(|u| u == b))
                .count(),
            builtin: true,
        })
        .collect();
    for k in keys {
        for u in k.uses.iter().filter(|u| !is_builtin(u)) {
            custom
                .entry(u.to_lowercase())
                .or_insert_with(|| (u.clone(), 0))
                .1 += 1;
        }
    }
    out.extend(custom.into_values().map(|(u, count)| UseCount {
        value: u.clone(),
        label: u,
        count,
        builtin: false,
    }));
    out
}

/// What the Keychain list shows: the matching keys in groups, and the use
/// chips (counted over all keys, not only the matches).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeychainView {
    pub groups: Vec<KeyGroup>,
    pub uses: Vec<UseCount>,
    /// Keys matching the query.
    pub matched: usize,
}

/// [`filter`] and [`group`] over a vault's keys.
pub fn view(
    store: &Store,
    vault_id: Option<Uuid>,
    query: &str,
    by: GroupBy,
) -> Result<KeychainView> {
    let keys = crate::keychain::keys_list(store, vault_id)?;
    let tag_rows: Vec<(Uuid, String, Option<String>)> = store
        .list::<Tag>(vault_id)?
        .into_iter()
        .map(|t| (t.id, t.data.label, t.data.color))
        .collect();
    let labels: BTreeMap<Uuid, String> = tag_rows.iter().map(|(i, l, _)| (*i, l.clone())).collect();
    let shown = filter(&keys, query, &labels);
    Ok(KeychainView {
        groups: group(&shown, by, &tag_rows),
        uses: use_counts(&keys),
        matched: shown.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::model::Host;
    use labterm_core::store::LocalVaultKind;
    use labterm_proto::vault::VaultRole;

    fn vault(s: &Store, kind: LocalVaultKind) -> Uuid {
        let v = Uuid::new_v4();
        s.upsert_vault(
            v,
            kind,
            "v",
            (kind == LocalVaultKind::Team).then(Uuid::new_v4),
            VaultRole::Manager,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        v
    }

    fn store() -> (Store, Uuid) {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let v = vault(&s, LocalVaultKind::Personal);
        (s, v)
    }

    fn key(s: &Store, v: Uuid, label: &str) -> Uuid {
        crate::keychain::generate(
            s,
            &crate::keychain::GenerateForm {
                vault_id: v,
                label: label.into(),
                algorithm: Default::default(),
                comment: String::new(),
                passphrase: None,
                remember_passphrase: false,
            },
        )
        .unwrap()
        .id
    }

    fn tag(s: &Store, v: Uuid, label: &str) -> Uuid {
        s.insert(
            v,
            &Tag {
                label: label.into(),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn clean_uses_normalises_and_limits() {
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            clean_uses(&v(&["SSH", " ssh "])).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            clean_uses(&v(&["Git hosting", "signing", "Backups", "backups"])).unwrap(),
            v(&["git", "sign", "Backups"])
        );
        assert_eq!(clean_uses(&v(&["", "  "])).unwrap(), Vec::<String>::new());
        assert!(clean_uses(&v(&[&"x".repeat(MAX_USE_LEN + 1)])).is_err());
        assert!(clean_uses(&v(&["a\u{7}"])).is_err());
        let many: Vec<String> = (0..=MAX_USES).map(|i| format!("u{i}")).collect();
        assert!(clean_uses(&many).is_err());
    }

    #[test]
    fn keys_without_uses_are_login_keys() {
        assert_eq!(effective_uses(&[]), vec!["ssh".to_string()]);
        assert!(for_login(&[]));
        assert!(!for_login(&["sign".to_string()]));
        assert!(for_login(&["git".to_string(), "ssh".to_string()]));
    }

    #[test]
    fn organize_saves_and_validates() {
        let (s, v) = store();
        let id = key(&s, v, "laptop");
        let t = tag(&s, v, "homelab");
        let c = organize(
            &s,
            id,
            &KeyOrganizeForm {
                uses: vec!["sign".into(), "Release".into()],
                tag_ids: vec![t, t],
                color: Some("#A97BF5".into()),
                icon: Some("server".into()),
                notes: "for releases  \n".into(),
            },
        )
        .unwrap();
        assert_eq!(c.uses, vec!["sign", "Release"]);
        assert!(!c.for_login);
        assert_eq!(c.tag_ids, vec![t]);
        assert_eq!(c.color.as_deref(), Some("#a97bf5"));
        assert_eq!(c.icon.as_deref(), Some("server"));
        assert_eq!(c.notes, "for releases");

        // A tag of another vault is refused.
        let other = vault(&s, LocalVaultKind::Team);
        let foreign = tag(&s, other, "x");
        let err = organize(
            &s,
            id,
            &KeyOrganizeForm {
                tag_ids: vec![foreign],
                ..Default::default()
            },
        );
        assert!(err.is_err());
        assert!(
            organize(
                &s,
                id,
                &KeyOrganizeForm {
                    color: Some("orange".into()),
                    ..Default::default()
                }
            )
            .is_err()
        );
        // Clearing everything brings the key back to a plain login key.
        let c = organize(&s, id, &KeyOrganizeForm::default()).unwrap();
        assert_eq!(c.uses, vec!["ssh"]);
        assert!(c.tag_ids.is_empty() && c.color.is_none());
    }

    #[test]
    fn tag_delete_and_merge_reach_keys() {
        let (s, v) = store();
        let id = key(&s, v, "k");
        let a = tag(&s, v, "a");
        let b = tag(&s, v, "b");
        let c = tag(&s, v, "c");
        organize(
            &s,
            id,
            &KeyOrganizeForm {
                tag_ids: vec![a, b, c],
                ..Default::default()
            },
        )
        .unwrap();
        crate::hosts::tag_delete(&s, a).unwrap();
        assert_eq!(s.require::<SshKey>(id).unwrap().data.tag_ids, vec![b, c]);
        crate::hosts::tags_merge(&s, &[b], c).unwrap();
        assert_eq!(s.require::<SshKey>(id).unwrap().data.tag_ids, vec![c]);
        // Hosts are untouched by the key pass.
        assert!(s.list::<Host>(Some(v)).unwrap().is_empty());
    }

    #[test]
    fn copy_to_another_vault_maps_tags_by_name() {
        let (s, v) = store();
        let other = vault(&s, LocalVaultKind::Personal);
        let id = key(&s, v, "k");
        let t = tag(&s, v, "work");
        let there = tag(&s, other, "Work");
        organize(
            &s,
            id,
            &KeyOrganizeForm {
                uses: vec!["git".into()],
                tag_ids: vec![t],
                ..Default::default()
            },
        )
        .unwrap();
        let copy = crate::keychain::copy_to_vault(&s, id, other, false).unwrap();
        assert_eq!(copy.tag_ids, vec![there]);
        assert_eq!(copy.uses, vec!["git"]);
    }

    fn card(label: &str, key_type: &str, uses: &[&str], tags: Vec<Uuid>) -> KeyCard {
        let mut c = blank_card();
        c.id = Uuid::new_v4();
        c.label = label.into();
        c.key_type = key_type.into();
        c.uses = effective_uses(&uses.iter().map(|u| u.to_string()).collect::<Vec<_>>());
        c.tag_ids = tags;
        c
    }

    fn blank_card() -> KeyCard {
        let (s, v) = store();
        let id = key(&s, v, "blank");
        crate::keychain::key_card(&s, id).unwrap()
    }

    #[test]
    fn search_tokens() {
        let work = Uuid::new_v4();
        let tags: BTreeMap<Uuid, String> = [(work, "Work".to_string())].into();
        let keys = vec![
            card("GitLab work", "ssh-ed25519", &["git"], vec![work]),
            card("laptop", "ssh-ed25519", &[], vec![]),
            card(
                "YubiKey",
                "sk-ssh-ed25519@openssh.com",
                &["ssh", "sign"],
                vec![],
            ),
            card("old", "ssh-rsa", &["Backups"], vec![]),
        ];
        let labels = |q: &str| -> Vec<String> {
            filter(&keys, q, &tags)
                .into_iter()
                .map(|k| k.label)
                .collect()
        };
        assert_eq!(labels("use:git"), vec!["GitLab work"]);
        assert_eq!(labels("use:ssh"), vec!["laptop", "YubiKey"]);
        assert_eq!(labels("use:signing"), vec!["YubiKey"]);
        assert_eq!(labels("use:backups"), vec!["old"]);
        assert_eq!(labels("tag:work"), vec!["GitLab work"]);
        assert_eq!(labels("#work"), vec!["GitLab work"]);
        assert_eq!(labels("type:sk"), vec!["YubiKey"]);
        assert_eq!(labels("type:rsa"), vec!["old"]);
        assert_eq!(labels("lap"), vec!["laptop"]);
        assert_eq!(labels("work use:git"), vec!["GitLab work"]);
        assert!(labels("use:git type:rsa").is_empty());
    }

    #[test]
    fn grouping() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let tags = vec![
            (a, "alpha".to_string(), Some("#112233".to_string())),
            (b, "beta".to_string(), None),
        ];
        let keys = vec![
            card("custom", "ssh-ed25519", &["Backups"], vec![b]),
            card("sign", "ssh-ed25519", &["sign", "ssh"], vec![]),
            card("login", "ssh-ed25519", &[], vec![a, b]),
            card("yubi", "sk-ssh-ed25519@openssh.com", &[], vec![]),
        ];
        let by_use = group(&keys, GroupBy::Use, &tags);
        let titles: Vec<&str> = by_use.iter().map(|g| g.title.as_str()).collect();
        assert_eq!(titles, vec!["SSH login", "Signing", "Backups"]);
        assert_eq!(by_use[0].ids.len(), 2);

        let by_tag = group(&keys, GroupBy::Tag, &tags);
        let titles: Vec<&str> = by_tag.iter().map(|g| g.title.as_str()).collect();
        assert_eq!(titles, vec!["#alpha", "#beta", "No tag"]);
        assert_eq!(by_tag[0].color.as_deref(), Some("#112233"));

        let by_type = group(&keys, GroupBy::Type, &tags);
        assert_eq!(by_type[0].title, "Security keys");
        assert_eq!(by_type[1].ids.len(), 3);

        assert_eq!(group(&keys, GroupBy::None, &tags)[0].ids.len(), 4);
        assert!(group(&[], GroupBy::Use, &tags).is_empty());
    }

    #[test]
    fn view_groups_matches_and_counts_all() {
        let (s, v) = store();
        let a = key(&s, v, "alpha");
        key(&s, v, "beta");
        let t = tag(&s, v, "work");
        organize(
            &s,
            a,
            &KeyOrganizeForm {
                uses: vec!["git".into()],
                tag_ids: vec![t],
                ..Default::default()
            },
        )
        .unwrap();
        let all = view(&s, Some(v), "", GroupBy::Use).unwrap();
        assert_eq!(all.matched, 2);
        assert_eq!(all.groups.len(), 2);
        let some = view(&s, Some(v), "#work", GroupBy::Tag).unwrap();
        assert_eq!(some.matched, 1);
        assert_eq!(some.groups[0].title, "#work");
        assert_eq!(some.uses[1].count, 1);
    }

    #[test]
    fn badges_and_counts() {
        let keys = vec![
            card("a", "ssh-ed25519", &[], vec![]),
            card("b", "ecdsa-sha2-nistp384", &["sign", "Backups"], vec![]),
            card("c", "ssh-rsa", &["backups"], vec![]),
        ];
        assert_eq!(type_badge(&keys[0]), "ED");
        assert_eq!(type_badge(&keys[1]), "P384");
        assert_eq!(type_badge(&keys[2]), "RSA");
        let counts = use_counts(&keys);
        assert_eq!((counts[0].value.as_str(), counts[0].count), ("ssh", 1));
        assert_eq!((counts[2].label.as_str(), counts[2].count), ("Signing", 1));
        let last = counts.last().unwrap();
        assert_eq!((last.count, last.builtin), (2, false));
    }
}
