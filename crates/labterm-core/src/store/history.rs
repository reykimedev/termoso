//! Command / connection history (autocomplete, "recent" list). Stored
//! encrypted like entities; synced through `/history/*` when signed in.

use std::collections::HashMap;

use labterm_crypto::aead::{self, Aad};
use labterm_proto::sync::{HistoryEntry, HistoryKind};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{EntityFilter, Store, parse_time, parse_uuid};
use crate::error::{CoreError, Result};
use crate::model::{Host, Payload};

/// A shell command the user typed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CommandHistory {
    /// Host it was typed on (`None` for local terminal).
    pub host_id: Option<Uuid>,
    /// The command line.
    pub command: String,
}

/// A connection attempt: one that was made, or one that failed before the
/// session opened (`failure` set, `duration_secs` = 0). Connection
/// metadata only: never session content, secrets or key material.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionHistory {
    /// Host (if it was a saved host).
    pub host_id: Option<Uuid>,
    /// Label shown in "recent".
    pub label: String,
    /// `user@address:port`.
    pub target: String,
    /// Protocol (`ssh`, `sftp`, `telnet`, `local`, `serial`).
    pub protocol: String,
    /// Seconds the session lasted (`None` while open).
    pub duration_secs: Option<u64>,
    /// Ended with an error.
    pub error: Option<String>,
    /// Milliseconds from starting to connect until the session opened (or
    /// the attempt failed). Missing in records from older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<u64>,
    /// Which way it went: `direct`, `lan` (a VPN host reached on its LAN),
    /// `vpn` or `jump`. Missing when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The VPN network's name, or the jump hosts in order, for `path`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
    /// Why it failed, from [`failure_reason`]; `None` when it didn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    /// Name of the identity or key used to sign in (never key material).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

impl ConnectionHistory {
    /// Fill in how a saved host's connection went (`path`, `via`) and which
    /// login it used (`identity`). `reached_on_lan`: a host on a VPN network
    /// with "connect directly on the LAN" was reached on its LAN address
    /// (the SSH client's peer address is set).
    pub fn with_route(mut self, r: &crate::model::ResolvedHost, reached_on_lan: bool) -> Self {
        let (path, via) = if !r.chain.is_empty() {
            (
                "jump",
                r.chain.iter().map(|h| h.data.label.clone()).collect(),
            )
        } else if r.gateway_id.is_some() {
            ("gateway", Vec::new())
        } else if let Some(t) = &r.transport {
            let path = if reached_on_lan { "lan" } else { "vpn" };
            (path, vec![t.data.label.clone()])
        } else if r.proxy.is_some() {
            ("proxy", Vec::new())
        } else {
            ("direct", Vec::new())
        };
        self.path = Some(path.to_owned());
        self.via = via;
        self.identity = r
            .key
            .as_ref()
            .map(|k| k.data.label.clone())
            .or_else(|| r.identity.as_ref().map(|i| i.data.label.clone()))
            .filter(|l| !l.trim().is_empty());
        self
    }
}

/// How long connection records are kept: 30 days, and at most
/// [`CONNECTION_LOG_MAX`] of them per device (Mike, 2026-12-01).
pub const CONNECTION_LOG_DAYS: i64 = 30;
/// Most connection records kept per device.
pub const CONNECTION_LOG_MAX: usize = 10_000;

/// Failure reasons, a fixed list the UI can filter on (the raw text stays
/// in `error`).
pub const FAILURE_REASONS: &[&str] = &[
    "dns",
    "refused",
    "unreachable",
    "timeout",
    "host_key",
    "auth",
    "vpn",
    "closed",
    "cancelled",
    "other",
];

/// Sort a failed attempt into one of [`FAILURE_REASONS`], from the error's
/// kind (`CoreError::kind`, or the shells' own kinds) and its text.
pub fn failure_reason(kind: &str, message: &str) -> &'static str {
    match kind {
        "host_key_rejected" | "host_key" | "certificate_rejected" => return "host_key",
        "auth_failed" | "auth" | "wrong_password" | "credential_not_linked" => return "auth",
        "cancelled" | "needs_user" => return "cancelled",
        "closed" => return "closed",
        "transport" | "vpn" | "vpn_sign_in" => return "vpn",
        _ => {}
    }
    let m = message.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|n| m.contains(n));
    if has(&[
        "failed to lookup",
        "name or service not known",
        "nodename nor servname",
        "no such host",
        "dns",
        "could not resolve",
        "no address",
    ]) {
        "dns"
    } else if has(&["timed out", "timeout", "deadline"]) {
        "timeout"
    } else if has(&["refused"]) {
        "refused"
    } else if has(&["unreachable", "no route", "network is down", "host is down"]) {
        "unreachable"
    } else if has(&["host key", "hostkey"]) {
        "host_key"
    } else if has(&["auth", "permission denied", "password"]) {
        "auth"
    } else if has(&[
        "closed",
        "reset by peer",
        "broken pipe",
        "disconnect",
        "eof",
    ]) {
        "closed"
    } else {
        "other"
    }
}

/// Decrypted history record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryItem<T> {
    /// Id.
    pub id: Uuid,
    /// When.
    #[serde(with = "labterm_proto::timestamp::serde")]
    pub created_at: OffsetDateTime,
    /// Payload.
    pub data: T,
}

/// A past connection attributed to the vault its saved host lives in today.
/// History itself is device-wide, so "recent" lists must filter on this
/// rather than show every vault's connections to whoever is looking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConnection {
    /// The record.
    #[serde(flatten)]
    pub item: HistoryItem<ConnectionHistory>,
    /// Vault of the saved host, locked or not. `None` for quick connects,
    /// local shells and hosts that no longer exist: those belong to the
    /// local vault only.
    pub vault_id: Option<Uuid>,
}

fn kind_str(k: HistoryKind) -> &'static str {
    match k {
        HistoryKind::Command => "command",
        HistoryKind::Connection => "connection",
    }
}

fn parse_kind(s: &str) -> Result<HistoryKind> {
    Ok(match s {
        "command" => HistoryKind::Command,
        "connection" => HistoryKind::Connection,
        other => return Err(CoreError::Invalid(format!("history kind {other}"))),
    })
}

fn aad(kind: HistoryKind, id: Uuid) -> Aad {
    Aad::label(&["history", kind_str(kind), &id.to_string()])
}

impl Store {
    /// Vault whose key protects history: the personal vault when signed in,
    /// otherwise the local vault.
    fn history_vault(&self) -> Result<Uuid> {
        if let Some(p) = self.personal_vault()?
            && p.unlocked
        {
            return Ok(p.id);
        }
        Ok(self.local_vault()?.id)
    }

    fn record_history<T: Serialize>(&self, kind: HistoryKind, data: &T) -> Result<Uuid> {
        let vault_id = self.history_vault()?;
        let key = self.vault_key(vault_id)?;
        let key_version = self.vault(vault_id)?.key_version;
        let id = Uuid::new_v4();
        let ct = aead::encrypt_str(&key, &aad(kind, id), &serde_json::to_string(data)?)?;
        let dirty = self.vault(vault_id)?.kind.is_synced();
        self.conn().execute(
            "INSERT INTO history (id, kind, vault_id, data, key_version, created_at, seq, deleted, dirty)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7)",
            params![
                id.to_string(),
                kind_str(kind),
                vault_id.to_string(),
                ct,
                key_version,
                labterm_proto::timestamp::to_rfc3339(OffsetDateTime::now_utc()),
                dirty
            ],
        )?;
        Ok(id)
    }

    /// Record a command.
    pub fn record_command(&self, data: &CommandHistory) -> Result<Uuid> {
        if data.command.trim().is_empty() {
            return Err(CoreError::Invalid("empty command".into()));
        }
        self.record_history(HistoryKind::Command, data)
    }

    /// Record a connection. Prunes old records first (see
    /// [`Store::prune_connections`]); a failed prune doesn't stop the record.
    pub fn record_connection(&self, data: &ConnectionHistory) -> Result<Uuid> {
        let _ = self.prune_connections(OffsetDateTime::now_utc());
        self.record_history(HistoryKind::Connection, data)
    }

    /// Drop connection records older than [`CONNECTION_LOG_DAYS`] and all but
    /// the newest [`CONNECTION_LOG_MAX`]. Synced rows become tombstones like
    /// any delete. Returns how many went.
    pub fn prune_connections(&self, now: OffsetDateTime) -> Result<usize> {
        let cutoff =
            labterm_proto::timestamp::to_rfc3339(now - time::Duration::days(CONNECTION_LOG_DAYS));
        // Ordered like `list_history`: RFC 3339 UTC strings sort by time.
        let old = "SELECT id FROM history WHERE kind = 'connection' AND deleted = 0 AND (
                created_at < ?1 OR id NOT IN (
                    SELECT id FROM history WHERE kind = 'connection' AND deleted = 0
                    ORDER BY created_at DESC LIMIT ?2))";
        let conn = self.conn();
        let max = CONNECTION_LOG_MAX as i64;
        let tombstoned = conn.execute(
            &format!(
                "UPDATE history SET deleted = 1, dirty = 1, data = '' WHERE seq > 0 AND id IN ({old})"
            ),
            params![cutoff, max],
        )?;
        let dropped = conn.execute(
            &format!("DELETE FROM history WHERE seq = 0 AND id IN ({old})"),
            params![cutoff, max],
        )?;
        Ok(tombstoned + dropped)
    }

    /// The connection log as JSON lines, oldest first, for a log file or a
    /// download: one object per attempt with its time, host, target,
    /// protocol, path, timings and failure. Metadata only.
    pub fn connections_jsonl(&self) -> Result<String> {
        let mut items = self.connections(CONNECTION_LOG_MAX)?;
        items.reverse();
        let mut out = String::new();
        for i in items {
            let line = serde_json::json!({
                "time": labterm_proto::timestamp::to_rfc3339(i.created_at),
                "id": i.id,
                "host_id": i.data.host_id,
                "label": i.data.label,
                "target": i.data.target,
                "protocol": i.data.protocol,
                "ok": i.data.failure.is_none() && i.data.error.is_none(),
                "connect_ms": i.data.connect_ms,
                "duration_secs": i.data.duration_secs,
                "path": i.data.path,
                "via": i.data.via,
                "identity": i.data.identity,
                "failure": i.data.failure,
                "error": i.data.error,
            });
            out.push_str(&serde_json::to_string(&line)?);
            out.push('\n');
        }
        Ok(out)
    }

    fn list_history<T: serde::de::DeserializeOwned>(
        &self,
        kind: HistoryKind,
        limit: usize,
    ) -> Result<Vec<HistoryItem<T>>> {
        let rows: Vec<(String, String, String, String)> = {
            let conn = self.conn();
            let mut st = conn.prepare(
                "SELECT id, vault_id, data, created_at FROM history
                 WHERE kind = ?1 AND deleted = 0 ORDER BY created_at DESC LIMIT ?2",
            )?;
            st.query_map(params![kind_str(kind), limit as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut out = Vec::with_capacity(rows.len());
        for (id, vault_id, data, created_at) in rows {
            let id = parse_uuid(&id)?;
            let Ok(key) = self.vault_key(parse_uuid(&vault_id)?) else {
                continue;
            };
            let pt = aead::decrypt_str(&key, &aad(kind, id), &data)?;
            out.push(HistoryItem {
                id,
                created_at: parse_time(&created_at)?,
                data: serde_json::from_str(&pt)?,
            });
        }
        Ok(out)
    }

    /// Replace a connection record (duration / error once the session ends).
    pub fn update_connection(&self, id: Uuid, data: &ConnectionHistory) -> Result<()> {
        let (vault_id, key_version): (String, i32) = self
            .conn()
            .query_row(
                "SELECT vault_id, key_version FROM history WHERE id = ?1 AND kind = 'connection' AND deleted = 0",
                params![id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("connection {id}")))?;
        let vault_id = parse_uuid(&vault_id)?;
        let key = self.vault_key(vault_id)?;
        let ct = aead::encrypt_str(
            &key,
            &aad(HistoryKind::Connection, id),
            &serde_json::to_string(data)?,
        )?;
        let dirty = self.vault(vault_id)?.kind.is_synced();
        self.conn().execute(
            "UPDATE history SET data = ?2, key_version = ?3, dirty = ?4 WHERE id = ?1",
            params![id.to_string(), ct, key_version, dirty],
        )?;
        Ok(())
    }

    /// Most recent commands.
    pub fn commands(&self, limit: usize) -> Result<Vec<HistoryItem<CommandHistory>>> {
        self.list_history(HistoryKind::Command, limit)
    }

    /// Most recent connections.
    pub fn connections(&self, limit: usize) -> Result<Vec<HistoryItem<ConnectionHistory>>> {
        self.list_history(HistoryKind::Connection, limit)
    }

    /// Most recent connections with the vault each belongs to. Hosts are
    /// resolved from entity rows without decrypting, so a host in a locked
    /// vault is still attributed to that vault instead of falling back to
    /// local.
    pub fn connections_by_vault(&self, limit: usize) -> Result<Vec<VaultConnection>> {
        let host_vaults: HashMap<Uuid, Uuid> = self
            .rows(&EntityFilter {
                vault_id: None,
                kind: Some(Host::KIND.to_string()),
                include_deleted: false,
            })?
            .into_iter()
            .map(|r| (r.id, r.vault_id))
            .collect();
        Ok(self
            .connections(limit)?
            .into_iter()
            .map(|item| VaultConnection {
                vault_id: item
                    .data
                    .host_id
                    .and_then(|id| host_vaults.get(&id).copied()),
                item,
            })
            .collect())
    }

    /// Distinct commands matching a prefix, most recent first (autocomplete).
    pub fn complete_command(&self, prefix: &str, limit: usize) -> Result<Vec<String>> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for item in self.commands(2000)? {
            if item.data.command.starts_with(prefix) && seen.insert(item.data.command.clone()) {
                out.push(item.data.command);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Delete one history row. A synced row becomes a tombstone.
    pub fn delete_history(&self, id: Uuid) -> Result<()> {
        let conn = self.conn();
        let id = id.to_string();
        conn.execute(
            "UPDATE history SET deleted = 1, dirty = 1, data = '' WHERE id = ?1 AND seq > 0",
            [&id],
        )?;
        conn.execute("DELETE FROM history WHERE id = ?1 AND seq = 0", [&id])?;
        Ok(())
    }

    /// Delete all history of a kind (or all). Synced rows become tombstones.
    pub fn clear_history(&self, kind: Option<HistoryKind>) -> Result<()> {
        let conn = self.conn();
        let filter = kind
            .map(|k| format!(" AND kind = '{}'", kind_str(k)))
            .unwrap_or_default();
        conn.execute(
            &format!("UPDATE history SET deleted = 1, dirty = 1, data = '' WHERE seq > 0{filter}"),
            [],
        )?;
        conn.execute(&format!("DELETE FROM history WHERE seq = 0{filter}"), [])?;
        Ok(())
    }

    /// Rows to push (`dirty = 1`) as wire entries.
    pub fn dirty_history(&self) -> Result<Vec<HistoryEntry>> {
        let conn = self.conn();
        let mut st = conn.prepare(
            "SELECT id, kind, data, key_version, created_at, seq, deleted FROM history WHERE dirty = 1",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i32>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, bool>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (id, kind, data, key_version, created_at, seq, deleted) = r?;
            out.push(HistoryEntry {
                id: parse_uuid(&id)?,
                kind: parse_kind(&kind)?,
                data,
                key_version,
                created_at: parse_time(&created_at)?,
                seq,
                deleted,
            });
        }
        Ok(out)
    }

    /// Mark pushed history rows clean.
    pub fn mark_history_pushed(&self, ids: &[Uuid], seq: i64) -> Result<()> {
        let conn = self.conn();
        for id in ids {
            conn.execute(
                "UPDATE history SET dirty = 0, seq = CASE WHEN seq = 0 THEN ?2 ELSE seq END WHERE id = ?1",
                params![id.to_string(), seq],
            )?;
        }
        conn.execute("DELETE FROM history WHERE deleted = 1 AND dirty = 0", [])?;
        Ok(())
    }

    /// Apply entries pulled from the server (personal vault key). Echoes of
    /// rows this device already holds at the same sequence are skipped;
    /// returns how many rows actually changed.
    pub fn apply_remote_history(&self, entries: &[HistoryEntry]) -> Result<usize> {
        let Some(personal) = self.personal_vault()? else {
            return Ok(0);
        };
        let conn = self.conn();
        let mut applied = 0;
        for e in entries {
            let known: Option<i64> = conn
                .query_row(
                    "SELECT seq FROM history WHERE id = ?1 AND dirty = 0",
                    params![e.id.to_string()],
                    |r| r.get(0),
                )
                .optional()?;
            if e.deleted {
                applied += conn.execute(
                    "DELETE FROM history WHERE id = ?1",
                    params![e.id.to_string()],
                )?;
                continue;
            }
            if known == Some(e.seq) {
                continue;
            }
            applied += conn.execute(
                "INSERT INTO history (id, kind, vault_id, data, key_version, created_at, seq, deleted, dirty)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0)
                 ON CONFLICT(id) DO UPDATE SET data = excluded.data, key_version = excluded.key_version,
                   seq = excluded.seq, deleted = 0, dirty = 0",
                params![
                    e.id.to_string(),
                    kind_str(e.kind),
                    personal.id.to_string(),
                    e.data,
                    e.key_version,
                    labterm_proto::timestamp::to_rfc3339(e.created_at),
                    e.seq
                ],
            )?;
        }
        Ok(applied)
    }

    /// Move local-vault history into the personal vault after sign-in so it
    /// starts syncing (re-encrypts with the personal key).
    pub fn adopt_local_history(&self) -> Result<usize> {
        let Some(personal) = self.personal_vault()? else {
            return Ok(0);
        };
        let local = self.local_vault()?;
        let (lk, pk) = (self.vault_key(local.id)?, self.vault_key(personal.id)?);
        let rows: Vec<(String, String, String)> = {
            let conn = self.conn();
            let mut st = conn.prepare(
                "SELECT id, kind, data FROM history WHERE vault_id = ?1 AND deleted = 0",
            )?;
            st.query_map(params![local.id.to_string()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let conn = self.conn();
        for (id, kind, data) in &rows {
            let uid = parse_uuid(id)?;
            let k = parse_kind(kind)?;
            let pt = aead::decrypt_str(&lk, &aad(k, uid), data)?;
            let ct = aead::encrypt_str(&pk, &aad(k, uid), &pt)?;
            conn.execute(
                "UPDATE history SET vault_id = ?2, data = ?3, key_version = ?4, dirty = 1 WHERE id = ?1",
                params![id, personal.id.to_string(), ct, personal.key_version],
            )?;
        }
        Ok(rows.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::LocalVaultKind;
    use labterm_crypto::keys::SymmetricKey;
    use labterm_proto::entities::SyncEntity;
    use labterm_proto::vault::VaultRole;

    #[test]
    fn commands_and_autocomplete() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        for c in ["ls -la", "git status", "git push", "ls"] {
            s.record_command(&CommandHistory {
                host_id: None,
                command: c.into(),
            })
            .unwrap();
        }
        assert!(
            s.record_command(&CommandHistory {
                host_id: None,
                command: "  ".into()
            })
            .is_err()
        );
        let all = s.commands(10).unwrap();
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].data.command, "ls");
        let git = s.complete_command("git", 10).unwrap();
        assert_eq!(git, vec!["git push", "git status"]);
        assert!(
            s.dirty_history().unwrap().is_empty(),
            "local vault never syncs"
        );
        s.delete_history(all[0].id).unwrap();
        let rest = s.commands(10).unwrap();
        assert_eq!(rest.len(), 3);
        assert!(rest.iter().all(|i| i.id != all[0].id));
        s.clear_history(Some(HistoryKind::Command)).unwrap();
        assert!(s.commands(10).unwrap().is_empty());
    }

    #[test]
    fn connections_recorded() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        s.record_connection(&ConnectionHistory {
            host_id: None,
            label: "quick".into(),
            target: "root@1.2.3.4:22".into(),
            protocol: "ssh".into(),
            duration_secs: Some(3),
            error: None,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.connections(5).unwrap()[0].data.target, "root@1.2.3.4:22");
    }

    #[test]
    fn connections_are_attributed_to_the_hosts_current_vault() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let local = s.local_vault().unwrap().id;
        let team = Uuid::new_v4();
        s.upsert_vault(
            team,
            LocalVaultKind::Team,
            "Team",
            Some(Uuid::new_v4()),
            VaultRole::Manager,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        let local_host = s.insert(local, &Host::default()).unwrap();
        let team_host = s.insert(team, &Host::default()).unwrap();
        let record = |host_id: Option<Uuid>| {
            s.record_connection(&ConnectionHistory {
                host_id,
                label: "h".into(),
                target: "t".into(),
                protocol: "ssh".into(),
                duration_secs: None,
                error: None,
                ..Default::default()
            })
            .unwrap()
        };
        record(Some(local_host));
        record(Some(team_host));
        record(None);
        let gone = record(Some(Uuid::new_v4()));
        let by_vault = |vault_id: Option<Uuid>| {
            s.connections_by_vault(10)
                .unwrap()
                .into_iter()
                .filter(|c| c.vault_id == vault_id)
                .map(|c| c.item.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(by_vault(Some(team)).len(), 1);
        assert_eq!(by_vault(Some(local)).len(), 1);
        assert!(by_vault(None).contains(&gone));
        assert_eq!(by_vault(None).len(), 2);
    }

    #[test]
    fn connections_of_a_locked_vault_stay_in_that_vault() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let team = Uuid::new_v4();
        s.upsert_vault(
            team,
            LocalVaultKind::Team,
            "Team",
            Some(Uuid::new_v4()),
            VaultRole::Editor,
            None,
            1,
        )
        .unwrap();
        let host_id = Uuid::new_v4();
        s.apply_remote(&SyncEntity {
            secret_rotated_at: None,
            id: host_id,
            kind: Host::KIND.into(),
            vault_id: team,
            version: 1,
            seq: 1,
            deleted: false,
            key_version: 1,
            data: "opaque".into(),
            updated_at: OffsetDateTime::now_utc(),
            updated_by_device: None,
            updated_by_user: None,
        })
        .unwrap();
        assert!(s.list::<Host>(None).unwrap().is_empty(), "vault is locked");
        s.record_connection(&ConnectionHistory {
            host_id: Some(host_id),
            label: "h".into(),
            target: "t".into(),
            protocol: "ssh".into(),
            duration_secs: None,
            error: None,
            ..Default::default()
        })
        .unwrap();
        let all = s.connections_by_vault(10).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].vault_id, Some(team));
        assert_eq!(all[0].item.data.host_id, Some(host_id));
    }

    #[test]
    fn synced_history_is_pushed_once_and_echoes_are_skipped() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let vid = Uuid::new_v4();
        s.upsert_vault(
            vid,
            LocalVaultKind::Personal,
            "Personal",
            None,
            VaultRole::Manager,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        let id = s
            .record_command(&CommandHistory {
                host_id: None,
                command: "uptime".into(),
            })
            .unwrap();
        let dirty = s.dirty_history().unwrap();
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].id, id);

        s.mark_history_pushed(&[id], 5).unwrap();
        assert!(s.dirty_history().unwrap().is_empty());

        // The server echoes our own row back: nothing changes locally.
        let echo = HistoryEntry {
            seq: 5,
            ..dirty[0].clone()
        };
        assert_eq!(
            s.apply_remote_history(std::slice::from_ref(&echo)).unwrap(),
            0
        );

        // A peer's row and a tombstone do count.
        let peer_id = Uuid::new_v4();
        let peer = CommandHistory {
            host_id: None,
            command: "df -h".into(),
        };
        let other = HistoryEntry {
            id: peer_id,
            seq: 6,
            data: aead::encrypt_str(
                &s.vault_key(vid).unwrap(),
                &aad(HistoryKind::Command, peer_id),
                &serde_json::to_string(&peer).unwrap(),
            )
            .unwrap(),
            ..echo.clone()
        };
        assert_eq!(s.apply_remote_history(&[other]).unwrap(), 1);
        assert_eq!(s.commands(10).unwrap().len(), 2);
        let gone = HistoryEntry {
            seq: 7,
            deleted: true,
            ..echo
        };
        assert_eq!(s.apply_remote_history(&[gone]).unwrap(), 1);
        assert_eq!(s.commands(10).unwrap().len(), 1);
    }

    #[test]
    fn failure_reasons_from_kind_and_text() {
        assert_eq!(failure_reason("host_key_rejected", ""), "host_key");
        assert_eq!(failure_reason("auth_failed", "whatever"), "auth");
        assert_eq!(failure_reason("cancelled", ""), "cancelled");
        assert_eq!(failure_reason("transport", "sign-in needed"), "vpn");
        assert_eq!(
            failure_reason(
                "ssh",
                "failed to lookup address information: Name or service not known"
            ),
            "dns"
        );
        assert_eq!(
            failure_reason("io", "Connection refused (os error 111)"),
            "refused"
        );
        assert_eq!(failure_reason("ssh", "connection timed out"), "timeout");
        assert_eq!(
            failure_reason("io", "No route to host (os error 113)"),
            "unreachable"
        );
        assert_eq!(failure_reason("ssh", "Connection reset by peer"), "closed");
        assert_eq!(failure_reason("ssh", "something new"), "other");
        for k in ["host_key", "auth", "dns", "other"] {
            assert!(FAILURE_REASONS.contains(&k));
        }
    }

    fn attempt(label: &str, failure: Option<&str>) -> ConnectionHistory {
        ConnectionHistory {
            label: label.into(),
            target: format!("admin@{label}.example.com:22"),
            protocol: "ssh".into(),
            duration_secs: failure.map(|_| 0),
            error: failure.map(|f| format!("raw {f}")),
            connect_ms: Some(42),
            path: Some("jump".into()),
            via: vec!["bastion.example.com".into()],
            failure: failure.map(str::to_owned),
            identity: Some("ops key".into()),
            ..Default::default()
        }
    }

    #[test]
    fn connection_log_round_trips_new_fields_and_reads_old_records() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        s.record_connection(&attempt("nas", Some("auth"))).unwrap();
        let got = &s.connections(10).unwrap()[0].data;
        assert_eq!(got.failure.as_deref(), Some("auth"));
        assert_eq!(got.connect_ms, Some(42));
        assert_eq!(got.via, vec!["bastion.example.com".to_string()]);
        // A record written by an older version has none of the new fields.
        let old: ConnectionHistory = serde_json::from_str(
            r#"{"host_id":null,"label":"a","target":"a","protocol":"ssh","duration_secs":5,"error":null}"#,
        )
        .unwrap();
        assert_eq!(old.connect_ms, None);
        assert!(old.via.is_empty());
    }

    #[test]
    fn connection_log_export_is_jsonl_oldest_first_with_metadata_only() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        s.record_connection(&attempt("first", None)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        s.record_connection(&attempt("second", Some("timeout")))
            .unwrap();
        let out = s.connections_jsonl().unwrap();
        let lines: Vec<serde_json::Value> = out
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["label"], "first");
        assert_eq!(lines[0]["ok"], true);
        assert_eq!(lines[1]["failure"], "timeout");
        assert_eq!(lines[1]["ok"], false);
        let keys: Vec<_> = lines[1].as_object().unwrap().keys().cloned().collect();
        for k in &keys {
            assert!(
                [
                    "time",
                    "id",
                    "host_id",
                    "label",
                    "target",
                    "protocol",
                    "ok",
                    "connect_ms",
                    "duration_secs",
                    "path",
                    "via",
                    "identity",
                    "failure",
                    "error",
                ]
                .contains(&k.as_str()),
                "unexpected field {k}"
            );
        }
    }

    #[test]
    fn connection_log_prunes_by_age() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        s.record_connection(&attempt("a", None)).unwrap();
        s.record_connection(&attempt("b", None)).unwrap();
        assert_eq!(s.prune_connections(OffsetDateTime::now_utc()).unwrap(), 0);
        let later = OffsetDateTime::now_utc() + time::Duration::days(CONNECTION_LOG_DAYS + 1);
        assert_eq!(s.prune_connections(later).unwrap(), 2);
        assert!(s.connections(10).unwrap().is_empty());
    }
}
