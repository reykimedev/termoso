//! Projects: folders on hosts where Claude Code runs ([`Project`] entities, docs/CLAUDE_CODE.md).
//!
//! A project names a host and a folder. Labterm lists the Claude Code sessions working in it
//! with one read-only exec ([`labterm_agent::claude_code`]) and opens them in a terminal; the
//! conversations stay on the host and nothing about them is stored in the vault.

use std::time::Duration;

use labterm_agent::claude_code::{self, HostState, Session};
use labterm_core::model::{Entity, Host, Project};
use labterm_core::ssh::SshClient;
use labterm_core::store::Store;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};

/// A project as lists show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectCard {
    pub id: Uuid,
    pub vault_id: Uuid,
    /// The stored label, or the folder's last part when it has none.
    pub label: String,
    pub host_id: Uuid,
    /// The host's label (its address when unlabelled); `None` when the host is gone.
    pub host_label: Option<String>,
    pub path: String,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
    pub sort_order: i32,
}

/// What the editor sends.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectForm {
    pub id: Option<Uuid>,
    pub label: String,
    pub host_id: Option<Uuid>,
    pub path: String,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub notes: String,
}

/// Sessions of one project, with what its host has installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectSessions {
    pub project_id: Uuid,
    /// `tmux -V`; `None` = tmux is missing and sessions cannot be started.
    pub tmux: Option<String>,
    /// `claude --version`; `None` = Claude Code is missing.
    pub claude: Option<String>,
    pub sessions: Vec<Session>,
}

impl ProjectSessions {
    pub fn from_state(project_id: Uuid, path: &str, st: &HostState) -> Self {
        Self {
            project_id,
            tmux: st.tmux.clone(),
            claude: st.claude.clone(),
            sessions: st.in_project(path),
        }
    }
}

fn host_label(store: &Store, id: Uuid) -> Option<String> {
    let h = store.get::<Host>(id).ok().flatten()?;
    Some(if h.data.label.is_empty() {
        h.data.address
    } else {
        h.data.label
    })
}

/// The label a project shows: its own, else the folder's last part.
pub fn display_label(p: &Project) -> String {
    if !p.label.trim().is_empty() {
        return p.label.trim().to_owned();
    }
    let path = p.path.trim().trim_end_matches('/');
    match path.rsplit('/').next() {
        Some(last) if !last.is_empty() => last.to_owned(),
        _ => p.path.trim().to_owned(),
    }
}

fn card(store: &Store, e: &Entity<Project>) -> ProjectCard {
    let d = &e.data;
    ProjectCard {
        id: e.id,
        vault_id: e.vault_id,
        label: display_label(d),
        host_id: d.host_id,
        host_label: host_label(store, d.host_id),
        path: d.path.clone(),
        icon: d.icon.clone(),
        color: d.color.clone(),
        notes: d.notes.clone(),
        sort_order: d.sort_order,
    }
}

/// Projects in the unlocked vaults (or one vault), by label.
pub fn list(store: &Store, vault_id: Option<Uuid>) -> Result<Vec<ProjectCard>> {
    let mut all = Vec::new();
    match vault_id {
        Some(v) => all.extend(store.list::<Project>(Some(v))?),
        None => {
            for v in store.vaults()? {
                if v.unlocked {
                    all.extend(store.list::<Project>(Some(v.id))?);
                }
            }
        }
    }
    let mut cards: Vec<_> = all.iter().map(|e| card(store, e)).collect();
    cards.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(cards)
}

pub fn get(store: &Store, id: Uuid) -> Result<ProjectCard> {
    Ok(card(store, &store.require::<Project>(id)?))
}

fn opt(s: &Option<String>) -> Option<String> {
    s.as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// Add or edit a project. A new project lives in its host's vault, so everyone who can open
/// the host sees it; an edit may move it to another host of the same vault only.
pub fn save(store: &Store, form: &ProjectForm) -> Result<ProjectCard> {
    let host_id = form
        .host_id
        .ok_or_else(|| ClientError::invalid("Pick the host the project is on."))?;
    let host = store.require::<Host>(host_id)?;
    claude_code::check_path(&form.path).map_err(|e| ClientError::invalid(e.to_string()))?;
    if form.label.len() > 200 || form.notes.len() > 64 * 1024 {
        return Err(ClientError::invalid("The label or the notes are too long."));
    }
    let apply = |d: &mut Project| {
        d.label = form.label.trim().to_owned();
        d.host_id = host_id;
        d.path = form.path.trim().to_owned();
        d.icon = opt(&form.icon);
        d.color = opt(&form.color);
        d.notes = form.notes.clone();
    };
    let id = match form.id {
        Some(id) => {
            let existing = store.require::<Project>(id)?;
            if existing.vault_id != host.vault_id {
                return Err(ClientError::invalid(
                    "A project stays in its vault: pick a host from the same vault.",
                ));
            }
            let mut d = existing.data.clone();
            apply(&mut d);
            store.update(id, &d)?;
            id
        }
        None => {
            let mut d = Project::default();
            apply(&mut d);
            store.insert(host.vault_id, &d)?
        }
    };
    get(store, id)
}

pub fn delete(store: &Store, id: Uuid) -> Result<()> {
    store.require::<Project>(id)?;
    store.delete(id)?;
    Ok(())
}

/// Run the read-only list script on `client` (connected to the project's host).
pub async fn read_host(client: &SshClient) -> Result<HostState> {
    let out = client
        .exec_limited(
            &claude_code::list_script(),
            claude_code::MAX_OUTPUT,
            Duration::from_secs(claude_code::LIST_TIMEOUT_SECS),
        )
        .await?;
    if out.timed_out {
        return Err(ClientError::invalid(format!(
            "The host did not list its sessions within {} seconds.",
            claude_code::LIST_TIMEOUT_SECS
        )));
    }
    Ok(claude_code::parse_list(&String::from_utf8_lossy(
        &out.stdout,
    )))
}

/// What to type into a new terminal on the project's host to start a Claude Code session.
/// `nonce` is a random number the app draws for the tmux session name.
pub fn start_command(store: &Store, project_id: Uuid, nonce: u32) -> Result<String> {
    let p = store.require::<Project>(project_id)?;
    let name = claude_code::session_name(&display_label(&p.data), nonce);
    claude_code::start_command(&p.data.path, &name).map_err(|e| ClientError::invalid(e.to_string()))
}

/// What to type to open `session`.
pub fn attach_command(session: &Session) -> Result<String> {
    claude_code::attach_command(session)
        .ok_or_else(|| ClientError::invalid("This session runs in a terminal Labterm cannot open."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_core::labterm_crypto::keys::SymmetricKey;

    fn store() -> Store {
        Store::open_in_memory(SymmetricKey::generate()).unwrap()
    }

    fn host(store: &Store) -> Uuid {
        let v = store.local_vault().unwrap().id;
        store
            .insert(
                v,
                &Host {
                    label: "build".into(),
                    address: "192.0.2.10".into(),
                    ..Default::default()
                },
            )
            .unwrap()
    }

    #[test]
    fn save_list_edit_delete() {
        let s = store();
        let h = host(&s);
        let form = ProjectForm {
            host_id: Some(h),
            path: " ~/src/api/ ".into(),
            ..Default::default()
        };
        let c = save(&s, &form).unwrap();
        assert_eq!(c.label, "api");
        assert_eq!(c.path, "~/src/api/");
        assert_eq!(c.host_label.as_deref(), Some("build"));
        assert_eq!(c.vault_id, s.local_vault().unwrap().id);

        let edited = save(
            &s,
            &ProjectForm {
                id: Some(c.id),
                label: "API".into(),
                ..form.clone()
            },
        )
        .unwrap();
        assert_eq!(edited.label, "API");
        assert_eq!(list(&s, None).unwrap().len(), 1);

        let cmd = start_command(&s, c.id, 0x10).unwrap();
        assert_eq!(
            cmd,
            r#"tmux new-session -A -s 'labterm-cc-api-000010' -c "$HOME"'/src/api/' claude"#
        );
        delete(&s, c.id).unwrap();
        assert!(list(&s, None).unwrap().is_empty());
    }

    #[test]
    fn refuses_bad_input() {
        let s = store();
        let h = host(&s);
        assert!(save(&s, &ProjectForm::default()).is_err(), "no host");
        let bad = ProjectForm {
            host_id: Some(h),
            path: "relative/dir".into(),
            ..Default::default()
        };
        assert!(save(&s, &bad).is_err());
    }
}
