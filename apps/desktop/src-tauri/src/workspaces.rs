//! Workspace templates and the last open session, kept in the local store so
//! the UI can offer "Restore previous session" and reopen saved workspaces.
//! Only connection targets, layout and the shell's last reported working
//! directory / running command are stored — never terminal contents.

use serde::{Deserialize, Serialize};
use tauri::State;
use uuid::Uuid;

use crate::error::{DesktopError, Result};
use crate::sessions::OpenTarget;
use crate::state::AppState;

const META_KEY: &str = "desktop.workspaces";
const MAX_TEMPLATES: usize = 200;
const MAX_NAME: usize = 120;
const MAX_TAB_GROUPS: usize = 64;
const MAX_COLOR: usize = 32;
const MAX_SHELL_STATE: usize = 4096;

/// Split tree of a saved tab; leaves are connection targets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LayoutTemplate {
    Leaf {
        target: OpenTarget,
        /// Working directory the shell reported (OSC 7) when the layout was saved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        /// Command that was running (between the OSC 133 `C` and `D` marks) when saved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<String>,
    },
    Split {
        /// `row` | `column`.
        direction: String,
        ratio: f32,
        first: Box<LayoutTemplate>,
        second: Box<LayoutTemplate>,
    },
}

impl LayoutTemplate {
    fn leaves(&self) -> usize {
        match self {
            Self::Leaf { .. } => 1,
            Self::Split { first, second, .. } => first.leaves() + second.leaves(),
        }
    }

    fn validate(&self) -> Result<()> {
        match self {
            Self::Leaf { cwd, command, .. } => {
                let ok = |s: &Option<String>| {
                    s.as_ref()
                        .is_none_or(|s| s.len() <= MAX_SHELL_STATE && !s.contains('\0'))
                };
                if !ok(cwd) || !ok(command) {
                    return Err(DesktopError::invalid("leaf shell state is invalid"));
                }
            }
            Self::Split {
                direction,
                ratio,
                first,
                second,
            } => {
                if !matches!(direction.as_str(), "row" | "column") {
                    return Err(DesktopError::invalid(
                        "split direction must be row or column",
                    ));
                }
                if !(0.0..=1.0).contains(ratio) {
                    return Err(DesktopError::invalid("split ratio out of range"));
                }
                first.validate()?;
                second.validate()?;
            }
        }
        Ok(())
    }
}

/// A saved workspace: named layout of connections, reopened from the New Tab page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceTemplate {
    pub id: Uuid,
    pub name: String,
    /// `split` | `list`.
    pub view_mode: String,
    pub layout: LayoutTemplate,
    pub created_at: String,
    pub updated_at: String,
}

/// One tab as it was open when the app last saved its state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotTab {
    /// Workspace name; `None` for a plain session tab.
    pub name: Option<String>,
    pub view_mode: String,
    pub template_id: Option<Uuid>,
    pub layout: LayoutTemplate,
    /// Tab groups the tab was in. `None` in snapshots written before groups were
    /// kept; the frontend then puts the tab into its hosts' group and tag groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<SnapshotGroup>>,
}

/// A tab group by name and colour: ids are new on every start, names match up again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotGroup {
    pub name: String,
    pub color: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSnapshot {
    pub saved_at: String,
    pub tabs: Vec<SnapshotTab>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WorkspacesState {
    pub templates: Vec<WorkspaceTemplate>,
    pub last_session: Option<SessionSnapshot>,
}

impl WorkspacesState {
    fn validate(&self) -> Result<()> {
        if self.templates.len() > MAX_TEMPLATES {
            return Err(DesktopError::invalid("too many workspace templates"));
        }
        for t in &self.templates {
            if t.name.trim().is_empty() || t.name.chars().count() > MAX_NAME {
                return Err(DesktopError::invalid(
                    "workspace name must be 1–120 characters",
                ));
            }
            validate_view_mode(&t.view_mode)?;
            t.layout.validate()?;
        }
        if let Some(s) = &self.last_session {
            for t in &s.tabs {
                validate_view_mode(&t.view_mode)?;
                t.layout.validate()?;
                if t.layout.leaves() > 16 {
                    return Err(DesktopError::invalid("too many panes in a saved tab"));
                }
                let groups = t.groups.as_deref().unwrap_or_default();
                if groups.len() > MAX_TAB_GROUPS {
                    return Err(DesktopError::invalid("too many tab groups on a saved tab"));
                }
                for g in groups {
                    if g.name.trim().is_empty()
                        || g.name.chars().count() > MAX_NAME
                        || g.color.len() > MAX_COLOR
                    {
                        return Err(DesktopError::invalid("bad tab group on a saved tab"));
                    }
                }
            }
        }
        Ok(())
    }
}

fn validate_view_mode(mode: &str) -> Result<()> {
    if matches!(mode, "split" | "list") {
        Ok(())
    } else {
        Err(DesktopError::invalid("viewMode must be split or list"))
    }
}

pub fn load(state: &AppState) -> Result<WorkspacesState> {
    Ok(match state.store()?.secret_meta(META_KEY)? {
        Some(json) => serde_json::from_str(&json)?,
        None => WorkspacesState::default(),
    })
}

#[tauri::command]
pub fn workspaces_get(state: State<'_, AppState>) -> Result<WorkspacesState> {
    load(&state)
}

#[tauri::command]
pub fn workspaces_set(
    state: State<'_, AppState>,
    workspaces: WorkspacesState,
) -> Result<WorkspacesState> {
    workspaces.validate()?;
    state
        .store()?
        .set_secret_meta(META_KEY, &serde_json::to_string(&workspaces)?)?;
    Ok(workspaces)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(target: OpenTarget) -> LayoutTemplate {
        LayoutTemplate::Leaf {
            target,
            cwd: None,
            command: None,
        }
    }

    #[test]
    fn roundtrips_through_json_with_camel_case_keys() {
        let st = WorkspacesState {
            templates: vec![WorkspaceTemplate {
                id: Uuid::nil(),
                name: "Prod".into(),
                view_mode: "split".into(),
                layout: LayoutTemplate::Split {
                    direction: "row".into(),
                    ratio: 0.5,
                    first: Box::new(leaf(OpenTarget::Local)),
                    second: Box::new(leaf(OpenTarget::Quick {
                        address: "example.org".into(),
                        username: Some("root".into()),
                        port: None,
                        protocol: None,
                    })),
                },
                created_at: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
            }],
            last_session: Some(SessionSnapshot {
                saved_at: "2026-01-01T00:00:00Z".into(),
                tabs: vec![SnapshotTab {
                    name: None,
                    view_mode: "list".into(),
                    template_id: None,
                    layout: leaf(OpenTarget::Host {
                        host_id: Uuid::nil(),
                        vault_id: None,
                        protocol: None,
                        admin: false,
                    }),
                    groups: Some(vec![SnapshotGroup {
                        name: "web".into(),
                        color: "#4caf50".into(),
                    }]),
                }],
            }),
        };
        st.validate().unwrap();
        let json = serde_json::to_string(&st).unwrap();
        assert!(json.contains("\"viewMode\""));
        assert!(json.contains("\"lastSession\""));
        assert!(json.contains("\"host_id\""));
        let back: WorkspacesState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, st);
    }

    #[test]
    fn rejects_bad_names_and_layouts() {
        let bad_name = WorkspacesState {
            templates: vec![WorkspaceTemplate {
                id: Uuid::nil(),
                name: "   ".into(),
                view_mode: "split".into(),
                layout: leaf(OpenTarget::Local),
                created_at: String::new(),
                updated_at: String::new(),
            }],
            last_session: None,
        };
        assert!(bad_name.validate().is_err());

        let bad_split = WorkspacesState {
            templates: vec![],
            last_session: Some(SessionSnapshot {
                saved_at: String::new(),
                tabs: vec![SnapshotTab {
                    name: Some("x".into()),
                    view_mode: "split".into(),
                    template_id: None,
                    layout: LayoutTemplate::Split {
                        direction: "diagonal".into(),
                        ratio: 0.5,
                        first: Box::new(leaf(OpenTarget::Local)),
                        second: Box::new(leaf(OpenTarget::Local)),
                    },
                    groups: None,
                }],
            }),
        };
        assert!(bad_split.validate().is_err());
    }

    #[test]
    fn snapshot_groups_are_optional_and_bounded() {
        // Snapshots from before groups were kept have no `groups` key.
        let old: SnapshotTab = serde_json::from_str(
            r#"{"name":null,"viewMode":"split","templateId":null,"layout":{"kind":"leaf","target":{"kind":"local"}}}"#,
        )
        .unwrap();
        assert_eq!(old.groups, None);
        assert!(!serde_json::to_string(&old).unwrap().contains("groups"));

        let with = |groups: Vec<SnapshotGroup>| WorkspacesState {
            templates: vec![],
            last_session: Some(SessionSnapshot {
                saved_at: String::new(),
                tabs: vec![SnapshotTab {
                    groups: Some(groups),
                    ..old.clone()
                }],
            }),
        };
        let g = |name: &str| SnapshotGroup {
            name: name.into(),
            color: "#2196f3".into(),
        };
        with(vec![g("prod"), g("kube.oak")]).validate().unwrap();
        assert!(with(vec![g("  ")]).validate().is_err());
        assert!(with(vec![g(&"x".repeat(MAX_NAME + 1))]).validate().is_err());
        assert!(with(vec![g("a"); MAX_TAB_GROUPS + 1]).validate().is_err());
    }

    #[test]
    fn leaf_shell_state_is_optional_and_bounded() {
        // v1 leaves carry only the target.
        let v1: LayoutTemplate =
            serde_json::from_str(r#"{"kind":"leaf","target":{"kind":"local"}}"#).unwrap();
        assert_eq!(v1, leaf(OpenTarget::Local));
        // Empty state serializes back to the v1 shape.
        let json = serde_json::to_string(&v1).unwrap();
        assert!(!json.contains("cwd") && !json.contains("command"));

        let full = LayoutTemplate::Leaf {
            target: OpenTarget::Local,
            cwd: Some("/srv/app".into()),
            command: Some("tail -f log".into()),
        };
        full.validate().unwrap();
        let json = serde_json::to_string(&full).unwrap();
        assert!(json.contains(r#""cwd":"/srv/app""#));
        let back: LayoutTemplate = serde_json::from_str(&json).unwrap();
        assert_eq!(back, full);

        let too_long = LayoutTemplate::Leaf {
            target: OpenTarget::Local,
            cwd: Some("x".repeat(MAX_SHELL_STATE + 1)),
            command: None,
        };
        assert!(too_long.validate().is_err());
        let nul = LayoutTemplate::Leaf {
            target: OpenTarget::Local,
            cwd: None,
            command: Some("ls\0rm".into()),
        };
        assert!(nul.validate().is_err());
    }

    #[test]
    fn missing_fields_default() {
        let st: WorkspacesState = serde_json::from_str("{}").unwrap();
        assert!(st.templates.is_empty());
        assert!(st.last_session.is_none());
    }
}
