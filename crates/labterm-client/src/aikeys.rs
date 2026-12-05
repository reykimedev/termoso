//! The member's API keys for the Agent ([`AiKey`] entities, issue #323).
//!
//! Keys live in the member's personal vault (the device-local vault before sign-in), so they
//! sync to the member's own devices and never reach a team. Lists carry a short hint of the key,
//! never the key; only the code that calls the model API reads it, through [`secret`].

use labterm_core::model::{AI_PROVIDER_ANTHROPIC, AiKey, Entity};
use labterm_core::store::{LocalVaultKind, Store};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};

/// A key as lists show it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiKeyCard {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub label: String,
    pub provider: String,
    /// The last four characters, to tell keys apart.
    pub hint: String,
    pub model: Option<String>,
    pub default: bool,
}

/// What the editor sends. `api_key: None` keeps the stored key when editing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiKeyForm {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub label: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub default: bool,
}

fn card(e: &Entity<AiKey>) -> AiKeyCard {
    let k = e.data.api_key.trim();
    let hint = k
        .char_indices()
        .rev()
        .nth(3)
        .map(|(i, _)| &k[i..])
        .unwrap_or("")
        .to_string();
    AiKeyCard {
        id: e.id,
        vault_id: e.vault_id,
        label: e.data.label.clone(),
        provider: e.data.provider.clone(),
        hint,
        model: e.data.model.clone(),
        default: e.data.default,
    }
}

/// The vaults that hold the member's own keys.
fn own(store: &Store) -> Result<Vec<Entity<AiKey>>> {
    let mut out = Vec::new();
    for v in store.vaults()? {
        if matches!(v.kind, LocalVaultKind::Local | LocalVaultKind::Personal) && v.unlocked {
            out.extend(store.list::<AiKey>(Some(v.id))?);
        }
    }
    out.sort_by(|a, b| {
        b.data.default.cmp(&a.data.default).then_with(|| {
            a.data
                .label
                .to_lowercase()
                .cmp(&b.data.label.to_lowercase())
        })
    });
    Ok(out)
}

/// Where new keys go: the personal vault when signed in, else the local one.
fn home_vault(store: &Store) -> Result<Uuid> {
    match store.personal_vault()? {
        Some(p) if p.unlocked => Ok(p.id),
        _ => Ok(store.local_vault()?.id),
    }
}

/// The member's keys, default first.
pub fn list(store: &Store) -> Result<Vec<AiKeyCard>> {
    Ok(own(store)?.iter().map(card).collect())
}

/// Add or edit a key. Marking one default clears the flag on the others.
pub fn save(store: &Store, form: AiKeyForm) -> Result<AiKeyCard> {
    let label = form.label.trim().to_string();
    let new_key = form
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());
    if let Some(k) = new_key
        && (k.len() > 512 || k.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(ClientError::invalid("That doesn't look like an API key."));
    }
    let model = form
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string);
    let own_keys = own(store)?;
    let id = match form.id {
        Some(id) => {
            let existing = own_keys
                .iter()
                .find(|k| k.id == id)
                .ok_or_else(|| ClientError::invalid("unknown key"))?;
            let mut d = existing.data.clone();
            if !label.is_empty() {
                d.label = label;
            }
            if let Some(k) = new_key {
                d.api_key = k.to_string();
            }
            d.model = model;
            d.default = form.default;
            store.update(id, &d)?;
            id
        }
        None => {
            let api_key = new_key.ok_or_else(|| ClientError::invalid("Enter the API key."))?;
            let data = AiKey {
                label: if label.is_empty() {
                    "Claude API".into()
                } else {
                    label
                },
                provider: AI_PROVIDER_ANTHROPIC.into(),
                api_key: api_key.to_string(),
                model,
                // The first key is the default.
                default: form.default || own_keys.is_empty(),
            };
            store.insert(home_vault(store)?, &data)?
        }
    };
    let saved = store.require::<AiKey>(id)?;
    if saved.data.default {
        for other in own(store)? {
            if other.id != id && other.data.default {
                let mut d = other.data.clone();
                d.default = false;
                store.update(other.id, &d)?;
            }
        }
    }
    Ok(card(&saved))
}

pub fn delete(store: &Store, id: Uuid) -> Result<()> {
    if !own(store)?.iter().any(|k| k.id == id) {
        return Err(ClientError::invalid("unknown key"));
    }
    store.delete(id)?;
    Ok(())
}

/// The key to call the API with: `id`, else the default, else the only one.
pub fn secret(store: &Store, id: Option<Uuid>) -> Result<Entity<AiKey>> {
    let keys = own(store)?;
    let found = match id {
        Some(id) => keys.into_iter().find(|k| k.id == id),
        None => keys.into_iter().next(),
    };
    found.ok_or_else(|| ClientError::invalid("Add an API key for the Agent first."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::labterm_proto::vault::VaultRole;

    fn form(label: &str, key: Option<&str>) -> AiKeyForm {
        AiKeyForm {
            id: None,
            label: label.into(),
            api_key: key.map(str::to_string),
            model: None,
            default: false,
        }
    }

    #[test]
    fn keys_live_in_own_vaults_and_hide_the_secret() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let a = save(&s, form("Work", Some("sk-ant-api03-abcdWXYZ"))).unwrap();
        assert!(a.default, "the first key is the default");
        assert_eq!(a.hint, "WXYZ");
        assert_eq!(a.vault_id, s.local_vault().unwrap().id);
        let json = serde_json::to_string(&list(&s).unwrap()).unwrap();
        assert!(!json.contains("abcd"));

        let b = save(
            &s,
            AiKeyForm {
                default: true,
                ..form("", Some("sk-other-1234"))
            },
        )
        .unwrap();
        assert_eq!(b.label, "Claude API");
        let l = list(&s).unwrap();
        assert_eq!(l[0].id, b.id);
        assert!(!l[1].default);
        assert_eq!(secret(&s, None).unwrap().data.api_key, "sk-other-1234");
        assert_eq!(
            secret(&s, Some(a.id)).unwrap().data.api_key,
            "sk-ant-api03-abcdWXYZ"
        );

        // Editing without a new key keeps the old one.
        save(
            &s,
            AiKeyForm {
                id: Some(a.id),
                model: Some("claude-sonnet-5-5".into()),
                ..form("Work 2", None)
            },
        )
        .unwrap();
        let k = secret(&s, Some(a.id)).unwrap();
        assert_eq!(k.data.api_key, "sk-ant-api03-abcdWXYZ");
        assert_eq!(k.data.label, "Work 2");
        assert_eq!(k.data.model.as_deref(), Some("claude-sonnet-5-5"));

        delete(&s, a.id).unwrap();
        assert_eq!(list(&s).unwrap().len(), 1);
    }

    #[test]
    fn bad_keys_and_team_vaults_are_refused() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        assert!(save(&s, form("x", None)).is_err());
        assert!(save(&s, form("x", Some("sk ant"))).is_err());
        assert!(secret(&s, None).is_err());
        let team = Uuid::new_v4();
        s.upsert_vault(
            team,
            LocalVaultKind::Team,
            "T",
            Some(Uuid::new_v4()),
            VaultRole::Editor,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        let key = AiKey {
            label: "x".into(),
            provider: AI_PROVIDER_ANTHROPIC.into(),
            api_key: "k".into(),
            model: None,
            default: false,
        };
        assert!(s.insert(team, &key).is_err());
    }
}
