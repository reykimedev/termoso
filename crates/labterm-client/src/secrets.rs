//! Vault secrets ([`Secret`] entities, `docs/KEYD.md` section 3): named values such as a Git
//! hosting token that `labterm keyd` hands to automation. The apps create, edit and delete them;
//! lists never carry the value, only [`reveal`] does, for copying.
//!
//! The name is what an automation host's `[[secret]]` rule uses, so it follows keyd's rules:
//! letters, digits, `.`, `_`, `-` and `@`, at most [`MAX_NAME_LEN`] bytes, unique in its vault.

use labterm_core::model::{Entity, Secret};
use labterm_core::store::Store;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ClientError, Result};

/// Longest name, as keyd accepts it.
pub const MAX_NAME_LEN: usize = 128;
/// Largest value (a token, a key file).
pub const MAX_VALUE_LEN: usize = 64 * 1024;
/// Days before the expiry date from which a secret counts as expiring.
pub const EXPIRY_WARNING_DAYS: i64 = 14;

/// A secret as lists show it: never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretCard {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub name: String,
    /// `YYYY-MM-DD`.
    pub expires_on: Option<String>,
    /// Expires within [`EXPIRY_WARNING_DAYS`].
    pub expiring: bool,
    pub expired: bool,
    pub notes: String,
}

/// What the editor sends. `value: None` (or empty) keeps the stored value when editing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretForm {
    #[serde(default)]
    pub id: Option<Uuid>,
    pub vault_id: Uuid,
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    /// `YYYY-MM-DD`, or empty for none.
    #[serde(default)]
    pub expires_on: Option<String>,
    #[serde(default)]
    pub notes: String,
}

/// Whether `name` is a usable secret name (keyd's rule).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

fn parse_date(s: &str) -> Option<time::Date> {
    time::Date::parse(
        s.trim(),
        time::macros::format_description!("[year]-[month]-[day]"),
    )
    .ok()
}

fn card(e: &Entity<Secret>, today: time::Date) -> SecretCard {
    let days = e
        .data
        .expires_on
        .as_deref()
        .and_then(parse_date)
        .map(|d| (d - today).whole_days());
    SecretCard {
        id: e.id,
        vault_id: e.vault_id,
        name: e.data.name.clone(),
        expires_on: e.data.expires_on.clone(),
        expiring: days.is_some_and(|d| (0..=EXPIRY_WARNING_DAYS).contains(&d)),
        expired: days.is_some_and(|d| d < 0),
        notes: e.data.notes.clone(),
    }
}

fn today() -> time::Date {
    time::OffsetDateTime::now_utc().date()
}

/// Secrets of a vault, by name.
pub fn list(store: &Store, vault_id: Uuid) -> Result<Vec<SecretCard>> {
    let mut items = store.list::<Secret>(Some(vault_id))?;
    items.sort_by(|a, b| a.data.name.cmp(&b.data.name));
    let today = today();
    Ok(items.iter().map(|e| card(e, today)).collect())
}

/// Add or edit a secret.
pub fn save(store: &Store, form: SecretForm) -> Result<SecretCard> {
    let name = form.name.trim().to_string();
    if !valid_name(&name) {
        return Err(ClientError::invalid(
            "Use a name of letters, digits, dots, dashes, underscores or @ (at most 128).",
        ));
    }
    let value = form.value.filter(|v| !v.is_empty());
    if value.as_ref().is_some_and(|v| v.len() > MAX_VALUE_LEN) {
        return Err(ClientError::invalid(
            "The value is too long (64 KB at most).",
        ));
    }
    let expires_on = match form.expires_on.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(d) => Some(
            parse_date(d)
                .ok_or_else(|| ClientError::invalid("Use YYYY-MM-DD for the expiry date."))?
                .to_string(),
        ),
    };
    let notes = form.notes.trim().to_string();
    let existing = store.list::<Secret>(Some(form.vault_id))?;
    if existing
        .iter()
        .any(|e| e.data.name == name && Some(e.id) != form.id)
    {
        return Err(ClientError::invalid(
            "This vault already has a secret with that name.",
        ));
    }
    let id = match form.id {
        Some(id) => {
            let current = existing
                .into_iter()
                .find(|e| e.id == id)
                .ok_or_else(|| ClientError::not_found("unknown secret"))?;
            let mut d = current.data;
            d.name = name;
            if let Some(v) = value {
                d.value = v;
            }
            d.expires_on = expires_on;
            d.notes = notes;
            store.update(id, &d)?;
            id
        }
        None => {
            let value = value.ok_or_else(|| ClientError::invalid("Enter the value."))?;
            store.insert(
                form.vault_id,
                &Secret {
                    name,
                    value,
                    expires_on,
                    group_id: None,
                    notes,
                    sort_order: 0,
                },
            )?
        }
    };
    Ok(card(&store.require::<Secret>(id)?, today()))
}

/// Delete a secret.
pub fn delete(store: &Store, id: Uuid) -> Result<()> {
    store.require::<Secret>(id)?;
    store.delete(id)?;
    Ok(())
}

/// The value, for copying to the clipboard.
pub fn reveal(store: &Store, id: Uuid) -> Result<String> {
    Ok(store.require::<Secret>(id)?.data.value)
}

#[cfg(test)]
mod tests {
    use labterm_core::labterm_crypto::keys::SymmetricKey;
    use labterm_core::labterm_proto::vault::VaultRole;
    use labterm_core::store::LocalVaultKind;

    use super::*;

    fn form(vault_id: Uuid, name: &str, value: Option<&str>) -> SecretForm {
        SecretForm {
            id: None,
            vault_id,
            name: name.into(),
            value: value.map(str::to_string),
            expires_on: None,
            notes: String::new(),
        }
    }

    #[test]
    fn create_edit_reveal_delete() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let v = s.local_vault().unwrap().id;
        let a = save(
            &s,
            SecretForm {
                expires_on: Some("2099-01-31".into()),
                notes: " from GitLab ".into(),
                ..form(v, "gitsync-token", Some("glpat-example"))
            },
        )
        .unwrap();
        assert_eq!(a.expires_on.as_deref(), Some("2099-01-31"));
        assert!(!a.expiring && !a.expired);
        assert_eq!(a.notes, "from GitLab");
        let json = serde_json::to_string(&list(&s, v).unwrap()).unwrap();
        assert!(!json.contains("glpat"), "lists never carry the value");
        assert_eq!(reveal(&s, a.id).unwrap(), "glpat-example");

        // Editing without a value keeps it; a past date shows as expired.
        let b = save(
            &s,
            SecretForm {
                id: Some(a.id),
                expires_on: Some("2020-01-01".into()),
                ..form(v, "gitsync-token", None)
            },
        )
        .unwrap();
        assert!(b.expired);
        assert_eq!(reveal(&s, a.id).unwrap(), "glpat-example");
        save(
            &s,
            SecretForm {
                id: Some(a.id),
                ..form(v, "gitsync-token", Some("new"))
            },
        )
        .unwrap();
        assert_eq!(reveal(&s, a.id).unwrap(), "new");

        delete(&s, a.id).unwrap();
        assert!(list(&s, v).unwrap().is_empty());
    }

    #[test]
    fn bad_input_is_refused() {
        let s = Store::open_in_memory(SymmetricKey::generate()).unwrap();
        let v = s.local_vault().unwrap().id;
        assert!(save(&s, form(v, "a b", Some("x"))).is_err());
        assert!(save(&s, form(v, "../x", Some("x"))).is_err());
        assert!(
            save(&s, form(v, "ok", None)).is_err(),
            "a new secret needs a value"
        );
        assert!(
            save(
                &s,
                SecretForm {
                    expires_on: Some("31.01.2099".into()),
                    ..form(v, "ok", Some("x"))
                }
            )
            .is_err()
        );
        save(&s, form(v, "ok", Some("x"))).unwrap();
        assert!(
            save(&s, form(v, "ok", Some("y"))).is_err(),
            "names are unique"
        );

        // Viewers can't write a team vault.
        let team = Uuid::new_v4();
        s.upsert_vault(
            team,
            LocalVaultKind::Team,
            "T",
            Some(Uuid::new_v4()),
            VaultRole::Viewer,
            Some(&SymmetricKey::generate()),
            1,
        )
        .unwrap();
        assert!(save(&s, form(team, "t", Some("x"))).is_err());
    }
}
