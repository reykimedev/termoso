//! Vault secrets for the mobile UI (`docs/KEYD.md` section 3): a thin DTO layer over
//! [`labterm_client::secrets`], shared with the desktop. Lists never carry the value;
//! [`reveal`] does, for copying.

use labterm_client::secrets::{self as core, SecretCard, SecretForm};
use labterm_core::store::Store;

use crate::dto::{parse_id, parse_opt_id};
use crate::error::Result;

/// A secret as lists show it: never the value.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretItem {
    pub id: String,
    pub vault_id: String,
    pub name: String,
    /// `YYYY-MM-DD`.
    pub expires_on: Option<String>,
    /// Expires within 14 days.
    pub expiring: bool,
    pub expired: bool,
    pub notes: String,
}

impl From<SecretCard> for SecretItem {
    fn from(c: SecretCard) -> Self {
        Self {
            id: c.id.to_string(),
            vault_id: c.vault_id.to_string(),
            name: c.name,
            expires_on: c.expires_on,
            expiring: c.expiring,
            expired: c.expired,
            notes: c.notes,
        }
    }
}

/// Editor payload; `id == None` creates, an empty `value` keeps the stored one.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SecretDraft {
    pub id: Option<String>,
    pub vault_id: String,
    pub name: String,
    pub value: Option<String>,
    pub expires_on: Option<String>,
    pub notes: String,
}

pub(crate) fn list(store: &Store, vault_id: &str) -> Result<Vec<SecretItem>> {
    Ok(core::list(store, parse_id(vault_id)?)?
        .into_iter()
        .map(Into::into)
        .collect())
}

pub(crate) fn save(store: &Store, draft: SecretDraft) -> Result<SecretItem> {
    let form = SecretForm {
        id: parse_opt_id(&draft.id)?,
        vault_id: parse_id(&draft.vault_id)?,
        name: draft.name,
        value: draft.value,
        expires_on: draft.expires_on,
        notes: draft.notes,
    };
    Ok(core::save(store, form)?.into())
}

pub(crate) fn delete(store: &Store, id: &str) -> Result<()> {
    Ok(core::delete(store, parse_id(id)?)?)
}

pub(crate) fn reveal(store: &Store, id: &str) -> Result<String> {
    Ok(core::reveal(store, parse_id(id)?)?)
}
