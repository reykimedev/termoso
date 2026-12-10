//! Shared application state.

use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;

use anyhow::Context;
use labterm_crypto::aead::Aad;
use labterm_crypto::keys::SymmetricKey;
use labterm_crypto::opaque;
use labterm_crypto::opaque2;
use labterm_crypto::suite2;
use labterm_proto::admin::ServerSettings;
use sqlx::PgPool;
use tokio::sync::broadcast;
use webauthn_rs::prelude::*;

use crate::cache::Cache;
use crate::config::Config;
use crate::error::ApiResult;
use crate::events::Event;
use crate::mail::Mailer;
use crate::sso::SsoRegistry;
use crate::storage::Storage;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const SETTINGS_KEY: &str = "settings";

pub type AppState = Arc<Inner>;

pub struct Inner {
    pub cfg: Config,
    pub db: PgPool,
    pub cache: Cache,
    pub storage: Option<Storage>,
    pub mailer: Option<Mailer>,
    pub webauthn: Option<Webauthn>,
    pub opaque: opaque::Server,
    /// OPAQUE suite 2 (P-384), used for accounts that have a suite 2 record.
    pub opaque2: opaque2::Server,
    /// Key for choosing the suite of a fake sign-in answer to an unknown
    /// email (see `Inner::fake_opaque_suite`). Derived from the suite 2 setup.
    fake_suite_key: zeroize::Zeroizing<[u8; 48]>,
    pub master_key: SymmetricKey,
    pub sso: SsoRegistry,
    /// Command-suggestion model client, when configured.
    pub ai: Option<crate::ai::Ai>,
    /// `host[:port]` of `LABTERM_SSHID_URL`, matched against `Host`.
    pub sshid_host: Option<String>,
    /// `host[:port]` of `LABTERM_LANDING_URL`, matched against `Host`.
    pub landing_host: Option<String>,
    pub docs_host: Option<String>,
    /// Local fan-out of bus events to WebSocket connections on this instance.
    pub events: broadcast::Sender<Event>,
    /// Local fan-out of multiplayer relay frames (see `live::bus`).
    pub live: broadcast::Sender<crate::live::BusFrame>,
    pub gateway: broadcast::Sender<crate::gateway::RelayFrame>,
    pub started_at: OffsetDateTime,
    /// Set on SIGTERM: `/readyz` answers 503 so the balancer drains this
    /// replica while in-flight requests finish.
    pub draining: std::sync::atomic::AtomicBool,
}

impl Inner {
    pub async fn build(cfg: Config) -> anyhow::Result<AppState> {
        let master_key = cfg.master_key()?;

        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(cfg.database_max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect(&cfg.database_url)
            .await
            .context("connecting to PostgreSQL")?;
        sqlx::migrate!("./migrations")
            .run(&db)
            .await
            .context("running migrations")?;

        let cache = Cache::connect(&cfg.redis_url, &cfg.redis_prefix)
            .await
            .context("connecting to Redis")?;
        cache.ping().await.context("pinging Redis")?;

        let storage = match (&cfg.s3, &cfg.logs_dir) {
            (Some(s3), _) => {
                let s = Storage::new(s3).await?;
                s.ensure_bucket().await?;
                Some(s)
            }
            (None, Some(dir)) => Some(Storage::local(
                dir.clone(),
                &cfg.public_url,
                master_key.clone(),
            )?),
            (None, None) => None,
        };

        let mailer = match &cfg.smtp {
            Some(smtp) => Some(Mailer::new(smtp, &cfg)?),
            None => None,
        };

        let webauthn = match &cfg.webauthn {
            Some(w) => {
                let origins = crate::config::split_csv(&w.origins);
                let first = origins
                    .first()
                    .context("LABTERM_WEBAUTHN__ORIGINS must list at least one origin")?;
                let first_url = Url::parse(first).context("invalid webauthn origin")?;
                let mut b = WebauthnBuilder::new(&w.rp_id, &first_url)?.rp_name(&w.rp_name);
                for o in origins.iter().skip(1) {
                    b = b.append_allowed_origin(&Url::parse(o).context("invalid webauthn origin")?);
                }
                Some(b.build()?)
            }
            None => None,
        };

        let opaque = opaque::Server::from_bytes(
            &load_server_secret(&db, &master_key, "opaque_server_setup", || {
                opaque::Server::generate().to_bytes()
            })
            .await?,
        )?;
        let opaque2_bytes = zeroize::Zeroizing::new(
            load_server_secret(&db, &master_key, "opaque2_server_setup", || {
                opaque2::Server::generate().to_bytes()
            })
            .await?,
        );
        let opaque2 = opaque2::Server::from_bytes(&opaque2_bytes)?;
        let mut fake_suite_key = zeroize::Zeroizing::new([0u8; 48]);
        suite2::hkdf(
            &opaque2_bytes,
            &[],
            FAKE_SUITE_LABEL,
            fake_suite_key.as_mut_slice(),
        )?;
        let sso = SsoRegistry::from_config(&cfg).await?;
        let sshid_host = cfg.sshid_host();
        let landing_host = cfg.landing_host();
        let docs_host = cfg.docs_host();
        let ai = cfg.ai.as_ref().map(crate::ai::Ai::new).transpose()?;

        let state = Arc::new(Inner {
            sshid_host,
            landing_host,
            docs_host,
            ai,
            cfg,
            db,
            cache,
            storage,
            mailer,
            webauthn,
            opaque,
            opaque2,
            fake_suite_key,
            master_key,
            sso,
            events: broadcast::channel(4096).0,
            live: broadcast::channel(4096).0,
            gateway: broadcast::channel(8192).0,
            started_at: OffsetDateTime::now_utc(),
            draining: std::sync::atomic::AtomicBool::new(false),
        });
        state.sso.load_all_teams(&state).await;
        Ok(state)
    }

    pub fn encrypt_secret(&self, purpose: &str, plaintext: &[u8]) -> ApiResult<Vec<u8>> {
        Ok(suite2::encrypt(
            &self.master_key,
            &Aad::server(purpose),
            plaintext,
        )?)
    }

    /// Opens both envelope versions; [`crate::reseal`] moves v1 rows to v2.
    pub fn decrypt_secret(&self, purpose: &str, ciphertext: &[u8]) -> ApiResult<Vec<u8>> {
        suite2::decrypt_any(&self.master_key, &Aad::server(purpose), ciphertext)
            .map_err(|e| anyhow::anyhow!("cannot decrypt server secret `{purpose}`: {e}").into())
    }

    /// Runtime settings (admin-editable), cached in Redis for 30 s.
    pub async fn settings(&self) -> ApiResult<ServerSettings> {
        if let Some(s) = self.cache.get_json::<ServerSettings>(SETTINGS_KEY).await? {
            return Ok(s);
        }
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT data FROM server_settings WHERE id = 1")
                .fetch_optional(&self.db)
                .await?;
        let settings = match row {
            Some((v,)) => serde_json::from_value(v).unwrap_or_default(),
            None => ServerSettings::default(),
        };
        self.cache
            .set_json(SETTINGS_KEY, &settings, Duration::from_secs(30))
            .await?;
        Ok(settings)
    }

    pub async fn save_settings(
        &self,
        settings: &ServerSettings,
        updated_by: Option<uuid::Uuid>,
    ) -> ApiResult<()> {
        sqlx::query(
            "INSERT INTO server_settings (id, data, updated_at, updated_by) VALUES (1, $1, now(), $2)
             ON CONFLICT (id) DO UPDATE
                SET data = EXCLUDED.data, updated_at = now(), updated_by = EXCLUDED.updated_by",
        )
        .bind(serde_json::to_value(settings)?)
        .bind(updated_by)
        .execute(&self.db)
        .await?;
        self.cache.del(SETTINGS_KEY).await?;
        Ok(())
    }

    /// When and by whom the settings were last saved (`None` = still defaults).
    pub async fn settings_meta(&self) -> ApiResult<Option<(OffsetDateTime, Option<String>)>> {
        let row: Option<(OffsetDateTime, Option<String>)> = sqlx::query_as(
            "SELECT s.updated_at, u.email FROM server_settings s
             LEFT JOIN users u ON u.id = s.updated_by WHERE s.id = 1",
        )
        .fetch_optional(&self.db)
        .await?;
        Ok(row)
    }

    pub fn is_bootstrap_admin(&self, email: &str) -> bool {
        self.cfg.admin_emails().iter().any(|e| e == email)
    }

    /// The owner: `LABTERM_OWNER_EMAIL` when set, otherwise the first account
    /// ever registered. Only the owner manages the admin role.
    pub async fn owner_user_id(&self) -> sqlx::Result<Option<uuid::Uuid>> {
        let owner = self.cfg.owner_email.trim().to_lowercase();
        let row: Option<(uuid::Uuid,)> = if owner.is_empty() {
            sqlx::query_as("SELECT id FROM users ORDER BY created_at, id LIMIT 1")
                .fetch_optional(&self.db)
                .await?
        } else {
            sqlx::query_as("SELECT id FROM users WHERE lower(email) = $1")
                .bind(owner)
                .fetch_optional(&self.db)
                .await?
        };
        Ok(row.map(|(id,)| id))
    }
}

const FAKE_SUITE_LABEL: &[u8] = b"labterm/v2/opaque-fake-suite";

impl Inner {
    /// The OPAQUE suite a sign-in for an email with no account is answered
    /// in, when the client offered both. A keyed hash of the email, so the
    /// answer is the same on every attempt and an attacker can't tell "no
    /// account" from "account still on suite 1" by asking twice.
    pub fn fake_opaque_suite(&self, email: &str) -> u8 {
        let mut out = [0u8; 1];
        let ok = suite2::hkdf(
            self.fake_suite_key.as_slice(),
            &[],
            &[FAKE_SUITE_LABEL, b"/", email.as_bytes()].concat(),
            &mut out,
        );
        // HKDF-Expand of one byte can't fail; suite 1 is the safe fallback.
        if ok.is_ok() && out[0] & 1 == 1 { 2 } else { 1 }
    }
}

/// Load a long-lived server secret (OPAQUE server setup), creating it on the
/// first start. Stored encrypted under the master key.
async fn load_server_secret(
    db: &PgPool,
    master_key: &SymmetricKey,
    name: &'static str,
    generate: impl FnOnce() -> Vec<u8>,
) -> anyhow::Result<Vec<u8>> {
    async fn read(db: &PgPool, name: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let row: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT value FROM server_secrets WHERE name = $1")
                .bind(name)
                .fetch_optional(db)
                .await?;
        Ok(row.map(|r| r.0))
    }
    if read(db, name).await?.is_none() {
        let fresh = zeroize::Zeroizing::new(generate());
        let enc = suite2::encrypt(master_key, &Aad::server(name), &fresh)?;
        sqlx::query("INSERT INTO server_secrets (name, value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING")
            .bind(name)
            .bind(enc)
            .execute(db)
            .await?;
    }
    let enc = read(db, name)
        .await?
        .with_context(|| format!("{name} missing after insert"))?;
    let raw = suite2::decrypt_any(master_key, &Aad::server(name), &enc)
        .context("LABTERM_MASTER_KEY does not match the key this database was initialised with")?;
    Ok(raw)
}
