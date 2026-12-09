//! `labterm-server backup | restore | backup-check`: logical PostgreSQL
//! backups with a manifest that makes restores verifiable.
//!
//! * `backup --out <dir> [--kem-recipient <b64> | --age-recipient <age1…>]`
//!   runs `pg_dump -Fc`, optionally encrypted with ML-KEM-1024 +
//!   AES-256-GCM ([`crate::backup_kem`], CNSA 2.0) or piped through
//!   `age -r`, writes `labterm-<utc>.dump[.kem|.age]`
//!   plus `….manifest.json` (server version, schema version, master key
//!   fingerprint, row counts, SHA-384 of the file; manifests from before
//!   version 2 carry SHA-256 and are still checked against it).
//! * `backup-keygen --out <file>` writes a new ML-KEM-1024 identity (mode
//!   0600) and prints its recipient.
//! * `restore --from <file> [--kem-identity <file> | --age-identity <key>]
//!   [--force-key] [--yes]`
//!   refuses dumps from a newer schema or a different master key, runs
//!   `pg_restore --clean --if-exists`, applies missing migrations and
//!   compares row counts with the manifest.
//! * `backup-check --from <file>` verifies the file hash and the manifest
//!   against the configured server without touching the database.
//!
//! `pg_dump`/`pg_restore` must match the server's major version; override
//! the binaries with `LABTERM_PG_DUMP` / `LABTERM_PG_RESTORE`. The API must
//! be stopped (or drained) while restoring.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::config::Config;

/// 2: SHA-384 file hash and master key fingerprint (CNSA 2.0, docs/CNSA2.md).
pub const MANIFEST_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub manifest_version: u32,
    pub labterm_version: String,
    /// Highest applied `_sqlx_migrations.version`.
    pub schema_version: i64,
    /// First 16 hex chars of SHA-384 (SHA-256 before version 2) over the
    /// master key; restores refuse a dump sealed with another key.
    pub master_key_fingerprint: String,
    #[serde(with = "labterm_proto::timestamp::serde")]
    pub created_at: OffsetDateTime,
    pub file: String,
    pub encrypted: bool,
    /// How an encrypted dump is encrypted: [`ENC_KEM`] or [`ENC_AGE`].
    /// Absent in manifests from before ML-KEM backups, where it means age.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,
    /// SHA-256 of the file, version 1 manifests only.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// SHA-384 of the file, from version 2.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha384: String,
    pub bytes: u64,
    pub counts: Counts,
}

/// [`Manifest::encryption`] of an ML-KEM-1024 dump.
pub const ENC_KEM: &str = "ml-kem-1024";
/// [`Manifest::encryption`] of an age dump.
pub const ENC_AGE: &str = "age";

impl Manifest {
    /// The encryption of the dump, `None` when it is plain.
    pub fn encryption(&self) -> Option<&str> {
        match (&self.encryption, self.encrypted) {
            (_, false) => None,
            (Some(e), true) => Some(e.as_str()),
            (None, true) => Some(ENC_AGE),
        }
    }
}

/// How `backup` encrypts the dump.
pub enum Encryption<'a> {
    None,
    /// ML-KEM-1024 + AES-256-GCM, CNSA 2.0 ([`crate::backup_kem`]).
    Kem(&'a labterm_crypto::suite2::KemPublicKey),
    /// `age -r <recipient>` (X25519, not CNSA 2.0).
    Age(&'a str),
}

/// What `restore` decrypts with.
pub enum Identity<'a> {
    None,
    Kem(&'a labterm_crypto::suite2::KemKeyPair),
    Age(&'a Path),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Counts {
    pub users: i64,
    pub teams: i64,
    pub vaults: i64,
    pub entities: i64,
}

/// Everything the commands need from the server configuration.
pub struct Ctx {
    pub database_url: String,
    pub master_key_fingerprint: String,
    /// The same key's version 1 (SHA-256) fingerprint, for older dumps.
    pub master_key_fingerprint_v1: String,
    pub pg_dump: String,
    pub pg_restore: String,
    pub age: String,
}

impl Ctx {
    fn fingerprints(&self) -> [&str; 2] {
        [
            &self.master_key_fingerprint,
            &self.master_key_fingerprint_v1,
        ]
    }

    pub fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let key = cfg.master_key()?;
        Ok(Self {
            database_url: cfg.database_url.clone(),
            master_key_fingerprint: fingerprint(&key.to_b64()),
            master_key_fingerprint_v1: fingerprint_v1(&key.to_b64()),
            pg_dump: labterm_proto::setting("LABTERM_PG_DUMP").unwrap_or_else(|_| "pg_dump".into()),
            pg_restore: labterm_proto::setting("LABTERM_PG_RESTORE")
                .unwrap_or_else(|_| "pg_restore".into()),
            age: labterm_proto::setting("LABTERM_AGE").unwrap_or_else(|_| "age".into()),
        })
    }
}

pub fn fingerprint(master_key_b64: &str) -> String {
    let d = Sha384::digest(master_key_b64.trim().as_bytes());
    hex(&d[..8])
}

/// The fingerprint version 1 manifests carry.
pub fn fingerprint_v1(master_key_b64: &str) -> String {
    let d = Sha256::digest(master_key_b64.trim().as_bytes());
    hex(&d[..8])
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Highest migration version compiled into this binary.
pub fn embedded_schema_version() -> i64 {
    sqlx::migrate!("./migrations")
        .migrations
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0)
}

pub async fn schema_version(db: &PgPool) -> anyhow::Result<i64> {
    let (v,): (Option<i64>,) =
        sqlx::query_as("SELECT max(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(db)
            .await?;
    Ok(v.unwrap_or(0))
}

pub async fn counts(db: &PgPool) -> anyhow::Result<Counts> {
    let (users, teams, vaults, entities): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM teams),
                (SELECT count(*) FROM vaults), (SELECT count(*) FROM entities)",
    )
    .fetch_one(db)
    .await?;
    Ok(Counts {
        users,
        teams,
        vaults,
        entities,
    })
}

fn manifest_path(file: &Path) -> PathBuf {
    let mut p = file.as_os_str().to_owned();
    p.push(".manifest.json");
    PathBuf::from(p)
}

async fn connect(ctx: &Ctx) -> anyhow::Result<PgPool> {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&ctx.database_url)
        .await
        .context("connecting to PostgreSQL")
}

/// Copy `reader` to `path`, hashing on the way.
async fn write_hashed<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    path: &Path,
) -> anyhow::Result<(String, u64)> {
    let mut file = tokio::fs::File::create(path)
        .await
        .with_context(|| format!("creating {}", path.display()))?;
    let mut hasher = Sha384::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    file.flush().await?;
    Ok((hex(&hasher.finalize()), total))
}

/// The hashes a manifest may name, of a file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashes {
    pub sha256: String,
    pub sha384: String,
}

async fn hash_file(path: &Path) -> anyhow::Result<FileHashes> {
    let mut f = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("opening {}", path.display()))?;
    let mut h256 = Sha256::new();
    let mut h384 = Sha384::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        h256.update(&buf[..n]);
        h384.update(&buf[..n]);
    }
    Ok(FileHashes {
        sha256: hex(&h256.finalize()),
        sha384: hex(&h384.finalize()),
    })
}

async fn wait_ok(mut child: tokio::process::Child, what: &str) -> anyhow::Result<()> {
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        e.read_to_string(&mut err).await.ok();
    }
    let status = child.wait().await?;
    anyhow::ensure!(
        status.success(),
        "{what} failed ({status}): {}",
        err.trim().chars().take(2000).collect::<String>()
    );
    if !err.trim().is_empty() {
        tracing::debug!(tool = what, stderr = %err.trim());
    }
    Ok(())
}

fn child_stdout_to_stdio(stdout: tokio::process::ChildStdout) -> anyhow::Result<Stdio> {
    #[cfg(unix)]
    {
        Ok(Stdio::from(stdout.into_owned_fd()?))
    }
    #[cfg(windows)]
    {
        Ok(Stdio::from(stdout.into_owned_handle()?))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = stdout;
        anyhow::bail!("piping child stdout is unsupported on this platform")
    }
}

/// Dump the database into `out_dir`; returns the dump path.
pub async fn backup(
    ctx: &Ctx,
    out_dir: &Path,
    encryption: Encryption<'_>,
) -> anyhow::Result<PathBuf> {
    tokio::fs::create_dir_all(out_dir).await?;
    let db = connect(ctx).await?;
    let schema_version = schema_version(&db).await?;
    let counts = counts(&db).await?;
    db.close().await;

    let created_at = OffsetDateTime::now_utc();
    let name = format!(
        "labterm-{}.dump{}",
        labterm_proto::timestamp::format_utc(
            created_at,
            time::macros::format_description!("[year][month][day]T[hour][minute][second]Z")
        ),
        match encryption {
            Encryption::None => "",
            Encryption::Kem(_) => ".kem",
            Encryption::Age(_) => ".age",
        }
    );
    let path = out_dir.join(&name);

    let mut dump = tokio::process::Command::new(&ctx.pg_dump)
        .args([
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            "--dbname",
        ])
        .arg(&ctx.database_url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", ctx.pg_dump))?;
    let dump_out = dump.stdout.take().expect("piped");

    let (sha384, bytes) = match encryption {
        Encryption::Kem(to) => {
            let (writer, reader) = tokio::io::duplex(1 << 16);
            let (enc, res) = tokio::join!(
                crate::backup_kem::encrypt(to, dump_out, writer),
                write_hashed(reader, &path)
            );
            wait_ok(dump, "pg_dump").await?;
            enc?;
            res?
        }
        Encryption::Age(recipient) => {
            let mut age = tokio::process::Command::new(&ctx.age)
                .args(["-r", recipient])
                .stdin(child_stdout_to_stdio(dump_out)?)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("spawning {}", ctx.age))?;
            let age_out = age.stdout.take().expect("piped");
            let res = write_hashed(age_out, &path).await;
            wait_ok(age, "age").await?;
            wait_ok(dump, "pg_dump").await?;
            res?
        }
        Encryption::None => {
            let res = write_hashed(dump_out, &path).await;
            wait_ok(dump, "pg_dump").await?;
            res?
        }
    };

    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        labterm_version: crate::VERSION.to_string(),
        schema_version,
        master_key_fingerprint: ctx.master_key_fingerprint.clone(),
        created_at,
        file: name,
        encrypted: !matches!(encryption, Encryption::None),
        encryption: match encryption {
            Encryption::None => None,
            Encryption::Kem(_) => Some(ENC_KEM.into()),
            Encryption::Age(_) => Some(ENC_AGE.into()),
        },
        sha256: String::new(),
        sha384,
        bytes,
        counts,
    };
    tokio::fs::write(manifest_path(&path), serde_json::to_vec_pretty(&manifest)?).await?;
    Ok(path)
}

pub async fn read_manifest(file: &Path) -> anyhow::Result<Manifest> {
    let p = manifest_path(file);
    let raw = tokio::fs::read(&p)
        .await
        .with_context(|| format!("reading {}", p.display()))?;
    let m: Manifest = serde_json::from_slice(&raw).context("parsing manifest")?;
    anyhow::ensure!(
        m.manifest_version <= MANIFEST_VERSION,
        "manifest version {} is newer than this server understands ({MANIFEST_VERSION})",
        m.manifest_version
    );
    Ok(m)
}

/// Why a dump must not be restored here.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    NewerSchema { dump: i64, server: i64 },
    KeyMismatch { dump: String, server: String },
    Corrupt { expected: String, actual: String },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NewerSchema { dump, server } => write!(
                f,
                "dump schema {dump} is newer than this server's {server}: upgrade the server image first"
            ),
            Refusal::KeyMismatch { dump, server } => write!(
                f,
                "dump was sealed with master key {dump}, this server has {server}: restore it with the original LABTERM_MASTER_KEY (or --force-key to get a database whose secrets cannot be opened)"
            ),
            Refusal::Corrupt { expected, actual } => {
                write!(f, "file hash mismatch: manifest {expected}, file {actual}")
            }
        }
    }
}

/// Pure checks shared by `restore` and `backup-check`.
pub fn admissible(
    m: &Manifest,
    server_schema: i64,
    server_fingerprints: &[&str],
    file: &FileHashes,
    force_key: bool,
) -> Result<(), Refusal> {
    // A version 2 manifest names SHA-384; only version 1 falls back to SHA-256.
    let (expected, actual) = if m.manifest_version >= 2 || !m.sha384.is_empty() {
        (&m.sha384, &file.sha384)
    } else {
        (&m.sha256, &file.sha256)
    };
    if expected.is_empty() || expected != actual {
        return Err(Refusal::Corrupt {
            expected: expected.clone(),
            actual: actual.clone(),
        });
    }
    if m.schema_version > server_schema {
        return Err(Refusal::NewerSchema {
            dump: m.schema_version,
            server: server_schema,
        });
    }
    if !force_key
        && !server_fingerprints
            .iter()
            .any(|f| *f == m.master_key_fingerprint)
    {
        return Err(Refusal::KeyMismatch {
            dump: m.master_key_fingerprint.clone(),
            server: server_fingerprints
                .first()
                .copied()
                .unwrap_or("")
                .to_string(),
        });
    }
    Ok(())
}

pub struct RestoreOptions<'a> {
    pub identity: Identity<'a>,
    pub force_key: bool,
}

#[derive(Debug, Serialize)]
pub struct RestoreReport {
    pub manifest: Manifest,
    pub schema_before: i64,
    pub schema_after: i64,
    pub counts_after: Counts,
    pub counts_match: bool,
}

/// Verify, `pg_restore --clean --if-exists`, migrate, compare counts.
pub async fn restore(
    ctx: &Ctx,
    file: &Path,
    opts: RestoreOptions<'_>,
) -> anyhow::Result<RestoreReport> {
    let manifest = read_manifest(file).await?;
    let hashes = hash_file(file).await?;
    admissible(
        &manifest,
        embedded_schema_version(),
        &ctx.fingerprints(),
        &hashes,
        opts.force_key,
    )
    .map_err(|r| anyhow::anyhow!("{r}"))?;
    match (manifest.encryption(), &opts.identity) {
        (None, Identity::None)
        | (Some(ENC_KEM), Identity::Kem(_))
        | (Some(ENC_AGE), Identity::Age(_)) => {}
        (Some(ENC_KEM), _) => {
            anyhow::bail!("the dump is ML-KEM-1024 encrypted: pass --kem-identity <file>")
        }
        (Some(ENC_AGE), _) => {
            anyhow::bail!("the dump is age-encrypted: pass --age-identity <key file>")
        }
        (Some(other), _) => anyhow::bail!("unknown dump encryption {other:?}"),
        (None, _) => anyhow::bail!("the dump is not encrypted: drop the identity"),
    }

    let db = connect(ctx).await?;
    let schema_before = schema_version(&db).await.unwrap_or(0);
    db.close().await;

    let input = tokio::fs::File::open(file)
        .await
        .with_context(|| format!("opening {}", file.display()))?;
    let mut restore = tokio::process::Command::new(&ctx.pg_restore);
    restore
        .args([
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
            "--dbname",
        ])
        .arg(&ctx.database_url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match opts.identity {
        Identity::Kem(identity) => {
            // A dry pass first, so a wrong identity or a damaged chunk stops
            // the restore before pg_restore has dropped any table.
            let probe = tokio::fs::File::open(file).await?;
            crate::backup_kem::decrypt(identity, probe, tokio::io::sink()).await?;
            let mut child = restore
                .stdin(Stdio::piped())
                .spawn()
                .with_context(|| format!("spawning {}", ctx.pg_restore))?;
            let stdin = child.stdin.take().expect("piped");
            let dec = crate::backup_kem::decrypt(identity, input, stdin).await;
            // pg_restore's own error explains a broken pipe better.
            wait_ok(child, "pg_restore").await?;
            dec?;
        }
        Identity::Age(identity) => {
            let mut age = tokio::process::Command::new(&ctx.age)
                .arg("-d")
                .arg("-i")
                .arg(identity)
                .stdin(Stdio::from(input.into_std().await))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("spawning {}", ctx.age))?;
            let out = age.stdout.take().expect("piped");
            let child = restore
                .stdin(child_stdout_to_stdio(out)?)
                .spawn()
                .with_context(|| format!("spawning {}", ctx.pg_restore))?;
            wait_ok(age, "age").await?;
            wait_ok(child, "pg_restore").await?;
        }
        Identity::None => {
            let child = restore
                .stdin(Stdio::from(input.into_std().await))
                .spawn()
                .with_context(|| format!("spawning {}", ctx.pg_restore))?;
            wait_ok(child, "pg_restore").await?;
        }
    }

    let db = connect(ctx).await?;
    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .context("running migrations after restore")?;
    let schema_after = schema_version(&db).await?;
    let counts_after = counts(&db).await?;
    db.close().await;
    let counts_match = counts_after == manifest.counts;
    Ok(RestoreReport {
        manifest,
        schema_before,
        schema_after,
        counts_after,
        counts_match,
    })
}

pub async fn check(ctx: &Ctx, file: &Path, force_key: bool) -> anyhow::Result<Manifest> {
    let manifest = read_manifest(file).await?;
    let hashes = hash_file(file).await?;
    admissible(
        &manifest,
        embedded_schema_version(),
        &ctx.fingerprints(),
        &hashes,
        force_key,
    )
    .map_err(|r| anyhow::anyhow!("{r}"))?;
    Ok(manifest)
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

/// `labterm-server backup-keygen --out <file>`: needs no configuration.
pub fn keygen_cli(args: &[String]) -> anyhow::Result<()> {
    let out = flag(args, "--out").ok_or_else(|| anyhow::anyhow!("backup-keygen --out <file>"))?;
    let recipient = keygen_to(Path::new(out))?;
    eprintln!("identity written to {out}: keep it offline with the master key, restores need it");
    println!("{recipient}");
    Ok(())
}

/// Entry point for `labterm-server backup|restore|backup-check …`.
pub async fn run_cli(cfg: &Config, args: &[String]) -> anyhow::Result<()> {
    let ctx = Ctx::from_config(cfg)?;
    match args.first().map(String::as_str) {
        Some("backup") => {
            let out = flag(args, "--out").ok_or_else(|| anyhow::anyhow!("backup --out <dir>"))?;
            let kem = flag(args, "--kem-recipient")
                .map(str::to_string)
                .or_else(|| labterm_proto::setting("LABTERM_BACKUP_KEM_RECIPIENT").ok())
                .map(|r| crate::backup_kem::recipient(&r))
                .transpose()?;
            let age = flag(args, "--age-recipient")
                .map(str::to_string)
                .or_else(|| labterm_proto::setting("LABTERM_BACKUP_AGE_RECIPIENT").ok());
            let encryption = match (&kem, &age) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("set either an ML-KEM or an age recipient, not both")
                }
                (Some(k), None) => Encryption::Kem(k),
                (None, Some(a)) => Encryption::Age(a),
                (None, None) => Encryption::None,
            };
            let path = backup(&ctx, Path::new(out), encryption).await?;
            let m = read_manifest(&path).await?;
            println!("{}", path.display());
            eprintln!(
                "schema {} · key {} · users {} teams {} vaults {} entities {} · {} bytes · sha384 {}",
                m.schema_version,
                m.master_key_fingerprint,
                m.counts.users,
                m.counts.teams,
                m.counts.vaults,
                m.counts.entities,
                m.bytes,
                &m.sha384[..16]
            );
            Ok(())
        }
        Some("backup-check") => {
            let from = flag(args, "--from")
                .ok_or_else(|| anyhow::anyhow!("backup-check --from <file>"))?;
            let m = check(
                &ctx,
                Path::new(from),
                args.iter().any(|a| a == "--force-key"),
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&m)?);
            Ok(())
        }
        Some("restore") => {
            let from =
                flag(args, "--from").ok_or_else(|| anyhow::anyhow!("restore --from <file>"))?;
            let kem = flag(args, "--kem-identity")
                .map(|p| {
                    let s = Zeroizing::new(
                        std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?,
                    );
                    crate::backup_kem::identity(&s)
                })
                .transpose()?;
            if !args.iter().any(|a| a == "--yes") {
                anyhow::bail!(
                    "restore replaces every table in {}; stop the API first, then re-run with --yes",
                    redact(&ctx.database_url)
                );
            }
            let report = restore(
                &ctx,
                Path::new(from),
                RestoreOptions {
                    identity: match (&kem, flag(args, "--age-identity")) {
                        (Some(_), Some(_)) => {
                            anyhow::bail!("pass either --kem-identity or --age-identity")
                        }
                        (Some(k), None) => Identity::Kem(k),
                        (None, Some(a)) => Identity::Age(Path::new(a)),
                        (None, None) => Identity::None,
                    },
                    force_key: args.iter().any(|a| a == "--force-key"),
                },
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            anyhow::ensure!(
                report.counts_match,
                "row counts differ from the manifest (see report above)"
            );
            Ok(())
        }
        _ => anyhow::bail!("usage: labterm-server backup|restore|backup-check …"),
    }
}

/// Write a new ML-KEM identity to `path` (refusing to overwrite, mode 0600)
/// and return its recipient.
pub fn keygen_to(path: &Path) -> anyhow::Result<String> {
    use std::io::Write;
    let (identity, recipient) = crate::backup_kem::keygen();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    writeln!(f, "{}", identity.as_str())?;
    f.sync_all()?;
    Ok(recipient)
}

fn redact(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut u) => {
            let _ = u.set_password(None);
            u.to_string()
        }
        Err(_) => "<database>".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hashes(s: &str) -> FileHashes {
        FileHashes {
            sha256: s.into(),
            sha384: s.into(),
        }
    }

    fn manifest() -> Manifest {
        Manifest {
            manifest_version: 2,
            labterm_version: "0.9.0".into(),
            schema_version: 20,
            master_key_fingerprint: "aa".repeat(8),
            created_at: OffsetDateTime::now_utc(),
            file: "x.dump".into(),
            encrypted: false,
            encryption: None,
            sha256: String::new(),
            sha384: "s".into(),
            bytes: 1,
            counts: Counts::default(),
        }
    }

    #[test]
    fn refusals() {
        let m = manifest();
        let fp = "aa".repeat(8);
        let fp = [fp.as_str(), "cc"];
        let s = hashes("s");
        assert_eq!(admissible(&m, 20, &fp, &s, false), Ok(()));
        assert_eq!(admissible(&m, 25, &fp, &s, false), Ok(()));
        assert!(matches!(
            admissible(&m, 19, &fp, &s, false),
            Err(Refusal::NewerSchema {
                dump: 20,
                server: 19
            })
        ));
        assert!(matches!(
            admissible(&m, 20, &["bb"], &s, false),
            Err(Refusal::KeyMismatch { .. })
        ));
        assert_eq!(admissible(&m, 20, &["bb"], &s, true), Ok(()));
        assert!(matches!(
            admissible(&m, 20, &fp, &hashes("other"), true),
            Err(Refusal::Corrupt { .. })
        ));
    }

    #[test]
    fn version_1_manifests_still_check() {
        let mut m = manifest();
        m.manifest_version = 1;
        m.sha256 = "old".into();
        m.sha384 = String::new();
        m.master_key_fingerprint = fingerprint_v1("key");
        let fp = [fingerprint("key"), fingerprint_v1("key")];
        let fp = [fp[0].as_str(), fp[1].as_str()];
        let file = FileHashes {
            sha256: "old".into(),
            sha384: "new".into(),
        };
        assert_eq!(admissible(&m, 20, &fp, &file, false), Ok(()));
        // A version 2 manifest never falls back to SHA-256.
        m.manifest_version = 2;
        assert!(matches!(
            admissible(&m, 20, &fp, &file, false),
            Err(Refusal::Corrupt { .. })
        ));
        assert_ne!(fingerprint("key"), fingerprint_v1("key"));
    }

    #[test]
    fn fingerprint_is_stable_and_short() {
        assert_eq!(fingerprint("abc"), fingerprint(" abc\n"));
        assert_eq!(fingerprint("abc").len(), 16);
        assert_ne!(fingerprint("abc"), fingerprint("abd"));
    }

    #[test]
    fn old_encrypted_manifests_mean_age() {
        let mut m = manifest();
        assert_eq!(m.encryption(), None);
        m.encrypted = true;
        assert_eq!(m.encryption(), Some(ENC_AGE));
        m.encryption = Some(ENC_KEM.into());
        assert_eq!(m.encryption(), Some(ENC_KEM));
        let json = serde_json::to_string(&manifest()).unwrap();
        assert!(!json.contains("\"encryption\""));
    }

    #[test]
    fn keygen_writes_a_private_identity_once() {
        let dir = std::env::temp_dir().join(format!("kem-keygen-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("id");
        let _ = std::fs::remove_file(&path);
        let recipient = keygen_to(&path).unwrap();
        let id = crate::backup_kem::identity(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            labterm_crypto::encoding::b64(&id.public().to_bytes()),
            recipient
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(keygen_to(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn embedded_schema_is_latest_migration() {
        assert!(embedded_schema_version() >= 20);
    }
}
