//! Database migrations, plus repair of `_sqlx_migrations` rows whose file was
//! renumbered after it ran.
//!
//! sqlx keys applied migrations by version number. When two branches add the
//! same number and one file is renumbered later, a database that already ran
//! it under the old number stops starting: the old number is "missing" and the
//! new one is either pending (and would run twice) or belongs to another file
//! (checksum mismatch). [`run`] first moves such rows to the number the file
//! has now, matching on description and checksum, so the SQL never runs twice.
//! Migration SQL itself is never changed.

use anyhow::Context;
use sqlx::PgPool;
use sqlx::migrate::Migrator;

/// The migrations compiled into this binary.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Highest migration version compiled into this binary.
pub fn embedded_version() -> i64 {
    MIGRATOR
        .migrations
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0)
}

/// Repair renumbered rows, then apply pending migrations.
pub async fn run(db: &PgPool) -> anyhow::Result<()> {
    let moved = renumber_moved(db)
        .await
        .context("renumbering moved migrations")?;
    for (from, to) in moved {
        tracing::info!(from, to, "migration row moved to its new number");
    }
    MIGRATOR.run(db).await.context("running migrations")?;
    Ok(())
}

/// Move applied rows whose (description, checksum) matches an embedded
/// migration with another version to that version. Returns `(old, new)` per
/// moved row. All or nothing: if a new number is already held by a different
/// migration, the transaction rolls back and `run` fails as sqlx would have.
pub async fn renumber_moved(db: &PgPool) -> anyhow::Result<Vec<(i64, i64)>> {
    let mut tx = db.begin().await?;
    let (exists,): (bool,) = sqlx::query_as("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        return Ok(Vec::new());
    }
    let applied: Vec<(i64, String, Vec<u8>)> =
        sqlx::query_as("SELECT version, description, checksum FROM _sqlx_migrations")
            .fetch_all(&mut *tx)
            .await?;

    let mut moves = Vec::new();
    for (version, description, checksum) in &applied {
        let target = MIGRATOR.migrations.iter().find(|m| {
            m.migration_type.is_up_migration()
                && m.description == *description
                && *m.checksum == **checksum
        });
        if let Some(m) = target
            && m.version != *version
        {
            moves.push((*version, m.version));
        }
    }
    if moves.is_empty() {
        return Ok(moves);
    }
    // Two passes through negative numbers, so rows can swap or chain.
    for (from, to) in &moves {
        sqlx::query("UPDATE _sqlx_migrations SET version = $2 WHERE version = $1")
            .bind(from)
            .bind(-to)
            .execute(&mut *tx)
            .await?;
    }
    for (_, to) in &moves {
        sqlx::query("UPDATE _sqlx_migrations SET version = $1 WHERE version = $2")
            .bind(to)
            .bind(-to)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("migration {to} is already applied as another file"))?;
    }
    tx.commit().await?;
    Ok(moves)
}
