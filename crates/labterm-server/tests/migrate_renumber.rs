//! Databases that ran a migration under an old number still start after the
//! file was renumbered (`labterm_server::migrate`). Skipped when PostgreSQL is
//! unavailable, like the other server tests.

use labterm_server::migrate::{self, MIGRATOR};
use sqlx::{Connection, Executor, PgConnection, PgPool};

const DEFAULT_PG: &str = "postgres://labterm:labterm@localhost:5432/labterm";

async fn fresh_db() -> Option<(PgPool, String, PgConnection)> {
    let base =
        std::env::var("LABTERM_TEST_DATABASE_URL").unwrap_or_else(|_| DEFAULT_PG.to_string());
    let mut admin = match PgConnection::connect(&base).await {
        Ok(c) => c,
        Err(e) => {
            if std::env::var("LABTERM_TEST_REQUIRE_SERVICES").is_ok() {
                panic!("PostgreSQL unavailable at {base}: {e}");
            }
            eprintln!("skipping: PostgreSQL unavailable ({e})");
            return None;
        }
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let name = format!("labterm_test_{now}_{}", uuid::Uuid::new_v4().simple());
    admin
        .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
        .await
        .unwrap();
    let mut u = url::Url::parse(&base).unwrap();
    u.set_path(&format!("/{name}"));
    let pool = PgPool::connect(u.as_str()).await.unwrap();
    Some((pool, name, admin))
}

async fn drop_db(pool: PgPool, name: String, mut admin: PgConnection) {
    pool.close().await;
    let _ = admin
        .execute(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS \"{name}\""
        )))
        .await;
}

fn version_of(description: &str) -> i64 {
    MIGRATOR
        .migrations
        .iter()
        .find(|m| m.description == description)
        .unwrap_or_else(|| panic!("no migration {description}"))
        .version
}

async fn versions(pool: &PgPool, description: &str) -> Vec<i64> {
    sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE description = $1")
        .bind(description)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// Set the row of `description` to `old`, as a database that ran the file
/// under its old number would have it.
async fn pretend_applied_as(pool: &PgPool, description: &str, old: i64) {
    sqlx::query("UPDATE _sqlx_migrations SET version = $2 WHERE description = $1")
        .bind(description)
        .bind(old)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn fresh_database_migrates_and_nothing_moves() {
    let Some((pool, name, admin)) = fresh_db().await else {
        return;
    };
    migrate::run(&pool).await.unwrap();
    assert!(migrate::renumber_moved(&pool).await.unwrap().is_empty());
    let (max,): (i64,) = sqlx::query_as("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(max, migrate::embedded_version());
    drop_db(pool, name, admin).await;
}

#[tokio::test]
async fn old_numbers_are_moved_without_running_twice() {
    let Some((pool, name, admin)) = fresh_db().await else {
        return;
    };
    migrate::run(&pool).await.unwrap();
    let rdp = version_of("connect rdp");
    let vault = version_of("vault suite");

    // Dev databases from 9 and 10 December: the RDP file ran as 0051 (main
    // after #382), and the vault suite file as 0050 (#366 before #388).
    // Swapped onto each other's slots is the hardest case.
    pretend_applied_as(&pool, "connect rdp", 1_000_051).await;
    pretend_applied_as(&pool, "vault suite", rdp).await;
    pretend_applied_as(&pool, "connect rdp", vault).await;
    // sqlx returns this error while it still holds its session advisory
    // lock, so run it on a connection of its own and close that: back in the
    // pool, it would make the next `run` wait for the lock forever.
    let mut conn = pool.acquire().await.unwrap().detach();
    assert!(MIGRATOR.run(&mut conn).await.is_err(), "sqlx alone refuses");
    conn.close().await.unwrap();

    // The RDP file is a plain UPDATE and the vault one adds a column, so a
    // second run of either would change rows or fail; `run` must not do that.
    migrate::run(&pool).await.unwrap();
    assert_eq!(versions(&pool, "connect rdp").await, vec![rdp]);
    assert_eq!(versions(&pool, "vault suite").await, vec![vault]);
    drop_db(pool, name, admin).await;
}

#[tokio::test]
async fn database_from_main_after_382_starts() {
    let Some((pool, name, admin)) = fresh_db().await else {
        return;
    };
    migrate::run(&pool).await.unwrap();
    let rdp = version_of("connect rdp");
    let vault = version_of("vault suite");
    // Main between #382 and #388: RDP ran as 0051, the vault file not at all.
    sqlx::query("DELETE FROM _sqlx_migrations WHERE description = 'vault suite'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE vaults DROP COLUMN suite")
        .execute(&pool)
        .await
        .unwrap();
    pretend_applied_as(&pool, "connect rdp", 51).await;

    migrate::run(&pool).await.unwrap();
    assert_eq!(versions(&pool, "connect rdp").await, vec![rdp]);
    assert_eq!(versions(&pool, "vault suite").await, vec![vault]);
    drop_db(pool, name, admin).await;
}
