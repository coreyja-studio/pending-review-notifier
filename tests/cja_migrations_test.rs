//! Exercise the boot migrator and cja's runtime SQL against isolated databases.
use std::time::Duration;

use sqlx::Connection;
use tokio::time::{sleep, timeout};

#[sqlx::test(migrations = false)]
async fn merged_schema_contract_passes(pool: sqlx::PgPool) {
    cja::db::migrate_all(&pool, &sqlx::migrate!())
        .await
        .unwrap();
    cja::db::check_schema(&pool).await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn failed_migration_releases_boot_lock(pool: sqlx::PgPool) {
    // A pooled connection could reacquire its own session lock.
    let mut probe = sqlx::PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap();
    sqlx::query("CREATE TABLE public.users (x int)")
        .execute(&pool)
        .await
        .unwrap();
    let error = timeout(
        Duration::from_secs(10),
        cja::db::migrate_all(&pool, &sqlx::migrate!()),
    )
    .await
    .expect("migration timed out")
    .unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("20260715210000"), "{message}");
    assert!(
        message.contains(r#"relation "users" already exists"#),
        "{message}"
    );

    timeout(Duration::from_secs(2), async {
        while !sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
            .bind(cja::db::MIGRATION_LOCK_ID)
            .fetch_one(&mut probe)
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("migration lock still held after failure");
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
            .bind(cja::db::MIGRATION_LOCK_ID)
            .fetch_one(&mut probe)
            .await
            .unwrap()
    );
    assert!(!pool.is_closed());
}
