//! Shared by the unit tests (`src/main.rs`) and `tests/setec_boot_test.rs`.
//! Anything only one of them uses is dead code in the other and fails clippy.

/// A URL for the database behind `pool`: the parent's `DATABASE_URL` with only
/// the path replaced, so its host, user and other parameters keep working.
pub async fn test_database_url(pool: &sqlx::PgPool) -> String {
    let parent = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set for tests");
    let mut url = url::Url::parse(&parent).expect("DATABASE_URL must be a URL");
    // sqlx applies `dbname` after the path, so it would send the caller's
    // migrations to the parent database.
    assert!(
        !url.query_pairs().any(|(name, _)| name == "dbname"),
        "DATABASE_URL must name its database in the path, not in `dbname`"
    );
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(pool)
        .await
        .expect("the test pool must answer");
    url.set_path(&database);
    url.into()
}
