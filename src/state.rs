use std::{env::VarError, sync::Arc};

use cja::server::cookies::CookieKey;
use color_eyre::eyre::Context as _;
use sqlx::PgPool;

use crate::{
    crypto::TokenCrypto,
    email::Mailer,
    secrets::{self, AppSecrets, Refresher, malformed, required_value},
};

/// GitHub requires a User-Agent on every API request.
pub const USER_AGENT: &str = "pending-review-notifier (coreyja-studio)";

/// Query parameters sqlx-postgres 0.9.1 recognises. It logs the value of
/// any other parameter, so setec mode rejects those before parsing.
/// Compare this list with sqlx's `options/parse.rs` on every sqlx bump.
const DATABASE_URL_PARAMS: &[&str] = &[
    "sslmode",
    "ssl-mode",
    "sslrootcert",
    "ssl-root-cert",
    "ssl-ca",
    "sslcert",
    "ssl-cert",
    "sslkey",
    "ssl-key",
    "statement-cache-capacity",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "user",
    "password",
    "application_name",
    "options",
];

/// How boot reads an environment variable. Injected so that tests never have
/// to change the process environment.
type EnvLookup<'a> = &'a dyn Fn(&str) -> Result<String, VarError>;

/// Application configuration, resolved once at startup. The three secrets in
/// it come from setec or the environment (see [`BootConfig`]); the other
/// settings always come from the environment.
#[derive(Clone)]
pub struct AppConfig {
    pub github_client_id: String,
    pub github_client_secret: String,
    /// Base64-encoded 32-byte key for XChaCha20-Poly1305 token encryption.
    /// Parsed into [`AppState::crypto`] at startup (fails fast if invalid).
    pub token_enc_key: String,
    pub base_url: String,
    /// REST + GraphQL API base (default `https://api.github.com`).
    /// Overridable so tests can point at a mock server.
    pub github_api_base: String,
    /// OAuth web-flow base (default `https://github.com`).
    pub github_oauth_base: String,
    /// MailPace API token; when `None`, the [`StdoutSender`](crate::email::StdoutSender) is used.
    pub mailpace_token: Option<String>,
    /// From-address for reminder emails.
    pub mail_from: String,
}

impl AppConfig {
    /// Reads the settings that aren't secret from `env`.
    fn new(
        github_client_secret: String,
        token_enc_key: String,
        mailpace_token: Option<String>,
        env: EnvLookup<'_>,
    ) -> cja::Result<Self> {
        Ok(Self {
            github_client_id: env("GITHUB_CLIENT_ID").wrap_err("Missing GITHUB_CLIENT_ID")?,
            github_client_secret,
            token_enc_key,
            base_url: env("APP_BASE_URL").wrap_err("Missing APP_BASE_URL")?,
            github_api_base: env("GITHUB_API_BASE")
                .unwrap_or_else(|_| "https://api.github.com".to_string()),
            github_oauth_base: env("GITHUB_OAUTH_BASE")
                .unwrap_or_else(|_| "https://github.com".to_string()),
            mailpace_token,
            mail_from: env("MAIL_FROM")
                .unwrap_or_else(|_| "Pending Review Notifier <prn@coreyja.studio>".to_string()),
        })
    }
}

/// Everything boot validates before it touches Postgres, so a bad value fails
/// fast rather than at its first use.
struct BootConfig {
    config: AppConfig,
    database_url: String,
    crypto: TokenCrypto,
    cookie_key: CookieKey,
}

impl BootConfig {
    /// Fly, local development, tests and CI: every value from the environment.
    fn from_env(env: EnvLookup<'_>) -> cja::Result<Self> {
        let config = AppConfig::new(
            env("GITHUB_CLIENT_SECRET").wrap_err("Missing GITHUB_CLIENT_SECRET")?,
            env("TOKEN_ENC_KEY").wrap_err("Missing TOKEN_ENC_KEY")?,
            env("MAILPACE_TOKEN").ok(),
            env,
        )?;
        let crypto = TokenCrypto::from_base64_key(&config.token_enc_key)?;
        let database_url = env("DATABASE_URL").wrap_err("Missing DATABASE_URL")?;

        // COOKIE_KEY is required (no generate-on-boot fallback): a fresh key
        // per boot would invalidate every session and break any OAuth login
        // that is mid-flight (encrypted state cookie) across a deploy.
        let cookie_key = parse_cookie_key(&env("COOKIE_KEY").wrap_err(
            "Missing COOKIE_KEY (base64, >= 32 bytes decoded) — sessions and in-flight \
             OAuth logins must survive restarts, so a per-boot key is not acceptable",
        )?)?;

        Ok(Self {
            config,
            database_url,
            crypto,
            cookie_key,
        })
    }

    /// attic: the five secrets from setec, the other settings from the
    /// environment. Parser errors are dropped because they can quote the value.
    fn from_setec(secrets: &AppSecrets, env: EnvLookup<'_>) -> cja::Result<Self> {
        let database_url = required_value(&secrets.database_url)?;
        if !is_usable_database_url(&database_url) {
            return Err(malformed(
                &secrets.database_url,
                "a postgres:// URL with only connection parameters sqlx supports",
            ));
        }

        let cookie_key = parse_cookie_key(&required_value(&secrets.cookie_key)?).map_err(|_| {
            malformed(
                &secrets.cookie_key,
                "single-line base64 of at least 32 bytes",
            )
        })?;

        let token_enc_key = required_value(&secrets.token_enc_key)?;
        let crypto = TokenCrypto::from_base64_key(&token_enc_key).map_err(|_| {
            malformed(
                &secrets.token_enc_key,
                "single-line base64 of exactly 32 bytes",
            )
        })?;

        let mailpace_token = required_value(&secrets.mailpace_token)?;
        if reqwest::header::HeaderValue::from_str(&mailpace_token).is_err() {
            return Err(malformed(
                &secrets.mailpace_token,
                "a token that is valid in an HTTP header",
            ));
        }

        let config = AppConfig::new(
            required_value(&secrets.github_client_secret)?,
            token_enc_key,
            Some(mailpace_token),
            env,
        )?;

        Ok(Self {
            config,
            database_url,
            crypto,
            cookie_key,
        })
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub cookie_key: CookieKey,
    pub config: AppConfig,
    /// Encrypts/decrypts GitHub tokens at rest.
    pub crypto: TokenCrypto,
    /// Shared HTTP client for all GitHub calls (sets the required User-Agent).
    pub http: reqwest::Client,
    /// Email sender (MailPace or StdoutSender fallback).
    pub mailer: Arc<dyn Mailer>,
}

impl AppState {
    /// Builds the state from setec when `SETEC_SERVER` is set, otherwise from
    /// the environment. In setec mode it also returns the refresher, which the
    /// caller must run.
    pub async fn from_env() -> cja::Result<(Self, Option<Refresher>)> {
        // A closure, because naming the generic `std::env::var` fixes one
        // lifetime and then isn't an `EnvLookup`.
        let env = |key: &str| std::env::var(key);
        let (boot, refresher) = match secrets::load_from_env().await? {
            Some((secrets, refresher)) => {
                (BootConfig::from_setec(&secrets, &env)?, Some(refresher))
            }
            None => (BootConfig::from_env(&env)?, None),
        };
        Ok((Self::connect(boot).await?, refresher))
    }

    async fn connect(boot: BootConfig) -> cja::Result<Self> {
        let BootConfig {
            config,
            database_url,
            crypto,
            cookie_key,
        } = boot;

        let db = cja::db::connect_and_migrate(&database_url, &sqlx::migrate!())
            .await
            .wrap_err("Failed to connect to Postgres and run cja+app migrations")?;

        let http = reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .build()
            .wrap_err("Failed to build HTTP client")?;

        let mailer = crate::email::build_mailer(&config, http.clone());

        Ok(Self {
            db,
            cookie_key,
            config,
            crypto,
            http,
            mailer,
        })
    }
}

/// Same derivation as cja's `CookieKey::from_env_or_generate`, minus the
/// generate fallback: an invalid key is a startup error. Both config sources
/// use it, so the same text gives the same key.
fn parse_cookie_key(key_b64: &str) -> cja::Result<CookieKey> {
    use base64::Engine as _;

    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(key_b64.trim())
        .wrap_err("COOKIE_KEY is not valid base64")?;
    if key_bytes.len() < 32 {
        return Err(color_eyre::eyre::eyre!(
            "COOKIE_KEY must decode to at least 32 bytes, got {}",
            key_bytes.len()
        ));
    }
    Ok(CookieKey(tower_cookies::Key::derive_from(&key_bytes)))
}

/// Whether setec's database URL is one sqlx can use without logging any of it.
/// setec mode only. Returns a bool so no parser error can escape.
///
/// The order matters: sqlx logs unknown parameters while parsing, so its
/// parser runs last. The scheme is checked because sqlx accepts any, and
/// defaults the host to localhost.
fn is_usable_database_url(database_url: &str) -> bool {
    let Ok(url) = url::Url::parse(database_url) else {
        return false;
    };
    matches!(url.scheme(), "postgres" | "postgresql")
        && url
            .query_pairs()
            .all(|(name, _)| DATABASE_URL_PARAMS.contains(&&*name))
        && database_url
            .parse::<sqlx::postgres::PgConnectOptions>()
            .is_ok()
}

impl cja::app_state::AppState for AppState {
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn db(&self) -> &PgPool {
        &self.db
    }

    fn cookie_key(&self) -> &CookieKey {
        &self.cookie_key
    }

    fn eyes_base_url(&self) -> Option<&str> {
        Some(&self.config.base_url)
    }

    fn eyes_http_monitors(&self) -> Vec<cja::app_state::HttpMonitor> {
        vec![cja::app_state::HttpMonitor::new("health", "/healthz")]
    }
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use base64::Engine as _;
    use sqlx::postgres::PgPoolOptions;

    /// A valid base64-encoded 32-byte key for tests.
    pub fn test_enc_key() -> String {
        base64::engine::general_purpose::STANDARD.encode([0x42u8; 32])
    }

    pub fn test_config() -> AppConfig {
        AppConfig {
            github_client_id: "test-client-id".to_string(),
            github_client_secret: "test-client-secret".to_string(),
            token_enc_key: test_enc_key(),
            base_url: "https://prn.test".to_string(),
            // `.invalid` is guaranteed unresolvable — a test that
            // accidentally makes a real HTTP call fails loudly.
            github_api_base: "https://api.github.invalid".to_string(),
            github_oauth_base: "https://github.invalid".to_string(),
            mailpace_token: None,
            mail_from: "Pending Review Notifier <prn@coreyja.studio>".to_string(),
        }
    }

    pub fn test_state(db: PgPool, config: AppConfig) -> AppState {
        test_state_with_mailer(db, config, Arc::new(crate::email::StdoutSender))
    }

    /// Same as [`test_state`] but with a custom mailer — the injection seam
    /// for `CapturingSender` in `SendReminder` tests.
    pub fn test_state_with_mailer(
        db: PgPool,
        config: AppConfig,
        mailer: Arc<dyn crate::email::Mailer>,
    ) -> AppState {
        AppState {
            db,
            cookie_key: CookieKey::generate(),
            crypto: TokenCrypto::from_base64_key(&config.token_enc_key)
                .expect("test key must be valid"),
            http: reqwest::Client::builder()
                .user_agent(USER_AGENT)
                .build()
                .expect("test HTTP client must build"),
            config,
            mailer,
        }
    }

    /// AppState whose pool is created lazily and never actually connects —
    /// for router tests whose routes never touch the DB.
    pub fn lazy_test_state() -> AppState {
        let db = PgPoolOptions::new()
            .connect_lazy("postgres://localhost/prn_test_never_connected")
            .expect("lazy pool creation should not require a running database");
        test_state(db, test_config())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use cja_secret::FakeSetec;

    const DATABASE_URL: &str = "attic/pending-review-notifier/database-url";
    const COOKIE_KEY: &str = "attic/pending-review-notifier/cookie-key";
    const TOKEN_ENC_KEY: &str = "attic/pending-review-notifier/token-enc-key";
    const CLIENT_SECRET: &str = "attic/pending-review-notifier/github-client-secret";
    const MAILPACE_TOKEN: &str = "attic/pending-review-notifier/mailpace-token";

    const CANARY: &str = "leakcanary";
    const AAD: &[u8] = b"user-id-aad-0001";

    fn key(byte: u8, len: usize) -> String {
        base64::engine::general_purpose::STANDARD.encode(vec![byte; len])
    }

    /// Valid values for all five secrets, with `overrides` applied on top.
    async fn setec_secrets(overrides: &[(&str, &str)]) -> AppSecrets {
        let fake = FakeSetec::default();
        for (name, value) in [
            (DATABASE_URL, "postgres://setec@127.0.0.1:9/setec"),
            (COOKIE_KEY, &key(0x11, 64)),
            (TOKEN_ENC_KEY, &key(0x22, 32)),
            (CLIENT_SECRET, "setec-client-secret"),
            (MAILPACE_TOKEN, "setec-mailpace-token"),
        ] {
            fake.rotate(name, value.as_bytes());
        }
        for (name, value) in overrides {
            fake.rotate(name, value.as_bytes());
        }
        secrets::load(fake.store()).await.unwrap().0
    }

    /// An environment that sets every variable PRN reads, minus `unset`.
    fn full_env(unset: &'static [&'static str]) -> impl Fn(&str) -> Result<String, VarError> {
        move |name| {
            if unset.contains(&name) {
                return Err(VarError::NotPresent);
            }
            Ok(match name {
                "DATABASE_URL" => "postgres://env@127.0.0.1:9/env".to_string(),
                "COOKIE_KEY" => key(0x33, 64),
                "TOKEN_ENC_KEY" => key(0x44, 32),
                "GITHUB_CLIENT_SECRET" => "env-client-secret".to_string(),
                "MAILPACE_TOKEN" => "env-mailpace-token".to_string(),
                "GITHUB_CLIENT_ID" => "env-client-id".to_string(),
                "APP_BASE_URL" => "https://env.prn.test".to_string(),
                "GITHUB_API_BASE" => "https://api.env.invalid".to_string(),
                "GITHUB_OAUTH_BASE" => "https://oauth.env.invalid".to_string(),
                "MAIL_FROM" => "Env <env@prn.test>".to_string(),
                other => panic!("unexpected environment read: {other}"),
            })
        }
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn setec_values_win_over_the_environment(pool: PgPool) {
        let database_url = crate::test_common::test_database_url(&pool).await;
        let secrets = setec_secrets(&[(DATABASE_URL, &database_url)]).await;

        let boot = BootConfig::from_setec(&secrets, &full_env(&[])).unwrap();
        let state = AppState::connect(boot).await.unwrap();

        let current = "SELECT current_database()::text";
        let expected: String = sqlx::query_scalar(current).fetch_one(&pool).await.unwrap();
        let actual: String = sqlx::query_scalar(current)
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(actual, expected);

        assert_eq!(state.config.github_client_secret, "setec-client-secret");
        assert_eq!(
            state.config.mailpace_token.as_deref(),
            Some("setec-mailpace-token")
        );
        assert_eq!(
            state.cookie_key.0.master(),
            parse_cookie_key(&key(0x11, 64)).unwrap().0.master()
        );
        let stored = TokenCrypto::from_base64_key(&key(0x22, 32))
            .unwrap()
            .encrypt("gho_token", AAD)
            .unwrap();
        assert_eq!(state.crypto.decrypt(&stored, AAD).unwrap(), "gho_token");

        // Settings that aren't secret stay in the environment.
        assert_eq!(state.config.github_client_id, "env-client-id");
        assert_eq!(state.config.base_url, "https://env.prn.test");
        assert_eq!(state.config.github_api_base, "https://api.env.invalid");
        assert_eq!(state.config.github_oauth_base, "https://oauth.env.invalid");
        assert_eq!(state.config.mail_from, "Env <env@prn.test>");
    }

    #[tokio::test]
    async fn setec_mode_never_reads_the_replaced_variables() {
        let secrets = setec_secrets(&[]).await;
        let env = |name: &str| {
            assert!(
                ![
                    "DATABASE_URL",
                    "COOKIE_KEY",
                    "TOKEN_ENC_KEY",
                    "GITHUB_CLIENT_SECRET",
                    "MAILPACE_TOKEN",
                ]
                .contains(&name),
                "setec mode read {name}"
            );
            full_env(&[])(name)
        };
        let boot = BootConfig::from_setec(&secrets, &env).unwrap();
        assert_eq!(boot.database_url, "postgres://setec@127.0.0.1:9/setec");
    }

    #[tokio::test]
    async fn a_malformed_setec_value_fails_by_name_without_leaking() {
        let short_key = key(0x55, 31);
        let long_key = key(0x55, 33);
        let bad_base64 = format!("{CANARY}!!!");
        let not_a_url = format!("{CANARY} not a url");
        let wrong_scheme = format!("mysql://user:{CANARY}@db.test/prn");
        let bad_sslmode = format!("postgres://db.test/prn?sslmode={CANARY}");
        let neon = format!("postgres://db.test/prn?channel_binding={CANARY}");
        let bracketed = format!("postgres://db.test/prn?options[x]={CANARY}");
        let wrong_case = format!("postgres://db.test/prn?SSLMODE={CANARY}");
        let split_token = format!("{CANARY}\n{CANARY}");
        let cases = [
            (COOKIE_KEY, &bad_base64),
            (COOKIE_KEY, &short_key),
            (TOKEN_ENC_KEY, &bad_base64),
            (TOKEN_ENC_KEY, &short_key),
            (TOKEN_ENC_KEY, &long_key),
            (DATABASE_URL, &not_a_url),
            (DATABASE_URL, &wrong_scheme),
            (DATABASE_URL, &bad_sslmode),
            (DATABASE_URL, &neon),
            (DATABASE_URL, &bracketed),
            (DATABASE_URL, &wrong_case),
            (MAILPACE_TOKEN, &split_token),
        ];
        for (name, value) in cases {
            let secrets = setec_secrets(&[(name, value)]).await;
            let error = BootConfig::from_setec(&secrets, &full_env(&[]))
                .err()
                .unwrap_or_else(|| panic!("{name} should be rejected"));
            let text = format!("{error:#}");
            assert!(
                text.starts_with(&format!("setec secret {name} is malformed: expected ")),
                "{text}"
            );
            for text in [text, format!("{error:?}")] {
                assert!(!text.contains(CANARY), "{name} leaked: {text}");
                assert!(!text.contains(value.as_str()), "{name} leaked: {text}");
            }
        }
    }

    #[tokio::test]
    async fn a_cookie_key_of_exactly_32_bytes_is_accepted() {
        let secrets = setec_secrets(&[(COOKIE_KEY, &key(0x55, 32))]).await;
        assert!(BootConfig::from_setec(&secrets, &full_env(&[])).is_ok());
    }

    #[test]
    fn supported_database_urls_are_usable() {
        for url in [
            "postgres://user:pass@db.test:5432/prn?sslmode=require",
            "postgresql://user:pass@db.test/prn",
            "postgres://user@%2Fvar%2Frun%2Fpostgresql/db",
            "postgres:///db?host=/var/run/postgresql",
            "postgres://user:pass@db.test/prn?",
        ] {
            assert!(is_usable_database_url(url), "{url}");
        }
    }

    #[tokio::test]
    async fn both_sources_derive_the_same_keys_from_the_same_text() {
        for suffix in ["", "\n"] {
            let cookie_text = format!("{}{suffix}", key(0x66, 48));
            let enc_text = format!("{}{suffix}", key(0x77, 32));

            let env = |name: &str| match name {
                "COOKIE_KEY" => Ok(cookie_text.clone()),
                "TOKEN_ENC_KEY" => Ok(enc_text.clone()),
                other => full_env(&[])(other),
            };
            let from_env = BootConfig::from_env(&env).unwrap();
            let secrets =
                setec_secrets(&[(COOKIE_KEY, &cookie_text), (TOKEN_ENC_KEY, &enc_text)]).await;
            let from_setec = BootConfig::from_setec(&secrets, &full_env(&[])).unwrap();

            assert_eq!(
                from_env.cookie_key.0.master(),
                from_setec.cookie_key.0.master()
            );
            for (writer, reader) in [(&from_env, &from_setec), (&from_setec, &from_env)] {
                let stored = writer.crypto.encrypt("gho_token", AAD).unwrap();
                assert_eq!(reader.crypto.decrypt(&stored, AAD).unwrap(), "gho_token");
            }
        }
    }

    #[test]
    fn environment_mode_reads_every_value_and_keeps_mailpace_optional() {
        let boot = BootConfig::from_env(&full_env(&[])).unwrap();
        assert_eq!(boot.database_url, "postgres://env@127.0.0.1:9/env");
        assert_eq!(boot.config.github_client_secret, "env-client-secret");
        assert_eq!(
            boot.config.mailpace_token.as_deref(),
            Some("env-mailpace-token")
        );

        let boot = BootConfig::from_env(&full_env(&[
            "MAILPACE_TOKEN",
            "GITHUB_API_BASE",
            "GITHUB_OAUTH_BASE",
            "MAIL_FROM",
        ]))
        .unwrap();
        assert_eq!(boot.config.mailpace_token, None);
        assert_eq!(boot.config.github_api_base, "https://api.github.com");
        assert_eq!(boot.config.github_oauth_base, "https://github.com");
        assert_eq!(
            boot.config.mail_from,
            "Pending Review Notifier <prn@coreyja.studio>"
        );
    }

    #[test]
    fn environment_mode_still_requires_a_cookie_key() {
        let error = BootConfig::from_env(&full_env(&["COOKIE_KEY"]))
            .err()
            .expect("a missing COOKIE_KEY must fail");
        assert_eq!(
            error.to_string(),
            "Missing COOKIE_KEY (base64, >= 32 bytes decoded) — sessions and in-flight \
             OAuth logins must survive restarts, so a per-boot key is not acceptable"
        );
    }
}
