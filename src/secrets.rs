//! Secrets read from setec, for running on attic (DEV-3574).
//!
//! `SETEC_SERVER` is the only switch. When it is set, all five values in
//! [`AppSecrets`] come from setec and all five are required: the matching
//! environment variables are never read, and a missing, empty or malformed
//! secret stops the boot with an error that names it and never shows its
//! value. Without `SETEC_SERVER` (Fly, local development, tests, CI)
//! [`load_from_env`] returns `None` and the app reads environment variables.
//!
//! Values are read once, at boot, so a rotated value needs a restart. The
//! [`Refresher`] is there to keep the tailnet node alive and to notice a dead
//! one: on the tailnet transport it ends the process after three polls in a
//! row that couldn't reach setec, so that Docker restarts it.
//!
//! `mailpace-token` is required here although `MAILPACE_TOKEN` is optional.
//! Without a token the app falls back to `StdoutSender`, which only logs the
//! email while the job still marks the review as notified, so on attic a
//! missing token would lose reminders silently.
//!
//! The fields are `SecretBytes`, not `String`: a `String` that isn't valid
//! UTF-8 fails inside `cja-secret`, whose refresher logs that error together
//! with the raw bytes. Decoding here keeps the value out of every message.

use cja::color_eyre::eyre::{WrapErr as _, eyre};
use cja_secret::{Secret, SecretStore, Secrets, SetecConfig, setec::SecretBytes};

pub use cja_secret::Refresher;

#[derive(Clone, Secrets)]
pub struct AppSecrets {
    /// Postgres connection string. Replaces `DATABASE_URL`.
    #[secret("attic/pending-review-notifier/database-url")]
    pub database_url: Secret<SecretBytes>,

    /// Base64 cookie key, at least 32 decoded bytes. Replaces `COOKIE_KEY`.
    #[secret("attic/pending-review-notifier/cookie-key")]
    pub cookie_key: Secret<SecretBytes>,

    /// Base64 key for stored GitHub tokens, exactly 32 decoded bytes.
    /// Replaces `TOKEN_ENC_KEY`.
    #[secret("attic/pending-review-notifier/token-enc-key")]
    pub token_enc_key: Secret<SecretBytes>,

    /// GitHub App client secret. Replaces `GITHUB_CLIENT_SECRET`.
    #[secret("attic/pending-review-notifier/github-client-secret")]
    pub github_client_secret: Secret<SecretBytes>,

    /// MailPace API token. Replaces `MAILPACE_TOKEN`.
    #[secret("attic/pending-review-notifier/mailpace-token")]
    pub mailpace_token: Secret<SecretBytes>,
}

/// Loads [`AppSecrets`] from setec when `SETEC_SERVER` is set; `None`
/// otherwise. An empty `SETEC_SERVER` counts as set and fails the boot.
pub async fn load_from_env() -> cja::Result<Option<(AppSecrets, Refresher)>> {
    load_if_configured(
        std::env::var_os("SETEC_SERVER").is_some(),
        SetecConfig::from_env,
    )
    .await
}

/// The `SETEC_SERVER` gate, with presence and the config source passed in so
/// tests can drive both sides without touching the process environment.
async fn load_if_configured(
    setec_configured: bool,
    config: impl FnOnce() -> Result<SetecConfig, cja_secret::Error>,
) -> cja::Result<Option<(AppSecrets, Refresher)>> {
    if !setec_configured {
        tracing::info!("SETEC_SERVER not set, reading secrets from the environment");
        return Ok(None);
    }
    let config = config().wrap_err("Invalid setec config")?;
    let store = SecretStore::connect(config)
        .await
        .wrap_err("Failed to connect to setec")?;
    load(store).await.map(Some)
}

/// Loads [`AppSecrets`] from a connected store and checks that every value is
/// non-empty text.
pub async fn load(store: SecretStore) -> cja::Result<(AppSecrets, Refresher)> {
    let (secrets, refresher) = store
        .load::<AppSecrets>()
        .await
        .wrap_err("Failed to load secrets from setec")?;
    required_value(&secrets.database_url)?;
    required_value(&secrets.cookie_key)?;
    required_value(&secrets.token_enc_key)?;
    required_value(&secrets.github_client_secret)?;
    required_value(&secrets.mailpace_token)?;
    Ok((secrets, refresher))
}

/// A secret's current value, trimmed of surrounding whitespace. Errors name
/// the secret and never carry its value.
pub fn required_value(secret: &Secret<SecretBytes>) -> cja::Result<String> {
    let current = secret.current();
    // The UTF-8 error is dropped on purpose: it describes the value.
    let value = std::str::from_utf8(current.expose())
        .map_err(|_| eyre!("setec secret {} is not valid UTF-8", secret.name()))?
        .trim();
    if value.is_empty() {
        return Err(eyre!("setec secret {} is empty", secret.name()));
    }
    Ok(value.to_owned())
}

/// The error for a value that doesn't parse. Takes no source error, because
/// parser errors can quote the value.
pub fn malformed(secret: &Secret<SecretBytes>, expected: &str) -> cja::color_eyre::Report {
    eyre!(
        "setec secret {} is malformed: expected {expected}",
        secret.name()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cja_secret::FakeSetec;

    const NAMES: [&str; 5] = [
        "attic/pending-review-notifier/database-url",
        "attic/pending-review-notifier/cookie-key",
        "attic/pending-review-notifier/token-enc-key",
        "attic/pending-review-notifier/github-client-secret",
        "attic/pending-review-notifier/mailpace-token",
    ];
    const CANARY: &str = "leak-canary";

    /// Every secret set to its own canary string, with a hook to change or
    /// drop (`None`) the value of one.
    fn store_with(changed: &str, value: Option<&[u8]>) -> SecretStore {
        let fake = FakeSetec::default();
        for (index, name) in NAMES.into_iter().enumerate() {
            let canary = format!("{CANARY}-{index}");
            if name != changed {
                fake.rotate(name, canary.as_bytes());
            } else if let Some(value) = value {
                fake.rotate(name, value);
            }
        }
        fake.store()
    }

    async fn load_error(store: SecretStore) -> cja::color_eyre::Report {
        load(store).await.err().expect("load should fail")
    }

    fn assert_no_leak(error: &cja::color_eyre::Report) {
        for text in [format!("{error:#}"), format!("{error:?}")] {
            assert!(!text.contains(CANARY), "secret value leaked: {text}");
        }
    }

    #[test]
    fn the_declared_names_are_the_documented_five() {
        assert_eq!(AppSecrets::NAMES, NAMES);
    }

    #[tokio::test]
    async fn every_value_lands_in_its_field_trimmed() {
        let fake = FakeSetec::new([
            (NAMES[0], b" db\n".as_slice()),
            (NAMES[1], b"cookie\r\n".as_slice()),
            (NAMES[2], b"\tenc".as_slice()),
            (NAMES[3], b"client\n".as_slice()),
            (NAMES[4], b"mail".as_slice()),
        ]);
        let (secrets, _refresher) = load(fake.store()).await.unwrap();
        assert_eq!(required_value(&secrets.database_url).unwrap(), "db");
        assert_eq!(required_value(&secrets.cookie_key).unwrap(), "cookie");
        assert_eq!(required_value(&secrets.token_enc_key).unwrap(), "enc");
        assert_eq!(
            required_value(&secrets.github_client_secret).unwrap(),
            "client"
        );
        assert_eq!(required_value(&secrets.mailpace_token).unwrap(), "mail");
    }

    #[tokio::test]
    async fn a_missing_secret_fails_the_load_by_name() {
        for name in NAMES {
            let error = load_error(store_with(name, None)).await;
            let text = format!("{error:#}");
            assert!(text.contains("Failed to load secrets from setec"), "{text}");
            assert!(text.contains(name), "{name}: {text}");
            assert!(text.contains("secret not found"), "{text}");
            assert_no_leak(&error);
        }
    }

    #[tokio::test]
    async fn an_empty_or_undecodable_secret_fails_the_load_by_name() {
        let cases: [(&[u8], &str); 3] = [
            (b"", "is empty"),
            (b" \r\n\t", "is empty"),
            (b"leak-canary-\xff", "is not valid UTF-8"),
        ];
        for name in NAMES {
            for (value, reason) in cases {
                let error = load_error(store_with(name, Some(value))).await;
                assert_eq!(
                    format!("{error:#}"),
                    format!("setec secret {name} {reason}")
                );
                assert_no_leak(&error);
            }
        }
    }

    #[tokio::test]
    async fn unset_setec_server_keeps_the_environment_path() {
        let outcome = load_if_configured(false, || -> Result<SetecConfig, _> {
            panic!("the environment path must not build a setec config")
        })
        .await
        .unwrap();
        assert!(outcome.is_none());
    }

    #[tokio::test]
    async fn set_setec_server_never_falls_back_to_the_environment() {
        let error = load_if_configured(true, || {
            Err(cja_secret::Error::Config("no setec in tests".into()))
        })
        .await
        .err()
        .expect("a bad setec config must fail the boot");
        let text = format!("{error:#}");
        assert!(text.contains("Invalid setec config"), "{text}");
        assert!(text.contains("no setec in tests"), "{text}");
    }
}
