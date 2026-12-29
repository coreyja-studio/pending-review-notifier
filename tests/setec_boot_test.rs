//! Boot the real `prn` binary against a mock setec over plain HTTP.
use std::{
    collections::BTreeMap,
    path::PathBuf,
    process::{ExitStatus, Stdio},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use tokio::{
    process::{Child, Command},
    time::{Instant, sleep, timeout},
};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{method, path},
};

mod common;

const DATABASE_URL: &str = "attic/pending-review-notifier/database-url";
const COOKIE_KEY: &str = "attic/pending-review-notifier/cookie-key";
const TOKEN_ENC_KEY: &str = "attic/pending-review-notifier/token-enc-key";
const CLIENT_SECRET: &str = "attic/pending-review-notifier/github-client-secret";
const MAILPACE_TOKEN: &str = "attic/pending-review-notifier/mailpace-token";

type SetecValues = BTreeMap<&'static str, String>;

/// Valid values for all five secrets. The database URL points at a closed
/// port, which is fine for boots that fail before connecting.
fn valid_values() -> SetecValues {
    BTreeMap::from([
        (
            DATABASE_URL,
            "postgres://user:setec-db-password@127.0.0.1:9/db".to_string(),
        ),
        (COOKIE_KEY, BASE64.encode([0x41; 64])),
        (TOKEN_ENC_KEY, BASE64.encode([0x42; 32])),
        (CLIENT_SECRET, "setec-client-secret".to_string()),
        (MAILPACE_TOKEN, "setec-mailpace-token".to_string()),
    ])
}

/// setec's `POST /api/get`.
struct FakeSetecApi(SetecValues);

impl Respond for FakeSetecApi {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: serde_json::Value = request.body_json().expect("setec requests are JSON");
        let name = body["Name"].as_str().expect("setec requests have a Name");
        let Some(value) = self.0.get(name) else {
            return ResponseTemplate::new(404);
        };
        if body["UpdateIfChanged"] == true {
            return ResponseTemplate::new(304);
        }
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "Value": BASE64.encode(value),
            "Version": 1,
        }))
    }
}

async fn start_setec(values: SetecValues) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/get"))
        .respond_with(FakeSetecApi(values))
        .mount(&server)
        .await;
    server
}

/// A running `prn`, with its output in files so a full pipe can't block it.
struct Prn {
    child: Child,
    port: u16,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl Prn {
    /// Starts `prn` in setec mode. The environment also holds a different,
    /// partly unusable value for each of the five secrets.
    fn start(test: &str, setec: &MockServer) -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
            .port();
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let stdout = dir.join(format!("setec-boot-{test}.stdout"));
        let stderr = dir.join(format!("setec-boot-{test}.stderr"));
        let create = |path| std::fs::File::create(path).expect("an output file");
        let child = Command::new(env!("CARGO_BIN_EXE_prn"))
            .env_clear()
            .env("RUST_LOG", "info")
            // The default tree logger buffers and pads its output.
            .env("JSON_LOGS", "1")
            .env("PORT", port.to_string())
            .env("SETEC_SERVER", setec.uri())
            .env("SETEC_POLL_INTERVAL_SECS", "1")
            .env("APP_BASE_URL", format!("http://localhost:{port}"))
            .env("GITHUB_CLIENT_ID", "test-client-id")
            .env("GITHUB_API_BASE", "http://127.0.0.1:9")
            .env("GITHUB_OAUTH_BASE", "http://127.0.0.1:9")
            .env("DATABASE_URL", "not-a-database-url")
            .env("COOKIE_KEY", BASE64.encode([0x51; 64]))
            .env("TOKEN_ENC_KEY", BASE64.encode([0x52; 32]))
            .env("GITHUB_CLIENT_SECRET", "env-client-secret")
            .env("MAILPACE_TOKEN", "env-mailpace-token")
            .stdin(Stdio::null())
            .stdout(create(&stdout))
            .stderr(create(&stderr))
            .kill_on_drop(true)
            .spawn()
            .expect("prn should start");
        Self {
            child,
            port,
            stdout,
            stderr,
        }
    }

    fn output(&self) -> String {
        [&self.stdout, &self.stderr]
            .map(|path| {
                String::from_utf8_lossy(&std::fs::read(path).expect("an output file")).into_owned()
            })
            .join("\n")
    }

    async fn wait(&mut self, limit: Duration) -> ExitStatus {
        match timeout(limit, self.child.wait()).await {
            Ok(status) => status.expect("prn's exit status"),
            Err(_) => panic!("prn still running after {limit:?}:\n{}", self.output()),
        }
    }

    async fn wait_until_healthy(&mut self) {
        let url = format!("http://127.0.0.1:{}/healthz", self.port);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(response) = reqwest::get(&url).await
                && response.status() == 200
            {
                return;
            }
            if let Some(status) = self.child.try_wait().expect("prn's exit status") {
                panic!("prn exited early with {status}:\n{}", self.output());
            }
            assert!(
                Instant::now() < deadline,
                "prn never became healthy:\n{}",
                self.output()
            );
            sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Boots with `values`, expects a failure, and returns the output after
/// checking that it names `secret` and shows none of the values.
async fn failed_boot(test: &str, secret: &str, values: SetecValues) -> String {
    let setec = start_setec(values.clone()).await;
    let mut prn = Prn::start(test, &setec);
    let status = prn.wait(Duration::from_secs(30)).await;
    let output = prn.output();
    assert!(!status.success(), "{output}");
    assert!(output.contains(secret), "{secret} not named:\n{output}");
    assert_no_values(&output, &values);
    output
}

fn assert_no_values(output: &str, values: &SetecValues) {
    for (name, value) in values {
        assert!(!output.contains(value.as_str()), "{name} leaked:\n{output}");
    }
}

#[sqlx::test(migrations = false)]
async fn boots_from_setec_serves_and_stops(pool: sqlx::PgPool) {
    let mut values = valid_values();
    values.insert(DATABASE_URL, common::test_database_url(&pool).await);
    let setec = start_setec(values.clone()).await;
    let mut prn = Prn::start("serves", &setec);
    prn.wait_until_healthy().await;

    // A conditional read can only come from the running refresher.
    timeout(Duration::from_secs(10), async {
        loop {
            let requests = setec.received_requests().await.expect("recorded requests");
            if requests.iter().any(|request| {
                request
                    .body_json::<serde_json::Value>()
                    .is_ok_and(|body| body["UpdateIfChanged"] == true)
            }) {
                return;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the refresher never polled setec");

    let pid = prn.child.id().expect("prn is running").to_string();
    let killed = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .await
        .expect("kill should run");
    assert!(killed.success());

    let status = prn.wait(Duration::from_secs(9)).await;
    let output = prn.output();
    assert_eq!(status.code(), Some(0), "{output}");
    assert!(output.contains("Secrets loaded"), "{output}");
    assert!(output.contains("All tasks stopped"), "{output}");
    // The supervisor also exits 0 after aborting a stuck task.
    assert!(!output.contains("Shutdown deadline reached"), "{output}");
    assert_no_values(&output, &values);
}

#[tokio::test]
async fn a_missing_mailpace_token_stops_the_boot() {
    let mut values = valid_values();
    values.remove(MAILPACE_TOKEN);
    let output = failed_boot("missing-mailpace", MAILPACE_TOKEN, values).await;
    assert!(output.contains("secret not found"), "{output}");
}

#[tokio::test]
async fn a_malformed_cookie_key_stops_the_boot() {
    let mut values = valid_values();
    values.insert(COOKIE_KEY, "cookie-canary!!!".to_string());
    let output = failed_boot("malformed-cookie", COOKIE_KEY, values).await;
    assert!(output.contains("is malformed"), "{output}");
    assert!(!output.contains("cookie-canary"), "{output}");
}

#[tokio::test]
async fn an_unsupported_database_parameter_stops_the_boot_unlogged() {
    // sqlx would log `passwrod` and its value, then fail on `sslmode`.
    let mut values = valid_values();
    values.insert(
        DATABASE_URL,
        "postgres://user:pass@127.0.0.1:9/db?passwrod=dbcanary&sslmode=invalid".to_string(),
    );
    let output = failed_boot("database-parameter", DATABASE_URL, values).await;
    assert!(output.contains("is malformed"), "{output}");
    assert!(!output.contains("dbcanary"), "{output}");
}
