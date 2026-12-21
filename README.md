# Pending Review Notifier

GitHub lets you leave review comments on a PR without submitting the review — they sit
PENDING, visible only to you, forever. This service notices and emails you a reminder a
few hours after your last comment when a *new* pending review goes stale (default: 3
hours), and shows the whole backlog on a dashboard.

Distributed as a GitHub App: install, connect, done.

## Architecture

- Rust on the [cja](https://cja.app) framework (Axum + Postgres-backed jobs/cron/sessions)
- GitHub App **user-to-server** tokens only — pending reviews are visible only to their
  author, so every read is performed as the user
- Discovery: GraphQL `search` (`is:pr is:open involves:<login>`) with nested
  `reviews(states: [PENDING], author: <login>)` — one round trip per 50 PRs
- Anti-flood rule: a review already stale when first seen is **backlog** (dashboard only,
  never emailed); only reviews we *watch* cross the threshold get email
- Deployed on Fly.io; database on Neon

## Development

The pinned cja crate owns the framework SQL. Boot, tests and CI run its
migrations together with the app SQL in `migrations/` in version order.
Use `sqlx migrate add` for new app migrations.

Set `DATABASE_URL` to a disposable local database on a direct Postgres
endpoint. The boot lock requires a dedicated session. Install the CLI
from the same revision as Cargo.toml and check for zero pending migrations
and a passing schema contract.

```sh
cargo install sqlx-cli --version 0.9.0 --no-default-features --features postgres,rustls,sqlx-toml --locked
cargo install --locked --git https://github.com/coreyja/cja --rev 4b5b3a28bdb1da6e4dea3248af6ee0f52b22bb07 cja-cli
sqlx database create && cja migrate run && cja migrate status
cargo test --all-targets
```

### Configuration

The service (`prn` binary) reads its configuration from the environment:

| Variable | Required | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | yes | Postgres connection string |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | yes | GitHub App OAuth credentials (user-to-server tokens) |
| `APP_BASE_URL` | yes | Public base URL of the service, used to build OAuth callback and email links |
| `TOKEN_ENC_KEY` | yes | Base64 of exactly 32 bytes; encrypts GitHub tokens at rest (XChaCha20-Poly1305) |
| `COOKIE_KEY` | yes | Base64 of at least 32 bytes; signs and encrypts session cookies. There is no per-boot fallback, so sessions and in-flight OAuth logins survive restarts |
| `MAILPACE_TOKEN` | no | MailPace API token. Unset means reminder emails are printed to stdout instead of sent |
| `MAIL_FROM` | no | Sender address (default `Pending Review Notifier <prn@coreyja.studio>`) |
| `GITHUB_API_BASE` / `GITHUB_OAUTH_BASE` | no | Override `https://api.github.com` / `https://github.com` (tests, GitHub Enterprise) |

Generate a key with `openssl rand -base64 32`.

## prn-check: the standalone CLI

Don't want to hand a hosted service a token? `prn-check` runs the exact same
detection logic (it links the service's discovery core directly — same GraphQL
search, same staleness test, same anti-flood backlog rule, same 7-day re-alert
dedup) with no server, no OAuth, and no database. State lives in a local JSON
file; auth is a Personal Access Token that never leaves your machine.

### Install

With [cargo-binstall](https://github.com/cargo-bins/cargo-binstall) (grabs the
pre-built `prn-check` binary from the latest release — no compile):

```console
$ cargo binstall --git https://github.com/coreyja-studio/pending-review-notifier prn
```

Pre-built binaries for Linux and macOS (x86_64 and aarch64) are also on the
[releases page](https://github.com/coreyja-studio/pending-review-notifier/releases/latest),
with a `SHA256SUMS` file. Or build from source:

```console
$ cargo install --git https://github.com/coreyja-studio/pending-review-notifier --bin prn-check
# or from a checkout:
$ cargo install --path . --bin prn-check
```

### Token

Create a **classic** Personal Access Token at <https://github.com/settings/tokens>:

- `repo` scope to cover private repositories
- `public_repo` is enough if everything you review is public

Export it as `GITHUB_TOKEN`.

### Usage

```console
$ GITHUB_TOKEN=ghp_... prn-check
Newly actionable pending reviews (1):
  coreyja-studio/some-repo - Fix the thing
    https://github.com/coreyja-studio/some-repo/pull/12/files (3 comments, last activity 26h ago)

Backlog (2; already stale when first seen, never alerts):
  ...
```

- `--threshold-hours <N>` — staleness threshold (default 3, same as the service)
- `--state-file <PATH>` — state location (default `$XDG_STATE_HOME/prn-check/state.json`,
  falling back to `~/.local/state/prn-check/state.json`)
- `--login <LOGIN>` — GitHub login to check (default: whoever the token belongs to)
- `--json` — machine-readable output
- `--quiet` — print only newly actionable reviews (nothing on a quiet run)
- `GITHUB_API_URL` (env) — API base for GitHub Enterprise (default
  `https://api.github.com`; same variable GitHub Actions sets)

Exit codes: `0` nothing newly actionable, `1` newly actionable reviews exist,
`2` error. A review that alerted won't alert again for 7 days — unless you
comment on it again, which starts a new cycle — and reviews that were already
stale the first time `prn-check` ever saw them are backlog: shown, but never
cause exit 1.

### Cron

`--quiet` prints nothing unless something newly crossed the threshold, so with
cron's `MAILTO` you get mail exactly when there's something to act on:

```crontab
MAILTO=you@example.com
*/30 * * * * GITHUB_TOKEN=$(cat ~/.config/prn-check/token) prn-check --quiet
```

Or drive your own alerting off the exit code:

```crontab
*/30 * * * * GITHUB_TOKEN=$(cat ~/.config/prn-check/token) prn-check --quiet || notify-send "Pending reviews need attention"
```

## Cutting a release

Releases are automated with [release-please](https://github.com/googleapis/release-please):

1. PR titles must be [conventional commits](https://www.conventionalcommits.org/)
   (`feat: ...`, `fix: ...`, `feat!: ...` for breaking) — enforced by CI. The
   squash-merge commit messages feed release-please.
2. On every push to main, release-please maintains a release PR that bumps the
   version in `Cargo.toml`/`Cargo.lock` and updates `CHANGELOG.md`.
3. Merging the release PR tags `vX.Y.Z`, creates the GitHub Release, and (in
   the same workflow run — tags created with `GITHUB_TOKEN` don't trigger
   tag-push workflows) builds `prn-check` on native runners for Linux and
   macOS (x86_64 and aarch64) and uploads the four `prn-check-<target>.tar.gz`
   archives plus a `SHA256SUMS` file.

Escape hatch: pushing a `v*` tag by hand still triggers the release workflow
directly and builds/uploads the same assets.
