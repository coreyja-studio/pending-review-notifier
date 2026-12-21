use cja::jobs::Job;
use jiff::Timestamp;
use maud::{DOCTYPE, html};
use uuid::Uuid;

use crate::{discovery, github::oauth, state::AppState};

/// Sync one user's pending reviews into `pending_reviews`.
///
/// Steps (docs/DESIGN.md "Jobs & scheduling"): ensure a fresh token (refreshing
/// and rotating if near expiry) → paginate discovery → upsert every seen review
/// → reap rows not seen in this sweep. Idempotent; the initial post-signup sync
/// is the same job.
///
/// Error handling: any `Err` returned here is caught by cja's job worker and
/// retried with exponential backoff (dead-lettered after max retries) — it does
/// NOT crash the app. A transient GitHub failure surfaces as an error precisely
/// so the row set is left untouched instead of being reaped to empty.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SyncUser {
    pub user_id: Uuid,
}

#[async_trait::async_trait]
impl Job<AppState> for SyncUser {
    const NAME: &'static str = "SyncUser";

    async fn run(&self, state: AppState) -> cja::Result<()> {
        // Refreshes + rotates the token if it is near expiry; on a definitive
        // GitHub rejection this marks the user needs_reauth and errors out.
        let access_token = oauth::ensure_fresh_token(&state, self.user_id).await?;

        let user = sqlx::query!(
            "SELECT github_login, threshold_hours FROM users WHERE user_id = $1",
            self.user_id
        )
        .fetch_one(&state.db)
        .await?;

        let reviews = discovery::discover_pending_reviews(
            &state.http,
            &state.config.github_api_base,
            &access_token,
            &user.github_login,
        )
        .await?;

        // The backlog rule needs each review's previously stored flag. Read
        // them all in one query up front (not per-review) so the anti-flood
        // decision stays in `discovery::resolve_backlog` — the single source of
        // truth the CLI will reuse — rather than being re-encoded in SQL.
        let previous_backlog: std::collections::HashMap<String, bool> = sqlx::query!(
            "SELECT review_id, is_backlog FROM pending_reviews WHERE user_id = $1",
            self.user_id
        )
        .fetch_all(&state.db)
        .await?
        .into_iter()
        .map(|row| (row.review_id, row.is_backlog))
        .collect();

        // One timestamp for the whole sweep: every upserted row is stamped with
        // it, and anything left older than it (i.e. not seen this pass) is
        // reaped. Capturing it once avoids a row straddling the boundary.
        let sweep_at = Timestamp::now();

        for review in &reviews {
            let stale_now =
                discovery::is_stale(review.last_comment_at, user.threshold_hours, sweep_at);
            let is_backlog = discovery::resolve_backlog(
                previous_backlog.get(&review.review_id).copied(),
                stale_now,
            );

            sqlx::query!(
                "INSERT INTO pending_reviews (
                    review_id, user_id, pr_url, pr_title, repo_name_with_owner,
                    comment_count, last_comment_at, last_seen_at, is_backlog
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                ON CONFLICT (review_id, user_id) DO UPDATE SET
                    pr_url = EXCLUDED.pr_url,
                    pr_title = EXCLUDED.pr_title,
                    repo_name_with_owner = EXCLUDED.repo_name_with_owner,
                    comment_count = EXCLUDED.comment_count,
                    last_comment_at = EXCLUDED.last_comment_at,
                    last_seen_at = EXCLUDED.last_seen_at,
                    is_backlog = EXCLUDED.is_backlog",
                review.review_id,
                self.user_id,
                review.pr_url,
                review.pr_title,
                review.repo_name_with_owner,
                review.comment_count,
                cja::jiff_sqlx::Timestamp::from(review.last_comment_at),
                cja::jiff_sqlx::Timestamp::from(sweep_at),
                is_backlog,
            )
            .execute(&state.db)
            .await?;
        }

        // Reap rows not seen this sweep: a submitted or discarded review is gone
        // from GitHub forever, so it should leave the dashboard too.
        let reaped = sqlx::query!(
            "DELETE FROM pending_reviews WHERE user_id = $1 AND last_seen_at < $2",
            self.user_id,
            cja::jiff_sqlx::Timestamp::from(sweep_at)
        )
        .execute(&state.db)
        .await?
        .rows_affected();

        tracing::info!(
            user_id = %self.user_id,
            discovered = reviews.len(),
            reaped,
            "SyncUser completed"
        );

        Ok(())
    }
}

// NB: cja's job worker looks up handlers by the NAME string. Renaming
// SendDigest → SendReminder orphans any `SendDigest` rows still enqueued at
// deploy time — accepted: they only ever exist within one 15-minute sweep
// window, and the next ReminderSweep re-covers the same reviews.
cja::impl_job_registry!(AppState, SyncUser, SendReminder);

/// A pending-review row selected for the reminder email.
///
/// All columns are `NOT NULL`, so fields are non-`Option`.
struct ReminderReviewRow {
    id: Uuid,
    pr_title: String,
    repo_name_with_owner: String,
    pr_url: String,
    comment_count: i32,
    last_comment_at: Timestamp,
}

/// Send a reminder email for a user's email-eligible pending reviews.
///
/// Enqueued for every active user each 15-minute `ReminderSweep` tick, so a
/// review is emailed at the first tick after it crosses the threshold — with a
/// 3h threshold, a comment at 2pm means a reminder at ~5pm. No daily gating:
/// the timing follows when the user actually left comments.
///
/// Selects rows where `is_backlog = false`, `dismissed_at IS NULL`, the staleness
/// threshold is exceeded (strict `>`, matching `discovery::is_stale`), and the
/// per-review dedup allows it: never reminded, OR a comment landed after the
/// last reminder (`notified_at < last_comment_at` — each new comment starts a
/// new reminder cycle), OR the last reminder is over 7 days old (the re-nudge
/// for reviews that stay untouched-stale). That dedup is also what makes the
/// every-tick enqueue safe: once a review is emailed, the next tick's run
/// selects nothing and sends nothing.
///
/// If rows match, sends ONE email per user per tick (batching everything that
/// newly qualified, capped at 20 items) and stamps `notified_at` on each.
///
/// Retry semantics: if the job dies after `mailer.send` but before the stamps,
/// a retry re-sends (duplicate email) — accepted (a dup beats a miss). Job
/// `Err` is caught by the worker (retry/backoff), never crashes the app.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SendReminder {
    pub user_id: Uuid,
}

#[async_trait::async_trait]
impl Job<AppState> for SendReminder {
    const NAME: &'static str = "SendReminder";

    async fn run(&self, state: AppState) -> cja::Result<()> {
        let Some(user) = sqlx::query!(
            "SELECT threshold_hours, email, reminders_paused, unsubscribe_token
             FROM users WHERE user_id = $1 AND status = 'active'",
            self.user_id
        )
        .fetch_optional(&state.db)
        .await?
        else {
            return Ok(());
        };

        // Paused users: the sweep may keep enqueuing, but eligibility lives
        // here with the rest of the rules, so the job no-ops. Sync continues
        // untouched — the dashboard stays current while emails stop.
        if user.reminders_paused {
            return Ok(());
        }

        let reviews = sqlx::query_as!(
            ReminderReviewRow,
            "SELECT id, pr_title, repo_name_with_owner, pr_url, comment_count, last_comment_at
             FROM pending_reviews
             WHERE user_id = $1
               AND is_backlog = false
               AND dismissed_at IS NULL
               AND now() - last_comment_at > make_interval(hours => $2)
               AND (notified_at IS NULL
                    OR notified_at < last_comment_at
                    OR notified_at < now() - interval '7 days')
             ORDER BY last_comment_at ASC
             LIMIT 20",
            self.user_id,
            user.threshold_hours,
        )
        .fetch_all(&state.db)
        .await?;

        if reviews.is_empty() {
            return Ok(());
        }

        // Honest subject: the count and the fact, no brackets, no decoration.
        let subject = if reviews.len() == 1 {
            "1 pending review needs a nudge".to_string()
        } else {
            format!("{} pending reviews need a nudge", reviews.len())
        };

        // The per-user unsubscribe capability URL: both the List-Unsubscribe
        // header value and the footer link point here. MailPace only supports
        // the List-Unsubscribe header (no List-Unsubscribe-Post), so the
        // one-click POST is advertised by the URL itself, not the companion
        // header.
        let unsubscribe_url = format!(
            "{}/unsubscribe/{}",
            state.config.base_url, user.unsubscribe_token
        );
        let html_body = render_reminder_email(&reviews, user.threshold_hours, &unsubscribe_url);
        state
            .mailer
            .send(
                &user.email,
                &subject,
                &html_body,
                Some(&format!("<{unsubscribe_url}>")),
            )
            .await?;

        let ids: Vec<Uuid> = reviews.iter().map(|r| r.id).collect();
        sqlx::query!(
            "UPDATE pending_reviews SET notified_at = now() WHERE id = ANY($1)",
            &ids
        )
        .execute(&state.db)
        .await?;

        tracing::info!(
            user_id = %self.user_id,
            review_count = reviews.len(),
            "SendReminder: email sent"
        );

        Ok(())
    }
}

/// Human-readable age from `last_comment_at` to now (e.g. "3d", "2w", "5h", "12m").
fn format_age(last_comment_at: Timestamp) -> String {
    let elapsed = Timestamp::now() - last_comment_at;
    let seconds = elapsed.as_secs();
    let days = seconds / 86_400;
    if days >= 7 {
        format!("{}w", days / 7)
    } else if days > 0 {
        format!("{days}d")
    } else if seconds / 3_600 > 0 {
        format!("{}h", seconds / 3_600)
    } else {
        format!("{}m", (seconds / 60).max(0))
    }
}

/// Email-safe font stack, repeated inline on every text-bearing element
/// (email clients strip `<style>`/external CSS).
const EMAIL_FONT: &str =
    "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif";

/// Render the reminder email HTML body. Table-based layout, all styles inline.
/// Auto-escaped text (no `PreEscaped` on `pr_title`/`repo_name_with_owner`).
///
/// Dark-mode tolerance: explicit `color-scheme` metas, no `background-color`
/// anywhere (the client supplies it), no pure #000/#fff, and a bordered — not
/// filled — CTA so forced inversion can't produce black-on-black.
fn render_reminder_email(
    reviews: &[ReminderReviewRow],
    threshold_hours: i32,
    unsubscribe_url: &str,
) -> String {
    let lede = if reviews.len() == 1 {
        "You left a pending review hanging.".to_string()
    } else {
        format!("You left {} pending reviews hanging.", reviews.len())
    };
    // Rows are ordered oldest-first, so the first row is the preheader's hook.
    let preheader = reviews.first().map(|oldest| {
        format!(
            "{} — oldest: {}, {}.",
            if reviews.len() == 1 {
                "1 pending review needs a nudge".to_string()
            } else {
                format!("{} pending reviews need a nudge", reviews.len())
            },
            oldest.repo_name_with_owner,
            format_age(oldest.last_comment_at),
        )
    });

    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                meta name="supported-color-schemes" content="light dark";
                title { "Pending Review Notifier" }
            }
            body style="margin: 0; padding: 0;" {
                @if let Some(preheader) = preheader {
                    div style="display: none; max-height: 0; overflow: hidden;" { (preheader) }
                }
                table role="presentation" width="100%" cellpadding="0" cellspacing="0"
                    style="border-collapse: collapse; border-top: 6px solid #1a1a1a;" {
                    tr {
                        td align="center" style="padding: 24px 16px 40px;" {
                            table role="presentation" cellpadding="0" cellspacing="0"
                                style="border-collapse: collapse; max-width: 560px; width: 100%;" {
                                tr {
                                    td style=(format!("font-family: {EMAIL_FONT}; font-size: 13px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: #595959; padding: 0 0 16px;")) {
                                        "Pending Review Notifier"
                                    }
                                }
                                tr {
                                    td style=(format!("font-family: {EMAIL_FONT}; font-size: 20px; font-weight: 700; line-height: 1.3; color: #1a1a1a; padding: 0 0 10px;")) {
                                        (lede)
                                    }
                                }
                                @for review in reviews {
                                    tr {
                                        td style=(format!("font-family: {EMAIL_FONT}; padding: 14px 0; border-top: 1px solid #d4d4d4;")) {
                                            a href=(format!("{}/files", review.pr_url))
                                                style=(format!("font-family: {EMAIL_FONT}; font-size: 16px; font-weight: 700; color: #0000ee; text-decoration: underline;")) {
                                                (review.pr_title)
                                            }
                                            div style=(format!("font-family: {EMAIL_FONT}; font-size: 14px; color: #595959; padding-top: 2px;")) {
                                                (review.repo_name_with_owner)
                                                " · " (review.comment_count)
                                                @if review.comment_count == 1 { " comment" } @else { " comments" }
                                                " · "
                                                span style="color: #b30000; font-weight: 700;" {
                                                    (format_age(review.last_comment_at))
                                                }
                                                " since last comment"
                                            }
                                        }
                                    }
                                }
                                tr {
                                    td style="padding: 24px 0;" {
                                        a href="https://prn.coreyja.studio/dashboard"
                                            style=(format!("font-family: {EMAIL_FONT}; display: inline-block; padding: 10px 20px; border: 2px solid #1a1a1a; font-size: 14px; font-weight: 700; color: #1a1a1a; text-decoration: none;")) {
                                            "Open dashboard"
                                        }
                                    }
                                }
                                tr {
                                    td style=(format!("font-family: {EMAIL_FONT}; font-size: 13px; line-height: 1.4; color: #8a8a8a; padding: 16px 0 0; border-top: 1px solid #d4d4d4;")) {
                                        "You get this because a pending review sat untouched for more than "
                                        (threshold_hours) " hours after your last comment. Change the threshold or unsubscribe in "
                                        a href="https://prn.coreyja.studio/settings" style="color: #8a8a8a;" { "Settings" }
                                        ", or "
                                        a href=(unsubscribe_url) style="color: #8a8a8a;" { "pause reminders" }
                                        "."
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    .into_string()
}

#[cfg(test)]
mod tests {
    use jiff::{SignedDuration as Duration, Timestamp};
    use sqlx::PgPool;
    use std::sync::Arc;
    use std::time::{Duration as StdDuration, Instant};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_string_contains, method, path},
    };

    use super::*;
    use crate::state::test_support::{test_config, test_state};
    use cja::jobs::{CancellationToken, DEFAULT_MAX_RETRIES, JobWorkerConfig, worker::job_worker};
    use tracing_subscriber::{Layer, layer::Context, prelude::*};

    /// Insert an active user with a far-future token expiry so `SyncUser` never
    /// needs to hit the refresh endpoint (keeps the mock surface to /graphql).
    async fn insert_active_user(state: &AppState, threshold_hours: i32) -> Uuid {
        let user_id = Uuid::new_v4();
        sqlx::query!(
            "INSERT INTO users (
                user_id, github_login, github_user_id, access_token_enc,
                refresh_token_enc, token_expires_at, email, threshold_hours
            )
            VALUES ($1, 'coreyja', 12345, $2, $3, $4, 'corey@example.com', $5)",
            user_id,
            state
                .crypto
                .encrypt("gho_access", user_id.as_bytes())
                .unwrap(),
            state
                .crypto
                .encrypt("ghr_refresh", user_id.as_bytes())
                .unwrap(),
            cja::jiff_sqlx::Timestamp::from(Timestamp::now() + Duration::from_hours(30 * 24)),
            threshold_hours,
        )
        .execute(&state.db)
        .await
        .unwrap();
        user_id
    }

    /// Mount a single-page search response returning the given search nodes.
    async fn mount_search(mock: &MockServer, nodes: serde_json::Value) {
        Mock::given(method("POST"))
            .and(path("/graphql"))
            .and(body_string_contains("involves:"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "search": {
                        "pageInfo": { "hasNextPage": false, "endCursor": null },
                        "nodes": nodes
                    }
                }
            })))
            .mount(mock)
            .await;
    }

    fn pr_node(url: &str, review_id: &str, comment_at: Timestamp, total: i32) -> serde_json::Value {
        let comment_nodes = if total > 0 {
            serde_json::json!([{ "createdAt": comment_at.to_string() }])
        } else {
            serde_json::json!([])
        };
        serde_json::json!({
            "__typename": "PullRequest",
            "url": url,
            "title": "Some PR",
            "repository": { "nameWithOwner": "o/r" },
            "reviews": { "nodes": [{
                "id": review_id,
                "createdAt": comment_at.to_string(),
                "comments": { "totalCount": total, "nodes": comment_nodes }
            }]}
        })
    }

    fn state_pointing_at(mock: &MockServer, db: PgPool) -> AppState {
        let mut config = test_config();
        config.github_api_base = mock.uri();
        test_state(db, config)
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn sync_inserts_and_applies_backlog_rule(db: PgPool) {
        let mock = MockServer::start().await;
        let state = state_pointing_at(&mock, db.clone());
        let user_id = insert_active_user(&state, 4).await;

        // One stale review (10h old > 4h threshold → backlog), one fresh review
        // (1h old → email-eligible), one empty shell (skipped).
        let stale_at = Timestamp::now() - Duration::from_hours(10);
        let fresh_at = Timestamp::now() - Duration::from_hours(1);
        mount_search(
            &mock,
            serde_json::json!([
                pr_node("https://github.com/o/r/pull/1", "R_STALE", stale_at, 2),
                pr_node("https://github.com/o/r/pull/2", "R_FRESH", fresh_at, 1),
                pr_node(
                    "https://github.com/o/r/pull/3",
                    "R_EMPTY",
                    Timestamp::now(),
                    0
                ),
            ]),
        )
        .await;

        SyncUser { user_id }.run(state.clone()).await.unwrap();

        let rows = sqlx::query!(
            "SELECT review_id, is_backlog FROM pending_reviews WHERE user_id = $1 ORDER BY review_id",
            user_id
        )
        .fetch_all(&db)
        .await
        .unwrap();

        assert_eq!(rows.len(), 2, "empty shell must be skipped");
        assert_eq!(rows[0].review_id, "R_FRESH");
        assert!(!rows[0].is_backlog, "fresh-on-first-sight is not backlog");
        assert_eq!(rows[1].review_id, "R_STALE");
        assert!(rows[1].is_backlog, "stale-on-first-sight is backlog");
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn backlog_clears_when_a_review_is_seen_fresh_again(db: PgPool) {
        // First sweep: a stale review → backlog.
        let mock = MockServer::start().await;
        let state = state_pointing_at(&mock, db.clone());
        let user_id = insert_active_user(&state, 4).await;
        mount_search(
            &mock,
            serde_json::json!([pr_node(
                "https://github.com/o/r/pull/1",
                "R1",
                Timestamp::now() - Duration::from_hours(10),
                1
            )]),
        )
        .await;
        SyncUser { user_id }.run(state).await.unwrap();

        let backlog: bool =
            sqlx::query_scalar!("SELECT is_backlog FROM pending_reviews WHERE review_id = 'R1'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(backlog, "first sight stale → backlog");

        // Second sweep: same review now fresh (a new comment landed) → backlog
        // clears and it re-enters the email lifecycle. Fresh mock server.
        let mock = MockServer::start().await;
        let state = state_pointing_at(&mock, db.clone());
        mount_search(
            &mock,
            serde_json::json!([pr_node(
                "https://github.com/o/r/pull/1",
                "R1",
                Timestamp::now() - Duration::from_mins(5),
                2
            )]),
        )
        .await;
        SyncUser { user_id }.run(state).await.unwrap();

        let backlog: bool =
            sqlx::query_scalar!("SELECT is_backlog FROM pending_reviews WHERE review_id = 'R1'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(!backlog, "seen fresh again → backlog cleared");
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn reap_deletes_reviews_not_seen_this_sweep(db: PgPool) {
        let mock = MockServer::start().await;
        let state = state_pointing_at(&mock, db.clone());
        let user_id = insert_active_user(&state, 4).await;
        mount_search(
            &mock,
            serde_json::json!([
                pr_node(
                    "https://github.com/o/r/pull/1",
                    "R1",
                    Timestamp::now() - Duration::from_hours(1),
                    1
                ),
                pr_node(
                    "https://github.com/o/r/pull/2",
                    "R2",
                    Timestamp::now() - Duration::from_hours(1),
                    1
                ),
            ]),
        )
        .await;
        SyncUser { user_id }.run(state).await.unwrap();

        assert_eq!(
            sqlx::query_scalar!(
                "SELECT COUNT(*) FROM pending_reviews WHERE user_id = $1",
                user_id
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            Some(2)
        );

        // Second sweep only returns R1; R2 was submitted/discarded → reaped.
        let mock = MockServer::start().await;
        let state = state_pointing_at(&mock, db.clone());
        mount_search(
            &mock,
            serde_json::json!([pr_node(
                "https://github.com/o/r/pull/1",
                "R1",
                Timestamp::now() - Duration::from_hours(1),
                1
            )]),
        )
        .await;
        SyncUser { user_id }.run(state).await.unwrap();

        let remaining = sqlx::query_scalar!(
            "SELECT review_id FROM pending_reviews WHERE user_id = $1",
            user_id
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(remaining, vec!["R1".to_string()], "R2 reaped, R1 kept");
    }

    // --- SendReminder tests ---

    async fn insert_user_for_reminder(db: &PgPool, threshold_hours: i32) -> Uuid {
        let state = test_state(db.clone(), test_config());
        let user_id = Uuid::new_v4();
        sqlx::query!(
            "INSERT INTO users (
                user_id, github_login, github_user_id, access_token_enc,
                refresh_token_enc, token_expires_at, email, threshold_hours
            )
            VALUES ($1, 'coreyja', 12345, $2, $3, $4, 'corey@example.com', $5)",
            user_id,
            state.crypto.encrypt("tok", user_id.as_bytes()).unwrap(),
            state.crypto.encrypt("ref", user_id.as_bytes()).unwrap(),
            cja::jiff_sqlx::Timestamp::from(Timestamp::now() + Duration::from_hours(30 * 24)),
            threshold_hours,
        )
        .execute(db)
        .await
        .unwrap();
        user_id
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_reminder_review(
        db: &PgPool,
        user_id: Uuid,
        review_id: &str,
        pr_title: &str,
        last_comment_at: Timestamp,
        is_backlog: bool,
        dismissed_at: Option<Timestamp>,
        notified_at: Option<Timestamp>,
    ) -> Uuid {
        let row = sqlx::query!(
            "INSERT INTO pending_reviews (
                review_id, user_id, pr_url, pr_title, repo_name_with_owner,
                comment_count, last_comment_at, last_seen_at, is_backlog,
                dismissed_at, notified_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING id",
            review_id,
            user_id,
            format!("https://github.com/o/r/pull/{}", review_id),
            pr_title,
            "o/r",
            1,
            cja::jiff_sqlx::Timestamp::from(last_comment_at),
            cja::jiff_sqlx::Timestamp::from(Timestamp::now()),
            is_backlog,
            dismissed_at.map(cja::jiff_sqlx::Timestamp::from),
            notified_at.map(cja::jiff_sqlx::Timestamp::from),
        )
        .fetch_one(db)
        .await
        .unwrap();
        row.id
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_emails_eligible_reviews(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;

        // Eligible: stale (5h > 4h), not backlog, not dismissed, not notified
        insert_reminder_review(
            &db,
            user_id,
            "R1",
            "Stale PR",
            Timestamp::now() - Duration::from_hours(5),
            false,
            None,
            None,
        )
        .await;
        // Ineligible: not stale (1h < 4h)
        insert_reminder_review(
            &db,
            user_id,
            "R2",
            "Fresh PR",
            Timestamp::now() - Duration::from_hours(1),
            false,
            None,
            None,
        )
        .await;

        SendReminder { user_id }.run(state).await.unwrap();

        {
            let sent = capturing.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].to, "corey@example.com");
            assert!(sent[0].html_body.contains("Stale PR"));
            assert!(!sent[0].html_body.contains("Fresh PR"));
        }

        // notified_at stamped on eligible row only
        let notified: Option<cja::jiff_sqlx::Timestamp> =
            sqlx::query_scalar!("SELECT notified_at FROM pending_reviews WHERE review_id = 'R1'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(notified.is_some());
        let notified_r2: Option<cja::jiff_sqlx::Timestamp> =
            sqlx::query_scalar!("SELECT notified_at FROM pending_reviews WHERE review_id = 'R2'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(notified_r2.is_none());
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_second_tick_does_not_re_email(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 3).await;

        // A review that crossed the threshold between ticks: emailed once by
        // the first run, then the notified_at dedup keeps every subsequent
        // tick quiet.
        insert_reminder_review(
            &db,
            user_id,
            "R1",
            "Crossed between ticks",
            Timestamp::now() - Duration::from_hours(4),
            false,
            None,
            None,
        )
        .await;

        SendReminder { user_id }.run(state.clone()).await.unwrap();
        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "second tick must not re-email");
        assert!(sent[0].html_body.contains("Crossed between ticks"));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_staleness_boundary(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;

        // Just under threshold (4h - 1s) → NOT eligible (strict >)
        insert_reminder_review(
            &db,
            user_id,
            "R_AT",
            "At threshold",
            Timestamp::now() - Duration::from_hours(4) + Duration::from_secs(1),
            false,
            None,
            None,
        )
        .await;
        // Just past threshold → eligible
        insert_reminder_review(
            &db,
            user_id,
            "R_PAST",
            "Past threshold",
            Timestamp::now() - Duration::from_hours(4) - Duration::from_secs(1),
            false,
            None,
            None,
        )
        .await;

        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].html_body.contains("Past threshold"));
        assert!(!sent[0].html_body.contains("At threshold"));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_per_review_dedup(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;

        // Reminded 3 days ago, no comment since (last_comment_at older than
        // notified_at) → still inside the 7-day window → excluded.
        insert_reminder_review(
            &db,
            user_id,
            "R_RECENT",
            "Recently notified",
            Timestamp::now() - Duration::from_hours(10 * 24),
            false,
            None,
            Some(Timestamp::now() - Duration::from_hours(3 * 24)),
        )
        .await;
        // Reminded 8 days ago, no comment since → past the 7-day window → the
        // untouched-stale re-nudge fires.
        insert_reminder_review(
            &db,
            user_id,
            "R_OLD",
            "Old notification",
            Timestamp::now() - Duration::from_hours(10 * 24),
            false,
            None,
            Some(Timestamp::now() - Duration::from_hours(8 * 24)),
        )
        .await;

        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].html_body.contains("Old notification"));
        assert!(!sent[0].html_body.contains("Recently notified"));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_new_comment_after_reminder_starts_a_new_cycle(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 3).await;

        // First crossing → first reminder.
        insert_reminder_review(
            &db,
            user_id,
            "R1",
            "Neglected twice",
            Timestamp::now() - Duration::from_hours(4),
            false,
            None,
            None,
        )
        .await;
        SendReminder { user_id }.run(state.clone()).await.unwrap();
        assert_eq!(capturing.sent.lock().unwrap().len(), 1);

        // Simulate the passage of time: the reminder went out 2 days ago, the
        // user commented again 4 hours ago (i.e. AFTER that reminder), then
        // neglected the review past the threshold again. notified_at <
        // last_comment_at → a new comment starts a new reminder cycle, well
        // inside the 7-day window.
        sqlx::query!(
            "UPDATE pending_reviews
             SET notified_at = now() - interval '2 days',
                 last_comment_at = now() - interval '4 hours'
             WHERE review_id = 'R1'"
        )
        .execute(&db)
        .await
        .unwrap();

        SendReminder { user_id }.run(state).await.unwrap();

        {
            let sent = capturing.sent.lock().unwrap();
            assert_eq!(
                sent.len(),
                2,
                "a comment newer than the last reminder must re-arm it"
            );
            assert!(sent[1].html_body.contains("Neglected twice"));
        }

        // And the stamp was refreshed, closing the new cycle.
        let notified: Option<cja::jiff_sqlx::Timestamp> =
            sqlx::query_scalar!("SELECT notified_at FROM pending_reviews WHERE review_id = 'R1'")
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(
            jiff::Timestamp::from(notified.unwrap()) > Timestamp::now() - Duration::from_mins(1)
        );
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_re_crossing_without_a_newer_comment_stays_quiet(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 3).await;

        // Control for the new-cycle rule: reminded 2 days ago, and the newest
        // comment predates that reminder. Stale again, but no new comment and
        // inside the 7-day window → no email.
        insert_reminder_review(
            &db,
            user_id,
            "R1",
            "Still the same neglect",
            Timestamp::now() - Duration::from_hours(5 * 24),
            false,
            None,
            Some(Timestamp::now() - Duration::from_hours(2 * 24)),
        )
        .await;

        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 0);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_excludes_backlog_and_dismissed(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;

        // Backlog → excluded
        insert_reminder_review(
            &db,
            user_id,
            "R_BACK",
            "Backlog",
            Timestamp::now() - Duration::from_hours(10),
            true,
            None,
            None,
        )
        .await;
        // Dismissed → excluded
        insert_reminder_review(
            &db,
            user_id,
            "R_DISM",
            "Dismissed",
            Timestamp::now() - Duration::from_hours(10),
            false,
            Some(Timestamp::now()),
            None,
        )
        .await;
        // Eligible
        insert_reminder_review(
            &db,
            user_id,
            "R_OK",
            "OK",
            Timestamp::now() - Duration::from_hours(10),
            false,
            None,
            None,
        )
        .await;

        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].html_body.contains("OK"));
        assert!(!sent[0].html_body.contains("Backlog"));
        assert!(!sent[0].html_body.contains("Dismissed"));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_caps_at_20(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;

        for i in 0..25 {
            insert_reminder_review(
                &db,
                user_id,
                &format!("R{}", i),
                &format!("PR {}", i),
                Timestamp::now() - Duration::from_hours(5),
                false,
                None,
                None,
            )
            .await;
        }

        SendReminder { user_id }.run(state).await.unwrap();

        {
            let sent = capturing.sent.lock().unwrap();
            assert_eq!(sent.len(), 1);
            // Count the review rows in the HTML (one meta line per review)
            let row_count = sent[0].html_body.matches("since last comment").count();
            assert_eq!(row_count, 20);
        }

        // All 20 eligible rows stamped
        let notified_count = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM pending_reviews WHERE user_id = $1 AND notified_at IS NOT NULL",
            user_id
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(notified_count, Some(20));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_no_eligible_no_email(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;

        // Only fresh review → not eligible
        insert_reminder_review(
            &db,
            user_id,
            "R1",
            "Fresh",
            Timestamp::now() - Duration::from_hours(1),
            false,
            None,
            None,
        )
        .await;

        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 0);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_skips_inactive_user(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;
        sqlx::query!(
            "UPDATE users SET status = 'paused' WHERE user_id = $1",
            user_id
        )
        .execute(&db)
        .await
        .unwrap();

        insert_reminder_review(
            &db,
            user_id,
            "R1",
            "Stale",
            Timestamp::now() - Duration::from_hours(10),
            false,
            None,
            None,
        )
        .await;

        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 0);
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_skips_paused_user_and_unpause_resumes(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;
        sqlx::query!(
            "UPDATE users SET reminders_paused = true WHERE user_id = $1",
            user_id
        )
        .execute(&db)
        .await
        .unwrap();

        // Eligible review exists — the pause alone must keep the tick quiet.
        insert_reminder_review(
            &db,
            user_id,
            "R1",
            "Stale while paused",
            Timestamp::now() - Duration::from_hours(10),
            false,
            None,
            None,
        )
        .await;

        SendReminder { user_id }.run(state.clone()).await.unwrap();
        assert_eq!(capturing.sent.lock().unwrap().len(), 0, "paused → no email");

        // Unpause → the same review is emailed on the next tick.
        sqlx::query!(
            "UPDATE users SET reminders_paused = false WHERE user_id = $1",
            user_id
        )
        .execute(&db)
        .await
        .unwrap();

        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "unpause resumes reminders");
        assert!(sent[0].html_body.contains("Stale while paused"));
    }

    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn send_reminder_carries_unsubscribe_header_and_footer_link(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        let user_id = insert_user_for_reminder(&db, 4).await;
        let token: Uuid = sqlx::query_scalar!(
            "SELECT unsubscribe_token FROM users WHERE user_id = $1",
            user_id
        )
        .fetch_one(&db)
        .await
        .unwrap();

        insert_reminder_review(
            &db,
            user_id,
            "R1",
            "Stale PR",
            Timestamp::now() - Duration::from_hours(5),
            false,
            None,
            None,
        )
        .await;

        SendReminder { user_id }.run(state).await.unwrap();

        let sent = capturing.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        // test_config().base_url is https://prn.test
        let unsubscribe_url = format!("https://prn.test/unsubscribe/{token}");
        assert_eq!(
            sent[0].list_unsubscribe.as_deref(),
            Some(format!("<{unsubscribe_url}>").as_str()),
            "List-Unsubscribe header value with RFC 2369 angle brackets"
        );
        assert!(
            sent[0].html_body.contains(&unsubscribe_url),
            "footer links to the unsubscribe URL"
        );
        assert!(sent[0].html_body.contains("pause reminders"));
    }

    // --- DEV-3254: worker outcome identity (cja c08bbb0, #116) ---

    /// One captured tracing event: its `(field name, value)` pairs.
    type CapturedEvent = Vec<(String, String)>;

    /// Captures every tracing event that reaches this thread's default
    /// subscriber as a field map, so assertions can match exact field values
    /// on the same event (the test double for worker outcome logs).
    #[derive(Clone)]
    struct EventCapture(Arc<std::sync::Mutex<Vec<CapturedEvent>>>);

    struct FieldRecorder<'a>(&'a mut Vec<(String, String)>);
    impl tracing::field::Visit for FieldRecorder<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            // Display-sigil fields (all worker outcome fields) and the event
            // macro's `message` field both reach `record_debug` with their
            // unquoted text, so exact value matching works.
            self.0
                .push((field.name().to_string(), format!("{value:?}")));
        }
    }

    impl<S: tracing::Subscriber> Layer<S> for EventCapture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            let mut fields = Vec::new();
            event.record(&mut FieldRecorder(&mut fields));
            self.0.lock().unwrap().push(fields);
        }
    }

    /// The recorded value of `name` on one captured event, if present.
    fn field<'a>(event: &'a CapturedEvent, name: &str) -> Option<&'a str> {
        event
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// DEV-3254: cja c08bbb0 (#116) must put `job.name`/`job.context` on the
    /// worker's outcome events, so Blink can attribute prn's worker outcomes.
    /// Drives the real `job_worker` loop — the same call `main.rs` makes —
    /// against a real `SendReminder` enqueue, and asserts the "Job Ran"
    /// outcome carries the job's identity on that same event. The enrolled
    /// user has no eligible reviews, so the job no-ops and no mail is sent.
    #[sqlx::test(migrator = "crate::MIGRATOR")]
    async fn worker_outcome_carries_job_identity(db: PgPool) {
        let capturing = Arc::new(crate::email::CapturingSender::default());
        let state = crate::state::test_support::test_state_with_mailer(
            db.clone(),
            test_config(),
            capturing.clone(),
        );
        // No reviews for this user: the job no-ops (Ok), so the outcome is
        // "Job Ran" and the mail double stays empty.
        let user_id = insert_user_for_reminder(&db, 4).await;

        let events: Arc<std::sync::Mutex<Vec<CapturedEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let token = CancellationToken::new();
        {
            // Thread-local capture: `#[sqlx::test]` runs on a current-thread
            // runtime (sqlx-macros-core `test_block_on`), so the worker and
            // its events stay on this thread. Do not convert this test to a
            // multi-thread runtime (the guard would go out of scope on the
            // wrong thread).
            let _guard = tracing::subscriber::set_default(
                tracing_subscriber::registry().with(EventCapture(events.clone())),
            );

            (SendReminder { user_id })
                .enqueue(state.clone(), "worker-outcome-test".to_string(), None)
                .await
                .unwrap();

            let worker = job_worker(
                state.clone(),
                crate::jobs::Jobs,
                StdDuration::from_millis(50),
                DEFAULT_MAX_RETRIES,
                token.clone(),
                JobWorkerConfig::default(),
            );
            tokio::pin!(worker);

            let deadline = Instant::now() + StdDuration::from_secs(10);
            loop {
                tokio::select! {
                    biased;
                    result = &mut worker => panic!("worker exited before outcome: {result:?}"),
                    _ = tokio::time::sleep(StdDuration::from_millis(50)) => {}
                }
                let done = events.lock().unwrap().iter().any(|event| {
                    field(event, "message") == Some("Job Ran")
                        && field(event, "job.name") == Some("SendReminder")
                });
                if done {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "no Job Ran outcome within 10s; events: {:?}",
                    events.lock().unwrap()
                );
            }
            token.cancel();
            let _ = tokio::time::timeout(StdDuration::from_secs(5), worker).await;
        }

        let ran = events
            .lock()
            .unwrap()
            .iter()
            .find(|event| {
                field(event, "message") == Some("Job Ran")
                    && field(event, "job.name") == Some("SendReminder")
            })
            .cloned()
            .expect("Job Ran outcome with job.name present");
        assert_eq!(field(&ran, "job.context"), Some("worker-outcome-test"));
        assert!(field(&ran, "job_id").is_some_and(|value| !value.is_empty()));

        // The job completed and was consumed (not dead-lettered), and no
        // mail was sent — mail suppression holds under the new worker.
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM jobs")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(capturing.sent.lock().unwrap().len(), 0);
    }
}
