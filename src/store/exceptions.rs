use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use serde::Serialize;
use serde_json::{Value, json};

use super::{Store, advisory::AdvisoryStore};

const MAX_EXCEPTION_SECONDS: u32 = 365 * 24 * 60 * 60;

#[derive(Subcommand)]
pub enum ExceptionCommand {
    /// Suppress future automatic notifications for one occurrence until expiry.
    Grant {
        #[arg(long)]
        target: i64,
        #[arg(long)]
        occurrence: i64,
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_EXCEPTION_SECONDS)))]
        for_seconds: u32,
        #[arg(long)]
        actor: String,
        #[arg(long)]
        reason: String,
    },
    /// End an active exception and record the reason.
    Revoke {
        #[arg(long)]
        target: i64,
        #[arg(long)]
        exception: i64,
        #[arg(long)]
        actor: String,
        #[arg(long)]
        reason: String,
    },
    /// List the exception history for one occurrence.
    List {
        #[arg(long)]
        target: i64,
        #[arg(long)]
        occurrence: i64,
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(i64).range(0..))]
        after: i64,
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=500))]
        limit: u16,
    },
}

pub async fn execute<'a>(
    store: impl Into<AdvisoryStore<'a>>,
    command: ExceptionCommand,
) -> Result<Value> {
    let store = store.into();
    match command {
        ExceptionCommand::Grant {
            target,
            occurrence,
            for_seconds,
            actor,
            reason,
        } => Ok(
            json!({ "id": store.grant_exception(target, occurrence, for_seconds, &actor, &reason).await? }),
        ),
        ExceptionCommand::Revoke {
            target,
            exception,
            actor,
            reason,
        } => {
            store
                .revoke_exception(target, exception, &actor, &reason)
                .await?;
            Ok(json!({ "id": exception, "revoked": true }))
        }
        ExceptionCommand::List {
            target,
            occurrence,
            after,
            limit,
        } => {
            let mut rows = store
                .exception_history(target, occurrence, after, limit)
                .await?;
            let has_next = rows.len() > usize::from(limit);
            rows.truncate(usize::from(limit));
            let next_after = rows.last().filter(|_| has_next).map(|row| row.id);
            Ok(
                json!({ "target": target, "occurrence": occurrence, "exceptions": rows, "next_after": next_after }),
            )
        }
    }
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct Exception {
    id: i64,
    occurrence_id: i64,
    granted_at: i64,
    expires_at: i64,
    granted_by: String,
    reason: String,
    revoked_at: Option<i64>,
    revoked_by: Option<String>,
    revocation_reason: Option<String>,
    status: String,
}

impl Store {
    pub(super) async fn grant_exception(
        &self,
        target: i64,
        occurrence: i64,
        duration: u32,
        actor: &str,
        reason: &str,
    ) -> Result<i64> {
        validate_grant(duration, actor, reason)?;
        // This is the first write, so concurrent grants check for an active
        // exception while holding the SQLite write lock.
        sqlx::query_scalar(
            "INSERT INTO advisory_exceptions (occurrence_id, expires_at, granted_by, reason)
             SELECT id, unixepoch() + ?, ?, ? FROM advisory_occurrences AS occurrence
             WHERE target_id = ? AND id = ? AND state = 'observed'
               AND NOT EXISTS (
                   SELECT 1 FROM advisory_exceptions AS prior
                   WHERE prior.occurrence_id = occurrence.id
                     AND prior.revoked_at IS NULL AND prior.expires_at > unixepoch()
               )
             RETURNING id",
        )
        .bind(duration)
        .bind(actor.trim())
        .bind(reason.trim())
        .bind(target)
        .bind(occurrence)
        .fetch_optional(&self.pool)
        .await?
        .context(
            "target occurrence is missing, is not observed, or already has an active exception",
        )
    }

    pub(super) async fn revoke_exception(
        &self,
        target: i64,
        exception: i64,
        actor: &str,
        reason: &str,
    ) -> Result<()> {
        validate_audit_fields(actor, reason)?;
        let result = sqlx::query(
            "UPDATE advisory_exceptions
             SET revoked_at = unixepoch(), revoked_by = ?, revocation_reason = ?
             WHERE id = ? AND revoked_at IS NULL AND expires_at > unixepoch()
               AND granted_at <= unixepoch()
               AND occurrence_id IN (SELECT id FROM advisory_occurrences WHERE target_id = ?)",
        )
        .bind(actor.trim())
        .bind(reason.trim())
        .bind(exception)
        .bind(target)
        .execute(&self.pool)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "active exception does not exist for this target"
        );
        Ok(())
    }

    async fn exception_history(
        &self,
        target: i64,
        occurrence: i64,
        after: i64,
        limit: u16,
    ) -> Result<Vec<Exception>> {
        ensure!(
            after >= 0 && (1..=500).contains(&limit),
            "invalid exception history page"
        );
        sqlx::query_scalar::<_, i64>(
            "SELECT id FROM advisory_occurrences WHERE target_id = ? AND id = ?",
        )
        .bind(target)
        .bind(occurrence)
        .fetch_optional(&self.pool)
        .await?
        .context("occurrence does not exist for this target")?;
        Ok(sqlx::query_as(
            "SELECT entry.*,
                    CASE WHEN revoked_at IS NOT NULL THEN 'revoked'
                         WHEN expires_at <= unixepoch() THEN 'expired'
                         ELSE 'active' END AS status
             FROM advisory_exceptions AS entry
             WHERE occurrence_id = ? AND id > ? ORDER BY id LIMIT ?",
        )
        .bind(occurrence)
        .bind(after)
        .bind(i64::from(limit) + 1)
        .fetch_all(&self.pool)
        .await?)
    }
}

pub(super) fn validate_audit_fields(actor: &str, reason: &str) -> Result<()> {
    for (value, max, label) in [(actor, 128, "actor"), (reason, 1024, "reason")] {
        ensure!(
            (1..=max).contains(&value.trim().len()) && !value.chars().any(char::is_control),
            "exception {label} must contain between 1 and {max} bytes of printable text"
        );
    }
    Ok(())
}

pub(super) fn validate_grant(duration: u32, actor: &str, reason: &str) -> Result<()> {
    validate_audit_fields(actor, reason)?;
    ensure!(
        (1..=MAX_EXCEPTION_SECONDS).contains(&duration),
        "invalid exception duration"
    );
    Ok(())
}

impl AdvisoryStore<'_> {
    pub(super) async fn grant_exception(
        self,
        target: i64,
        occurrence: i64,
        duration: u32,
        actor: &str,
        reason: &str,
    ) -> Result<i64> {
        match self {
            Self::Sqlite(store) => {
                store
                    .grant_exception(target, occurrence, duration, actor, reason)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .grant_exception(target, occurrence, duration, actor, reason)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .grant_exception(target, occurrence, duration, actor, reason)
                    .await
            }
        }
    }

    pub(super) async fn revoke_exception(
        self,
        target: i64,
        exception: i64,
        actor: &str,
        reason: &str,
    ) -> Result<()> {
        match self {
            Self::Sqlite(store) => {
                store
                    .revoke_exception(target, exception, actor, reason)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .revoke_exception(target, exception, actor, reason)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .revoke_exception(target, exception, actor, reason)
                    .await
            }
        }
    }

    async fn exception_history(
        self,
        target: i64,
        occurrence: i64,
        after: i64,
        limit: u16,
    ) -> Result<Vec<Exception>> {
        match self {
            Self::Sqlite(store) => {
                store
                    .exception_history(target, occurrence, after, limit)
                    .await
            }
            Self::Postgres(store) => {
                store
                    .exception_history(target, occurrence, after, limit)
                    .await
            }
            Self::Mysql(store) => {
                store
                    .exception_history(target, occurrence, after, limit)
                    .await
            }
        }
    }
}
