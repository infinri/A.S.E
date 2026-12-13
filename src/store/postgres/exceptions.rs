use anyhow::{Context, Result, ensure};

use super::{PostgresInventory, lock_target};
use crate::store::exceptions::{Exception, validate_audit_fields, validate_grant};

impl PostgresInventory {
    pub(in crate::store) async fn grant_exception(
        &self,
        target: i64,
        occurrence: i64,
        duration: u32,
        actor: &str,
        reason: &str,
    ) -> Result<i64> {
        validate_grant(duration, actor, reason)?;
        let mut transaction = self.pool.begin().await?;
        lock_target(&mut transaction, target).await?;
        let id = sqlx::query_scalar(
            "INSERT INTO advisory_exceptions (occurrence_id, expires_at, granted_by, reason)
             SELECT id, floor(extract(epoch FROM statement_timestamp()))::bigint + $3, $4, $5
             FROM advisory_occurrences AS occurrence
             WHERE target_id = $1 AND id = $2 AND state = 'observed'
               AND NOT EXISTS (
                   SELECT 1 FROM advisory_exceptions AS prior
                   WHERE prior.occurrence_id = occurrence.id AND prior.revoked_at IS NULL
                     AND prior.expires_at > floor(extract(epoch FROM statement_timestamp()))::bigint
               )
             RETURNING id",
        )
        .bind(target)
        .bind(occurrence)
        .bind(i64::from(duration))
        .bind(actor.trim())
        .bind(reason.trim())
        .fetch_optional(&mut *transaction)
        .await?
        .context(
            "target occurrence is missing, is not observed, or already has an active exception",
        )?;
        transaction.commit().await?;
        Ok(id)
    }

    pub(in crate::store) async fn revoke_exception(
        &self,
        target: i64,
        exception: i64,
        actor: &str,
        reason: &str,
    ) -> Result<()> {
        validate_audit_fields(actor, reason)?;
        let mut transaction = self.pool.begin().await?;
        lock_target(&mut transaction, target).await?;
        let result = sqlx::query(
            "UPDATE advisory_exceptions
             SET revoked_at = floor(extract(epoch FROM statement_timestamp()))::bigint,
                 revoked_by = $3, revocation_reason = $4
             WHERE id = $2 AND revoked_at IS NULL
               AND expires_at > floor(extract(epoch FROM statement_timestamp()))::bigint
               AND granted_at <= floor(extract(epoch FROM statement_timestamp()))::bigint
               AND occurrence_id IN (SELECT id FROM advisory_occurrences WHERE target_id = $1)",
        )
        .bind(target)
        .bind(exception)
        .bind(actor.trim())
        .bind(reason.trim())
        .execute(&mut *transaction)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "active exception does not exist for this target"
        );
        transaction.commit().await?;
        Ok(())
    }

    pub(in crate::store) async fn exception_history(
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
            "SELECT id FROM advisory_occurrences WHERE target_id = $1 AND id = $2",
        )
        .bind(target)
        .bind(occurrence)
        .fetch_optional(&self.pool)
        .await?
        .context("occurrence does not exist for this target")?;
        Ok(sqlx::query_as(
            "SELECT entry.*,
                    CASE WHEN revoked_at IS NOT NULL THEN 'revoked'
                         WHEN expires_at <= floor(extract(epoch FROM statement_timestamp()))::bigint THEN 'expired'
                         ELSE 'active' END AS status
             FROM advisory_exceptions AS entry
             WHERE occurrence_id = $1 AND id > $2 ORDER BY id LIMIT $3",
        ).bind(occurrence).bind(after).bind(i64::from(limit) + 1).fetch_all(&self.pool).await?)
    }
}
