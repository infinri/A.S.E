use anyhow::{Context, Result, ensure};

use super::{MysqlInventory, lock_target};
use crate::store::exceptions::{validate_audit_fields, validate_grant};

impl MysqlInventory {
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
        let result = sqlx::query(
            "INSERT INTO advisory_exceptions (occurrence_id, granted_at, expires_at, granted_by, reason)
             SELECT id, UNIX_TIMESTAMP(), UNIX_TIMESTAMP() + ?, ?, ?
             FROM advisory_occurrences AS occurrence
             WHERE target_id = ? AND id = ? AND state = 'observed'
               AND NOT EXISTS (
                   SELECT 1 FROM advisory_exceptions AS prior
                   WHERE prior.occurrence_id = occurrence.id AND prior.revoked_at IS NULL
                     AND prior.expires_at > UNIX_TIMESTAMP()
               )",
        ).bind(i64::from(duration)).bind(actor.trim()).bind(reason.trim()).bind(target)
         .bind(occurrence).execute(&mut *transaction).await?;
        ensure!(
            result.rows_affected() == 1,
            "target occurrence is missing, is not observed, or already has an active exception"
        );
        let id = i64::try_from(result.last_insert_id())
            .context("exception ID exceeds database range")?;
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
             SET revoked_at = UNIX_TIMESTAMP(), revoked_by = ?, revocation_reason = ?
             WHERE id = ? AND revoked_at IS NULL AND expires_at > UNIX_TIMESTAMP()
               AND granted_at <= UNIX_TIMESTAMP()
               AND occurrence_id IN (SELECT id FROM advisory_occurrences WHERE target_id = ?)",
        )
        .bind(actor.trim())
        .bind(reason.trim())
        .bind(exception)
        .bind(target)
        .execute(&mut *transaction)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "active exception does not exist for this target"
        );
        transaction.commit().await?;
        Ok(())
    }
}
