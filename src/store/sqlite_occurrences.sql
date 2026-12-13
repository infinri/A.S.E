occurrence.*, active.id AS active_exception_id, active.expires_at AS exception_expires_at,
       remediation.id AS latest_remediation_id,
       CASE WHEN remediation.reopened_evaluation_id IS NOT NULL THEN 'reopened'
            WHEN remediation.id IS NOT NULL THEN 'resolved'
       END AS remediation_status
FROM advisory_occurrences AS occurrence
LEFT JOIN advisory_remediations AS remediation ON remediation.id = (
    SELECT max(id) FROM advisory_remediations WHERE occurrence_id = occurrence.id
)
LEFT JOIN advisory_exceptions AS active ON active.id = (
    SELECT max(id) FROM advisory_exceptions
    WHERE occurrence_id = occurrence.id AND revoked_at IS NULL AND expires_at > unixepoch()
)
