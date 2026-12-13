occurrence.*, active.id AS active_exception_id, active.expires_at AS exception_expires_at,
       remediation.id AS latest_remediation_id,
       CASE WHEN remediation.reopened_evaluation_id IS NOT NULL THEN 'reopened'
            WHEN remediation.id IS NOT NULL THEN 'resolved' END AS remediation_status
FROM advisory_occurrences AS occurrence
LEFT JOIN LATERAL (
    SELECT id, expires_at FROM advisory_exceptions
    WHERE occurrence_id = occurrence.id AND revoked_at IS NULL
      AND expires_at > floor(extract(epoch FROM statement_timestamp()))::bigint
    ORDER BY id DESC LIMIT 1
) AS active ON true
LEFT JOIN LATERAL (
    SELECT id, reopened_evaluation_id FROM advisory_remediations
    WHERE occurrence_id = occurrence.id ORDER BY id DESC LIMIT 1
) AS remediation ON true
