occurrence.id, CONVERT(occurrence.provider USING utf8mb4) AS provider,
       CONVERT(occurrence.purl USING utf8mb4) AS purl,
       CONVERT(occurrence.advisory_id USING utf8mb4) AS advisory_id,
       CONVERT(occurrence.state USING utf8mb4) AS state,
       occurrence.first_evaluation_id, occurrence.last_match_evaluation_id,
       occurrence.state_evaluation_id, active.id AS active_exception_id,
       active.expires_at AS exception_expires_at,
       remediation.id AS latest_remediation_id,
       CASE WHEN remediation.reopened_evaluation_id IS NOT NULL THEN 'reopened'
            WHEN remediation.id IS NOT NULL THEN 'resolved' END AS remediation_status
FROM advisory_occurrences AS occurrence
LEFT JOIN advisory_exceptions AS active ON active.id = (
    SELECT exception.id FROM advisory_exceptions AS exception
    WHERE exception.occurrence_id = occurrence.id AND exception.revoked_at IS NULL
      AND exception.expires_at > UNIX_TIMESTAMP()
    ORDER BY exception.id DESC LIMIT 1
)
LEFT JOIN advisory_remediations AS remediation ON remediation.id = (
    SELECT max(previous.id) FROM advisory_remediations AS previous
    WHERE previous.occurrence_id = occurrence.id
)
