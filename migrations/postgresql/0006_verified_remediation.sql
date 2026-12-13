CREATE TABLE advisory_remediations (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurrence_id BIGINT NOT NULL REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    package_key TEXT NOT NULL,
    affected_evaluation_id BIGINT NOT NULL REFERENCES advisory_evaluations(id),
    fixed_scan_id BIGINT NOT NULL REFERENCES provider_scans(id),
    advisory_modified TEXT NOT NULL,
    fixed_purls BYTEA NOT NULL,
    resolved_at TEXT NOT NULL DEFAULT (to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    reopened_evaluation_id BIGINT REFERENCES advisory_evaluations(id)
);

CREATE UNIQUE INDEX advisory_remediations_active ON advisory_remediations(occurrence_id)
    WHERE reopened_evaluation_id IS NULL;
CREATE INDEX advisory_remediations_history ON advisory_remediations(occurrence_id, id);
