CREATE TABLE advisory_remediations (
    id INTEGER PRIMARY KEY,
    occurrence_id INTEGER NOT NULL REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    package_key TEXT NOT NULL,
    affected_evaluation_id INTEGER NOT NULL REFERENCES advisory_evaluations(id),
    fixed_scan_id INTEGER NOT NULL REFERENCES provider_scans(id),
    advisory_modified TEXT NOT NULL,
    fixed_purls BLOB NOT NULL,
    resolved_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    reopened_evaluation_id INTEGER REFERENCES advisory_evaluations(id)
);

CREATE UNIQUE INDEX advisory_remediations_active ON advisory_remediations(occurrence_id)
    WHERE reopened_evaluation_id IS NULL;
CREATE INDEX advisory_remediations_history ON advisory_remediations(occurrence_id, id);
