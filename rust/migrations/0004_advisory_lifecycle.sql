CREATE TABLE advisory_evaluations (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES provider_scans(id) ON DELETE CASCADE,
    report BLOB NOT NULL,
    evaluated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX advisory_evaluations_by_scan ON advisory_evaluations(scan_id, id);

CREATE TABLE advisory_occurrences (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    purl TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('observed', 'withdrawn', 'not_observed')),
    first_evaluation_id INTEGER NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    last_match_evaluation_id INTEGER NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    state_evaluation_id INTEGER NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    UNIQUE (target_id, provider, purl, advisory_id)
);

CREATE INDEX advisory_occurrences_by_target ON advisory_occurrences(target_id, id);
