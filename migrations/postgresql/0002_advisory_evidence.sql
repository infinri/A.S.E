CREATE TABLE provider_scans (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    snapshot_id BIGINT NOT NULL,
    observation_id BIGINT NOT NULL,
    provider TEXT NOT NULL,
    report BYTEA NOT NULL,
    completed_at TEXT NOT NULL DEFAULT (to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')),
    FOREIGN KEY (snapshot_id, observation_id) REFERENCES inventory_observations(snapshot_id, id) ON DELETE CASCADE
);

CREATE INDEX provider_scans_by_snapshot ON provider_scans(snapshot_id);

CREATE INDEX provider_scans_by_observation_and_provider ON provider_scans(observation_id, provider, id);

CREATE TABLE advisory_evaluations (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES provider_scans(id) ON DELETE CASCADE,
    report BYTEA NOT NULL,
    evaluated_at TEXT NOT NULL DEFAULT (to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
);

CREATE INDEX advisory_evaluations_by_scan ON advisory_evaluations(scan_id, id);

CREATE TABLE advisory_occurrences (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target_id BIGINT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    purl TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('observed', 'withdrawn', 'not_observed')),
    first_evaluation_id BIGINT NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    last_match_evaluation_id BIGINT NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    state_evaluation_id BIGINT NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    UNIQUE (target_id, provider, purl, advisory_id)
);

CREATE INDEX advisory_occurrences_by_target ON advisory_occurrences(target_id, id);
