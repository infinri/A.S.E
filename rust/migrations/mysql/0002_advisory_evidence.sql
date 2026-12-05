CREATE TABLE provider_scans (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    snapshot_id BIGINT NOT NULL,
    observation_id BIGINT NOT NULL,
    provider VARBINARY(64) NOT NULL,
    report LONGBLOB NOT NULL,
    completed_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    FOREIGN KEY (snapshot_id, observation_id)
        REFERENCES inventory_observations(snapshot_id, id) ON DELETE CASCADE,
    INDEX provider_scans_by_observation_and_provider (observation_id, provider, id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE advisory_evaluations (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    scan_id BIGINT NOT NULL,
    report LONGBLOB NOT NULL,
    evaluated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    FOREIGN KEY (scan_id) REFERENCES provider_scans(id) ON DELETE CASCADE,
    INDEX advisory_evaluations_by_scan (scan_id, id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE advisory_occurrences (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    target_id BIGINT NOT NULL,
    provider VARBINARY(64) NOT NULL,
    purl VARBINARY(2048) NOT NULL,
    advisory_id VARBINARY(128) NOT NULL,
    state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        CHECK (state IN ('observed', 'withdrawn', 'not_observed')),
    first_evaluation_id BIGINT NOT NULL,
    last_match_evaluation_id BIGINT NOT NULL,
    state_evaluation_id BIGINT NOT NULL,
    UNIQUE (target_id, provider, purl, advisory_id),
    FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
    FOREIGN KEY (first_evaluation_id) REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    FOREIGN KEY (last_match_evaluation_id) REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    FOREIGN KEY (state_evaluation_id) REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    INDEX advisory_occurrences_by_target (target_id, id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
