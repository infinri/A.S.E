CREATE TABLE advisory_remediations (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    occurrence_id BIGINT NOT NULL,
    package_key TEXT NOT NULL,
    affected_evaluation_id BIGINT NOT NULL,
    fixed_scan_id BIGINT NOT NULL,
    advisory_modified TEXT NOT NULL,
    fixed_purls LONGBLOB NOT NULL,
    resolved_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    reopened_evaluation_id BIGINT,
    -- Unique indexes allow multiple NULLs, so only open episodes
    -- occupy a unique slot for the occurrence.
    active_episode TINYINT GENERATED ALWAYS AS (
        CASE WHEN reopened_evaluation_id IS NULL THEN 1 ELSE NULL END
    ) VIRTUAL,
    UNIQUE KEY advisory_remediations_active (occurrence_id, active_episode),
    KEY advisory_remediations_history (occurrence_id, id),
    FOREIGN KEY (occurrence_id) REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    FOREIGN KEY (affected_evaluation_id) REFERENCES advisory_evaluations(id),
    FOREIGN KEY (fixed_scan_id) REFERENCES provider_scans(id),
    FOREIGN KEY (reopened_evaluation_id) REFERENCES advisory_evaluations(id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
