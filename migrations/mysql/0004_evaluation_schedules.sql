CREATE TABLE evaluation_schedules (
    target_id BIGINT PRIMARY KEY,
    interval_seconds BIGINT NOT NULL CHECK (interval_seconds BETWEEN 300 AND 604800),
    enabled BOOLEAN NOT NULL DEFAULT true,
    next_due_at BIGINT NOT NULL CHECK (next_due_at >= 0),
    lease_expires_at BIGINT,
    last_started_at BIGINT,
    last_finished_at BIGINT,
    last_succeeded_at BIGINT,
    last_failed_at BIGINT,
    consecutive_failures BIGINT NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    generation BIGINT NOT NULL DEFAULT 0 CHECK (generation >= 0),
    rematch_observation_id BIGINT,
    FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
    FOREIGN KEY (rematch_observation_id) REFERENCES inventory_observations(id),
    INDEX evaluation_schedules_due (enabled, next_due_at, target_id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
