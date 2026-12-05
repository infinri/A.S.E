CREATE TABLE notification_deliveries (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    evaluation_id BIGINT NOT NULL,
    destination VARBINARY(64) NOT NULL,
    idempotency_key VARBINARY(32) NOT NULL UNIQUE DEFAULT (LOWER(HEX(RANDOM_BYTES(16)))),
    state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'pending',
    attempts INT NOT NULL DEFAULT 0,
    queued_at BIGINT NOT NULL,
    next_attempt_at BIGINT,
    lease_expires_at BIGINT,
    last_attempt_at BIGINT,
    finished_at BIGINT,
    last_outcome VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin,
    urgent_priority BIGINT,
    CHECK (OCTET_LENGTH(destination) BETWEEN 1 AND 64),
    CHECK (state IN ('pending', 'leased', 'retry_wait', 'delivered', 'failed')),
    CHECK (attempts BETWEEN 0 AND 5),
    CHECK (last_outcome IN ('delivered', 'retry_requested', 'permanent_failure', 'attempts_exhausted', 'lease_expired')),
    CHECK (urgent_priority IN (1, 2)),
    CHECK ((state IN ('pending', 'retry_wait')) = (next_attempt_at IS NOT NULL)),
    CHECK ((state = 'leased') = (lease_expires_at IS NOT NULL)),
    CHECK ((state IN ('delivered', 'failed')) = (finished_at IS NOT NULL)),
    UNIQUE KEY notification_delivery_route (evaluation_id, destination),
    INDEX notification_deliveries_due (destination, state, next_attempt_at),
    INDEX notification_deliveries_leases (state, attempts, lease_expires_at),
    FOREIGN KEY (evaluation_id) REFERENCES advisory_evaluations(id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE notification_watermarks (
    occurrence_id BIGINT NOT NULL,
    destination VARBINARY(64) NOT NULL,
    urgent_priority BIGINT NOT NULL,
    CHECK (OCTET_LENGTH(destination) BETWEEN 1 AND 64),
    CHECK (urgent_priority IN (1, 2)),
    PRIMARY KEY (occurrence_id, destination),
    FOREIGN KEY (occurrence_id) REFERENCES advisory_occurrences(id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE INDEX advisory_occurrences_by_last_match ON advisory_occurrences(last_match_evaluation_id);
