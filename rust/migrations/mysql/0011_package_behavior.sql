CREATE TABLE package_behavior_evidence (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    evidence_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
    release_key CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    purl TEXT NOT NULL,
    provider VARCHAR(32) NOT NULL,
    report LONGBLOB NOT NULL,
    recorded_at BIGINT NOT NULL,
    principal TEXT NOT NULL
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE INDEX package_behavior_release ON package_behavior_evidence (release_key, id);

CREATE TABLE package_behavior_events (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    evidence_id BIGINT NOT NULL,
    recorded_at BIGINT NOT NULL,
    principal TEXT NOT NULL,
    action VARCHAR(32) NOT NULL CHECK (action IN ('escalate', 'dismiss', 'reopen', 'except', 'revoke')),
    reason TEXT NOT NULL,
    expires_at BIGINT,
    CHECK ((action = 'except' AND expires_at IS NOT NULL AND expires_at > recorded_at)
        OR (action <> 'except' AND expires_at IS NULL)),
    FOREIGN KEY (evidence_id) REFERENCES package_behavior_evidence(id)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE INDEX package_behavior_event_history ON package_behavior_events (evidence_id, id);
CREATE INDEX package_behavior_event_kind ON package_behavior_events (evidence_id, action, id);

CREATE TABLE package_behavior_deliveries (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    evidence_id BIGINT NOT NULL,
    target_id BIGINT NOT NULL,
    observation_id BIGINT NOT NULL,
    requires_review INTEGER NOT NULL CHECK (requires_review IN (0, 1)),
    destination VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    idempotency_key VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE DEFAULT (LOWER(HEX(RANDOM_BYTES(16)))),
    state VARCHAR(24) NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    queued_at BIGINT NOT NULL,
    next_attempt_at BIGINT,
    lease_expires_at BIGINT,
    finished_at BIGINT,
    last_outcome VARCHAR(32),
    FOREIGN KEY (evidence_id) REFERENCES package_behavior_evidence(id),
    FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
    FOREIGN KEY (observation_id) REFERENCES inventory_observations(id) ON DELETE CASCADE,
    UNIQUE (evidence_id, target_id, observation_id, destination)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE INDEX package_behavior_delivery_due ON package_behavior_deliveries (destination, state, next_attempt_at, lease_expires_at);
