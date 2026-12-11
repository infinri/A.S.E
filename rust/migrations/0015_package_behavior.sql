CREATE TABLE package_behavior_evidence (
    id INTEGER PRIMARY KEY,
    evidence_key TEXT NOT NULL UNIQUE,
    release_key TEXT NOT NULL,
    purl TEXT NOT NULL,
    provider VARCHAR(32) NOT NULL,
    report BLOB NOT NULL,
    recorded_at INTEGER NOT NULL,
    principal TEXT NOT NULL
);

CREATE INDEX package_behavior_release ON package_behavior_evidence (release_key, id);

CREATE TABLE package_behavior_events (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    principal TEXT NOT NULL,
    action VARCHAR(32) NOT NULL CHECK (action IN ('escalate', 'dismiss', 'reopen', 'except', 'revoke')),
    reason TEXT NOT NULL,
    expires_at INTEGER,
    CHECK ((action = 'except' AND expires_at IS NOT NULL AND expires_at > recorded_at)
        OR (action <> 'except' AND expires_at IS NULL)),
    FOREIGN KEY (evidence_id) REFERENCES package_behavior_evidence(id)
);

CREATE INDEX package_behavior_event_history ON package_behavior_events (evidence_id, id);
CREATE INDEX package_behavior_event_kind ON package_behavior_events (evidence_id, action, id);

CREATE TABLE package_behavior_deliveries (
    id INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL REFERENCES package_behavior_evidence(id),
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    observation_id INTEGER NOT NULL REFERENCES inventory_observations(id) ON DELETE CASCADE,
    requires_review INTEGER NOT NULL CHECK (requires_review IN (0, 1)),
    destination TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE DEFAULT (lower(hex(randomblob(16)))),
    state VARCHAR(24) NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    queued_at INTEGER NOT NULL,
    next_attempt_at INTEGER,
    lease_expires_at INTEGER,
    finished_at INTEGER,
    last_outcome VARCHAR(32),
    UNIQUE (evidence_id, target_id, observation_id, destination)
);

CREATE INDEX package_behavior_delivery_due ON package_behavior_deliveries (destination, state, next_attempt_at, lease_expires_at);
