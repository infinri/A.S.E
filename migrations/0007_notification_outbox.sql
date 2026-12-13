CREATE TABLE notification_deliveries (
    id INTEGER PRIMARY KEY,
    evaluation_id INTEGER NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    destination TEXT NOT NULL CHECK (length(destination) BETWEEN 1 AND 64),
    idempotency_key TEXT NOT NULL UNIQUE DEFAULT (lower(hex(randomblob(16)))),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'leased', 'retry_wait', 'delivered', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    queued_at INTEGER NOT NULL,
    next_attempt_at INTEGER,
    lease_expires_at INTEGER,
    last_attempt_at INTEGER,
    finished_at INTEGER,
    last_outcome TEXT CHECK (last_outcome IN (
        'delivered', 'retry_requested', 'permanent_failure', 'attempts_exhausted', 'lease_expired'
    )),
    CHECK ((state IN ('pending', 'retry_wait')) = (next_attempt_at IS NOT NULL)),
    CHECK ((state = 'leased') = (lease_expires_at IS NOT NULL)),
    CHECK ((state IN ('delivered', 'failed')) = (finished_at IS NOT NULL)),
    UNIQUE (evaluation_id, destination)
);

CREATE INDEX notification_deliveries_due ON notification_deliveries(destination, next_attempt_at)
    WHERE state IN ('pending', 'retry_wait');
CREATE INDEX notification_deliveries_leases ON notification_deliveries(lease_expires_at)
    WHERE state = 'leased';
