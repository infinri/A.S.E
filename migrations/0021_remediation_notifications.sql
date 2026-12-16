CREATE TABLE notification_deliveries_new (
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
    urgent_priority INTEGER CHECK (urgent_priority IN (1, 2)),
    change_report BLOB,
    remediation_id INTEGER REFERENCES advisory_remediations(id) ON DELETE CASCADE,
    CHECK ((state IN ('pending', 'retry_wait')) = (next_attempt_at IS NOT NULL)),
    CHECK ((state = 'leased') = (lease_expires_at IS NOT NULL)),
    CHECK ((state IN ('delivered', 'failed')) = (finished_at IS NOT NULL))
);

INSERT INTO notification_deliveries_new (
    id, evaluation_id, destination, idempotency_key, state, attempts, queued_at, next_attempt_at,
    lease_expires_at, last_attempt_at, finished_at, last_outcome, urgent_priority, change_report
)
SELECT id, evaluation_id, destination, idempotency_key, state, attempts, queued_at, next_attempt_at,
       lease_expires_at, last_attempt_at, finished_at, last_outcome, urgent_priority, change_report
FROM notification_deliveries;

DROP TABLE notification_deliveries;
ALTER TABLE notification_deliveries_new RENAME TO notification_deliveries;

CREATE UNIQUE INDEX notification_delivery_route ON notification_deliveries(evaluation_id, destination)
    WHERE remediation_id IS NULL;
CREATE UNIQUE INDEX notification_remediation_route ON notification_deliveries(remediation_id, destination)
    WHERE remediation_id IS NOT NULL;
CREATE INDEX notification_deliveries_evaluation ON notification_deliveries(evaluation_id);
CREATE INDEX notification_deliveries_due ON notification_deliveries(destination, next_attempt_at)
    WHERE state IN ('pending', 'retry_wait');
CREATE INDEX notification_deliveries_leases ON notification_deliveries(lease_expires_at)
    WHERE state = 'leased';
