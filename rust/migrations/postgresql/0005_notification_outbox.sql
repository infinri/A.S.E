CREATE TABLE notification_deliveries (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    evaluation_id BIGINT NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    destination TEXT NOT NULL CHECK (length(destination) BETWEEN 1 AND 64),
    idempotency_key TEXT NOT NULL UNIQUE DEFAULT (replace(gen_random_uuid()::text, '-', '')),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'leased', 'retry_wait', 'delivered', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    queued_at BIGINT NOT NULL,
    next_attempt_at BIGINT,
    lease_expires_at BIGINT,
    last_attempt_at BIGINT,
    finished_at BIGINT,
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
ALTER TABLE notification_deliveries ADD COLUMN urgent_priority BIGINT
    CHECK (urgent_priority IN (1, 2));

CREATE TABLE notification_watermarks (
    occurrence_id BIGINT NOT NULL REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    destination TEXT NOT NULL CHECK (length(destination) BETWEEN 1 AND 64),
    urgent_priority BIGINT NOT NULL CHECK (urgent_priority IN (1, 2)),
    PRIMARY KEY (occurrence_id, destination)
);

CREATE INDEX advisory_occurrences_by_last_match ON advisory_occurrences(last_match_evaluation_id);
