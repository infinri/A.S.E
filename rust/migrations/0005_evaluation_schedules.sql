CREATE TABLE evaluation_schedules (
    target_id INTEGER PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE,
    interval_seconds INTEGER NOT NULL CHECK (interval_seconds BETWEEN 300 AND 604800),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    next_due_at INTEGER NOT NULL CHECK (next_due_at >= 0),
    lease_expires_at INTEGER,
    last_started_at INTEGER,
    last_finished_at INTEGER,
    last_succeeded_at INTEGER,
    last_failed_at INTEGER,
    consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0)
);

CREATE INDEX evaluation_schedules_due ON evaluation_schedules(next_due_at, target_id)
    WHERE enabled = 1;
