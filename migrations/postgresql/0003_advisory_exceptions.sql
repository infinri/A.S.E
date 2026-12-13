CREATE TABLE advisory_exceptions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurrence_id BIGINT NOT NULL REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    granted_at BIGINT NOT NULL DEFAULT (floor(extract(epoch FROM statement_timestamp()))::bigint),
    expires_at BIGINT NOT NULL CHECK (expires_at > granted_at),
    granted_by TEXT NOT NULL CHECK (length(granted_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 1024),
    revoked_at BIGINT,
    revoked_by TEXT CHECK (length(revoked_by) BETWEEN 1 AND 128),
    revocation_reason TEXT CHECK (length(revocation_reason) BETWEEN 1 AND 1024),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL)),
    CHECK (revoked_at IS NULL OR (revoked_at >= granted_at AND revoked_at < expires_at))
);

CREATE INDEX advisory_exceptions_by_occurrence
    ON advisory_exceptions(occurrence_id, id);
CREATE INDEX advisory_exceptions_active
    ON advisory_exceptions(occurrence_id, expires_at)
    WHERE revoked_at IS NULL;
