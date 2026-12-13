CREATE TABLE advisory_exceptions (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    occurrence_id BIGINT NOT NULL,
    granted_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    granted_by TEXT NOT NULL CHECK (length(granted_by) BETWEEN 1 AND 128),
    reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 1024),
    revoked_at BIGINT,
    revoked_by TEXT CHECK (length(revoked_by) BETWEEN 1 AND 128),
    revocation_reason TEXT CHECK (length(revocation_reason) BETWEEN 1 AND 1024),
    CHECK (expires_at > granted_at),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL)),
    CHECK (revoked_at IS NULL OR (revoked_at >= granted_at AND revoked_at < expires_at)),
    FOREIGN KEY (occurrence_id) REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    INDEX advisory_exceptions_history (occurrence_id, id),
    INDEX advisory_exceptions_current (occurrence_id, revoked_at, expires_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
