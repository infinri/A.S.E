ALTER TABLE notification_deliveries ADD COLUMN change_report BYTEA;

CREATE TABLE notification_finding_watermarks (
    target_id BIGINT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    selector_digest BYTEA NOT NULL,
    report BYTEA NOT NULL,
    PRIMARY KEY (target_id, destination, selector_digest)
);
