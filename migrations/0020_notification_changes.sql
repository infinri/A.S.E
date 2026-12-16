ALTER TABLE notification_deliveries ADD COLUMN change_report BLOB;

CREATE TABLE notification_finding_watermarks (
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    selector_digest BLOB NOT NULL,
    report BLOB NOT NULL,
    PRIMARY KEY (target_id, destination, selector_digest)
);
