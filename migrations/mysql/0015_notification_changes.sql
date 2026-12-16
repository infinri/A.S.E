ALTER TABLE notification_deliveries ADD COLUMN change_report MEDIUMBLOB;

CREATE TABLE notification_finding_watermarks (
    target_id BIGINT NOT NULL,
    destination VARBINARY(64) NOT NULL,
    selector_digest BINARY(32) NOT NULL,
    report MEDIUMBLOB NOT NULL,
    PRIMARY KEY (target_id, destination, selector_digest),
    FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
) ENGINE = InnoDB;
