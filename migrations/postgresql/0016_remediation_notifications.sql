ALTER TABLE notification_deliveries
    ADD COLUMN remediation_id BIGINT REFERENCES advisory_remediations(id) ON DELETE CASCADE,
    DROP CONSTRAINT notification_deliveries_evaluation_id_destination_key;

CREATE UNIQUE INDEX notification_delivery_route ON notification_deliveries(evaluation_id, destination)
    WHERE remediation_id IS NULL;
CREATE UNIQUE INDEX notification_remediation_route ON notification_deliveries(remediation_id, destination)
    WHERE remediation_id IS NOT NULL;
CREATE INDEX notification_deliveries_evaluation ON notification_deliveries(evaluation_id);
