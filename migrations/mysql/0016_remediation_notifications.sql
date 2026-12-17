ALTER TABLE notification_deliveries
    ADD COLUMN remediation_id BIGINT,
    ADD COLUMN advisory_evaluation_id BIGINT
        GENERATED ALWAYS AS (CASE WHEN remediation_id IS NULL THEN evaluation_id END) VIRTUAL,
    ADD INDEX notification_deliveries_evaluation (evaluation_id),
    ADD UNIQUE KEY notification_advisory_route (advisory_evaluation_id, destination),
    ADD UNIQUE KEY notification_remediation_route (remediation_id, destination),
    ADD FOREIGN KEY (remediation_id) REFERENCES advisory_remediations(id) ON DELETE CASCADE,
    DROP INDEX notification_delivery_route;
