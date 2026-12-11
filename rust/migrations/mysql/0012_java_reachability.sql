CREATE TABLE java_reachability (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    observation_id BIGINT NOT NULL,
    selector_digest BINARY(32) NOT NULL,
    recorded_at BIGINT NOT NULL,
    report LONGBLOB NOT NULL,
    FOREIGN KEY (observation_id) REFERENCES inventory_observations(id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE INDEX java_reachability_by_selection ON java_reachability (observation_id, selector_digest, id);
