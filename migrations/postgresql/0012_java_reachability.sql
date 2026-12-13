CREATE TABLE java_reachability (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    observation_id BIGINT NOT NULL,
    selector_digest BYTEA NOT NULL,
    recorded_at BIGINT NOT NULL,
    report BYTEA NOT NULL,
    FOREIGN KEY (observation_id) REFERENCES inventory_observations(id) ON DELETE CASCADE
);

CREATE INDEX java_reachability_by_selection ON java_reachability (observation_id, selector_digest, id);
