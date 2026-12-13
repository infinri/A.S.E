CREATE TABLE java_reachability (
    id INTEGER PRIMARY KEY,
    observation_id INTEGER NOT NULL,
    selector_digest BLOB NOT NULL,
    recorded_at INTEGER NOT NULL,
    report BLOB NOT NULL,
    FOREIGN KEY (observation_id) REFERENCES inventory_observations(id) ON DELETE CASCADE
);

CREATE INDEX java_reachability_by_selection ON java_reachability (observation_id, selector_digest, id);
