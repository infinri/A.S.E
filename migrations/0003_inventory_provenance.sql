CREATE TABLE inventory_observations (
    id INTEGER PRIMARY KEY,
    snapshot_id INTEGER NOT NULL REFERENCES inventory_snapshots(id) ON DELETE CASCADE,
    origin TEXT NOT NULL CHECK (origin IN ('legacy', 'import', 'syft')),
    context TEXT NOT NULL CHECK (context IN ('unknown', 'declared', 'deployed')),
    first_recorded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (snapshot_id, origin, context)
);

INSERT INTO inventory_observations (snapshot_id, origin, context, first_recorded_at)
SELECT id, 'legacy', 'unknown', created_at FROM inventory_snapshots;

ALTER TABLE inventory_heads
ADD COLUMN observation_id INTEGER REFERENCES inventory_observations(id);

UPDATE inventory_heads
SET observation_id = (
    SELECT observation.id FROM inventory_observations AS observation
    JOIN inventory_snapshots AS snapshot ON snapshot.id = observation.snapshot_id
    WHERE snapshot.target_id = inventory_heads.target_id AND snapshot.digest = inventory_heads.digest
);

ALTER TABLE provider_scans
ADD COLUMN observation_id INTEGER REFERENCES inventory_observations(id);

UPDATE provider_scans
SET observation_id = (
    SELECT id FROM inventory_observations
    WHERE snapshot_id = provider_scans.snapshot_id
);
