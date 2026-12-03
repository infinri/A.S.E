CREATE TABLE provider_scans (
    id INTEGER PRIMARY KEY,
    snapshot_id INTEGER NOT NULL REFERENCES inventory_snapshots(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    report BLOB NOT NULL,
    completed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX provider_scans_by_snapshot ON provider_scans(snapshot_id);
