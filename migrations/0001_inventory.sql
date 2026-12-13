CREATE TABLE targets (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    owner TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE inventory_snapshots (
    id INTEGER PRIMARY KEY,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    raw BLOB NOT NULL,
    component_count INTEGER NOT NULL CHECK (component_count >= 0),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (target_id, digest)
);

CREATE TABLE inventory_heads (
    target_id INTEGER PRIMARY KEY,
    digest BLOB NOT NULL,
    FOREIGN KEY (target_id, digest)
        REFERENCES inventory_snapshots(target_id, digest) ON DELETE CASCADE
);
