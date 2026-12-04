CREATE TABLE targets (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    owner TEXT,
    created_at TEXT NOT NULL DEFAULT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
);

CREATE TABLE inventory_snapshots (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target_id BIGINT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    digest BYTEA NOT NULL CHECK (octet_length(digest) = 32),
    raw BYTEA NOT NULL,
    component_count BIGINT NOT NULL CHECK (component_count >= 0),
    created_at TEXT NOT NULL DEFAULT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    UNIQUE (target_id, digest),
    UNIQUE (target_id, id)
);

CREATE TABLE inventory_observations (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    snapshot_id BIGINT NOT NULL REFERENCES inventory_snapshots(id) ON DELETE CASCADE,
    origin TEXT NOT NULL CHECK (origin IN ('legacy', 'import', 'syft')),
    context TEXT NOT NULL CHECK (context IN ('unknown', 'declared', 'deployed')),
    first_recorded_at TEXT NOT NULL DEFAULT to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    UNIQUE (snapshot_id, origin, context),
    UNIQUE (snapshot_id, id)
);

CREATE TABLE inventory_heads (
    target_id BIGINT PRIMARY KEY,
    snapshot_id BIGINT NOT NULL,
    observation_id BIGINT NOT NULL,
    FOREIGN KEY (target_id, snapshot_id)
        REFERENCES inventory_snapshots(target_id, id) ON DELETE CASCADE,
    FOREIGN KEY (snapshot_id, observation_id)
        REFERENCES inventory_observations(snapshot_id, id) ON DELETE CASCADE
);
