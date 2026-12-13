CREATE TABLE targets (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    owner TEXT,
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE inventory_snapshots (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    target_id BIGINT NOT NULL,
    digest BINARY(32) NOT NULL,
    raw LONGBLOB NOT NULL,
    component_count BIGINT NOT NULL CHECK (component_count >= 0),
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    UNIQUE (target_id, digest),
    UNIQUE (target_id, id),
    FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE inventory_observations (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    snapshot_id BIGINT NOT NULL,
    origin VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        CHECK (origin IN ('legacy', 'import', 'syft')),
    context VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        CHECK (context IN ('unknown', 'declared', 'deployed')),
    first_recorded_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    UNIQUE (snapshot_id, origin, context),
    UNIQUE (snapshot_id, id),
    FOREIGN KEY (snapshot_id) REFERENCES inventory_snapshots(id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;

CREATE TABLE inventory_heads (
    target_id BIGINT PRIMARY KEY,
    snapshot_id BIGINT NOT NULL,
    observation_id BIGINT NOT NULL,
    FOREIGN KEY (target_id, snapshot_id)
        REFERENCES inventory_snapshots(target_id, id) ON DELETE CASCADE,
    FOREIGN KEY (snapshot_id, observation_id)
        REFERENCES inventory_observations(snapshot_id, id) ON DELETE CASCADE
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
