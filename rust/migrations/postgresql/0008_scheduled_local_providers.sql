ALTER TABLE evaluation_schedules ADD COLUMN evaluate_osv BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE evaluation_schedules ADD COLUMN scan_grype BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE evaluation_schedules ADD COLUMN refresh_inventory BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE inventory_heads ADD COLUMN selection_generation BIGINT NOT NULL DEFAULT 1;
