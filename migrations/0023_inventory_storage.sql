CREATE VIEW inventory_snapshot_storage AS
SELECT id, target_id, length(raw) AS stored_bytes,
       CASE WHEN substr(raw, 1, 5) = X'FF41534501' THEN 'zlib-v1' ELSE 'raw' END AS encoding
FROM inventory_snapshots;
