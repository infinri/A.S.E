(head.snapshot_id = scan.snapshot_id AND head.observation_id = scan.observation_id
        AND NOT EXISTS (
            SELECT 1 FROM provider_scans AS newer WHERE newer.observation_id = scan.observation_id
              AND newer.provider = scan.provider AND newer.id > scan.id
        )) AS current
FROM advisory_evaluations AS evaluation
JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
JOIN inventory_snapshots AS snapshot ON snapshot.id = scan.snapshot_id
JOIN inventory_heads AS head ON head.target_id = snapshot.target_id
