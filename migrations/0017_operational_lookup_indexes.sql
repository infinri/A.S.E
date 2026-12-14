CREATE INDEX advisory_occurrences_advisory_cursor ON advisory_occurrences (advisory_id, id);

CREATE INDEX package_behavior_delivery_leases ON package_behavior_deliveries (attempts, lease_expires_at)
    WHERE state = 'leased';
