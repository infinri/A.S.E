ALTER TABLE advisory_remediations
    ADD COLUMN grype_check_scan_id BIGINT REFERENCES provider_scans(id);
