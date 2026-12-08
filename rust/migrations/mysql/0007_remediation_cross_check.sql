ALTER TABLE advisory_remediations
    ADD COLUMN grype_check_scan_id BIGINT,
    ADD CONSTRAINT remediation_grype_scan_fk FOREIGN KEY (grype_check_scan_id)
        REFERENCES provider_scans(id);
