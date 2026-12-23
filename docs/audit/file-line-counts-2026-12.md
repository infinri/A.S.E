# A.S.E. file line counts

Baseline `12cb3f9894cb9baba5d24d6fea7020cb6732bd91`. Draft PR head `fc2da7a407eed2f2e66b5f0be854b702617e2e33`.

Physical lines include comments, blank lines, and embedded tests. Production LOC counts nonblank production and operational lines, including comments, and excludes identified test sections. “absent” means the path did not exist at that revision. “binary” means a line count is inapplicable. An empty production column means the file is outside that metric.

| File | Audit classification | Physical lines before | Physical lines after | Production LOC before | Production LOC after |
| --- | --- | ---: | ---: | ---: | ---: |
| `.dockerignore` | Production | 14 | 14 | 14 | 14 |
| `.github/ISSUE_TEMPLATE/bug_report.md` | Excluded | 20 | 20 |  |  |
| `.github/ISSUE_TEMPLATE/feature_request.md` | Excluded | 14 | 14 |  |  |
| `.github/actionlint.yaml` | Production | 2 | 2 | 2 | 2 |
| `.github/pull_request_template.md` | Excluded | 12 | 12 |  |  |
| `.github/workflows/ase-scan.yml` | Production | 71 | 73 | 69 | 71 |
| `.github/workflows/compose-smoke.yml` | Production | 74 | 74 | 71 | 71 |
| `.github/workflows/database-contracts.yml` | Production | 42 | 50 | 39 | 47 |
| `.github/workflows/rust-rebuild.yml` | Production | 273 | 274 | 262 | 263 |
| `.gitignore` | Excluded | 46 | 46 |  |  |
| `CHANGELOG.md` | Supporting | 29 | 29 |  |  |
| `CODE_OF_CONDUCT.md` | Supporting | 15 | 15 |  |  |
| `CONTRIBUTING.md` | Supporting | 26 | 26 |  |  |
| `Cargo.lock` | Production | 3415 | 3415 | 3071 | 3071 |
| `Cargo.toml` | Production | 56 | 56 | 53 | 53 |
| `Dockerfile` | Production | 19 | 19 | 18 | 18 |
| `HANDBOOK.md` | Supporting | 55 | 58 |  |  |
| `LICENSE` | Supporting | 21 | 21 |  |  |
| `README.md` | Supporting | 34 | 34 |  |  |
| `SECURITY.md` | Supporting | 27 | 27 |  |  |
| `bench/compare.py` | Excluded | 26 | 26 |  |  |
| `bench/inventory.py` | Excluded | 101 | 101 |  |  |
| `bench/local-monitor.sh` | Excluded | 87 | 87 |  |  |
| `bench/mysql-monitor.sh` | Excluded | 41 | 41 |  |  |
| `bench/mysql_monitor.py` | Excluded | 55 | 55 |  |  |
| `bench/rustsec.py` | Excluded | 69 | 69 |  |  |
| `bin/ase-cve-binary-tool.py` | Production | 105 | 105 | 91 | 91 |
| `bin/ase-export-evidence` | Production | 13 | 13 | 12 | 12 |
| `bin/ase-run-renovate` | Production | 13 | 13 | 12 | 12 |
| `bin/ase-sync-tickets` | Production | 15 | 15 | 14 | 14 |
| `build.rs` | Production | 3 | 3 | 3 | 3 |
| `compose.yaml` | Production | 51 | 51 | 47 | 47 |
| `dashboard/app.css` | Production | 118 | 118 | 106 | 106 |
| `dashboard/app.js` | Production | 695 | 715 | 689 | 709 |
| `dashboard/index.html` | Production | 70 | 70 | 70 | 70 |
| `dashboard/infinri-mark.svg` | Production | 64 | 64 | 62 | 62 |
| `data/cisa-coordinator-2.0.3.tsv` | Production | 36 | 36 | 36 | 36 |
| `docs/README.md` | Supporting | 31 | 31 |  |  |
| `docs/assets/ase-v2-banner.webp` | Supporting | binary | binary |  |  |
| `docs/assets/ase-v2-dashboard.webp` | Supporting | binary | binary |  |  |
| `docs/assets/ase-v2-inventory.webp` | Supporting | binary | binary |  |  |
| `docs/assets/ase-v2-social.jpg` | Supporting | binary | binary |  |  |
| `docs/assets/ase-v2-thumbnail.webp` | Supporting | binary | binary |  |  |
| `docs/audit/README.md` | Audit deliverable | absent | 49 |  |  |
| `docs/audit/application.md` | Audit deliverable | absent | 132 |  |  |
| `docs/audit/architecture.md` | Audit deliverable | absent | 72 |  |  |
| `docs/audit/baseline/complexity.tsv` | Audit deliverable | absent | 104 |  |  |
| `docs/audit/baseline/crate-references.tsv` | Audit deliverable | absent | 246 |  |  |
| `docs/audit/baseline/duplicate-windows.tsv` | Audit deliverable | absent | 412 |  |  |
| `docs/audit/baseline/inventory.tsv` | Audit deliverable | absent | 304 |  |  |
| `docs/audit/baseline/operational-functions.tsv` | Audit deliverable | absent | 177 |  |  |
| `docs/audit/baseline/rust-functions.tsv` | Audit deliverable | absent | 683 |  |  |
| `docs/audit/baseline/test-sections.tsv` | Audit deliverable | absent | 69 |  |  |
| `docs/audit/cargo-dependencies.tsv` | Audit deliverable | absent | 345 |  |  |
| `docs/audit/current/complexity.tsv` | Audit deliverable | absent | 106 |  |  |
| `docs/audit/current/crate-references.tsv` | Audit deliverable | absent | 249 |  |  |
| `docs/audit/current/duplicate-windows.tsv` | Audit deliverable | absent | 407 |  |  |
| `docs/audit/current/inventory.tsv` | Audit deliverable | absent | 307 |  |  |
| `docs/audit/current/operational-functions.tsv` | Audit deliverable | absent | 181 |  |  |
| `docs/audit/current/rust-functions.tsv` | Audit deliverable | absent | 679 |  |  |
| `docs/audit/current/test-sections.tsv` | Audit deliverable | absent | 69 |  |  |
| `docs/audit/duplication.md` | Audit deliverable | absent | 189 |  |  |
| `docs/audit/findings.md` | Audit deliverable | absent | 26 |  |  |
| `docs/audit/operations.md` | Audit deliverable | absent | 63 |  |  |
| `docs/audit/persistence.md` | Audit deliverable | absent | 80 |  |  |
| `docs/audit/verification.md` | Audit deliverable | absent | 67 |  |  |
| `docs/getting-started.md` | Supporting | 160 | 160 |  |  |
| `docs/operator-manual.md` | Supporting | 89 | 89 |  |  |
| `docs/rebuild/binary-inventory.md` | Supporting | 183 | 183 |  |  |
| `docs/rebuild/ci.md` | Supporting | 191 | 197 |  |  |
| `docs/rebuild/competitors.md` | Supporting | 256 | 256 |  |  |
| `docs/rebuild/correlation.md` | Supporting | 50 | 50 |  |  |
| `docs/rebuild/database-outage.md` | Supporting | 40 | 40 |  |  |
| `docs/rebuild/database-transfer.md` | Supporting | 53 | 53 |  |  |
| `docs/rebuild/dependency-graph.md` | Supporting | 33 | 33 |  |  |
| `docs/rebuild/development-testing.md` | Supporting | 143 | 146 |  |  |
| `docs/rebuild/discovery-sources.md` | Supporting | 176 | 176 |  |  |
| `docs/rebuild/engineering-completion.md` | Supporting | 147 | 147 |  |  |
| `docs/rebuild/function-reachability.md` | Supporting | 62 | 62 |  |  |
| `docs/rebuild/go-reachability.md` | Supporting | 393 | 393 |  |  |
| `docs/rebuild/implementation.md` | Supporting | 739 | 739 |  |  |
| `docs/rebuild/infinri-pilot.md` | Supporting | 94 | 94 |  |  |
| `docs/rebuild/inventory-policy.md` | Supporting | 69 | 69 |  |  |
| `docs/rebuild/local-providers.md` | Supporting | 206 | 206 |  |  |
| `docs/rebuild/monitoring.md` | Supporting | 351 | 351 |  |  |
| `docs/rebuild/mysql-inventory.md` | Supporting | 168 | 168 |  |  |
| `docs/rebuild/native-function-providers.md` | Supporting | 63 | 63 |  |  |
| `docs/rebuild/notifications.md` | Supporting | 356 | 356 |  |  |
| `docs/rebuild/npm-php-runtime.md` | Supporting | 59 | 59 |  |  |
| `docs/rebuild/oidc-gateway.md` | Supporting | 50 | 50 |  |  |
| `docs/rebuild/operational-health.md` | Supporting | 75 | 75 |  |  |
| `docs/rebuild/organization-deployment.md` | Supporting | 65 | 65 |  |  |
| `docs/rebuild/package-behavior.md` | Supporting | 157 | 157 |  |  |
| `docs/rebuild/postgresql-inventory.md` | Supporting | 160 | 160 |  |  |
| `docs/rebuild/provider-provenance.md` | Supporting | 108 | 108 |  |  |
| `docs/rebuild/quick-start.md` | Supporting | 267 | 267 |  |  |
| `docs/rebuild/release.md` | Supporting | 223 | 226 |  |  |
| `docs/rebuild/remediation.md` | Supporting | 470 | 470 |  |  |
| `docs/rebuild/scheduling.md` | Supporting | 83 | 83 |  |  |
| `docs/rebuild/semgrep-reachability.md` | Supporting | 44 | 44 |  |  |
| `docs/rebuild/server-backup.md` | Supporting | 164 | 164 |  |  |
| `docs/rebuild/server-benchmark.md` | Supporting | 178 | 178 |  |  |
| `docs/rebuild/technology-coverage.md` | Supporting | 91 | 91 |  |  |
| `docs/rebuild/v2-owner-acceptance.md` | Supporting | 24 | 24 |  |  |
| `docs/rebuild/v3-risk-evidence.md` | Supporting | 163 | 163 |  |  |
| `docs/rebuild/validation.md` | Supporting | 529 | 529 |  |  |
| `docs/release-notes-v2.md` | Supporting | 28 | 28 |  |  |
| `docs/security-operations.md` | Supporting | 37 | 39 |  |  |
| `integrations/ci/gitlab.yml` | Production | 11 | 11 | 11 | 11 |
| `integrations/oauth2-proxy-operator.yaml` | Production | 48 | 48 | 48 | 48 |
| `integrations/oauth2-proxy.yaml` | Production | 32 | 32 | 32 | 32 |
| `integrations/systemd/ase-org-api@.service` | Production | 20 | 20 | 18 | 18 |
| `integrations/systemd/ase-org-worker@.service` | Production | 20 | 20 | 18 | 18 |
| `migrations/0001_inventory.sql` | Production | 24 | 24 | 22 | 22 |
| `migrations/0002_provider_scans.sql` | Production | 9 | 9 | 8 | 8 |
| `migrations/0003_inventory_provenance.sql` | Production | 30 | 30 | 25 | 25 |
| `migrations/0004_advisory_lifecycle.sql` | Production | 23 | 23 | 20 | 20 |
| `migrations/0005_evaluation_schedules.sql` | Production | 16 | 16 | 15 | 15 |
| `migrations/0006_schedule_rematch.sql` | Production | 5 | 5 | 4 | 4 |
| `migrations/0007_notification_outbox.sql` | Production | 26 | 26 | 25 | 25 |
| `migrations/0008_notification_routing.sql` | Production | 11 | 11 | 9 | 9 |
| `migrations/0009_advisory_exceptions.sql` | Production | 20 | 20 | 19 | 19 |
| `migrations/0010_verified_remediation.sql` | Production | 15 | 15 | 14 | 14 |
| `migrations/0011_remediation_cross_check.sql` | Production | 2 | 2 | 2 | 2 |
| `migrations/0012_scheduled_local_providers.sql` | Production | 4 | 4 | 4 | 4 |
| `migrations/0013_inventory_refresh_time.sql` | Production | 1 | 1 | 1 | 1 |
| `migrations/0014_api_audit.sql` | Production | 10 | 10 | 10 | 10 |
| `migrations/0015_package_behavior.sql` | Production | 48 | 48 | 43 | 43 |
| `migrations/0016_java_reachability.sql` | Production | 10 | 10 | 9 | 9 |
| `migrations/0017_operational_lookup_indexes.sql` | Production | 4 | 4 | 3 | 3 |
| `migrations/0018_targets_source_lookup.sql` | Production | absent | 1 |  | 1 |
| `migrations/mysql/0001_inventory.sql` | Production | 42 | 42 | 39 | 39 |
| `migrations/mysql/0002_advisory_evidence.sql` | Production | 39 | 39 | 37 | 37 |
| `migrations/mysql/0003_advisory_exceptions.sql` | Production | 18 | 18 | 18 | 18 |
| `migrations/mysql/0004_evaluation_schedules.sql` | Production | 17 | 17 | 17 | 17 |
| `migrations/mysql/0005_notification_outbox.sql` | Production | 39 | 39 | 37 | 37 |
| `migrations/mysql/0006_verified_remediation.sql` | Production | 22 | 22 | 22 | 22 |
| `migrations/mysql/0007_remediation_cross_check.sql` | Production | 4 | 4 | 4 | 4 |
| `migrations/mysql/0008_scheduled_local_providers.sql` | Production | 4 | 4 | 4 | 4 |
| `migrations/mysql/0009_inventory_refresh_time.sql` | Production | 1 | 1 | 1 | 1 |
| `migrations/mysql/0010_api_audit.sql` | Production | 10 | 10 | 10 | 10 |
| `migrations/mysql/0011_package_behavior.sql` | Production | 51 | 51 | 46 | 46 |
| `migrations/mysql/0012_java_reachability.sql` | Production | 10 | 10 | 9 | 9 |
| `migrations/mysql/0013_operational_lookup_indexes.sql` | Production | 3 | 3 | 2 | 2 |
| `migrations/postgresql/0001_inventory.sql` | Production | 38 | 38 | 35 | 35 |
| `migrations/postgresql/0002_advisory_evidence.sql` | Production | 37 | 37 | 31 | 31 |
| `migrations/postgresql/0003_advisory_exceptions.sql` | Production | 20 | 20 | 19 | 19 |
| `migrations/postgresql/0004_evaluation_schedules.sql` | Production | 17 | 17 | 16 | 16 |
| `migrations/postgresql/0005_notification_outbox.sql` | Production | 37 | 37 | 34 | 34 |
| `migrations/postgresql/0006_verified_remediation.sql` | Production | 15 | 15 | 14 | 14 |
| `migrations/postgresql/0007_remediation_cross_check.sql` | Production | 2 | 2 | 2 | 2 |
| `migrations/postgresql/0008_scheduled_local_providers.sql` | Production | 4 | 4 | 4 | 4 |
| `migrations/postgresql/0009_inventory_refresh_time.sql` | Production | 1 | 1 | 1 | 1 |
| `migrations/postgresql/0010_api_audit.sql` | Production | 10 | 10 | 10 | 10 |
| `migrations/postgresql/0011_package_behavior.sql` | Production | 48 | 48 | 43 | 43 |
| `migrations/postgresql/0012_java_reachability.sql` | Production | 10 | 10 | 9 | 9 |
| `migrations/postgresql/0013_operational_lookup_indexes.sql` | Production | 4 | 4 | 3 | 3 |
| `packaging/ase-monitor.service` | Production | 14 | 14 | 12 | 12 |
| `packaging/notices/cyclonedx-bom-macros-0.1.0/LICENSE` | Supporting | 201 | 201 |  |  |
| `packaging/notices/cyclonedx-bom-macros-0.1.0/NOTICE` | Supporting | 5 | 5 |  |  |
| `packaging/notices/deb-version-0.1.1/LICENSE.MIT` | Supporting | 21 | 21 |  |  |
| `packaging/notices/objc2-core-foundation-0.3.2/LICENSE.md` | Supporting | 34 | 34 |  |  |
| `packaging/notices/objc2-system-configuration-0.3.2/LICENSE.md` | Supporting | 34 | 34 |  |  |
| `packaging/notices/purl-0.1.6/LICENSE` | Supporting | 21 | 21 |  |  |
| `packaging/org.infinri.ase.monitor.plist` | Production | 13 | 13 | 13 | 13 |
| `packaging/register-worker.ps1` | Production | 21 | 21 | 21 | 21 |
| `providers/AseWala.java` | Production | 423 | 423 | 406 | 406 |
| `qualification/WalaCallGraph.java` | Excluded | 64 | 64 |  |  |
| `qualification/api_audit.py` | Excluded | 90 | 90 |  |  |
| `qualification/binary_inventory.py` | Excluded | 205 | 205 |  |  |
| `qualification/binary_signatures.py` | Excluded | 207 | 207 |  |  |
| `qualification/ci.py` | Excluded | 138 | 138 |  |  |
| `qualification/ci_scope.py` | Production | 50 | 50 | 41 | 41 |
| `qualification/ci_scope_test.py` | Excluded | 38 | 38 |  |  |
| `qualification/database_contracts.sh` | Excluded | 99 | 99 |  |  |
| `qualification/database_outage.py` | Excluded | 183 | 183 |  |  |
| `qualification/evidence_export.py` | Excluded | 134 | 134 |  |  |
| `qualification/exposure.py` | Excluded | 128 | 128 |  |  |
| `qualification/function_reachability.py` | Excluded | 212 | 212 |  |  |
| `qualification/function_risk_fixture.py` | Excluded | 70 | 70 |  |  |
| `qualification/graph.py` | Excluded | 87 | 87 |  |  |
| `qualification/inventory_policy.py` | Excluded | 140 | 140 |  |  |
| `qualification/java_attribution_review.py` | Production | 141 | 141 | 119 | 119 |
| `qualification/java_reachability.py` | Excluded | 324 | 324 |  |  |
| `qualification/native_install.py` | Excluded | 225 | 225 |  |  |
| `qualification/notification_delivery.py` | Excluded | 159 | 159 |  |  |
| `qualification/oidc.py` | Excluded | 205 | 205 |  |  |
| `qualification/openssl_catalog.py` | Excluded | 60 | 60 |  |  |
| `qualification/organizations.py` | Excluded | 104 | 104 |  |  |
| `qualification/package.py` | Production | 128 | 128 | 115 | 115 |
| `qualification/package_behavior.py` | Excluded | 319 | 319 |  |  |
| `qualification/package_guides.py` | Excluded | 59 | 59 |  |  |
| `qualification/package_observations.py` | Excluded | 72 | 72 |  |  |
| `qualification/private_git.py` | Excluded | 144 | 144 |  |  |
| `qualification/private_registry.py` | Excluded | 270 | 270 |  |  |
| `qualification/provider_provenance.py` | Excluded | 63 | 63 |  |  |
| `qualification/release.py` | Production | 137 | 137 | 122 | 122 |
| `qualification/renovate.py` | Excluded | 168 | 168 |  |  |
| `qualification/runtime_cargo.py` | Excluded | 46 | 46 |  |  |
| `qualification/runtime_dashboard.cjs` | Excluded | 135 | 168 |  |  |
| `qualification/runtime_go.py` | Excluded | 47 | 47 |  |  |
| `qualification/runtime_go_gjson.py` | Excluded | 68 | 68 |  |  |
| `qualification/runtime_native_collect.py` | Production | 167 | 172 | 153 | 156 |
| `qualification/runtime_native_regression.py` | Excluded | 96 | 96 |  |  |
| `qualification/runtime_native_support.py` | Production | 107 | 115 | 63 | 70 |
| `qualification/runtime_newtonsoft_release.py` | Excluded | 105 | 105 |  |  |
| `qualification/runtime_npm.py` | Production | 107 | 107 | 37 | 37 |
| `qualification/runtime_npm_php.py` | Production | 58 | 58 | 41 | 41 |
| `qualification/runtime_npm_php_deployment.py` | Production | 209 | 213 | 189 | 193 |
| `qualification/runtime_npm_php_identity_test.py` | Excluded | 80 | 80 |  |  |
| `qualification/runtime_npm_php_releases.py` | Excluded | 117 | 117 |  |  |
| `qualification/runtime_nuget.py` | Production | 207 | 210 | 149 | 152 |
| `qualification/runtime_php.py` | Production | 96 | 96 | 35 | 35 |
| `qualification/runtime_php_release_index.json` | Production | 21 | 21 | 21 | 21 |
| `qualification/runtime_python.py` | Production | 114 | 114 | 105 | 105 |
| `qualification/runtime_python_fixture.py` | Excluded | 59 | 59 |  |  |
| `qualification/runtime_python_release.py` | Excluded | 71 | 71 |  |  |
| `qualification/runtime_ruby.rb` | Production | 75 | 75 | 72 | 72 |
| `qualification/runtime_ruby_fixture.rb` | Excluded | 62 | 62 |  |  |
| `qualification/runtime_ruby_release.rb` | Excluded | 61 | 61 |  |  |
| `qualification/runtime_shlex_release.py` | Excluded | 53 | 53 |  |  |
| `qualification/semgrep_reachability.py` | Excluded | 148 | 148 |  |  |
| `qualification/signed_upgrade.py` | Excluded | 57 | 57 |  |  |
| `qualification/technology_coverage.py` | Excluded | 73 | 73 |  |  |
| `qualification/ticket_sync_test.py` | Excluded | 60 | 60 |  |  |
| `qualification/upgrade.py` | Excluded | 47 | 47 |  |  |
| `qualification/windows_worker.ps1` | Excluded | 30 | 30 |  |  |
| `src/api.rs` | Production | 1062 | 879 | 998 | 820 |
| `src/api/access.rs` | Production | absent | 208 |  | 200 |
| `src/artifact.rs` | Production | 318 | 315 | 259 | 256 |
| `src/behavior.rs` | Production | 161 | 161 | 152 | 152 |
| `src/binary_identification.rs` | Production | 308 | 304 | 289 | 286 |
| `src/ci.rs` | Production | 435 | 435 | 303 | 303 |
| `src/cli.rs` | Production | 464 | 464 | 442 | 442 |
| `src/cli/dispatch.rs` | Production | 721 | 721 | 708 | 708 |
| `src/config.rs` | Production | 224 | 224 | 205 | 205 |
| `src/correlation.rs` | Production | 514 | 514 | 258 | 258 |
| `src/deployed_reachability.rs` | Production | 147 | 143 | 134 | 131 |
| `src/discovery.rs` | Production | 619 | 619 | 419 | 419 |
| `src/discovery_sources.rs` | Production | 548 | 548 | 528 | 528 |
| `src/discovery_sources/git.rs` | Production | 242 | 242 | 235 | 235 |
| `src/discovery_sources/git/pack.rs` | Production | 105 | 105 | 73 | 73 |
| `src/discovery_sources/registry.rs` | Production | 329 | 329 | 319 | 319 |
| `src/discovery_sources/repository.rs` | Production | 104 | 104 | 99 | 99 |
| `src/doctor.rs` | Production | 166 | 172 | 158 | 164 |
| `src/doctor/operations.rs` | Production | 348 | 348 | 332 | 332 |
| `src/doctor/scan_health.rs` | Production | 183 | 183 | 174 | 174 |
| `src/enrollment.rs` | Production | 170 | 170 | 164 | 164 |
| `src/evaluation.rs` | Production | 576 | 598 | 479 | 500 |
| `src/evidence.rs` | Production | 318 | 318 | 311 | 311 |
| `src/function_reachability.rs` | Production | 378 | 378 | 315 | 315 |
| `src/graph.rs` | Production | 385 | 400 | 297 | 301 |
| `src/grype.rs` | Production | 619 | 619 | 428 | 428 |
| `src/grype_remediation.rs` | Production | 675 | 675 | 408 | 408 |
| `src/input.rs` | Production | 177 | 185 | 150 | 156 |
| `src/intelligence.rs` | Production | 527 | 527 | 347 | 347 |
| `src/inventory.rs` | Production | 549 | 549 | 389 | 389 |
| `src/inventory_policy.rs` | Production | 329 | 329 | 275 | 275 |
| `src/java_reachability.rs` | Production | 805 | 805 | 688 | 688 |
| `src/main.rs` | Production | 84 | 84 | 77 | 77 |
| `src/notify.rs` | Production | 587 | 587 | 399 | 399 |
| `src/notify/context.rs` | Production | 339 | 339 | 212 | 212 |
| `src/notify/email.rs` | Production | 290 | 290 | 110 | 110 |
| `src/onboarding.rs` | Production | 391 | 391 | 378 | 378 |
| `src/operator_gateway.rs` | Production | 129 | 129 | 86 | 86 |
| `src/osv.rs` | Production | 993 | 993 | 621 | 621 |
| `src/package_observations.rs` | Production | 265 | 265 | 162 | 162 |
| `src/priority.rs` | Production | 175 | 175 | 120 | 120 |
| `src/profile.rs` | Production | 250 | 250 | 236 | 236 |
| `src/profile_access.ps1` | Production | 32 | 32 | 29 | 29 |
| `src/project_access.rs` | Production | 150 | 150 | 139 | 139 |
| `src/provider_install.rs` | Production | 498 | 498 | 344 | 344 |
| `src/provider_setup.rs` | Production | 157 | 157 | 144 | 144 |
| `src/providers.rs` | Production | 71 | 71 | 56 | 56 |
| `src/reachability.rs` | Production | 193 | 193 | 133 | 133 |
| `src/reachability_osv.rs` | Production | 203 | 203 | 131 | 131 |
| `src/reachability_semgrep.rs` | Production | 415 | 415 | 260 | 260 |
| `src/remediation.rs` | Production | 328 | 328 | 218 | 218 |
| `src/remediation_plan.rs` | Production | 373 | 373 | 246 | 246 |
| `src/renovate.rs` | Production | 99 | 99 | 96 | 96 |
| `src/risk_policy.rs` | Production | 951 | 951 | 749 | 749 |
| `src/runtime.rs` | Production | 35 | 35 | 29 | 29 |
| `src/scan.rs` | Production | 195 | 195 | 180 | 180 |
| `src/schedule.rs` | Production | 425 | 425 | 407 | 407 |
| `src/schedule/tests.rs` | Excluded | 827 | 827 |  |  |
| `src/spdx.rs` | Production | 537 | 537 | 341 | 341 |
| `src/ssvc.rs` | Production | 175 | 175 | 133 | 133 |
| `src/store.rs` | Production | 984 | 984 | 475 | 475 |
| `src/store/advisory.rs` | Production | 472 | 507 | 265 | 296 |
| `src/store/api_audit.rs` | Production | 96 | 96 | 91 | 91 |
| `src/store/bulk.rs` | Production | 147 | 147 | 140 | 140 |
| `src/store/exceptions.rs` | Production | 269 | 269 | 257 | 257 |
| `src/store/exposure.rs` | Production | 175 | 175 | 166 | 166 |
| `src/store/java_reachability.rs` | Production | 207 | 207 | 132 | 132 |
| `src/store/lifecycle.rs` | Production | 934 | 925 | 241 | 233 |
| `src/store/mysql.rs` | Production | 245 | 233 | 227 | 216 |
| `src/store/mysql/advisory.rs` | Production | 252 | 236 | 245 | 230 |
| `src/store/mysql/exceptions.rs` | Production | 70 | 70 | 67 | 67 |
| `src/store/mysql/notifications.rs` | Production | 430 | 430 | 265 | 265 |
| `src/store/mysql/remediation.rs` | Production | 166 | 166 | 136 | 136 |
| `src/store/mysql/schedule.rs` | Production | 190 | 190 | 183 | 183 |
| `src/store/mysql_occurrences.sql` | Production | 21 | 21 | 21 | 21 |
| `src/store/notifications.rs` | Production | 894 | 894 | 407 | 407 |
| `src/store/package_behavior.rs` | Production | 1000 | 677 | 878 | 646 |
| `src/store/package_behavior/outbox.rs` | Production | absent | 330 |  | 237 |
| `src/store/portable.rs` | Production | 422 | 422 | 405 | 405 |
| `src/store/postgres.rs` | Production | 207 | 195 | 188 | 177 |
| `src/store/postgres/advisory.rs` | Production | 234 | 218 | 227 | 212 |
| `src/store/postgres/exceptions.rs` | Production | 76 | 76 | 73 | 73 |
| `src/store/postgres/notifications.rs` | Production | 269 | 269 | 173 | 173 |
| `src/store/postgres/remediation.rs` | Production | 143 | 143 | 123 | 123 |
| `src/store/postgres/schedule.rs` | Production | 166 | 166 | 159 | 159 |
| `src/store/postgres_occurrences.sql` | Production | 15 | 15 | 15 | 15 |
| `src/store/remediation.rs` | Production | 816 | 816 | 464 | 464 |
| `src/store/schedule.rs` | Production | 948 | 939 | 556 | 548 |
| `src/store/server_current_evaluation.sql` | Production | 9 | 9 | 9 | 9 |
| `src/store/sqlite_occurrences.sql` | Production | 13 | 13 | 13 | 13 |
| `src/store/targets.rs` | Production | 112 | 113 | 95 | 96 |
| `src/ticket.rs` | Production | 327 | 327 | 221 | 221 |
| `src/ticket_sync.rs` | Production | 315 | 315 | 305 | 305 |
| `src/ticket_sync/tests.rs` | Excluded | 257 | 257 |  |  |
| `src/ticket_sync/tracker.rs` | Production | 440 | 440 | 431 | 431 |
| `src/vex.rs` | Production | 192 | 192 | 137 | 137 |
| `tests/cli.rs` | Excluded | 2935 | 2954 |  |  |
| `tests/fixtures/catalog_batch.py` | Excluded | 85 | 85 |  |  |
| `tests/fixtures/database_transfer.py` | Excluded | 194 | 194 |  |  |
| `tests/fixtures/local_oci.py` | Excluded | 84 | 84 |  |  |
| `tests/fixtures/operational_upgrade.py` | Excluded | 66 | 66 |  |  |
| `tests/fixtures/regex-provider-snapshot.json` | Excluded | 236 | 236 |  |  |
