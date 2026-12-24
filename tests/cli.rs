use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::tempdir;

fn run(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ase"))
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run ase")
}

fn json_output(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

fn sbom(package_type: &str, name: &str, version: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [{
            "type": "library",
            "bom-ref": "dep",
            "name": name,
            "version": version,
            "purl": format!("pkg:{package_type}/{name}@{version}"),
        }],
    }))
    .expect("encode fixture")
}

#[test]
fn inspects_guarddog_signals_without_repeating_sensitive_source_data() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let args = [
        "package-behavior",
        "--report",
        "scan.json",
        "--purl",
        "pkg:npm/ase-guarddog-fixture@1.0.0",
    ];
    let mut report = json!({
        "package": "ase-guarddog-fixture",
        "package_version": "1.0.0",
        "issues": 2,
        "errors": {"bundled_binary": "private diagnostic"},
        "results": {
            "threat-npm-preinstall-script": [{"code": "private source"}],
            "metadata_mismatch": "private metadata",
            "threat-process-sysinfo": {},
            "deceptive_author": null
        }
    });
    let write_report = |report: &Value| {
        fs::write(dir.join("scan.json"), serde_json::to_vec(report).unwrap()).unwrap();
    };
    write_report(&report);
    let output = run(dir, &args);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("private"));
    let result = json_output(output);
    assert_eq!(result["authority"], "operator_supplied_unverified");
    assert_eq!(result["status"], "heuristic_signals_with_errors");
    assert_eq!(result["signals"][0]["kind"], "metadata_heuristic");
    assert_eq!(result["signals"][1]["kind"], "source_heuristic");
    assert_eq!(result["failed_rules"], json!(["bundled_binary"]));

    for (field, mismatch) in [
        ("package", "different-package"),
        ("package_version", "2.0.0"),
    ] {
        let mut wrong_subject = report.clone();
        wrong_subject[field] = json!(mismatch);
        write_report(&wrong_subject);
        assert!(!run(dir, &args).status.success());
    }

    report["issues"] = json!(0);
    write_report(&report);
    assert!(!run(dir, &args).status.success());

    report["results"] = json!({"threat-process-sysinfo": {}});
    write_report(&report);
    assert_eq!(json_output(run(dir, &args))["status"], "unknown");
    report["errors"] = json!({});
    write_report(&report);
    assert_eq!(
        json_output(run(dir, &args))["status"],
        "no_signals_in_reported_rules"
    );
    report["results"] = json!({"invalid": {"unexpected": "data"}});
    write_report(&report);
    assert!(!run(dir, &args).status.success());
}

#[test]
fn registers_imports_deduplicates_and_exports_inventory() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    fs::create_dir(dir.join("config")).unwrap();
    fs::write(
        dir.join("config/ase.toml"),
        "[database]\ndriver = \"sqlite\"\npath = \"state.db\"\n",
    )
    .unwrap();

    json_output(run(dir, &["--config", "config/ase.toml", "init"]));
    let registered = json_output(run(
        dir,
        &[
            "--config",
            "config/ase.toml",
            "add",
            "/opt/storefront",
            "--name",
            "storefront",
            "--owner",
            "commerce",
        ],
    ));
    assert_eq!(registered["id"], 1);
    let targets = json_output(run(dir, &["--config", "config/ase.toml", "targets"]));
    assert_eq!(targets[0]["owner"], "commerce");
    assert!(dir.join("config/state.db").is_file());

    let original = sbom("npm", "example-library", "1.0.0");
    fs::write(dir.join("example.json"), &original).unwrap();
    let args = [
        "--config",
        "config/ase.toml",
        "import",
        "example.json",
        "--target",
        "1",
    ];
    let first = json_output(run(dir, &args));
    assert_eq!(first["component_count"], 1);
    assert_eq!(first, json_output(run(dir, &args)));

    fs::write(dir.join("example.json"), b"malformed inventory").unwrap();
    assert!(!run(dir, &args).status.success());

    let params = ["--config", "config/ase.toml", "inventory", "--target", "1"];
    let normalized = json_output(run(dir, &params));
    assert_eq!(
        normalized["components"][0]["purl"],
        "pkg:npm/example-library@1.0.0"
    );
    let raw = run(dir, &[params.as_slice(), &["--raw"]].concat());
    assert!(raw.status.success());
    assert_eq!(raw.stdout, original);
}

#[test]
fn reports_missing_coverage_and_requires_explicit_network_consent() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let scan = run(dir, &["scan", "--target", "1"]);
    assert!(!scan.status.success());
    assert!(String::from_utf8_lossy(&scan.stderr).contains("--allow-provider-upload"));
    assert!(!dir.join("ase.db").exists());

    json_output(run(dir, &["add", "manual:appliance"]));
    let input = sbom("generic", "example-appliance", "1.0.0");
    fs::write(dir.join("example.json"), &input).unwrap();
    json_output(run(dir, &["import", "example.json", "--target", "1"]));
    let coverage = json_output(run(dir, &["coverage", "--target", "1"]));
    assert!(coverage["registered_local_source_kind"].is_null());
    assert_eq!(
        coverage["osv_eligibility"]["status"],
        "no_eligible_components"
    );
    assert_eq!(
        coverage["osv_eligibility"]["skipped"][0]["name"],
        "example-appliance"
    );
    let report = json_output(run(
        dir,
        &["scan", "--target", "1", "--allow-provider-upload"],
    ));
    assert_eq!(report["status"], "no_eligible_components");
    assert_eq!(
        report["coverage"]["skipped"][0]["name"],
        "example-appliance"
    );
    let findings = json_output(run(dir, &["findings", "--target", "1"]));
    assert_eq!(findings["status"], "no_stored_scan");
}

#[cfg(unix)]
#[test]
fn broken_default_profile_cannot_redirect_writes_to_a_new_database() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let profile = dir.path().join(".ase/monitor.toml");
    let add = || {
        Command::new(env!("CARGO_BIN_EXE_ase"))
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env_remove("ASE_CONFIG")
            .args(["add", "demo"])
            .output()
    };
    fs::create_dir_all(&profile)?;
    assert!(!add()?.status.success());
    assert!(!dir.path().join("ase.db").exists());
    fs::remove_dir(&profile)?;
    std::os::unix::fs::symlink("active.toml", &profile)?;
    let failed = add()?;
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("monitor.toml"));
    assert!(!dir.path().join("ase.db").exists());

    fs::write(
        profile.with_file_name("active.toml"),
        "[database]\npath = 'state.db'\n",
    )?;
    json_output(add()?);
    assert!(profile.with_file_name("state.db").is_file());
    assert!(!dir.path().join("ase.db").exists());
    Ok(())
}

#[test]
fn concurrent_first_runs_initialize_one_database() {
    let temp = tempdir().unwrap();
    let mut workers = Vec::new();
    for _ in 0..8 {
        workers.push(
            Command::new(env!("CARGO_BIN_EXE_ase"))
                .current_dir(temp.path())
                .arg("init")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("start ase"),
        );
    }
    for worker in workers {
        let outcome = worker.wait_with_output().unwrap();
        assert!(
            outcome.status.success(),
            "{}",
            String::from_utf8_lossy(&outcome.stderr)
        );
    }
    assert_eq!(json_output(run(temp.path(), &["targets"])), json!([]));
}

#[test]
#[ignore = "queries the public OSV service using public npm package coordinates"]
fn live_osv_distinguishes_fixed_version_and_keeps_snapshot_provenance() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    json_output(run(dir, &["add", "demo:npm"]));
    let filename = dir.join("npm.json");
    let import = ["import", "npm.json", "--target", "1"];
    let scan = ["scan", "--target", "1", "--allow-provider-upload"];

    fs::write(
        &filename,
        serde_json::to_vec(&spdx_fixture("lodash", "4.17.20")).unwrap(),
    )
    .unwrap();
    let old_snapshot = json_output(run(dir, &import));
    let old_report = json_output(run(dir, &scan));
    let advisory = "GHSA-35jh-r3h4-6jhm";
    let matched = |report: &Value| {
        report["report"]["provider_report"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["id"] == advisory)
    };
    assert!(matched(&old_report));
    let same_bytes = json_output(run(
        dir,
        &[&import[..], &["--context", "deployed"]].concat(),
    ));
    assert_eq!(same_bytes["id"], old_snapshot["id"]);
    let report = json_output(run(dir, &["findings", "--target", "1"]));
    assert_eq!(report["current_inventory"], true);
    assert_eq!(report["current_provenance"], false);
    assert_eq!(report["inventory_provenance"]["context"], "unknown");

    fs::write(&filename, sbom("npm", "lodash", "4.17.21")).unwrap();
    let new_snapshot = json_output(run(dir, &import));
    let findings = json_output(run(dir, &["findings", "--target", "1"]));
    assert_eq!(findings["snapshot_id"], old_snapshot["id"]);
    assert_eq!(findings["current_inventory"], false);

    let new_report = json_output(run(dir, &scan));
    assert!(!matched(&new_report));
    let findings = json_output(run(dir, &["findings", "--target", "1"]));
    assert_eq!(findings["snapshot_id"], new_snapshot["id"]);
    assert_eq!(findings["current_inventory"], true);
}

#[test]
#[ignore = "queries public OSV, KEV and EPSS endpoints for a public npm fixture"]
fn live_osv_verifies_deployed_fix_and_reopens_after_rollback() {
    exercise_osv_remediation(
        false,
        "npm",
        "lodash",
        ("4.17.20", "4.17.21", "4.17.20"),
        "GHSA-35jh-r3h4-6jhm",
    );
}

#[test]
#[ignore = "requires public OSV and a verified local Grype executable and cache"]
fn live_osv_remediation_records_current_grype_cross_check() {
    exercise_osv_remediation(
        true,
        "npm",
        "lodash",
        ("4.17.20", "4.17.21", "4.17.20"),
        "GHSA-35jh-r3h4-6jhm",
    );
}

#[test]
#[ignore = "requires public OSV and a verified local Grype executable and cache"]
fn live_rustsec_later_fix_and_grype_alias_rollback() {
    exercise_osv_remediation(
        true,
        "cargo",
        "regex",
        ("1.5.4", "1.5.6", "1.5.4"),
        "RUSTSEC-2022-0013",
    );
}

#[test]
#[ignore = "requires public OSV and a verified local Grype executable and cache"]
fn live_pysec_later_fix_and_grype_alias_rollback() {
    exercise_osv_remediation(
        true,
        "pypi",
        "flask",
        ("0.12.2", "3.1.0", "0.12.2"),
        "PYSEC-2018-66",
    );
}

#[test]
#[ignore = "requires public OSV and a verified local Grype executable and cache"]
fn live_application_grype_rollback_matrix() {
    for (ecosystem, name, affected, patched, advisory) in [
        (
            "maven",
            "org.apache.logging.log4j/log4j-core",
            "2.14.1",
            "2.15.0",
            "GHSA-jfh8-c2jp-5v3q",
        ),
        (
            "nuget",
            "Newtonsoft.Json",
            "12.0.1",
            "13.0.1",
            "GHSA-5crp-9r3c-p9vr",
        ),
        (
            "composer",
            "symfony/http-foundation",
            "6.4.28",
            "6.4.29",
            "GHSA-3rg7-wf37-54rm",
        ),
        ("gem", "rack", "2.2.2", "2.2.8.1", "GHSA-22f2-v57c-j9cx"),
        (
            "golang",
            "golang.org/x/net",
            "0.7.0",
            "0.17.0",
            "GHSA-qppj-fm5r-hxr3",
        ),
    ] {
        exercise_osv_remediation(
            true,
            ecosystem,
            name,
            (affected, patched, affected),
            advisory,
        );
    }
}

#[test]
#[ignore = "requires public OSV and a verified local Grype executable and cache"]
fn live_go_later_fix_and_different_affected_regression() {
    exercise_osv_remediation(
        true,
        "golang",
        "golang.org/x/net",
        ("0.7.0", "0.18.0", "0.8.0"),
        "GHSA-qppj-fm5r-hxr3",
    );
}

fn exercise_osv_remediation(
    check_grype: bool,
    ecosystem: &str,
    name: &str,
    (affected, patched, regression): (&str, &str, &str),
    advisory_id: &str,
) {
    let temporary = tempdir().unwrap();
    let dir = temporary.path();
    json_output(run(dir, &["add", "fixture:remediation"]));
    let deploy = |version| {
        let mut document: Value = serde_json::from_slice(&sbom(ecosystem, name, version)).unwrap();
        if ecosystem == "maven" {
            let (group, name) = name.rsplit_once('/').unwrap();
            document["components"][0]["name"] = json!(name);
            document["components"][0]["group"] = json!(group);
        }
        fs::write(
            dir.join("deployment.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
        json_output(run(
            dir,
            &[
                "import",
                "deployment.json",
                "--target",
                "1",
                "--context",
                "deployed",
            ],
        ));
    };
    let scan_osv = || {
        json_output(run(
            dir,
            &["scan", "--target", "1", "--allow-provider-upload"],
        ))
    };
    let scan_grype = || {
        let setting = |name| std::env::var(name).expect("missing configured Grype fixture");
        json_output(run(
            dir,
            &[
                "scan",
                "--target",
                "1",
                "--provider",
                "grype",
                "--trusted-provider-data",
                "--grype",
                &setting("ASE_TEST_GRYPE_EXE"),
                "--grype-sha256",
                &setting("ASE_TEST_GRYPE_SHA256"),
                "--grype-db-cache",
                &setting("ASE_TEST_GRYPE_CACHE"),
            ],
        ))
    };
    let evaluate = ["evaluate", "--target", "1", "--allow-advisory-lookup"];
    let lifecycle = ["lifecycle", "--target", "1"];
    let occurrence = |view: Value| {
        view["occurrences"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["advisory_id"] == advisory_id)
            .unwrap()
            .clone()
    };
    deploy(affected);
    scan_osv();
    if check_grype {
        scan_grype();
    }
    json_output(run(dir, &evaluate));
    let occurrence_id = occurrence(json_output(run(dir, &lifecycle)))["id"]
        .as_i64()
        .unwrap()
        .to_string();
    assert!(
        !run(
            dir,
            &["remediate", "--target", "1", "--occurrence", &occurrence_id]
        )
        .status
        .success()
    );
    deploy(patched);
    scan_osv();
    let mut verify = vec![
        "remediate",
        "--target",
        "1",
        "--occurrence",
        &occurrence_id,
        "--allow-advisory-lookup",
    ];
    let cross_check = if check_grype {
        verify.push("--require-grype-check");
        let stale = run(dir, &verify);
        assert!(!stale.status.success());
        assert!(String::from_utf8_lossy(&stale.stderr).contains("same current deployed inventory"));
        Some(scan_grype()["scan_id"].clone())
    } else {
        None
    };
    let resolution = json_output(run(dir, &verify));
    if let Some(scan_id) = &cross_check {
        assert_eq!(resolution["grype_check"]["scan_id"], *scan_id);
        assert_eq!(
            resolution["grype_check"]["result"],
            "no_relevant_positive_match"
        );
        assert_eq!(resolution["grype_check"]["coverage"], "unknown");
    }
    assert_eq!(
        resolution["fixed_purls"],
        json!([format!("pkg:{ecosystem}/{name}@{patched}")])
    );
    assert_eq!(
        occurrence(json_output(run(dir, &lifecycle)))["remediation_status"],
        "resolved"
    );
    deploy(regression);
    let latest = if check_grype {
        scan_grype();
        json_output(run(
            dir,
            &["evaluate", "--target", "1", "--provider", "grype"],
        ))
    } else {
        scan_osv();
        json_output(run(dir, &evaluate))
    };
    assert_eq!(
        occurrence(json_output(run(dir, &lifecycle)))["remediation_status"],
        "reopened"
    );
    let history = json_output(run(
        dir,
        &[
            "remediation-history",
            "--target",
            "1",
            "--occurrence",
            &occurrence_id,
        ],
    ));
    if let Some(scan_id) = cross_check {
        assert_eq!(history["remediations"][0]["grype_check_scan_id"], scan_id);
    }
    assert_eq!(
        history["remediations"][0]["reopened_evaluation_id"],
        latest["evaluation_id"]
    );
}

fn spdx_fixture(name: &str, version: &str) -> Value {
    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "test-sbom",
        "documentNamespace": "https://example.org/sbom/test",
        "creationInfo": {
            "created": "2026-01-01T00:00:00Z",
            "creators": ["Tool: fixture-builder-1.0"]
        },
        "packages": [{
            "name": name,
            "SPDXID": "SPDXRef-lib",
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": format!("pkg:npm/{name}@{version}")
            }]
        }],
        "relationships": [{
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-lib"
        }]
    })
}

#[test]
fn imports_spdx_with_provenance_and_reexports_its_exact_bytes() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let fixture = spdx_fixture("example-library", "1.0.0");
    let bytes = serde_json::to_vec_pretty(&fixture).unwrap();
    fs::write(dir.join("inventory.json"), &bytes).unwrap();
    json_output(run(dir, &["add", "manual:spdx"]));
    let import = |context: &str| {
        json_output(run(
            dir,
            &[
                "import",
                "inventory.json",
                "--target",
                "1",
                "--context",
                context,
            ],
        ))
    };
    let declared = import("declared");
    let deployed = import("deployed");
    assert_eq!(declared["id"], deployed["id"]);
    assert_ne!(declared["provenance"]["id"], deployed["provenance"]["id"]);
    assert_eq!(deployed["provenance"]["origin"], "import");
    assert_eq!(deployed["provenance"]["context"], "deployed");
    let inventory = json_output(run(dir, &["inventory", "--target", "1"]));
    assert_eq!(inventory["format"], "spdx");
    assert_eq!(
        inventory["document_namespace"],
        "https://example.org/sbom/test"
    );
    assert_eq!(
        inventory["subject"]["purl"],
        "pkg:npm/example-library@1.0.0"
    );
    assert_eq!(inventory["snapshot"], deployed);

    let raw = run(dir, &["inventory", "--target", "1", "--raw"]);
    assert!(raw.status.success());
    assert_eq!(raw.stdout, bytes);

    let mut unsupported = fixture;
    unsupported["spdxVersion"] = json!("SPDX-3.0");
    fs::write(dir.join("inventory.json"), unsupported.to_string()).unwrap();
    let rejected = run(dir, &["import", "inventory.json", "--target", "1"]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("unsupported SPDX version"));
    assert_eq!(
        json_output(run(dir, &["inventory", "--target", "1"]))["snapshot"],
        deployed
    );
}

#[test]
#[ignore = "requires verified local Grype and a preseeded catalog"]
fn grype_evaluates_affected_and_patched_spdx_subjects() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let provider = std::env::var("ASE_TEST_GRYPE_EXE").unwrap();
    let digest = std::env::var("ASE_TEST_GRYPE_SHA256").unwrap();
    let cache = std::env::var("ASE_TEST_GRYPE_CACHE").unwrap();
    let advisory = "GHSA-35jh-r3h4-6jhm";
    json_output(run(dir, &["add", "fixture:spdx-grype"]));
    for (version, affected) in [("4.17.20", true), ("4.17.21", false)] {
        let bytes = serde_json::to_vec(&spdx_fixture("lodash", version)).unwrap();
        fs::write(dir.join("fixture.spdx.json"), &bytes).unwrap();
        let purl = format!("pkg:npm/lodash@{version}");
        let snapshot = json_output(run(
            dir,
            &[
                "import",
                "fixture.spdx.json",
                "--target",
                "1",
                "--context",
                "declared",
            ],
        ));
        let scan = json_output(run(
            dir,
            &[
                "scan",
                "--target",
                "1",
                "--provider",
                "grype",
                "--trusted-provider-data",
                "--grype",
                &provider,
                "--grype-sha256",
                &digest,
                "--grype-db-cache",
                &cache,
            ],
        ));
        let report = &scan["report"];
        assert_eq!(report["snapshot_id"], snapshot["id"]);
        assert_eq!(report["inventory_provenance"]["context"], "declared");
        assert_eq!(
            report["provider_report"]["coverage"]["inventory_components"],
            1
        );
        assert_eq!(
            report["provider_report"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| {
                    finding["vulnerability"]["id"] == advisory
                        && finding["artifact"]["purl"] == purl
                }),
            affected
        );
        let evaluation = json_output(run(
            dir,
            &["evaluate", "--target", "1", "--provider", "grype"],
        ));
        assert!(evaluation["evaluation_id"].as_i64().unwrap() > 0);
        let lifecycle = json_output(run(dir, &["lifecycle", "--target", "1"]));
        assert_eq!(
            lifecycle["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| { row["advisory_id"] == advisory && row["purl"] == purl }),
            affected
        );
        let raw = run(dir, &["inventory", "--target", "1", "--raw"]);
        assert!(raw.status.success());
        assert_eq!(raw.stdout, bytes);
    }
}

#[test]
fn requires_advisory_consent_and_distinguishes_empty_lifecycle() {
    let temporary = tempdir().unwrap();
    let dir = temporary.path();
    let denied = run(dir, &["evaluate", "--target", "1"]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--allow-advisory-lookup"));
    assert!(!dir.join("ase.db").exists());
    json_output(run(dir, &["add", "manual:example"]));
    let empty = json_output(run(dir, &["lifecycle", "--target", "1"]));
    assert_eq!(empty["evaluation"], Value::Null);
    assert_eq!(empty["occurrences"], json!([]));
    assert!(
        !run(
            dir,
            &["evaluate", "--target", "1", "--allow-advisory-lookup"]
        )
        .status
        .success()
    );
}

#[test]
#[ignore = "queries public advisory sources with public package and advisory identifiers"]
fn reevaluates_a_saved_match_without_reimporting_or_rescanning() {
    let temporary = tempdir().unwrap();
    let dir = temporary.path();
    json_output(run(dir, &["add", "demo:npm"]));
    fs::write(dir.join("npm.json"), sbom("npm", "lodash", "4.17.20")).unwrap();
    json_output(run(dir, &["import", "npm.json", "--target", "1"]));
    let scan = json_output(run(
        dir,
        &["scan", "--target", "1", "--allow-provider-upload"],
    ));
    let evaluate = || {
        json_output(run(
            dir,
            &["evaluate", "--target", "1", "--allow-advisory-lookup"],
        ))
    };
    let first = evaluate();
    let selected = first["report"]["advisories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["advisory"]["id"] == "GHSA-35jh-r3h4-6jhm")
        .unwrap();
    assert_eq!(first["report"]["scan_id"], scan["scan_id"]);
    assert_eq!(selected["display_id"], "CVE-2021-23337");
    let second = evaluate();
    assert_eq!(first["report"]["scan_id"], second["report"]["scan_id"]);
    assert!(second["evaluation_id"].as_i64().unwrap() > first["evaluation_id"].as_i64().unwrap());

    let saved = json_output(run(dir, &["lifecycle", "--target", "1"]));
    assert_eq!(saved["evaluation"]["current"], true);
    assert_eq!(saved["evaluation"]["id"], second["evaluation_id"]);
    let occurrence = saved["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["advisory_id"] == "GHSA-35jh-r3h4-6jhm")
        .unwrap();
    assert_eq!(occurrence["state"], "observed");
    assert_eq!(occurrence["first_evaluation_id"], first["evaluation_id"]);
    assert_eq!(
        occurrence["last_match_evaluation_id"],
        second["evaluation_id"]
    );

    json_output(run(
        dir,
        &[
            "schedule",
            "set",
            "--target",
            "1",
            "--every-seconds",
            "300",
            "--allow-advisory-lookup",
        ],
    ));
    let scheduled = json_output(run(dir, &["run-due", "--allow-advisory-lookup"]));
    assert_eq!(scheduled["attempts"][0]["status"], "succeeded");
    let final_report = json_output(run(dir, &["lifecycle", "--target", "1"]));
    assert_eq!(final_report["evaluation"]["scan_id"], scan["scan_id"]);
    assert_eq!(
        final_report["evaluation"]["id"],
        scheduled["attempts"][0]["evaluation_id"]
    );

    json_output(run(
        dir,
        &[
            "schedule",
            "set",
            "--target",
            "1",
            "--every-seconds",
            "300",
            "--rematch",
            "--allow-provider-upload",
            "--allow-advisory-lookup",
        ],
    ));
    let opt_out = json_output(run(dir, &["run-due", "--allow-advisory-lookup"]));
    assert_eq!(opt_out["attempts"], serde_json::json!([]));
    let rematched = json_output(run(
        dir,
        &[
            "run-due",
            "--allow-advisory-lookup",
            "--allow-provider-upload",
        ],
    ));
    let fresh_scan = rematched["attempts"][0]["scan_id"].as_i64().unwrap();
    assert!(fresh_scan > scan["scan_id"].as_i64().unwrap());
    let final_report = json_output(run(dir, &["lifecycle", "--target", "1", "--report"]));
    assert_eq!(final_report["evaluation"]["scan_id"], fresh_scan);
    assert_eq!(
        final_report["evaluation"]["report"]["match_coverage"]["exact_selectors_recorded"],
        true
    );
}

#[test]
fn provider_install_requires_an_explicit_source_and_rejects_unpinned_bytes() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let args = ["provider", "install", "syft", "--directory", "providers"];
    let missing = run(dir, &args);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--archive"));

    fs::write(dir.join("fixture.tar.gz"), b"not a pinned archive").unwrap();
    let failed = run(dir, &[&args[..], &["--archive", "fixture.tar.gz"]].concat());
    assert!(!failed.status.success());
    #[cfg(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(
            target_os = "macos",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(
            target_os = "windows",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    assert!(String::from_utf8_lossy(&failed.stderr).contains("pinned digest"));
    assert!(!dir.join("providers").exists());
    assert!(!dir.join("ase.db").exists());
}

#[test]
fn provider_configuration_checks_pins_without_running_or_opening_storage() {
    use sha2::{Digest, Sha256};

    let temporary = tempdir().unwrap();
    let dir = temporary.path();
    let executable = dir.join("inert-provider");
    let cache = dir.join("cache");
    let fixture = b"fixture bytes, deliberately not an executable";
    fs::write(&executable, fixture).unwrap();
    fs::create_dir_all(cache.join("6")).unwrap();
    let digest = hex::encode(Sha256::digest(fixture));
    let config = toml::to_string(&json!({
        "providers": {
            "syft": { "executable": executable, "sha256": digest },
            "grype": { "executable": executable, "sha256": digest, "db_cache": cache }
        }
    }))
    .unwrap();
    fs::write(dir.join("ase.toml"), config).unwrap();
    let command = |args: &[&str]| {
        let mut full = vec!["--config", "ase.toml"];
        full.extend_from_slice(args);
        run(dir, &full)
    };
    let listed = json_output(command(&["provider", "list"]));
    assert_eq!(listed["syft"]["configured"], true);
    assert_eq!(listed["grype"]["configured"], true);
    let syft = json_output(command(&["provider", "verify", "syft"]));
    assert_eq!(syft["sha256_verified"], true);
    assert_eq!(syft["grype_cache_layout_checked"], false);
    let missing = command(&["provider", "verify", "grype"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("preseed Grype"));
    fs::write(cache.join("6/vulnerability.db"), b"cache layout fixture").unwrap();
    let grype = json_output(command(&["provider", "verify", "grype"]));
    assert_eq!(grype["sha256_verified"], true);
    assert_eq!(grype["grype_cache_layout_checked"], true);

    let denied = command(&["discover", ".", "--target", "1"]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--trusted-source"));
    let split_pin = command(&[
        "discover",
        ".",
        "--target",
        "1",
        "--trusted-source",
        "--syft",
        executable.to_str().unwrap(),
    ]);
    assert!(!split_pin.status.success());
    assert!(String::from_utf8_lossy(&split_pin.stderr).contains("--syft-sha256"));
    fs::write(&executable, b"changed provider bytes").unwrap();
    let tampered = command(&["provider", "verify", "syft"]);
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("SHA-256 did not match"));
    assert!(!dir.join("ase.db").exists());
}

#[test]
fn local_provider_requires_trust_before_opening_database() {
    let temporary = tempdir().unwrap();
    let dir = temporary.path();
    let denied = run(
        dir,
        &[
            "scan",
            "--target",
            "1",
            "--provider",
            "grype",
            "--grype",
            "tool",
            "--grype-sha256",
            "digest",
            "--grype-db-cache",
            "cache",
        ],
    );
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--trusted-provider-data"));
    assert!(!dir.join("ase.db").exists());
}

#[test]
#[ignore = "requires verified local Syft and Grype releases, a preseeded cache, and two OCI fixtures"]
fn grype_matches_affected_debian_package_and_persists_provider_evidence() {
    let temporary = tempdir().unwrap();
    let dir = temporary.path();
    let setting = |name| std::env::var(name).expect("missing configured test fixture");
    let syft = setting("ASE_TEST_SYFT_EXE");
    let syft_sha = setting("ASE_TEST_SYFT_SHA256");
    let grype = setting("ASE_TEST_GRYPE_EXE");
    let grype_sha = setting("ASE_TEST_GRYPE_SHA256");
    let cache = setting("ASE_TEST_GRYPE_CACHE");
    let affected = setting("ASE_TEST_OCI_ARCHIVE");
    let fixed = setting("ASE_TEST_GRYPE_FIXED_OCI_ARCHIVE");
    let distro = std::env::var("ASE_TEST_GRYPE_DISTRO").unwrap_or_else(|_| "debian-12".into());
    let (distribution, release, advisory, default_fix) = match distro.as_str() {
        "debian-12" => ("debian", "12", "CVE-2024-2511", "3.0.14-1~deb12u1"),
        "ubuntu-24.04" => ("ubuntu", "24.04", "CVE-2024-6119", "3.0.13-0ubuntu3.4"),
        "ubuntu-22.04" => ("ubuntu", "22.04", "CVE-2022-3602", "3.0.2-0ubuntu1.7"),
        _ => panic!("unsupported dpkg fixture"),
    };
    let namespace = format!("{distribution}:distro:{distribution}:{release}");
    let fixed_version = std::env::var("ASE_TEST_GRYPE_FIXED_OPENSSL_VERSION")
        .unwrap_or_else(|_| default_fix.into());
    let mut config = json!({
        "providers": {
            "syft": { "executable": syft, "sha256": syft_sha },
            "grype": { "executable": grype, "sha256": grype_sha, "db_cache": cache }
        }
    });
    if let Ok(driver) = std::env::var("ASE_TEST_GRYPE_DB_DRIVER") {
        let (section, url_env, ca_env) = match driver.as_str() {
            "postgresql" => (
                "postgresql",
                "ASE_TEST_POSTGRES_URL",
                "ASE_TEST_POSTGRES_CA_FILE",
            ),
            "mysql" => ("mysql", "ASE_TEST_MYSQL_URL", "ASE_TEST_MYSQL_CA_FILE"),
            "mariadb" => ("mysql", "ASE_TEST_MARIADB_URL", "ASE_TEST_MARIADB_CA_FILE"),
            _ => panic!("unsupported Grype fixture database driver"),
        };
        setting(url_env);
        config["database"] = json!({ "driver": driver });
        config["database"][section] = json!({ "url_env": url_env });
        if let Some(ca) = std::env::var_os(ca_env) {
            config["database"][section]["tls_ca"] = json!(fs::canonicalize(ca).unwrap());
        }
    }
    fs::write(dir.join("ase.toml"), toml::to_string(&config).unwrap()).unwrap();
    let call = |args: &[&str]| run(dir, &[&["--config", "ase.toml"], args].concat());
    let target = json_output(call(&["add", &format!("demo:{distro}")]))["id"]
        .as_i64()
        .unwrap()
        .to_string();
    let import_deployed = |file| {
        json_output(call(&[
            "import",
            file,
            "--target",
            &target,
            "--context",
            "deployed",
        ]))
    };
    let capture = |archive, file| {
        json_output(call(&[
            "discover",
            archive,
            "--target",
            &target,
            "--source-kind",
            "oci-archive",
            "--trusted-source",
        ]));
        let raw = call(&["inventory", "--target", &target, "--raw"]);
        assert!(raw.status.success());
        fs::write(dir.join(file), raw.stdout).unwrap();
        import_deployed(file)
    };
    let scan = || {
        json_output(call(&[
            "scan",
            "--target",
            &target,
            "--provider",
            "grype",
            "--trusted-provider-data",
        ]))
    };
    let evaluate = || {
        json_output(call(&[
            "evaluate",
            "--target",
            &target,
            "--provider",
            "grype",
        ]))
    };
    let lifecycle = || json_output(call(&["lifecycle", "--target", &target, "--limit", "500"]));
    let stored = || {
        json_output(call(&[
            "findings",
            "--target",
            &target,
            "--provider",
            "grype",
        ]))
    };
    let matched = |report: &Value| {
        report["report"]["provider_report"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["vulnerability"]["id"] == advisory
                    && finding["vulnerability"]["namespace"] == namespace
                    && finding["artifact"]["name"] == "openssl"
            })
    };
    let first_snapshot = capture(&affected, "affected.cdx.json");
    let first = scan();
    assert!(matched(&first));
    assert_eq!(first["report"]["snapshot_id"], first_snapshot["id"]);
    assert_eq!(
        first["report"]["provider_report"]["distro"]["version"],
        release
    );
    let evaluated = evaluate();
    let original = lifecycle()["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["advisory_id"] == advisory)
        .unwrap()["id"]
        .as_i64()
        .unwrap()
        .to_string();
    let remediate = || {
        call(&[
            "remediate",
            "--target",
            &target,
            "--occurrence",
            &original,
            "--provider",
            "grype",
        ])
    };
    assert!(!remediate().status.success());

    // A corrupt cache must leave the previous verified provider report available.
    let broken = dir.join("bad-cache");
    fs::create_dir_all(broken.join("6")).unwrap();
    fs::write(broken.join("6/vulnerability.db"), b"invalid SQLite fixture").unwrap();
    assert!(
        !call(&[
            "scan",
            "--target",
            &target,
            "--provider",
            "grype",
            "--grype-db-cache",
            broken.to_str().unwrap(),
            "--trusted-provider-data",
        ])
        .status
        .success()
    );
    assert_eq!(stored()["scan_id"], first["scan_id"]);

    let second_snapshot = capture(&fixed, "fixed.cdx.json");
    assert_ne!(second_snapshot["id"], first_snapshot["id"]);
    assert!(!remediate().status.success());
    let second = scan();
    assert!(!matched(&second));
    assert_eq!(stored()["snapshot_id"], second_snapshot["id"]);
    assert_eq!(stored()["current_inventory"], true);
    let resolution = json_output(remediate());
    assert_eq!(resolution["fixed_scan_id"], second["scan_id"]);
    assert_eq!(
        resolution["fixed_purls"],
        json!([format!(
            "pkg:deb/{distribution}/openssl@{fixed_version}?arch=amd64&distro={distro}"
        )])
    );
    assert!(!remediate().status.success());

    let history = || {
        json_output(call(&[
            "remediation-history",
            "--target",
            &target,
            "--occurrence",
            &original,
        ]))["remediations"][0]
            .clone()
    };
    json_output(call(&[
        "import",
        "affected.cdx.json",
        "--target",
        &target,
        "--context",
        "declared",
    ]));
    assert!(matched(&scan()));
    evaluate();
    assert!(history()["reopened_evaluation_id"].is_null());

    import_deployed("affected.cdx.json");
    assert!(matched(&scan()));
    let rollback = evaluate();
    let episode = history();
    assert_eq!(episode["provider"], "grype");
    assert_eq!(
        episode["affected_evaluation_id"],
        evaluated["evaluation_id"]
    );
    assert_eq!(episode["reopened_evaluation_id"], rollback["evaluation_id"]);
    assert_eq!(
        json_output(call(&[
            "findings",
            "--target",
            &target,
            "--provider",
            "osv"
        ]))["status"],
        "no_stored_scan"
    );
}

#[tokio::test]
async fn runs_due_evaluations_and_preserves_pause_and_retry_state() -> anyhow::Result<()> {
    use sqlx::sqlite::SqliteConnectOptions;

    let temporary = tempdir()?;
    let dir = temporary.path();
    let denied = run(dir, &["run-due"]);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--allow-advisory-lookup"));
    assert!(!dir.join("ase.db").exists());
    json_output(run(dir, &["add", "demo:scheduled"]));
    fs::write(
        dir.join("app.cdx.json"),
        sbom("npm", "demonstration", "1.0.0"),
    )?;
    let import = ["import", "app.cdx.json", "--target", "1"];
    let snapshot = json_output(run(dir, &import));
    let snapshot_id = snapshot["id"].as_i64().unwrap();
    let observation_id = snapshot["provenance"]["id"].as_i64().unwrap();
    // A valid complete report with no advisory matches exercises the full
    // scheduled evaluation without querying network providers.
    let pool =
        sqlx::SqlitePool::connect_with(SqliteConnectOptions::new().filename(dir.join("ase.db")))
            .await?;
    sqlx::query("INSERT INTO provider_scans (snapshot_id, provider, observation_id, report) VALUES (?, 'OSV', ?, ?)")
        .bind(snapshot_id)
        .bind(observation_id)
        .bind(serde_json::to_vec(&json!({
            "status": "queried",
            "coverage": {"package_queries":1, "skipped":[]},
            "provider_report": {"findings":[]},
        }))?)
        .execute(&pool)
        .await?;
    pool.close().await;

    let set = [
        "schedule",
        "set",
        "--target",
        "1",
        "--every-seconds",
        "300",
        "--allow-advisory-lookup",
    ];
    let due = ["run-due", "--allow-advisory-lookup"];
    let show = ["schedule", "show", "--target", "1"];
    json_output(run(dir, &set));
    let attempt = json_output(run(dir, &due));
    assert_eq!(attempt["attempts"][0]["status"], "succeeded");
    let id = attempt["attempts"][0]["evaluation_id"].as_i64().unwrap();
    assert_eq!(
        json_output(run(dir, &["lifecycle", "--target", "1"]))["evaluation"]["id"],
        id
    );
    let schedule = json_output(run(dir, &show));
    assert!(schedule["schedule"]["last_succeeded_at"].as_i64().is_some());
    assert_eq!(json_output(run(dir, &due))["attempts"], json!([]));

    json_output(run(dir, &set));
    json_output(run(
        dir,
        &[&import[..], &["--context", "declared"]].concat(),
    ));
    let retry = run(dir, &due);
    assert!(!retry.status.success());
    let summary: Value = serde_json::from_slice(&retry.stdout)?;
    assert_eq!(summary["attempts"][0]["status"], "retry_scheduled");
    assert_eq!(
        json_output(run(dir, &show))["schedule"]["consecutive_failures"],
        1
    );
    assert_eq!(
        json_output(run(dir, &["schedule", "pause", "--target", "1"]))["paused"],
        true
    );
    assert_eq!(json_output(run(dir, &show))["schedule"]["enabled"], false);
    assert_eq!(json_output(run(dir, &due))["attempts"], json!([]));
    Ok(())
}

#[tokio::test]
async fn notification_cli_keeps_a_blocked_route_queued_and_deduplicates_enqueue()
-> anyhow::Result<()> {
    use sqlx::sqlite::SqliteConnectOptions;

    let temporary = tempdir()?;
    let dir = temporary.path();
    let blocked = run(dir, &["notify", "deliver", "--destination", "operations"]);
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("--allow-notification-delivery"));
    assert!(!dir.join("ase.db").exists());

    fs::write(
        dir.join("ase.toml"),
        r#"
[notifications.operations]
provider = "webhook"
endpoint_env = "ASE_TEST_ABSENT_NOTIFICATION_ENDPOINT"
allowed_host = "notify.example.org"

[notifications.mail]
provider = "email"
smtp_host = "smtp.example.org"
tls = "starttls"
from = "ase@example.org"
to = "triage@example.org"
username_env = "ASE_TEST_ABSENT_SMTP_USERNAME"
password_env = "ASE_TEST_ABSENT_SMTP_PASSWORD"
"#,
    )?;
    json_output(run(dir, &["add", "demo:notifications"]));
    fs::write(dir.join("app.cdx.json"), sbom("npm", "example", "1.0.0"))?;
    let snapshot = json_output(run(dir, &["import", "app.cdx.json", "--target", "1"]));
    let pool =
        sqlx::SqlitePool::connect_with(SqliteConnectOptions::new().filename(dir.join("ase.db")))
            .await?;
    sqlx::query("INSERT INTO provider_scans (snapshot_id, provider, observation_id, report) VALUES (?, 'OSV', ?, ?)")
        .bind(snapshot["id"].as_i64().unwrap())
        .bind(snapshot["provenance"]["id"].as_i64().unwrap())
        .bind(serde_json::to_vec(&serde_json::json!({
            "status": "queried",
            "coverage": {"package_queries": 1, "skipped": []},
            "provider_report": {"findings": []},
        }))?)
        .execute(&pool)
        .await?;
    pool.close().await;
    let evaluation = json_output(run(
        dir,
        &["evaluate", "--target", "1", "--allow-advisory-lookup"],
    ));
    let id = evaluation["evaluation_id"].as_i64().unwrap().to_string();
    let queue = [
        "--config",
        "ase.toml",
        "notify",
        "enqueue",
        "--evaluation",
        &id,
        "--destination",
        "operations",
        "--destination",
        "mail",
    ];
    assert_eq!(json_output(run(dir, &queue)), json_output(run(dir, &queue)));

    let result = Command::new(env!("CARGO_BIN_EXE_ase"))
        .current_dir(dir)
        .env_remove("ASE_TEST_ABSENT_NOTIFICATION_ENDPOINT")
        .env_remove("ASE_TEST_ABSENT_SMTP_USERNAME")
        .env_remove("ASE_TEST_ABSENT_SMTP_PASSWORD")
        .args([
            "--config",
            "ase.toml",
            "notify",
            "deliver",
            "--destination",
            "operations",
            "--destination",
            "mail",
            "--allow-notification-delivery",
        ])
        .output()?;
    assert!(!result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(
        report["blocked_destinations"],
        serde_json::json!(["operations", "mail"])
    );
    let rows = json_output(run(dir, &["notify", "status", "--evaluation", &id]));
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["state"], "pending");
        assert_eq!(row["attempts"], 0);
    }
    Ok(())
}

#[tokio::test]
async fn exception_cli_records_auditable_grants_and_revocations() -> anyhow::Result<()> {
    let temporary = tempdir()?;
    let dir = temporary.path();
    let target = json_output(run(dir, &["add", "demo:exceptions"]));
    let target = target["id"].as_i64().unwrap();
    fs::write(dir.join("app.cdx.json"), sbom("npm", "example", "1.0.0"))?;
    let snapshot = json_output(run(dir, &["import", "app.cdx.json", "--target", "1"]));
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("ase.db")),
    )
    .await?;
    let scan: i64 = sqlx::query_scalar(
        "INSERT INTO provider_scans (snapshot_id, provider, observation_id, report)
         VALUES (?, 'OSV', ?, ?) RETURNING id",
    )
    .bind(snapshot["id"].as_i64().unwrap())
    .bind(snapshot["provenance"]["id"].as_i64().unwrap())
    .bind(b"{}".as_slice())
    .fetch_one(&pool)
    .await?;
    let evaluation: i64 = sqlx::query_scalar(
        "INSERT INTO advisory_evaluations (scan_id, report) VALUES (?, ?) RETURNING id",
    )
    .bind(scan)
    .bind(b"{}".as_slice())
    .fetch_one(&pool)
    .await?;
    let occurrence: i64 = sqlx::query_scalar(
        "INSERT INTO advisory_occurrences (target_id, provider, purl, advisory_id, state,
                first_evaluation_id, last_match_evaluation_id, state_evaluation_id)
         VALUES (?, 'OSV', 'pkg:npm/example@1.0.0', 'FIXTURE-1', 'observed', ?, ?, ?) RETURNING id",
    )
    .bind(target)
    .bind(evaluation)
    .bind(evaluation)
    .bind(evaluation)
    .fetch_one(&pool)
    .await?;
    pool.close().await;
    let target = target.to_string();
    let occurrence = occurrence.to_string();
    let grant = json_output(run(
        dir,
        &[
            "exception",
            "grant",
            "--target",
            &target,
            "--occurrence",
            &occurrence,
            "--for-seconds",
            "3600",
            "--actor",
            "maintainer",
            "--reason",
            "Scheduled upgrade",
        ],
    ));
    let exception = grant["id"].as_i64().unwrap();
    let lifecycle = json_output(run(dir, &["lifecycle", "--target", &target]));
    assert_eq!(
        lifecycle["occurrences"][0]["active_exception_id"],
        exception
    );
    let revoke = json_output(run(
        dir,
        &[
            "exception",
            "revoke",
            "--target",
            &target,
            "--exception",
            &exception.to_string(),
            "--actor",
            "reviewer",
            "--reason",
            "Maintenance completed",
        ],
    ));
    assert_eq!(revoke["revoked"], true);
    let history = json_output(run(
        dir,
        &[
            "exception",
            "list",
            "--target",
            &target,
            "--occurrence",
            &occurrence,
        ],
    ));
    let entry = &history["exceptions"][0];
    assert_eq!(entry["granted_by"], "maintainer");
    assert_eq!(entry["revoked_by"], "reviewer");
    assert_eq!(entry["status"], "revoked");
    Ok(())
}

#[test]
fn malformed_notification_config_does_not_echo_secrets() {
    let temporary = tempdir().unwrap();
    let dir = temporary.path();
    let value = "secret-fixture-never-print";
    fs::write(
        dir.join("ase.toml"),
        format!("[notifications.example]\nprovider = \"{value}\"\n"),
    )
    .unwrap();
    let output = run(dir, &["--config", "ase.toml", "targets"]);
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("invalid configuration"));
    assert!(!error.contains(value));
}

#[test]
fn sqlite_inventory_database_contract() {
    let temp = tempdir().unwrap();
    exercise_inventory_database(temp.path(), &[]);
}

#[test]
#[ignore = "requires a dedicated TLS PostgreSQL test database and optional CA file"]
fn postgres_inventory_database_contract() {
    exercise_server_inventory(
        "postgresql",
        "postgresql",
        "ASE_TEST_POSTGRES_URL",
        "ASE_TEST_POSTGRES_CA_FILE",
    );
}

#[test]
#[ignore = "requires a dedicated TLS MySQL test database and optional CA file"]
fn mysql_inventory_database_contract() {
    exercise_server_inventory(
        "mysql",
        "mysql",
        "ASE_TEST_MYSQL_URL",
        "ASE_TEST_MYSQL_CA_FILE",
    );
}

#[test]
#[ignore = "requires a dedicated TLS MariaDB test database and optional CA file"]
fn mariadb_inventory_database_contract() {
    exercise_server_inventory(
        "mariadb",
        "mysql",
        "ASE_TEST_MARIADB_URL",
        "ASE_TEST_MARIADB_CA_FILE",
    );
}

fn exercise_server_inventory(driver: &str, section: &str, url_env: &str, ca_env: &str) {
    let temp = tempdir().unwrap();
    let directory = temp.path();
    std::env::var_os(url_env).expect("configure a dedicated database");
    let mut server = toml::Table::new();
    server.insert("url_env".into(), toml::Value::String(url_env.into()));
    if let Some(ca) = std::env::var_os(ca_env) {
        let ca = fs::canonicalize(ca).unwrap();
        server.insert(
            "tls_ca".into(),
            toml::Value::String(ca.to_str().unwrap().into()),
        );
    }
    let database = toml::Table::from_iter([
        ("driver".into(), toml::Value::String(driver.into())),
        (section.into(), toml::Value::Table(server)),
    ]);
    let config = toml::Table::from_iter([("database".into(), toml::Value::Table(database))]);
    fs::write(
        directory.join("ase.toml"),
        toml::to_string(&config).unwrap(),
    )
    .unwrap();
    exercise_inventory_database(directory, &["--config", "ase.toml"]);
    assert!(!directory.join("ase.db").exists());
}

fn exercise_inventory_database(directory: &Path, flags: &[&str]) {
    let call = |args: &[&str]| run(directory, &[flags, args].concat());
    let pair = |left: &[&str], right: &[&str]| {
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| call(left));
            let second = call(right);
            (worker.join().unwrap(), second)
        })
    };

    // Start both initializers before either runs subsequent operations.
    let (first_init, second_init) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| json_output(call(&["init"])));
        let second = json_output(call(&["init"]));
        (worker.join().unwrap(), second)
    });
    assert_eq!(first_init["driver"], second_init["driver"]);
    let owner = json_output(call(&["add", "fixture:store", "--owner", "operations"]));
    let id = owner["id"].as_i64().unwrap().to_string();
    assert!(
        json_output(call(&["targets"]))
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row == &owner)
    );
    let reassigned = json_output(call(&[
        "assign-owner",
        "--target",
        &id,
        "--owner",
        "platform",
    ]));
    assert_eq!(reassigned["owner"], "platform");
    assert!(
        json_output(call(&["targets"]))
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == owner["id"]
                && row["owner"] == "platform"
                && row["source"] == owner["source"])
    );
    assert!(!call(&["inventory", "--target", &id]).status.success());

    let declared = json_output(call(&[
        "add",
        "nginx",
        "--version",
        "1.28.0",
        "--owner",
        "operations",
    ]));
    let declared_id = declared["id"].as_i64().unwrap().to_string();
    let declared_view = json_output(call(&["inventory", "--target", &declared_id]));
    assert_eq!(
        declared_view["snapshot"]["provenance"]["context"],
        "declared"
    );
    assert_eq!(declared_view["components"][0]["name"], "nginx");
    assert_eq!(declared_view["components"][0]["version"], "1.28.0");
    assert!(declared_view["components"][0]["purl"].is_null());
    assert!(declared_view["components"][0]["coverage_warning"].is_string());
    let repository = json_output(call(&["add", "https://github.com/octocat/Hello-World.git"]));
    assert_eq!(repository["source"], "github:octocat/Hello-World");
    let image = json_output(call(&["add", "container:alpine:3.21"]));
    assert_eq!(image["source"], "container:docker.io/library/alpine:3.21");
    assert!(!call(&["sources", "github:octokit"]).status.success());
    assert!(
        !call(&["add", "git+https://token@example.test/private"])
            .status
            .success()
    );
    let project = directory.join("registered project");
    fs::create_dir(&project).unwrap();
    let before = json_output(call(&["targets"]));
    assert!(
        !call(&["add", "registered project", "--monitor-local"])
            .status
            .success()
    );
    assert_eq!(json_output(call(&["targets"])), before);
    let pin_file = directory.join("monitor-provider");
    let pin_bytes = b"inert pinned provider";
    fs::write(&pin_file, pin_bytes).unwrap();
    let pin = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(pin_bytes));
    let cache = directory.join("monitor-cache");
    fs::create_dir_all(cache.join("6")).unwrap();
    fs::write(cache.join("6/vulnerability.db"), b"inert cache").unwrap();
    let mut monitor_config = fs::read_to_string(directory.join("ase.toml")).unwrap_or_default();
    monitor_config.push_str(
        &toml::to_string(&json!({"providers":{
            "syft":{"executable":pin_file,"sha256":pin},
            "grype":{"executable":pin_file,"sha256":pin,"db_cache":cache}
        }}))
        .unwrap(),
    );
    fs::write(directory.join("monitor.toml"), monitor_config).unwrap();
    let monitor = |args: &[&str]| run(directory, &[&["--config", "monitor.toml"], args].concat());
    assert!(
        !monitor(&["add", "github:octokit/rest.js", "--monitor-local"])
            .status
            .success()
    );
    assert_eq!(json_output(call(&["targets"])), before);
    let local = json_output(monitor(&["add", "registered project", "--monitor-local"]));
    let local_id = local["id"].to_string();
    let schedule = json_output(call(&["schedule", "show", "--target", &local_id]));
    assert_eq!(schedule["schedule"]["interval_seconds"], 3600);
    assert_eq!(schedule["schedule"]["enabled"], true);
    assert_eq!(schedule["schedule"]["scan_grype"], true);
    assert_eq!(schedule["schedule"]["refresh_inventory"], true);
    assert_eq!(schedule["schedule"]["evaluate_osv"], false);
    assert!(schedule["schedule"]["rematch_observation_id"].is_null());
    json_output(call(&["schedule", "pause", "--target", &local_id]));
    let registered = json_output(call(&["add", "registered project"]));
    let registered_id = registered["id"].as_i64().unwrap().to_string();
    assert_eq!(registered["name"], "registered project");
    assert!(
        registered["source"]
            .as_str()
            .unwrap()
            .ends_with(project.canonicalize().unwrap().to_str().unwrap())
    );
    let coverage = json_output(call(&["coverage", "--target", &registered_id]));
    assert_eq!(coverage["registered_local_source_kind"], "directory");
    assert!(coverage["inventory"].is_null());
    assert_eq!(coverage["osv_eligibility"]["status"], "no_inventory");
    let consent = call(&["discover", "--target", &registered_id]);
    assert!(!consent.status.success());
    assert!(String::from_utf8_lossy(&consent.stderr).contains("--trusted-source"));
    assert!(
        !call(&["add", "missing", "--source-kind", "directory"])
            .status
            .success()
    );

    let exact = sbom("npm", "persistence-example", "1.0.0");
    fs::write(directory.join("one.cdx.json"), &exact).unwrap();
    let unknown = ["import", "one.cdx.json", "--target", &id];
    let deployed = [
        "import",
        "one.cdx.json",
        "--target",
        &id,
        "--context",
        "deployed",
    ];
    let (one, two) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| json_output(call(&unknown)));
        let second = json_output(call(&deployed));
        (worker.join().unwrap(), second)
    });
    assert_eq!(one["id"], two["id"]);
    assert_eq!(one["digest"], two["digest"]);
    assert_ne!(one["provenance"]["id"], two["provenance"]["id"]);
    let (retry_one, retry_two) = pair(&deployed, &deployed);
    assert_eq!(two, json_output(retry_one));
    assert_eq!(two, json_output(retry_two));
    let doctor = call(&["doctor"]);
    assert!(!doctor.status.success());
    let health: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(health["database"]["migration_ledger"], "current");
    let monitored = health["operations"]["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == owner["id"])
        .unwrap();
    assert_eq!(monitored["observation_id"], two["provenance"]["id"]);
    assert_eq!(monitored["inventory"]["status"], "current");
    assert_eq!(monitored["providers"]["OSV"]["status"], "missing");

    fs::write(directory.join("invalid.json"), "invalid SBOM").unwrap();
    assert!(
        !call(&["import", "invalid.json", "--target", &id])
            .status
            .success()
    );
    let view = json_output(call(&["inventory", "--target", &id]));
    assert_eq!(view["snapshot"], two);
    let raw = call(&["inventory", "--target", &id, "--raw"]);
    assert!(raw.status.success());
    assert_eq!(raw.stdout, exact);

    #[cfg(unix)]
    {
        use sha2::{Digest, Sha256};

        let source = directory.join("provider.sh");
        let fixture = format!(
            "#!/bin/sh\nprintf '%s' '{}'\n",
            std::str::from_utf8(&exact).unwrap()
        );
        fs::write(&source, &fixture).unwrap();
        let digest = hex::encode(Sha256::digest(fixture.as_bytes()));
        let run_discovery = |kind: &str, path: &str, pin: &str| {
            call(&[
                "discover",
                path,
                "--source-kind",
                kind,
                "--target",
                &id,
                "--trusted-source",
                "--syft",
                source.to_str().unwrap(),
                "--syft-sha256",
                pin,
            ])
        };
        let rejected = run_discovery("directory", ".", &"0".repeat(64));
        assert!(!rejected.status.success());
        assert_eq!(
            json_output(call(&["inventory", "--target", &id]))["snapshot"],
            two
        );
        let discovered = json_output(run_discovery("directory", ".", &digest));
        assert_eq!(discovered["id"], two["id"]);
        assert_eq!(discovered["provenance"]["origin"], "syft");
        assert_eq!(discovered["provenance"]["context"], "unknown");
        assert_ne!(discovered["provenance"]["id"], two["provenance"]["id"]);
        fs::write(directory.join("fixture.tar"), b"inert fixture").unwrap();
        assert_eq!(
            json_output(run_discovery("oci-archive", "fixture.tar", &digest)),
            discovered
        );
        let raw = call(&["inventory", "--target", &id, "--raw"]);
        assert!(raw.status.success());
        assert_eq!(raw.stdout, exact);

        let registered_discovery = |target: &str| {
            call(&[
                "discover",
                "--target",
                target,
                "--trusted-source",
                "--syft",
                source.to_str().unwrap(),
                "--syft-sha256",
                &digest,
            ])
        };
        let opaque = registered_discovery(&id);
        assert!(!opaque.status.success());
        assert!(String::from_utf8_lossy(&opaque.stderr).contains("no registered local source"));
        let snapshot = json_output(registered_discovery(&registered_id));
        assert_eq!(snapshot["provenance"]["origin"], "syft");
        assert_eq!(snapshot["provenance"]["context"], "unknown");
        let coverage = json_output(call(&["coverage", "--target", &registered_id]));
        assert_eq!(coverage["inventory"], snapshot);
        assert_eq!(
            coverage["osv_eligibility"]["distinct_eligible_selectors"],
            1
        );

        let archive = json_output(call(&[
            "add",
            "fixture.tar",
            "--source-kind",
            "oci-archive",
        ]));
        let archive_id = archive["id"].as_i64().unwrap().to_string();
        let coverage = json_output(call(&["coverage", "--target", &archive_id]));
        assert_eq!(coverage["registered_local_source_kind"], "oci-archive");
        let snapshot = json_output(registered_discovery(&archive_id));
        assert_eq!(snapshot["provenance"]["origin"], "syft");

        let other = directory.join("other");
        fs::rename(&project, &other).unwrap();
        std::os::unix::fs::symlink(&other, &project).unwrap();
        let redirected = registered_discovery(&registered_id);
        assert!(!redirected.status.success());
        assert!(String::from_utf8_lossy(&redirected.stderr).contains("different path"));
    }
}

#[test]
fn postgres_discovery_requires_trust_and_tls_urls_cannot_override_verification() {
    let temp = tempdir().unwrap();
    let directory = temp.path();
    fs::write(
        directory.join("ase.toml"),
        r#"
[database]
driver = "postgresql"

[database.postgresql]
url_env = "ASE_FIXTURE_PG_INVALID"
"#,
    )
    .unwrap();
    let out = run(
        directory,
        &["--config", "ase.toml", "discover", ".", "--target", "1"],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--trusted-source"));
    let out = Command::new(env!("CARGO_BIN_EXE_ase"))
        .current_dir(directory)
        .args(["--config", "ase.toml", "init"])
        .env(
            "ASE_FIXTURE_PG_INVALID",
            "postgresql://fixture:secret-fixture-password@localhost/test?sslmode=disable",
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("without query or fragment"));
    assert!(!error.contains("secret-fixture-password"));
    assert!(!directory.join("ase.db").exists());
}

#[test]
fn mysql_and_mariadb_profiles_reject_url_overrides() {
    let temp = tempdir().unwrap();
    for driver in ["mysql", "mariadb"] {
        let directory = temp.path();
        fs::write(directory.join("ase.toml"), format!(
            "[database]\ndriver = \"{driver}\"\n[database.mysql]\nurl_env = \"ASE_FIXTURE_MYSQL_INVALID\"\n"
        )).unwrap();
        for command in [&["init"][..], &["lifecycle", "--target", "1"][..]] {
            let out = Command::new(env!("CARGO_BIN_EXE_ase"))
                .current_dir(directory)
                .args(["--config", "ase.toml"])
                .args(command)
                .env(
                    "ASE_FIXTURE_MYSQL_INVALID",
                    "mysql://fixture:secret-fixture-password@localhost/test?sslmode=disabled",
                )
                .output()
                .unwrap();
            assert!(!out.status.success());
            let error = String::from_utf8_lossy(&out.stderr);
            assert!(error.contains("without query or fragment"));
            assert!(!error.contains("secret-fixture-password"));
        }
        assert!(!directory.join("ase.db").exists());
    }
}

#[test]
fn correlation_reports_when_current_scan_evidence_is_missing() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let target = json_output(run(dir, &["add", "fixture:correlation"]));
    let id = target["id"].as_i64().unwrap().to_string();
    let report = json_output(run(dir, &["correlate", "--target", &id]));
    assert_eq!(report["status"], "insufficient_current_reports");
    assert!(report["comparison"].is_null());
    assert!(report["scans"]["osv"].is_null());
    assert!(report["scans"]["grype"].is_null());
}

#[tokio::test]
async fn doctor_inspects_without_initializing_or_repairing() {
    use sqlx::Connection;
    use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let failure = |args: &[&str]| {
        let output = run(dir, args);
        assert!(!output.status.success());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert_eq!(
        failure(&["doctor"])["database"]["migration_ledger"],
        "unavailable"
    );
    assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
    json_output(run(dir, &["init"]));
    let report = json_output(run(dir, &["doctor"]));
    assert_eq!(report["database"]["migration_ledger"], "current");
    assert_eq!(report["local_providers"]["grype"]["status"], "unconfigured");

    fs::write(
        dir.join("invalid.toml"),
        "[providers.syft]\nexecutable = 'unused'\nsha256 = 'bad'\n",
    )
    .unwrap();
    let degraded = failure(&["--config", "invalid.toml", "doctor"]);
    assert_eq!(degraded["local_providers"]["syft"]["status"], "failed");
    assert_eq!(degraded["checks_passed"], false);

    let options = SqliteConnectOptions::new().filename(dir.join("ase.db"));
    let mut connection = SqliteConnection::connect_with(&options).await.unwrap();
    sqlx::query("UPDATE _sqlx_migrations SET checksum = X'01' WHERE version = 1")
        .execute(&mut connection)
        .await
        .unwrap();
    assert_eq!(
        failure(&["doctor"])["database"]["migration_ledger"],
        "migration_mismatch"
    );
    sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = 1")
        .execute(&mut connection)
        .await
        .unwrap();
    assert_eq!(
        failure(&["doctor"])["database"]["migration_ledger"],
        "interrupted_migration"
    );
}

#[tokio::test]
async fn doctor_reports_current_and_degraded_monitoring_evidence() -> anyhow::Result<()> {
    let dir = tempdir()?;
    let dir = dir.path();
    json_output(run(dir, &["add", "example"]));
    fs::write(dir.join("app.cdx.json"), sbom("npm", "example", "1.0.0"))?;
    let import = ["import", "app.cdx.json", "--target", "1"];
    let inventory = json_output(run(dir, &import));
    let observation = inventory["provenance"]["id"].as_i64().unwrap();
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("ase.db")),
    )
    .await?;
    let current = json!({"status":"queried","coverage":{"package_queries":1, "skipped":[]},"queried_purls":["pkg:npm/example@1.0.0"]});
    let scan: i64 = sqlx::query_scalar("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(1,?,'OSV',?) RETURNING id")
        .bind(observation).bind(serde_json::to_vec(&current)?).fetch_one(&pool).await?;
    let degraded_osv = || {
        let output = run(dir, &["doctor"]);
        assert!(!output.status.success());
        let health: Value = serde_json::from_slice(&output.stdout).unwrap();
        health["operations"]["targets"][0]["providers"]["OSV"].clone()
    };
    assert_eq!(degraded_osv()["evaluation_issue"], "missing");
    let now = std::time::UNIX_EPOCH.elapsed()?.as_secs();
    let eval = json!({"provider":"OSV","scan_id":scan,"observed_at_unix_seconds":now,"sources":{
        "first_epss":{"state":"not_requested"},"cisa_kev":{"state":"available","checked_at_unix_seconds":now}
    }});
    let evaluation: i64 = sqlx::query_scalar(
        "INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?) RETURNING id",
    )
    .bind(scan)
    .bind(serde_json::to_vec(&eval)?)
    .fetch_one(&pool)
    .await?;
    sqlx::query("INSERT INTO notification_deliveries(evaluation_id,destination,state,queued_at,next_attempt_at) VALUES(?,'future','pending',1,?)")
        .bind(evaluation).bind(now as i64 + 3600).execute(&pool).await?;
    let good = json_output(run(dir, &["doctor"]));
    let queue = &good["operations"]["notifications"];
    assert_eq!(queue["pending"], 1);
    assert_eq!(queue["due"], 0);
    assert!(queue["oldest_due_at"].is_null());
    assert_eq!(good["operations"]["monitoring_status"], "manual_only");
    assert_eq!(
        good["operations"]["targets"][0]["providers"]["OSV"]["status"],
        "current"
    );
    let providers = &good["operations"]["targets"][0]["providers"];
    assert_eq!(providers["OSV"]["scheduled"], false);
    assert!(providers["OSV"]["action"].is_null());
    assert_eq!(providers["OSV"]["part_of_health"], true);
    assert_eq!(providers["grype"]["status"], "missing");
    assert_eq!(providers["grype"]["part_of_health"], false);
    // An expired final lease still needs recovery when the route has been removed.
    sqlx::query("INSERT INTO package_behavior_evidence(evidence_key,release_key,purl,provider,report,recorded_at,principal) VALUES('e','r','pkg:npm/example@1.0.0','guarddog',x'7b7d',1,'operator')")
        .execute(&pool).await?;
    sqlx::query("INSERT INTO package_behavior_deliveries(evidence_id,target_id,observation_id,requires_review,destination,state,attempts,queued_at,lease_expires_at) VALUES(1,1,?,0,'ops','leased',5,1,2)")
        .bind(observation).execute(&pool).await?;
    for state in ["leased", "failed"] {
        let output = run(dir, &["doctor"]);
        assert!(!output.status.success());
        let health: Value = serde_json::from_slice(&output.stdout)?;
        let notifications = &health["operations"]["notifications"];
        assert_eq!(notifications["status"], "degraded");
        let issue = &notifications["package_behavior_issues"][0];
        assert_eq!(issue["evidence_id"], 1);
        assert_eq!(issue["state"], state);
        if state == "leased" {
            let result = run(
                dir,
                &[
                    "notify",
                    "deliver",
                    "--destination",
                    "ops",
                    "--allow-notification-delivery",
                ],
            );
            assert!(!result.status.success());
            let batch: Value = serde_json::from_slice(&result.stdout)?;
            assert_eq!(batch["blocked_destinations"], json!(["ops"]));
            assert_eq!(batch["attempts"], json!([]));
        } else {
            assert_eq!(issue["outcome"], "lease_expired");
        }
    }
    sqlx::query("DELETE FROM package_behavior_deliveries")
        .execute(&pool)
        .await?;
    for (raw, issue) in [
        (b"invalid JSON".as_slice(), "unreadable"),
        (br#"{"provider":"OSV","scan_id":-1}"#, "scan_mismatch"),
    ] {
        sqlx::query("UPDATE advisory_evaluations SET report=?")
            .bind(raw)
            .execute(&pool)
            .await?;
        assert_eq!(degraded_osv()["evaluation_issue"], issue);
    }
    sqlx::query("UPDATE provider_scans SET report=?")
        .bind(b"invalid JSON".as_slice())
        .execute(&pool)
        .await?;
    assert_eq!(degraded_osv()["report_issue"], "invalid");
    sqlx::query("UPDATE provider_scans SET report=?")
        .bind(serde_json::to_vec(&current)?)
        .execute(&pool)
        .await?;
    sqlx::query("UPDATE inventory_heads SET refreshed_at=1")
        .execute(&pool)
        .await?;
    sqlx::query("UPDATE provider_scans SET completed_at='2001-01-01T00:00:00.000Z'")
        .execute(&pool)
        .await?;
    sqlx::query("UPDATE advisory_evaluations SET report=?").bind(serde_json::to_vec(&json!({"provider":"OSV","scan_id":scan,"observed_at_unix_seconds":1,"sources":{"first_epss":{"state":"unavailable"},"cisa_kev":{"state":"partial"}}}))?).execute(&pool).await?;
    sqlx::query(
        "INSERT INTO evaluation_schedules(target_id,interval_seconds,next_due_at) VALUES(1,300,1)",
    )
    .execute(&pool)
    .await?;
    sqlx::query("INSERT INTO notification_deliveries(evaluation_id,destination,state,queued_at,finished_at,last_outcome) VALUES(?,'mail','failed',1,2,'permanent_failure')").bind(evaluation).execute(&pool).await?;
    sqlx::query(
        "INSERT INTO notification_deliveries
        (evaluation_id,destination,state,queued_at,next_attempt_at,lease_expires_at)
        VALUES (?1,'retry','retry_wait',1,3,NULL), (?1,'ready','pending',1,2,NULL),
               (?1,'expired','leased',1,NULL,2), (?1,'active','leased',1,NULL,?2)",
    )
    .bind(evaluation)
    .bind(now as i64 + 3600)
    .execute(&pool)
    .await?;
    let output = run(dir, &["doctor"]);
    assert!(!output.status.success());
    let health: Value = serde_json::from_slice(&output.stdout)?;
    let target = &health["operations"]["targets"][0];
    assert_eq!(target["inventory"]["status"], "stale");
    assert_eq!(target["providers"]["OSV"]["scan_freshness"], "stale");
    assert_eq!(target["providers"]["OSV"]["evaluation_freshness"], "stale");
    assert_eq!(
        target["providers"]["OSV"]["first_epss"]["state"],
        "unavailable"
    );
    assert_eq!(target["scheduler"]["status"], "overdue");
    let queue = &health["operations"]["notifications"];
    assert_eq!(queue["due"], 2);
    assert_eq!(queue["oldest_due_at"], 2);
    assert_eq!(queue["leased"], 2);
    assert_eq!(queue["expired_leases"], 1);
    assert_eq!(health["operations"]["notifications"]["failed"], 1);
    assert_eq!(
        health["operations"]["notifications"]["recent_failures"][0]["evaluation_id"],
        evaluation
    );
    assert_eq!(inventory, json_output(run(dir, &import)));
    let health: Value = serde_json::from_slice(&run(dir, &["doctor"]).stdout)?;
    assert_eq!(
        health["operations"]["targets"][0]["inventory"]["status"],
        "current"
    );
    Ok(())
}

#[tokio::test]
async fn serves_authenticated_inventory_and_health_on_loopback() {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Stdio};
    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let temp = tempdir().unwrap();
    let dir = temp.path();
    json_output(run(dir, &["init", "--setup", "profile.toml"]));
    let original = fs::read(dir.join("profile.toml")).unwrap();
    assert!(
        !run(dir, &["init", "--setup", "profile.toml"])
            .status
            .success()
    );
    assert_eq!(original, fs::read(dir.join("profile.toml")).unwrap());
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(dir.join("profile.toml"))
        .unwrap();
    writeln!(file, "\n# Keep the operator's note\n[notifications.release]\nprovider='webhook'\nendpoint_env='ASE_UNUSED_TEST_DESTINATION'\nallowed_host='example.org'\n[project_api]\nenabled=true").unwrap();
    drop(file);
    let provider = dir.join("provider-fixture");
    fs::write(&provider, b"pinned test fixture").unwrap();
    use sha2::{Digest, Sha256};
    let digest = hex::encode(Sha256::digest(b"pinned test fixture"));
    json_output(run(
        dir,
        &[
            "--config",
            "profile.toml",
            "profile",
            "bind",
            "syft",
            "--executable",
            provider.to_str().unwrap(),
            "--sha256",
            &digest,
        ],
    ));
    let target = json_output(run(
        dir,
        &["--config", "profile.toml", "add", "fixture:api"],
    ))["id"]
        .as_i64()
        .unwrap();
    let token = "operator-test-token-for-local-integration";
    let auditor = "auditor-test-token-for-local-integration";
    let project_token = "project-test-token-for-local-integration";
    fs::write(
        dir.join("accounts.json"),
        serde_json::to_vec(&json!({"teams":{"finance":[target]}, "accounts":[{
            "name":"evidence-export","token_env":"ASE_FIXTURE_PROJECT_TOKEN","teams":["finance"]
        }]}))
        .unwrap(),
    )
    .unwrap();
    let mut server = Server(
        std::process::Command::new(env!("CARGO_BIN_EXE_ase"))
            .current_dir(dir)
            .env("ASE_CONFIG", "profile.toml")
            .env("ASE_API_TOKEN", token)
            .env("ASE_AUDITOR_TOKEN", auditor)
            .env("ASE_PROJECT_ACCOUNTS", "accounts.json")
            .env("ASE_FIXTURE_PROJECT_TOKEN", project_token)
            .args(["serve", "--port", "0"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(server.0.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let url = line
        .trim()
        .strip_prefix("A.S.E. dashboard listening at ")
        .unwrap();
    assert!(url.starts_with("http://127.0.0.1:"));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let home = client.get(url).send().await.unwrap();
    assert_eq!(home.status(), 200);
    assert!(home.headers().contains_key("content-security-policy"));
    assert!(
        home.text()
            .await
            .unwrap()
            .contains("A.S.E. Security Console")
    );
    let risk = format!("{url}/api/risk/simulate");
    let risk_input =
        json!({"signals":{"kev":true},"context":{},"policy":{"version":"review-1","rules":[]}});
    assert_eq!(
        client
            .post(&risk)
            .json(&risk_input)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let decision: Value = client
        .post(&risk)
        .bearer_auth(token)
        .json(&risk_input)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(decision["priority"], "p0");
    assert_eq!(decision["policy_version"], "review-1");
    let mut invalid_risk = risk_input;
    invalid_risk["signals"]["epss"] = json!(1.5);
    assert_eq!(
        client
            .post(&risk)
            .bearer_auth(token)
            .json(&invalid_risk)
            .send()
            .await
            .unwrap()
            .status(),
        422
    );
    let project_get = |path: String| {
        client
            .get(format!("{url}/api/{path}"))
            .bearer_auth(project_token)
    };
    assert_eq!(
        project_get(format!("targets/{target}/correlation"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for path in [
        "targets".to_owned(),
        "health".to_owned(),
        "health/operations".to_owned(),
        format!("targets/{}/correlation", target + 1),
    ] {
        assert_eq!(project_get(path).send().await.unwrap().status(), 403);
    }
    assert_eq!(
        client
            .post(format!("{url}/api/targets/{target}/inventory"))
            .bearer_auth(project_token)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let session: Value = project_get("session".into())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        session,
        json!({"role":"project_auditor","targets":[target]})
    );
    assert_eq!(
        project_get("access".into()).send().await.unwrap().status(),
        403
    );
    let directory: Value = client
        .get(format!("{url}/api/access"))
        .bearer_auth(auditor)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        directory["project_accounts"][0]["teams"],
        json!(["finance"])
    );
    assert!(!directory.to_string().contains("ASE_FIXTURE_PROJECT_TOKEN"));
    let settings = format!("{url}/api/profile");
    assert_eq!(
        client
            .get(&settings)
            .bearer_auth(auditor)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    for route in [
        "profile",
        "targets",
        "targets/1/inventory",
        "evaluations/1/deliveries",
    ] {
        assert_eq!(
            client
                .post(format!("{url}/api/{route}"))
                .bearer_auth(auditor)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
    }
    let sensitive = "private-fixture-request-marker";
    assert_eq!(
        client
            .post(format!(
                "{url}/api/targets/{target}/owner?private={sensitive}"
            ))
            .bearer_auth(auditor)
            .json(&json!({"owner":sensitive}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let journal: Value = client
        .get(format!("{url}/api/audit"))
        .bearer_auth(auditor)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let events = journal["events"].as_array().unwrap();
    assert!(events.iter().any(|e| {
        e["principal"] == "auditor"
            && e["http_status"] == 403
            && e["route_template"]
                .as_str()
                .unwrap()
                .ends_with("/targets/{target}/owner")
            && serde_json::from_str::<Value>(e["resource_ids"].as_str().unwrap()).unwrap()["target"]
                == target
    }));
    assert!(
        events
            .iter()
            .any(|e| e["principal"] == "operator" && e["http_status"] == 200)
    );
    assert!(events.iter().any(
        |e| e["principal"].as_str().unwrap().starts_with("project:") && e["http_status"] == 403
    ));
    assert!(!journal.to_string().contains(sensitive));
    assert!(!journal.to_string().contains(token));
    assert_eq!(
        project_get("audit".into()).send().await.unwrap().status(),
        403
    );
    let request = |input: Value| client.post(&settings).bearer_auth(token).json(&input);
    let initial = json_output(run(dir, &["--config", "profile.toml", "profile", "show"]));
    assert!(!initial.to_string().contains("ASE_UNUSED_TEST_DESTINATION"));
    let invalid = json!({"action":"route","owner":"team","p0":[],"p1":["undefined"]});
    let valid = json!({"action":"route","owner":"team","p0":["release"],"p1":[]});
    let input = |change: Value| json!({"revision":initial["revision"], "change":change});
    assert_eq!(request(input(invalid)).send().await.unwrap().status(), 422);
    assert_eq!(
        request(input(
            json!({"action":"bind","provider":"syft","executable":"foreign"})
        ))
        .send()
        .await
        .unwrap()
        .status(),
        422
    );
    let saved: Value = request(input(valid))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(saved["routes"]["team"]["p0"], json!(["release"]));
    let trust = json!({"action":"worker","trusted":true});
    assert_eq!(
        request(input(trust.clone())).send().await.unwrap().status(),
        409
    );
    let toggled: Value = request(json!({"revision":saved["revision"],"change":trust}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(toggled["trusted"], true);
    let paused = json_output(run(
        dir,
        &["--config", "profile.toml", "profile", "worker", "false"],
    ));
    assert_eq!(paused["trusted"], false);
    let cleared = json_output(run(
        dir,
        &["--config", "profile.toml", "profile", "route", "team"],
    ));
    assert!(cleared["routes"].get("team").is_none());
    let current: Value = client
        .get(&settings)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(current, cleared);
    let path = dir.join("profile.toml");
    let contents = fs::read_to_string(&path).unwrap();
    assert!(contents.contains("# Keep the operator's note"));
    // Equal-length edits must invalidate a warm cache, including parse failures.
    let edited = contents.replace("[notifications.release]", "[notifications.updated]");
    assert_ne!(edited, contents);
    fs::write(&path, &edited).unwrap();
    let read_profile = || client.get(&settings).bearer_auth(token).send();
    let refreshed: Value = read_profile().await.unwrap().json().await.unwrap();
    assert_eq!(refreshed["destinations"], json!(["updated"]));
    assert_eq!(refreshed["revision"], hex::encode(Sha256::digest(&edited)));
    fs::write(
        &path,
        edited.replace("[notifications.updated]", "[notifications.updated!"),
    )
    .unwrap();
    assert_eq!(read_profile().await.unwrap().status(), 500);
    fs::write(&path, contents).unwrap();
    assert_eq!(
        read_profile().await.unwrap().json::<Value>().await.unwrap(),
        cleared
    );
    let registration = format!("{url}/api/targets");
    let declaration = json!({"source":"openssl","version":"3.0","owner":"platform"});
    assert_eq!(
        client
            .post(&registration)
            .json(&declaration)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let registered: Value = client
        .post(&registration)
        .bearer_auth(token)
        .json(&declaration)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(registered["owner"], "platform");
    let registered_id = registered["id"].as_i64().unwrap();
    let managed = format!("ase-project-{}", "e".repeat(64));
    let digest = hex::encode(Sha256::digest(&managed));
    let issue = |sha256: &str| {
        json!({"revision":current["revision"],"change":{
            "action":"create_project_credential","name":"project-review","sha256":sha256,
            "targets":[registered_id]
        }})
    };
    assert_eq!(
        request(issue(&hex::encode(Sha256::digest(token))))
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    let credentials: Value = request(issue(&digest))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!credentials.to_string().contains(&digest));
    for (endpoint, expected) in [
        (format!("targets/{registered_id}/inventory"), 200),
        (format!("targets/{target}/inventory"), 403),
        ("access".into(), 403),
    ] {
        let response = client
            .get(format!("{url}/api/{endpoint}"))
            .bearer_auth(&managed)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let session = format!("{url}/api/session");
        for (mode, expected) in [(0o666, 401), (0o600, 200)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                client
                    .get(&session)
                    .bearer_auth(&managed)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                expected
            );
        }
    }
    for endpoint in ["access", "system-integrations", "audit"] {
        let body = client
            .get(format!("{url}/api/{endpoint}"))
            .bearer_auth(auditor)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!body.contains(&digest));
        assert!(!body.contains(&managed));
    }
    assert_eq!(
        request(json!({"revision":credentials["revision"],"change":{
            "action":"revoke_project_credential","name":"project-review"
        }}))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{url}/api/session"))
            .bearer_auth(&managed)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        project_get("session".into()).send().await.unwrap().status(),
        200
    );
    let restricted = client
        .get(format!("{registration}/{registered_id}/inventory"))
        .bearer_auth(project_token)
        .send()
        .await
        .unwrap();
    assert_eq!(restricted.status(), 403);
    assert!(!restricted.text().await.unwrap().contains("openssl"));
    let owner_url = format!("{registration}/{registered_id}/owner");
    for (owner, expected) in [(" ", 422), ("operations", 200), ("operations", 200)] {
        let response = client
            .post(&owner_url)
            .bearer_auth(token)
            .json(&json!({"owner":owner}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let schedule_url = format!("{registration}/{registered_id}/schedule");
    let offline_url = format!("{schedule_url}/offline");
    for (url, options, expected) in [
        (
            &registration,
            json!({"source":"demo","monitor_local":true}),
            422,
        ),
        (
            &registration,
            json!({"source":"demo","source_kind":"directory"}),
            422,
        ),
        (
            &schedule_url,
            json!({"every_seconds":299,"scan_grype":true}),
            422,
        ),
        (
            &schedule_url,
            json!({"every_seconds":3600,"scan_grype":true,"allow_provider_upload":true}),
            422,
        ),
        (
            &schedule_url,
            json!({"every_seconds":3600,"scan_grype":true,"allow_source_lookup":true}),
            422,
        ),
        (
            &schedule_url,
            json!({"every_seconds":3600,"scan_grype":true}),
            200,
        ),
        (
            &offline_url,
            json!({"every_seconds":3600,"allow_provider_upload":true}),
            422,
        ),
        (&offline_url, json!({"every_seconds":3600}), 200),
    ] {
        let response = client
            .post(url)
            .bearer_auth(token)
            .json(&options)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{url} {options}");
        if expected == 200 {
            let schedule = response.json::<Value>().await.unwrap();
            assert_eq!(schedule["scan_grype"], true);
            assert_eq!(schedule["refresh_inventory"], false);
            assert_eq!(schedule["evaluate_osv"], false);
            assert!(schedule["rematch_observation_id"].is_null());
        }
    }
    let declared: Value = client
        .get(format!("{registration}/{registered_id}/inventory"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(declared["snapshot"]["provenance"]["context"], "declared");
    assert_eq!(declared["inventory"]["components"][0]["version"], "3.0");
    let inv = format!("{url}/api/targets/{target}/inventory");
    assert_eq!(client.get(&inv).send().await.unwrap().status(), 401);
    assert_eq!(
        client.post(&inv).body("{}").send().await.unwrap().status(),
        401
    );
    assert_eq!(
        client
            .get(&inv)
            .bearer_auth(token)
            .header("Host", "foreign.example")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        client
            .get(&inv)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let pause = format!("{url}/api/targets/{target}/schedule/pause");
    assert_eq!(client.post(&pause).send().await.unwrap().status(), 401);
    let paused: Value = client
        .post(&pause)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(paused["paused"], false);
    let queue = client
        .post(format!("{url}/api/evaluations/1/deliveries"))
        .bearer_auth(token)
        .json(&json!({"destinations":["unconfigured"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(queue.status(), 422);
    let data = sbom("npm", "demo", "1.0");
    assert_eq!(
        client
            .post(&inv)
            .bearer_auth(token)
            .body(data)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let saved: Value = client
        .get(&inv)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(saved["inventory"]["components"][0]["name"], "demo");
    assert_eq!(saved["snapshot"]["provenance"]["context"], "unknown");
    let health_url = format!("{url}/api/health");
    let operations_url = format!("{health_url}/operations");
    assert_eq!(
        client.get(&operations_url).send().await.unwrap().status(),
        401
    );
    let health: Value = client
        .get(&health_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["database"]["migration_ledger"], "current");
    assert_eq!(health["local_providers"]["syft"]["status"], "verified");
    fs::write(&provider, b"modified fixture").unwrap();
    let without_time = |mut health: Value| {
        health["operations"]
            .as_object_mut()
            .unwrap()
            .remove("checked_at_unix_seconds");
        health
    };
    let expected = without_time(json!({"operations": health["operations"]}));
    for credential in [token, auditor] {
        let actual: Value = client
            .get(&operations_url)
            .bearer_auth(credential)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(without_time(actual), expected);
    }
    let health: Value = client
        .get(&health_url)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["local_providers"]["syft"]["status"], "failed");
    let view_targets = format!("{url}/view-api/targets");
    assert_eq!(
        client.get(&view_targets).send().await.unwrap().status(),
        401
    );
    assert_eq!(
        client.post(&view_targets).send().await.unwrap().status(),
        405
    );
    assert_eq!(
        client
            .get(&view_targets)
            .header("Host", "foreign.example")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    for path in ["audit", "profile", "access"] {
        assert_eq!(
            client
                .get(format!("{url}/view-api/{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }
    assert_eq!(
        client
            .get(&view_targets)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let view_inventory = client
        .get(format!("{url}/view-api/targets/{target}/inventory"))
        .bearer_auth(project_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(view_inventory, saved);
    let machine_targets = format!("{url}/api/targets");
    assert_eq!(
        client.get(&machine_targets).send().await.unwrap().status(),
        401
    );
    assert_eq!(
        client
            .get(&machine_targets)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let missing = format!("{url}/api/targets/{}/inventory", i64::MAX);
    let import_missing = || {
        client
            .post(&missing)
            .bearer_auth(token)
            .body(sbom("npm", "demo", "1.0"))
    };
    assert_eq!(import_missing().send().await.unwrap().status(), 404);
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("ase.db")),
    )
    .await
    .unwrap();
    sqlx::query("ALTER TABLE targets RENAME COLUMN source TO unavailable_source")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(import_missing().send().await.unwrap().status(), 500);
    pool.close().await;
    fs::write(
        dir.join("profile.toml"),
        "[database]\npath='different.db'\n",
    )
    .unwrap();
    assert_eq!(
        client
            .get(&registration)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    assert!(!dir.join("different.db").exists());
}

#[test]
#[ignore = "contacts public GitHub, GitLab, Azure DevOps, Bitbucket and Docker Hub metadata services"]
fn public_source_catalogs_and_github_declared_inventory() {
    let temporary = tempdir().unwrap();
    let dir = temporary.path();
    for (catalog, prefix) in [
        ("github:octokit", "github:octokit/"),
        ("gitlab:gitlab-org", "gitlab:gitlab-org/"),
        ("bitbucket:atlassian", "bitbucket:atlassian/"),
        (
            "azure:dnceng/public",
            "git+https://dev.azure.com/dnceng/public/_git/",
        ),
        (
            "container:docker.io/library/alpine",
            "container:docker.io/library/alpine:",
        ),
    ] {
        let results = json_output(run(dir, &["sources", catalog, "--allow-source-lookup"]));
        let sources = results["sources"].as_array().unwrap();
        assert!(!sources.is_empty());
        assert!(
            sources
                .iter()
                .all(|source| source.as_str().unwrap().starts_with(prefix))
        );
    }
    assert!(!dir.join("ase.db").exists());
    let repo = json_output(run(dir, &["add", "github:octokit/rest.js"]));
    let target = repo["id"].to_string();
    let snapshot = json_output(run(
        dir,
        &["discover", "--target", &target, "--allow-source-lookup"],
    ));
    assert!(snapshot["component_count"].as_i64().unwrap() > 0);
    assert_eq!(snapshot["provenance"]["context"], "declared");
    let raw = json_output(run(dir, &["inventory", "--target", &target, "--raw"]));
    assert_eq!(raw["spdxVersion"], "SPDX-2.3");
    let report = json_output(run(dir, &["findings", "--target", &target]));
    assert_eq!(report["status"], "no_stored_scan");
}

#[tokio::test]
async fn correlates_pinned_osv_and_grype_snapshots_offline() -> anyhow::Result<()> {
    let captured: Value =
        serde_json::from_slice(include_bytes!("fixtures/regex-provider-snapshot.json"))?;
    let dir = tempdir()?;
    let root = dir.path();
    json_output(run(root, &["add", "fixture:regex"]));
    fs::write(
        root.join("fixture.json"),
        serde_json::to_vec(&captured["inventory"])?,
    )?;
    let snapshot = json_output(run(
        root,
        &[
            "import",
            "fixture.json",
            "--target",
            "1",
            "--context",
            "deployed",
        ],
    ));
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(root.join("ase.db")),
    )
    .await?;
    let mut osv_scan = 0;
    for (key, provider) in [("osv", "OSV"), ("grype", "grype")] {
        let scan = sqlx::query("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,?,?)")
            .bind(snapshot["id"].as_i64().unwrap())
            .bind(snapshot["provenance"]["id"].as_i64().unwrap())
            .bind(provider)
            .bind(serde_json::to_vec(&captured[key])?)
            .execute(&pool).await?.last_insert_rowid();
        if key == "osv" {
            osv_scan = scan;
        }
    }
    assert_eq!(captured["evaluation"]["report"]["scan_id"], osv_scan);
    sqlx::query("INSERT INTO advisory_evaluations(scan_id,report) VALUES(?,?)")
        .bind(osv_scan)
        .bind(serde_json::to_vec(&captured["evaluation"]["report"])?)
        .execute(&pool)
        .await?;
    let result = json_output(run(root, &["correlate", "--target", "1"]));
    assert_eq!(result["status"], "compared");
    assert_eq!(result["coverage"]["osv"]["report"]["package_queries"], 2);
    assert_eq!(
        captured["osv"]["queried_purls"],
        json!(["pkg:cargo/regex@1.5.4", "pkg:cargo/regex@1.5.6"])
    );
    assert_eq!(result["coverage"]["grype"]["inventory_components"], 2);
    assert_eq!(
        result["comparison"]["unmatched_finding_indexes"],
        json!({"osv":[],"grype":[]})
    );
    assert_eq!(
        result["comparison"]["correlations"],
        json!([{
            "purl":"pkg:cargo/regex@1.5.4","shared_advisory_id":"GHSA-m5pq-gvj9-9vr8",
            "finding_indexes":{"grype":[0],"osv":[0,1]}
        }])
    );

    let mut repeated = captured["grype"].clone();
    let provider = &mut repeated["provider_report"];
    provider["database"]["built"] = json!(chrono::Utc::now().to_rfc3339());
    provider["coverage"]["provider_matches"] = json!(2);
    let findings = provider["findings"].as_array_mut().unwrap();
    let mut second = findings[0].clone();
    findings[0]["artifact"]["locations"] = json!([{"path":"one/Cargo.lock"}]);
    second["artifact"]["locations"] = json!([{"path":"two/Cargo.lock"}]);
    findings.push(second);
    sqlx::query("UPDATE provider_scans SET report=? WHERE provider='grype'")
        .bind(serde_json::to_vec(&repeated)?)
        .execute(&pool)
        .await?;
    pool.close().await;
    let evaluation = json_output(run(
        root,
        &["evaluate", "--target", "1", "--provider", "grype"],
    ));
    assert_eq!(evaluation["report"]["tracked_matches"], 1);
    assert_eq!(evaluation["report"]["rollback_candidates"], 1);
    Ok(())
}

#[cfg(windows)]
#[test]
fn profile_updates_preserve_a_protected_windows_dacl() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    json_output(run(dir, &["init", "--setup", "profile.toml"]));
    let profile = dir.join("profile.toml");
    let powershell = Path::new(&std::env::var_os("SystemRoot").unwrap())
        .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let acl = |script: &str| {
        let output = Command::new(&powershell)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .env("ASE_TEST_PROFILE", dunce::simplified(&profile))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    acl(r#"
        $ErrorActionPreference='Stop'
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl=[Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'))
        [IO.File]::SetAccessControl($env:ASE_TEST_PROFILE,$acl)
    "#);
    json_output(run(
        dir,
        &["--config", "profile.toml", "profile", "worker", "false"],
    ));
    acl(r#"
        $ErrorActionPreference='Stop'
        $acl=[IO.File]::GetAccessControl($env:ASE_TEST_PROFILE)
        $rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
        if (!$acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IsInherited -or
            $rules[0].IdentityReference -ne $sid -or $rules[0].AccessControlType -ne 'Allow' -or
            $rules[0].FileSystemRights -ne 'FullControl') { throw 'Protected profile rules changed' }
    "#);
}

#[test]
fn business_risk_simulation_preserves_urgent_floor_and_unknowns() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();
    let policy = json!({"version":"ops/2","rules":[{"name":"production exposure","priority":"p0",
        "when":{"deployment":"production","reachable":true,"min_affected_projects":2}}]});
    fs::write(dir.join("policy.json"), policy.to_string()).unwrap();
    let args = [
        "prioritize",
        "--risk-policy",
        "policy.json",
        "--context",
        "context.json",
    ];
    let simulate = |ctx: Value, extra: &[&str]| {
        fs::write(dir.join("context.json"), ctx.to_string()).unwrap();
        json_output(run(dir, &[args.as_slice(), extra].concat()))
    };
    let unknown = simulate(
        json!({"deployment":"production","affected_projects":2}),
        &[],
    );
    assert_eq!(unknown["priority"], "undetermined");
    assert_eq!(unknown["possible_higher_policy_priority"], "p0");
    assert_eq!(unknown["rules"][0]["status"], "unknown");
    assert!(unknown["rules"][0]["conditions"]["reachable"].is_null());
    let matched = simulate(
        json!({"deployment":"production","reachable":true,"affected_projects":2}),
        &[],
    );
    assert_eq!(matched["priority"], "p0");
    assert_eq!(matched["policy_version"], "ops/2");
    assert_eq!(matched["policy_sha256"].as_str().unwrap().len(), 64);
    let kev = simulate(json!({"deployment":"test"}), &["--kev", "true"]);
    assert_eq!(kev["priority"], "p0");
    assert_eq!(kev["rules"][0]["status"], "unmatched");
    assert!(!dir.join("ase.db").exists());
    fs::write(
        dir.join("policy.json"),
        r#"{"version":"bad","rules":[{"name":"typo","priority":"p0","when":{"raechable":true}}]}"#,
    )
    .unwrap();
    assert!(!run(dir, &args).status.success());
}

#[test]
fn replays_committed_policy_with_subject_bound_reachability() {
    let temp = tempdir().unwrap();
    let dir = temp.path();
    let repo = git2::Repository::init(dir).unwrap();
    let policy = json!({"version":"r1","rules":[{"name":"reachable","priority":"p0","when":{"reachable":true}}]});
    let mut tree = repo.treebuilder(None).unwrap();
    tree.insert(
        "policy.json",
        repo.blob(policy.to_string().as_bytes()).unwrap(),
        0o100644,
    )
    .unwrap();
    let sig = git2::Signature::now("fixture", "test@example.invalid").unwrap();
    let commit = repo
        .commit(
            Some("HEAD"),
            &sig,
            &sig,
            "reviewed policy",
            &repo.find_tree(tree.write().unwrap()).unwrap(),
            &[],
        )
        .unwrap()
        .to_string();
    fs::write(dir.join("policy.json"), "{}").unwrap();
    let cve = "CVE-2025-12345";
    let go_advisory = "GO-2025-1000";
    let ctx = json!({"cve":cve,"go_component":{"advisory":go_advisory,"module":"example.org/mod","version":"v1.0.0"}});
    fs::write(dir.join("context.json"), ctx.to_string()).unwrap();
    let report = [
        json!({"config":{"scanner_name":"govulncheck","protocol_version":"v1.0.0","scan_mode":"source","scan_level":"symbol"}}),
        json!({"osv":{"id":go_advisory,"aliases":[cve]}}),
        json!({"finding":{"osv":go_advisory,"trace":[{"module":"example.org/mod","version":"v1.0.0","package":"example.org/mod","function":"parse"}]}})
    ].map(|m| m.to_string()).join("\n");
    let args = [
        "prioritize",
        "--risk-policy",
        "policy.json",
        "--context",
        "context.json",
        "--policy-commit",
        &commit,
        "--govulncheck",
        "report.json",
    ];
    fs::write(dir.join("report.json"), &report).unwrap();
    let result = json_output(run(dir, &args));
    assert_eq!(result["priority"], "p0");
    assert_eq!(result["policy_commit"], commit);
    assert_eq!(
        result["reachability_report"]["authority"],
        "operator_supplied_unverified"
    );
    fs::write(
        dir.join("report.json"),
        report.replace(cve, "CVE-2025-10000"),
    )
    .unwrap();
    let unbound = json_output(run(dir, &args));
    assert_eq!(unbound["priority"], "undetermined");
    assert_eq!(
        unbound["reachability_report"]["risk_context_match"],
        "unconfirmed_cve_alias"
    );
}

#[test]
fn business_risk_binds_signed_vex_to_policy_product_and_package() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let dir = tempdir().unwrap();
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let hex = |buf: &[u8]| buf.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let cve = "CVE-2025-12345";
    let package = "pkg:cargo/lib@1";
    let product = "pkg:cargo/app@1";
    let inventory = json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "metadata":{"component":{"type":"application","name":"app","purl":product,"bom-ref":"app"}},
        "components":[{"type":"library","name":"lib","purl":package,"bom-ref":"lib"}]});
    let policy = json!({"version":"signed-v1","vex_publisher":{"public_key":hex(signer.public_key().as_ref()),"product_purl":product},
        "rules":[{"name":"vendor confirms affected","priority":"p0","when":{"publisher_reports_exploitable":true}}]});
    let mut document = inventory.clone();
    document["vulnerabilities"] =
        json!([{"id":cve,"analysis":{"state":"exploitable"},"affects":[{"ref":"lib"}]}]);
    let mut bundle = json!({"document":document.to_string(),"signature_hex":hex(signer.sign(document.to_string().as_bytes()).as_ref()),
        "package_purl":package,"inventory":inventory});
    fs::write(dir.path().join("policy.json"), policy.to_string()).unwrap();
    let simulate = |bundle: &Value| {
        fs::write(
            dir.path().join("ctx.json"),
            json!({"cve":cve,"signed_vex":bundle}).to_string(),
        )
        .unwrap();
        run(
            dir.path(),
            &[
                "prioritize",
                "--context",
                "ctx.json",
                "--risk-policy",
                "policy.json",
            ],
        )
    };
    let report = json_output(simulate(&bundle));
    assert_eq!(report["priority"], "p0");
    assert_eq!(report["publisher_vex"]["selected_state"], "exploitable");
    bundle["inventory"]["metadata"]["component"]["purl"] = json!("pkg:cargo/app@2");
    assert_eq!(json_output(simulate(&bundle))["priority"], "undetermined");
    bundle["inventory"] = inventory.clone();
    bundle["package_purl"] = json!("pkg:cargo/lib@2");
    assert_eq!(json_output(simulate(&bundle))["priority"], "undetermined");
    bundle["package_purl"] = json!(package);
    document["vulnerabilities"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":cve,"analysis":{"state":"not_affected"},"affects":[{"ref":"lib"}]}));
    bundle["document"] = json!(document.to_string());
    assert!(!simulate(&bundle).status.success());
    bundle["signature_hex"] = json!(hex(signer.sign(document.to_string().as_bytes()).as_ref()));
    assert_eq!(json_output(simulate(&bundle))["priority"], "undetermined");
}
