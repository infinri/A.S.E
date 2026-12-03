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

    fs::write(&filename, sbom("npm", "lodash", "4.17.20")).unwrap();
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
