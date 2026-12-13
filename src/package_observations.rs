use std::path::PathBuf;

use anyhow::{Result, anyhow, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Args)]
pub struct Options {
    /// Local OpenSSF Package Analysis dynamic strace result JSON.
    #[arg(long)]
    report: PathBuf,
    /// Exact versioned package URL for the release to inspect.
    #[arg(long)]
    purl: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Record {
    package: Package,
    created_timestamp: i64,
    analysis: Phases,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Package {
    ecosystem: String,
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Phases {
    install: Option<Trace>,
    import: Option<Trace>,
    execute: Option<Trace>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Trace {
    status: Status,
    files: Option<Vec<FileObservation>>,
    sockets: Option<Vec<SocketObservation>>,
    commands: Option<Vec<CommandObservation>>,
    #[serde(rename = "DNS")]
    dns: Option<Vec<DnsObservation>>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Completed,
    ErrorTimeout,
    ErrorAnalysis,
    ErrorOther,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct FileObservation {
    #[serde(rename = "Path")]
    _path: String,
    read: bool,
    write: bool,
    // Older OpenSSF reports predate the Delete field.
    delete: Option<bool>,
}

#[derive(Deserialize)]
struct SocketObservation {
    #[serde(rename = "Address")]
    _address: String,
    #[serde(rename = "Port")]
    _port: u16,
}

#[derive(Deserialize)]
struct CommandObservation {
    #[serde(rename = "Command")]
    _command: Vec<String>,
}

#[derive(Deserialize)]
struct DnsObservation {
    #[serde(rename = "Class")]
    _class: String,
    #[serde(rename = "Queries")]
    queries: Vec<DnsQuery>,
}

#[derive(Deserialize)]
struct DnsQuery {
    #[serde(rename = "Hostname")]
    _hostname: String,
}

fn summarize(trace: &Trace) -> Value {
    let files = trace.files.as_deref();
    let deletes = files.and_then(|records| {
        records.iter().try_fold(0, |count, file| {
            file.delete.map(|deleted| count + usize::from(deleted))
        })
    });
    json!({
        "status": trace.status,
        "file_records": files.map(<[_]>::len),
        "file_read_records": files.map(|records| records.iter().filter(|file| file.read).count()),
        "file_write_records": files.map(|records| records.iter().filter(|file| file.write).count()),
        "file_delete_records": deletes,
        "socket_records": trace.sockets.as_ref().map(Vec::len),
        "command_records": trace.commands.as_ref().map(Vec::len),
        "dns_records": trace.dns.as_ref().map(Vec::len),
        "dns_query_records": trace.dns.as_ref().map(|records| {
            records.iter().map(|record| record.queries.len()).sum::<usize>()
        }),
    })
}

pub(crate) fn inspect(raw: &[u8], selected: &str) -> Result<Value> {
    let purl = crate::inventory::usable_purl(Some(selected), None, false)
        .map_err(|_| anyhow!("expected an exact versioned package URL"))?;
    ensure!(
        purl.qualifiers().is_empty() && purl.subpath().is_none(),
        "the report identifies a package release without artifact qualifiers or a subpath"
    );
    let record: Record = serde_json::from_slice(raw)
        .map_err(|_| anyhow!("invalid OpenSSF Package Analysis strace report"))?;
    let expected_type = match record.package.ecosystem.as_str() {
        "crates.io" => "cargo",
        "npm" => "npm",
        "packagist" => "composer",
        "pypi" => "pypi",
        "rubygems" => "gem",
        _ => anyhow::bail!("unsupported OpenSSF Package Analysis ecosystem"),
    };
    let expected_name = match purl.namespace() {
        Some(namespace) => format!("{namespace}/{}", purl.name()),
        None => purl.name().to_owned(),
    };
    let normalized =
        |name: &str| crate::remediation_plan::registry_name(expected_type, name).into_owned();
    ensure!(
        purl.ty() == expected_type
            && normalized(&record.package.name) == normalized(&expected_name)
            && purl.version() == Some(record.package.version.as_str()),
        "the report package and version differ from the selected package URL"
    );
    ensure!(record.created_timestamp > 0, "invalid report timestamp");
    let phases = record.analysis;
    ensure!(
        phases.install.is_some() || phases.import.is_some() || phases.execute.is_some(),
        "the report contains no supported analysis phase"
    );
    Ok(json!({
        "provider": "openssf_package_analysis",
        "evidence_kind": "dynamic_strace_observations",
        "authority": "operator_supplied_unverified",
        "subject_scope": "package_release_identifier_only",
        "purl": purl.to_string(),
        "created_timestamp": record.created_timestamp,
        "report_sha256": format!("{:x}", Sha256::digest(raw)),
        "phases": {
            "install": phases.install.as_ref().map(summarize),
            "import": phases.import.as_ref().map(summarize),
            "execute": phases.execute.as_ref().map(summarize),
        },
    }))
}

pub fn run(options: Options) -> Result<()> {
    let raw = crate::input::read_limited(&options.report, crate::MAX_SBOM_BYTES)?;
    crate::print_json(&inspect(&raw, &options.purl)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A synthetic strace receipt following the published OpenSSF format.
    const REPORT: &str = r#"{
        "Package":{"Ecosystem":"pypi","Name":"Example.Widget","Version":"1.2.3"},
        "CreatedTimestamp":1760000000,
        "Analysis":{
            "install":{
                "Status":"completed","Stdout":"private-output","Stderr":null,
                "Files":[{"Path":"private-path","Read":true,"Write":true,"Delete":false}],
                "Sockets":[{"Address":"127.0.0.1","Port":8080,"Hostnames":["private.local"]}],
                "Commands":[{"Command":["user-specific-command"],"Environment":["PRIVATE=value"]}],
                "DNS":[{"Class":"IN","Queries":[{"Hostname":"private.local","Types":["A"]}]}]
            },
            "import":{"Status":"error_timeout","Files":null,"Commands":[]}
        }
    }"#;
    const PURL: &str = "pkg:pypi/example-widget@1.2.3";

    #[test]
    fn preserves_phase_status_and_counts_without_disclosing_trace_details() {
        let evidence = inspect(REPORT.as_bytes(), PURL).unwrap();
        let install = &evidence["phases"]["install"];
        assert_eq!(install["file_read_records"], 1);
        assert_eq!(install["file_write_records"], 1);
        assert_eq!(install["file_delete_records"], 0);
        assert_eq!(install["socket_records"], 1);
        assert_eq!(install["command_records"], 1);
        assert_eq!(install["dns_query_records"], 1);
        assert_eq!(evidence["phases"]["import"]["status"], "error_timeout");
        assert_eq!(evidence["phases"]["import"]["command_records"], 0);
        assert!(evidence["phases"]["import"]["file_records"].is_null());
        assert!(evidence["phases"]["execute"].is_null());
        assert_eq!(evidence["authority"], "operator_supplied_unverified");
        assert_eq!(
            evidence["report_sha256"],
            format!("{:x}", Sha256::digest(REPORT))
        );
        let encoded = evidence.to_string();
        for private in ["private", "127.0.0.1", "user-specific-command", "PRIVATE"] {
            assert!(!encoded.contains(private));
        }
    }

    #[test]
    fn accepts_older_file_records_without_assuming_no_deletes() {
        let older = REPORT.replace(",\"Delete\":false", "");
        let evidence = inspect(older.as_bytes(), PURL).unwrap();
        let install = &evidence["phases"]["install"];
        assert_eq!(install["file_records"], 1);
        assert_eq!(install["file_read_records"], 1);
        assert_eq!(install["file_write_records"], 1);
        assert!(install["file_delete_records"].is_null());
    }

    #[test]
    fn rejects_mismatched_or_more_specific_purls() {
        for purl in [
            "pkg:pypi/example-widget",
            "pkg:pypi/other@1.2.3",
            "pkg:pypi/example-widget@1.2.4",
            "pkg:pypi/example-widget@1.2.3?repository_url=https://example.test",
            "pkg:pypi/example-widget@1.2.3#subpath",
            "pkg:npm/example-widget@1.2.3",
        ] {
            assert!(inspect(REPORT.as_bytes(), purl).is_err(), "{purl}");
        }
    }

    #[test]
    fn scopes_npm_names_and_rejects_non_strace_or_ambiguous_receipts() {
        let npm = REPORT
            .replace("pypi", "npm")
            .replace("Example.Widget", "@scope/widget");
        assert!(inspect(npm.as_bytes(), "pkg:npm/%40scope/widget@1.2.3").is_ok());
        assert!(inspect(npm.as_bytes(), "pkg:npm/widget@1.2.3").is_err());
        let invalid = [
            REPORT.replace("install", "unknown_phase"),
            REPORT.replace("\"completed\"", "\"completed\",\"Status\":\"error_other\""),
            REPORT.replace("\"completed\"", "\"private-status\""),
            r#"{"Package":{"Ecosystem":"pypi","Name":"Example.Widget","Version":"1.2.3"},"CreatedTimestamp":1760000000,"Analysis":"execution log"}"#.to_owned(),
        ];
        for report in invalid {
            let error = inspect(report.as_bytes(), PURL).unwrap_err().to_string();
            assert_eq!(error, "invalid OpenSSF Package Analysis strace report");
        }
    }
}
