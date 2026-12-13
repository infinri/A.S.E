use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Args)]
pub struct Options {
    #[arg(long)]
    report: PathBuf,
    #[arg(long)]
    advisory: String,
    #[arg(long)]
    module: String,
    #[arg(long)]
    version: String,
}

#[derive(Deserialize)]
struct Message {
    config: Option<Config>,
    finding: Option<Finding>,
    osv: Option<Advisory>,
}

#[derive(Deserialize)]
struct Advisory {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct Config {
    protocol_version: String,
    scanner_name: Option<String>,
    scanner_version: Option<String>,
    scan_mode: Option<String>,
    scan_level: Option<String>,
    db_last_modified: Option<String>,
}

#[derive(Deserialize)]
struct Finding {
    osv: String,
    #[serde(default)]
    trace: Vec<Frame>,
}

#[derive(Deserialize)]
struct Frame {
    module: String,
    version: Option<String>,
    package: Option<String>,
    function: Option<String>,
}

pub fn evaluate(raw: &[u8], advisory: &str, module: &str, version: &str) -> Result<Value> {
    ensure!(
        [advisory, module, version]
            .iter()
            .all(|s| !s.trim().is_empty()),
        "supply the advisory, module path and exact version"
    );
    ensure!(
        raw.len() <= crate::MAX_SBOM_BYTES,
        "govulncheck report exceeds the input limit"
    );
    let mut messages = serde_json::Deserializer::from_slice(raw).into_iter::<Message>();
    let first = messages.next().context("empty govulncheck report")??;
    let config = first
        .config
        .context("expected initial govulncheck configuration")?;
    ensure!(
        first.finding.is_none() && config.protocol_version == "v1.0.0",
        "expected govulncheck protocol v1.0.0 configuration"
    );
    let source_symbols = config.scanner_name.as_deref() == Some("govulncheck")
        && config.scan_mode.as_deref() == Some("source")
        && config.scan_level.as_deref() == Some("symbol");
    let mut aliases = None;
    let mut matches = 0usize;
    let mut called = 0usize;
    for message in messages {
        let message = message.context("invalid govulncheck JSON stream")?;
        ensure!(
            message.config.is_none(),
            "multiple govulncheck configurations"
        );
        if let Some(record) = message.osv.filter(|record| record.id == advisory) {
            ensure!(aliases.is_none(), "ambiguous govulncheck advisory metadata");
            aliases = Some(record.aliases);
        }
        let Some(finding) = message.finding else {
            continue;
        };
        let Some(frame) = finding.trace.first() else {
            continue;
        };
        if finding.osv != advisory
            || frame.module != module
            || frame.version.as_deref() != Some(version)
        {
            continue;
        }
        matches += 1;
        if source_symbols
            && frame.package.as_ref().is_some_and(|s| !s.trim().is_empty())
            && frame
                .function
                .as_ref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            called += 1;
        }
    }
    let (status, reason) = if called > 0 {
        ("provider_reported_called", "matching_source_symbol")
    } else if matches == 0 {
        ("unknown", "no_matching_finding")
    } else if !source_symbols {
        ("unknown", "source_symbol_scan_unconfirmed")
    } else {
        ("unknown", "no_matching_called_symbol")
    };
    Ok(json!({
        "advisory": advisory, "aliases": aliases, "module": module, "version": version, "configuration": config,
        "reachability": status, "reason": reason, "matching_findings": matches, "called_findings": called,
        "authority": "operator_supplied_unverified", "report_sha256": format!("{:x}", Sha256::digest(raw)),
    }))
}

pub fn run(options: Options) -> Result<()> {
    let raw = crate::input::read_limited(&options.report, crate::MAX_SBOM_BYTES)?;
    crate::print_json(&evaluate(
        &raw,
        &options.advisory,
        &options.module,
        &options.version,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scan_level":"symbol","scan_mode":"source"}}"#;
    const MODULE: &str = r#"{"finding":{"osv":"GO-EXAMPLE","trace":[{"module":"example.org/lib","version":"v1.2.0"}]}}"#;
    const CALLED: &str = r#"{"finding":{"osv":"GO-EXAMPLE","trace":[{"module":"example.org/lib","version":"v1.2.0","package":"example.org/lib/util","function":"Parse"},{"module":"example.org/app","package":"main","function":"main"}]}}"#;
    fn inspect(report: String) -> Result<Value> {
        evaluate(report.as_bytes(), "GO-EXAMPLE", "example.org/lib", "v1.2.0")
    }

    #[test]
    fn specific_source_symbol_survives_module_findings_and_metadata() {
        let report = format!(r#"{CONFIG}{{"progress":{{"message":"loading"}}}}{CALLED}{MODULE}"#);
        let out = inspect(report).unwrap();
        assert_eq!(out["reachability"], "provider_reported_called");
        assert_eq!(out["matching_findings"], 2);
        assert_eq!(out["called_findings"], 1);
    }

    #[test]
    fn partial_reports_and_other_subjects_stay_unknown() {
        let stream = format!("{CONFIG}{CALLED}");
        for report in [
            CONFIG.to_owned(),
            format!("{CONFIG}{MODULE}"),
            stream.replace("source", "binary"),
            stream.replace("symbol", "package"),
            stream.replace("govulncheck", "different"),
            stream.replace("v1.2.0", "v1.2.1"),
            stream.replace("GO-EXAMPLE", "GO-OTHER"),
            stream.replace("example.org/lib", "example.org/other"),
            stream.replace(r#","function":"Parse""#, ""),
        ] {
            assert_eq!(inspect(report).unwrap()["reachability"], "unknown");
        }
    }

    #[test]
    fn rejects_mixed_truncated_and_unsupported_reports() {
        for report in [
            format!("{CONFIG}{CONFIG}"),
            format!("{CONFIG}{CALLED}{{"),
            CONFIG.replace("v1.0.0", "v1.1.0"),
            CALLED.to_owned(),
        ] {
            assert!(inspect(report).is_err());
        }
    }
}
