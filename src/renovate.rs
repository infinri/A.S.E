use crate::{
    discovery::isolated_command, input::read_limited, remediation_plan, runtime::Database,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{env, fs, path::PathBuf, process::Stdio};

#[derive(clap::Args)]
pub struct Options {
    /// Saved JSON from remediation-plan.
    #[arg(long)]
    plan: PathBuf,
    /// Permit execution only for this reviewed scan.
    #[arg(long)]
    approve_scan: Option<i64>,
    #[arg(long)]
    reviewer: Vec<String>,
    /// Trusted Renovate executable on PATH or an explicit path.
    #[arg(long, default_value = "renovate")]
    renovate: PathBuf,
}

pub async fn run(db: &Database, options: Options) -> Result<()> {
    let plan: Value = serde_json::from_slice(&read_limited(&options.plan, 65536)?)?;
    let target = plan["target"].as_i64().context("missing plan target")?;
    let selection = remediation_plan::Selection {
        advisory: plan["advisory"]
            .as_str()
            .context("missing advisory")?
            .into(),
        purl: plan["purl"].as_str().context("missing package URL")?.into(),
    };
    let config = remediation_plan::renovate_config(
        db,
        target,
        &selection,
        options.approve_scan,
        &options.reviewer,
        Some(&plan),
    )
    .await?;
    let platform = config["platform"].as_str().context("missing platform")?;
    let [repository] = config["repositories"]
        .as_array()
        .context("missing repositories")?
        .as_slice()
    else {
        anyhow::bail!("expected one repository");
    };
    let repository = repository.as_str().context("missing repository")?;
    let token = env::var("ASE_RENOVATE_TOKEN").context("missing ASE_RENOVATE_TOKEN")?;
    ensure!(
        !token.trim().is_empty()
            && env::var("ASE_RENOVATE_SCOPE").ok().as_deref()
                == Some(&format!("{platform}:{repository}")),
        "supply the token and exact ASE_RENOVATE_SCOPE"
    );
    ensure!(
        options.approve_scan.is_some() || config["dryRun"] == "full",
        "preview requires a full dry run"
    );

    let temp = tempfile::Builder::new().prefix("ase-renovate-").tempdir()?;
    let root = temp.path().canonicalize()?;
    let file = root.join("config.json");
    fs::write(&file, serde_json::to_vec(&config)?)?;
    let exe = if options.renovate.is_absolute() || options.renovate.components().count() > 1 {
        options.renovate.canonicalize()?
    } else {
        options.renovate
    };
    let mut cmd = isolated_command(&exe, &root);
    for key in [
        "PATH",
        "SystemDrive",
        "COMSPEC",
        "PATHEXT",
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
    ] {
        if let Some(value) = env::var_os(key) {
            cmd.env(key, value);
        }
    }
    let status = cmd
        .env("RENOVATE_CONFIG_FILE", file)
        .env("RENOVATE_BASE_DIR", root.join("work"))
        .env("RENOVATE_TOKEN", token)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await
        .context("could not run Renovate")?;
    ensure!(status.success(), "Renovate failed with {status}");
    Ok(())
}
