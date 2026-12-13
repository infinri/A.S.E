use anyhow::{Context, Result, ensure};
use reqwest::{Client, Url, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

const PAGE: usize = 64 << 20;
const TOTAL: u64 = 2 << 30;
const PAGES: usize = 10000;
const MANIFEST: u64 = 16 << 20;
const FORMAT: &str = "ase-evidence-v1";

#[derive(clap::Subcommand)]
pub enum Command {
    Collect {
        #[arg(long)]
        origin: String,
        #[arg(long,value_parser=clap::value_parser!(i64).range(1..))]
        target: i64,
        #[arg(long)]
        output: PathBuf,
        /// Include instance-wide grants and HTTP audit records.
        #[arg(long)]
        organization_wide: bool,
    },
    Verify {
        bundle: PathBuf,
    },
}

fn utc() -> String {
    chrono::DateTime::<chrono::Utc>::from(SystemTime::now()).to_rfc3339()
}

struct Api {
    client: Client,
    base: Url,
    token: String,
}
impl Api {
    fn new(origin: &str) -> Result<Self> {
        let authority = origin
            .split_once("://")
            .context("expected an HTTP(S) origin")?
            .1;
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        ensure!(
            !origin.chars().any(|c| c.is_whitespace() || c.is_control())
                && !authority.contains(['@', '/', '\\', '?', '#']),
            "expected an origin without path or credentials"
        );
        let base = Url::parse(origin)?;
        ensure!(
            base.has_host()
                && (base.scheme() == "https"
                    || base.scheme() == "http"
                        && ["127.0.0.1", "[::1]"].iter().any(|host| authority
                            .strip_prefix(host)
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with(':')))),
            "HTTPS required outside numeric loopback"
        );
        let token = std::env::var("ASE_EVIDENCE_TOKEN").unwrap_or_default();
        ensure!(
            (32..=1024).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic()),
            "set ASE_EVIDENCE_TOKEN to the selected API credential"
        );
        Ok(Self {
            base,
            token,
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(30))
                .build()?,
        })
    }
    async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<(Vec<u8>, T)> {
        let response = self
            .client
            .get(self.base.join(&format!("/api/{path}"))?)
            .bearer_auth(&self.token)
            .header(header::ACCEPT, "application/json")
            .send()
            .await?;
        ensure!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case("application/json")),
            "expected JSON for {path}"
        );
        let raw = crate::input::read_response_body(response, PAGE).await?;
        let page = serde_json::from_slice(&raw)?;
        Ok((raw, page))
    }
}

struct Bundle<'a> {
    zip: ZipWriter<&'a mut File>,
    files: Vec<Value>,
    total: u64,
}
impl Bundle<'_> {
    fn write(&mut self, name: &str, raw: &[u8]) -> Result<()> {
        self.zip.start_file(
            name,
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
        )?;
        self.zip.write_all(raw)?;
        Ok(())
    }
    fn append(&mut self, path: &str, member: &str, raw: &[u8]) -> Result<()> {
        self.total += raw.len() as u64;
        ensure!(
            self.total <= TOTAL && self.files.len() < PAGES,
            "export exceeds bundle limits"
        );
        self.write(member, raw)?;
        self.files.push(json!({
            "member": member, "endpoint": format!("/api/{path}"),
            "retrieved_at": utc(), "bytes": raw.len(),
            "sha256": format!("{:x}", Sha256::digest(raw))
        }));
        Ok(())
    }
    async fn pages(
        &mut self,
        api: &Api,
        target: Option<i64>,
        endpoint: &str,
        collection: &str,
        key: &str,
        dir: &str,
    ) -> Result<()> {
        let mut after = 0;
        loop {
            let path = format!("{endpoint}?after={after}");
            let (raw, page) = api.get::<Value>(&path).await?;
            if let Some(id) = target {
                ensure!(page["target"] == id, "response target changed");
            }
            let mut last = after;
            for row in page[collection].as_array().context("missing collection")? {
                last = row[key]
                    .as_i64()
                    .filter(|id| *id > last)
                    .context("invalid page ordering")?;
            }
            self.append(&path, &format!("{dir}/after-{after}.json"), &raw)?;
            let cursor = page.get("next_after").context("missing cursor")?;
            if cursor.is_null() {
                return Ok(());
            }
            ensure!(
                last > after && cursor.as_i64() == Some(last),
                "invalid continuation cursor"
            );
            after = last;
        }
    }
}

pub async fn run(command: Command) -> Result<()> {
    let (origin, target, output, organization_wide) = match command {
        Command::Verify { bundle } => return verify(&bundle),
        Command::Collect {
            origin,
            target,
            output,
            organization_wide,
        } => (origin, target, output, organization_wide),
    };
    ensure!(!output.try_exists()?, "output already exists");
    let api = Api::new(&origin)?;
    let started = utc();
    let (_, session) = api.get::<Value>("session").await?;
    let role = session["role"].as_str().context("missing role")?;
    match role {
        "operator" | "auditor" => {}
        "project_auditor" => ensure!(
            !organization_wide
                && session["targets"]
                    .as_array()
                    .is_some_and(|ids| ids.contains(&json!(target))),
            "outside credential scope"
        ),
        _ => anyhow::bail!("unrecognized role"),
    }
    let mut stage = tempfile::Builder::new()
        .prefix(".ase-evidence-")
        .tempfile_in(output.parent().context("invalid output")?)?;
    let count;
    {
        let mut bundle = Bundle {
            zip: ZipWriter::new(stage.as_file_mut()),
            files: vec![],
            total: 0,
        };
        let prefix = format!("targets/{target}");
        {
            // Archive the response verbatim. Only its target is needed for the scope check.
            #[derive(serde::Deserialize)]
            struct InventoryPage {
                snapshot: SnapshotTarget,
            }
            #[derive(serde::Deserialize)]
            struct SnapshotTarget {
                target_id: i64,
            }
            let path = format!("{prefix}/inventory");
            let (raw, page) = api.get::<InventoryPage>(&path).await?;
            ensure!(
                page.snapshot.target_id == target,
                "inventory target changed"
            );
            bundle.append(&path, "inventory.json", &raw)?;
        }
        bundle
            .pages(
                &api,
                Some(target),
                &format!("{prefix}/risk-history"),
                "evaluations",
                "evaluation",
                "risk",
            )
            .await?;
        bundle
            .pages(
                &api,
                Some(target),
                &format!("{prefix}/lifecycle"),
                "occurrences",
                "id",
                "lifecycle",
            )
            .await?;
        if organization_wide {
            let (raw, page) = api.get::<Value>("access").await?;
            ensure!(
                page["project_accounts"].is_array(),
                "invalid access response"
            );
            bundle.append("access", "organization/access.json", &raw)?;
            bundle
                .pages(&api, None, "audit", "events", "id", "organization/audit")
                .await?;
        }
        let manifest = serde_json::to_vec_pretty(&json!({
            "format": FORMAT, "origin": origin.trim_end_matches('/'),
            "target": target, "role": role, "organization_wide": organization_wide,
            "started_at": started, "finished_at": utc(),
            "consistency": "separate_live_reads", "files": bundle.files
        }))?;
        ensure!(manifest.len() as u64 <= MANIFEST, "manifest exceeds limit");
        bundle.write("manifest.json", &manifest)?;
        count = bundle.files.len();
        bundle.zip.finish()?.sync_all()?;
    }
    stage.persist_noclobber(&output)?;
    println!("Saved {} evidence files in {}", count, output.display());
    Ok(())
}

fn verify(path: &Path) -> Result<()> {
    let mut zip = ZipArchive::new(File::open(path)?)?;
    ensure!(
        zip.len() <= PAGES + 1 && !zip.has_duplicate_names(),
        "invalid archive member count"
    );
    let mut raw = Vec::new();
    zip.by_name("manifest.json")?
        .take(MANIFEST + 1)
        .read_to_end(&mut raw)?;
    ensure!(raw.len() as u64 <= MANIFEST, "manifest exceeds limit");
    let manifest: Value = serde_json::from_slice(&raw)?;
    ensure!(manifest["format"] == FORMAT, "unrecognized manifest");
    let target = manifest["target"].as_i64().context("missing target")?;
    let files = manifest["files"].as_array().context("missing files")?;
    ensure!(
        files.len() + 1 == zip.len(),
        "manifest does not match archive members"
    );
    let mut seen = HashSet::from(["manifest.json"]);
    let mut total = 0;
    for item in files {
        let name = item["member"].as_str().context("invalid member")?;
        ensure!(seen.insert(name), "duplicate manifest entry");
        let file = zip.by_name(name)?;
        let size = file.size();
        ensure!(
            size <= PAGE as u64 && item["bytes"] == size,
            "incorrect member size"
        );
        total += size;
        ensure!(total <= TOTAL, "bundle exceeds size limit");
        let mut digest = Sha256::new();
        ensure!(
            std::io::copy(&mut file.take(size + 1), &mut digest)? == size,
            "incorrect member size"
        );
        ensure!(
            item["sha256"] == format!("{:x}", digest.finalize()),
            "member digest mismatch"
        );
    }
    println!(
        "Verified {} member digests for target {target}",
        files.len()
    );
    Ok(())
}
