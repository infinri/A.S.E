#[cfg(test)]
mod tests;
mod tracker;

use crate::{runtime::Database, ticket};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use std::{
    fmt::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use tracker::{Tracker, Transport};

#[derive(clap::Args)]
pub struct Options {
    #[arg(long)]
    route: PathBuf,
    #[arg(long)]
    state: PathBuf,
    /// Allow tracker writes and persist reconciliation state.
    #[arg(long)]
    apply: bool,
    /// Recover a reserved creation after verifying the remote binding.
    #[arg(long,num_args=2,value_names=["OCCURRENCE","REMOTE_ID"],requires="apply")]
    adopt: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Route {
    installation: String,
    target: i64,
    destination: String,
    token_env: Option<String>,
    #[serde(flatten)]
    tracker: Tracker,
}

// Preserve Python json.dumps separators and ASCII escaping for existing reservations.
fn legacy_json(value: &Value) -> String {
    if let Some(items) = value.as_array() {
        return format!(
            "[{}]",
            items.iter().map(legacy_json).collect::<Vec<_>>().join(", ")
        );
    }
    let mut result = String::new();
    for unit in value.to_string().encode_utf16() {
        if unit < 127 {
            result.push(unit as u8 as char)
        } else {
            write!(result, "\\u{unit:04x}").expect("string write");
        }
    }
    result
}

impl Route {
    fn binding(&self, source: &Value, row: &Value) -> String {
        let (provider, scope) = self.tracker.scope();
        let identity = json!([
            self.installation,
            provider,
            scope,
            self.target,
            self.destination,
            source,
            row["id"],
            row["provider"],
            row["purl"],
            row["advisory_id"]
        ]);
        let hash = crate::input::sha256_hex(legacy_json(&identity));
        format!("ase-ticket-{}", &hash[..48])
    }
    async fn batch(&self, db: &Database, after: i64, limit: u16) -> Result<Value> {
        ticket::candidates(
            db,
            ticket::Candidates {
                target: self.target,
                destination: self.destination.clone(),
                after,
                limit,
            },
        )
        .await
    }
}

async fn open(path: &Path) -> Result<SqliteConnection> {
    match crate::store::private_open_options()
        .create_new(true)
        .open(path)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => ensure!(
            path.symlink_metadata()?.is_file(),
            "ticket state must be a regular file"
        ),
        Err(e) => return Err(e.into()),
    }
    Ok(SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(path)
            .busy_timeout(Duration::ZERO),
    )
    .await?)
}

struct State {
    db: SqliteConnection,
    _lock: SqliteConnection,
}
impl State {
    async fn new(path: &Path) -> Result<Self> {
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let mut lock = open(Path::new(&name)).await?;
        sqlx::query("BEGIN EXCLUSIVE")
            .execute(&mut lock)
            .await
            .context("could not lock ticket state")?;
        // Reservations must commit independently of the process lock.
        let mut db = open(path).await?;
        sqlx::query("CREATE TABLE IF NOT EXISTS tickets(binding TEXT PRIMARY KEY, remote_id TEXT, applied_episode INTEGER, applied_status TEXT)").execute(&mut db).await?;
        Ok(Self { db, _lock: lock })
    }
    async fn reconcile(
        &mut self,
        tracker: &Tracker,
        http: &impl Transport,
        marker: &str,
        item: &Value,
        adopt: Option<&str>,
    ) -> Result<&'static str> {
        let row = &item["occurrence"];
        let evidence = row["remediation_status"].as_str();
        let existing = sqlx::query_as::<_, (Option<String>, Option<i64>, Option<String>)>(
            "SELECT remote_id, applied_episode, applied_status FROM tickets WHERE binding = ?",
        )
        .bind(marker)
        .fetch_optional(&mut self.db)
        .await?;
        let (id, status) = match (existing, adopt) {
            (Some((None, ..)), Some(id)) => (id.to_owned(), "adopted"),
            (_, Some(_)) => anyhow::bail!("adoption requires an unresolved creation reservation"),
            (Some((None, ..)), None) => return Ok("creation_uncertain"),
            (Some((Some(id), previous, applied)), None) => {
                let Some(episode) = row["latest_remediation_id"].as_i64().filter(|n| *n > 0) else {
                    return Ok("unchanged");
                };
                let status = match evidence {
                    Some("resolved") => "resolved",
                    Some("reopened") => "reopened",
                    _ => return Ok("unchanged"),
                };
                if previous == Some(episode) && applied.as_deref() == evidence {
                    return Ok("unchanged");
                }
                tracker
                    .transition(http, &id, marker, status == "resolved")
                    .await?;
                sqlx::query(
                    "UPDATE tickets SET applied_episode=?, applied_status=? WHERE binding=?",
                )
                .bind(episode)
                .bind(status)
                .bind(marker)
                .execute(&mut self.db)
                .await?;
                return Ok(status);
            }
            (None, None) => {
                if row["state"] != "observed"
                    || !row["active_exception_id"].is_null()
                    || evidence == Some("resolved")
                {
                    return Ok("ineligible");
                }
                let priority = item["priority"].as_str().context("missing priority")?;
                let advisory = safe(&row["advisory_id"])?;
                let purl = safe(&row["purl"])?;
                let title = format!("[A.S.E. {priority}] {advisory} · {purl}");
                let action = if priority == "P0" {
                    "Investigate immediately and verify the recorded policy evidence before choosing a remediation."
                } else {
                    "Review the recorded policy evidence and plan the appropriate remediation."
                };
                let body = format!(
                    "Advisory {advisory}\nPackage `{purl}`\nAction priority {priority}\nOccurrence {}\nAssessment {}\n\n{action}\n\nA.S.E. by Infinri",
                    row["id"], row["last_match_evaluation_id"]
                );
                let claim = sqlx::query("INSERT OR IGNORE INTO tickets(binding) VALUES (?)")
                    .bind(marker)
                    .execute(&mut self.db)
                    .await?;
                if claim.rows_affected() == 0 {
                    return Ok("creation_uncertain");
                }
                (
                    tracker
                        .create(
                            http,
                            &title[..title.floor_char_boundary(220)],
                            &body,
                            marker,
                            priority == "P0",
                        )
                        .await?,
                    "created",
                )
            }
        };
        tracker.get(http, &id, marker).await?;
        sqlx::query("UPDATE tickets SET remote_id=? WHERE binding=?")
            .bind(id)
            .bind(marker)
            .execute(&mut self.db)
            .await?;
        Ok(status)
    }
}
fn safe(value: &Value) -> Result<String> {
    Ok(value
        .as_str()
        .context("missing ticket detail")?
        .chars()
        .take(240)
        .map(|c| {
            if c.is_ascii_alphanumeric() || "@:/+._%~-".contains(c) {
                c
            } else {
                ' '
            }
        })
        .collect())
}

pub async fn run(db: &Database, options: Options) -> Result<()> {
    let bytes = crate::input::read_limited(&options.route, 1024 * 1024)?;
    let mut route: Route = toml::from_str(std::str::from_utf8(&bytes)?)
        .map_err(|_| anyhow::anyhow!("invalid ticket route"))?;
    route.installation = uuid::Uuid::parse_str(&route.installation)?.to_string();
    ensure!(
        route.target > 0 && crate::store::notifications::is_destination_name(&route.destination),
        "invalid ticket target or destination"
    );
    route.tracker.validate()?;
    let mut apply = if options.apply {
        let client = route
            .tracker
            .client(route.token_env.as_deref().context("missing token_env")?)?;
        Some((client, State::new(&options.state).await?))
    } else {
        None
    };
    let mut after = 0;
    let mut errors = 0;
    loop {
        let batch = route.batch(db, after, 100).await?;
        for item in batch["candidates"]
            .as_array()
            .context("missing candidates")?
        {
            let row = &item["occurrence"];
            let id = row["id"].as_i64().context("missing occurrence ID")?;
            if options
                .adopt
                .as_ref()
                .is_some_and(|args| args[0] != id.to_string())
            {
                continue;
            }
            let marker = route.binding(&batch["source"], row);
            let mut output = json!({"occurrence":id,"binding":marker});
            let result = if let Some((http, state)) = &mut apply {
                let latest = route.batch(db, id - 1, 1).await?;
                if latest["source"] != batch["source"] || latest["candidates"][0] != *item {
                    Err(anyhow::anyhow!("ASE evidence changed, reconcile again"))
                } else {
                    state
                        .reconcile(
                            &route.tracker,
                            http,
                            &marker,
                            item,
                            options.adopt.as_ref().map(|args| args[1].as_str()),
                        )
                        .await
                }
            } else {
                Ok("preview")
            };
            match result {
                Ok(status) => {
                    output["status"] = json!(status);
                    errors += usize::from(status == "creation_uncertain");
                }
                Err(err) => {
                    output["error"] = json!(err.to_string());
                    errors += 1;
                }
            }
            println!("{output}");
            if options.adopt.is_some() {
                ensure!(errors == 0, "selected occurrence was not adopted");
                return Ok(());
            }
        }
        let Some(next) = batch["next_after"].as_i64() else {
            break;
        };
        after = next;
    }
    ensure!(options.adopt.is_none(), "selected occurrence was not found");
    ensure!(errors == 0, "{errors} ticket operations require attention");
    Ok(())
}
