use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Connection;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

use crate::Config;
use crate::provider_setup::LocalProvider;

pub(crate) struct Runtime {
    started: Instant,
    cpu_ticks: Option<u64>,
    ticks_per_second: Option<f64>,
    browser_database: Option<PathBuf>,
}

#[derive(Serialize)]
pub(crate) struct DashboardReport {
    version: &'static str,
    revision: Option<&'static str>,
    database: Value,
    operations: Option<super::operations::Operations>,
    local_providers: Value,
    dashboard_process: Value,
    storage: Value,
    grype_catalog: Catalog,
}

#[derive(Serialize)]
struct Catalog {
    status: &'static str,
    bytes: Option<u64>,
    built_at: Option<i64>,
    expires_at: Option<i64>,
}

impl Runtime {
    pub(crate) async fn start() -> Self {
        let started = Instant::now();
        let (cpu_ticks, ticks_per_second) = tokio::join!(
            process_cpu_ticks(),
            system_number("/usr/bin/getconf", &["CLK_TCK"], None)
        );
        Self {
            started,
            cpu_ticks,
            ticks_per_second: ticks_per_second
                .filter(|ticks| *ticks > 0)
                .map(|ticks| ticks as f64),
            browser_database: std::env::var_os("ASE_BROWSER_AUTH_DB").map(PathBuf::from),
        }
    }

    pub(crate) async fn inspect(
        &self,
        config: &Config,
        path: Option<&Path>,
        profile: Option<&Path>,
    ) -> DashboardReport {
        let sqlite = config
            .is_sqlite()
            .then(|| path.unwrap_or(config.database_path()));
        let volume = sqlite.or(profile).and_then(Path::parent);
        let (database, storage, catalog, process) = tokio::join!(
            super::inspect_database(config, path),
            self.storage(sqlite, volume),
            catalog(config),
            self.process()
        );
        let (mut database, operations, latency) = database;
        database["schema_check_millis"] = json!(latency);
        DashboardReport {
            version: env!("CARGO_PKG_VERSION"),
            revision: option_env!("ASE_BUILD_REVISION")
                .filter(|value| crate::input::is_git_revision(value)),
            database,
            operations,
            local_providers: json!({
                "syft": config.providers.configured_executable(LocalProvider::Syft).is_some(),
                "grype": config.providers.configured_executable(LocalProvider::Grype).is_some(),
                "cve-binary-tool": config.providers.binary_signature_launcher().is_some(),
            }),
            dashboard_process: process,
            storage,
            grype_catalog: catalog,
        }
    }

    async fn process(&self) -> Value {
        let (cpu_ticks, rss) = tokio::join!(process_cpu_ticks(), resident_bytes());
        let uptime = self.started.elapsed();
        let cpu = cpu_ticks
            .zip(self.cpu_ticks)
            .zip(self.ticks_per_second)
            .and_then(|((current, initial), ticks_per_second)| {
                let ticks = current.checked_sub(initial)?;
                let percent = 100.0 * ticks as f64 / ticks_per_second / uptime.as_secs_f64();
                percent.is_finite().then_some(percent)
            });
        json!({"uptime_seconds": uptime.as_secs(), "cpu_percent_of_one_core": cpu, "resident_bytes": rss})
    }

    async fn storage(&self, sqlite: Option<&Path>, volume: Option<&Path>) -> Value {
        let volume_bytes = async {
            let volume = volume?;
            let directory = if volume.as_os_str().is_empty() {
                Path::new(".")
            } else {
                volume
            };
            system_number("/bin/df", &["--output=avail", "-B1", "."], Some(directory)).await
        };
        let (database, browser_database, available) = tokio::join!(
            sqlite_bytes(sqlite),
            sqlite_bytes(self.browser_database.as_deref()),
            volume_bytes
        );
        json!({
            "monitoring_database_bytes": database,
            "browser_database_bytes": browser_database,
            "browser_database_configured": self.browser_database.is_some(),
            "available_volume_bytes": available,
            "volume_scope": if sqlite.is_some() { "monitoring_database" } else { "deployment_profile" }
        })
    }
}

async fn file_size(path: &Path) -> Option<u64> {
    let metadata = tokio::fs::metadata(path).await.ok()?;
    metadata.is_file().then_some(metadata.len())
}

async fn sqlite_bytes(path: Option<&Path>) -> Option<u64> {
    let path = path?;
    let mut total = file_size(path).await?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        if let Some(bytes) = file_size(Path::new(&sidecar)).await {
            total = total.saturating_add(bytes);
        }
    }
    Some(total)
}

async fn catalog(config: &Config) -> Catalog {
    let mut catalog = Catalog {
        status: "unconfigured",
        bytes: None,
        built_at: None,
        expires_at: None,
    };
    let Ok(cache) = config.providers.grype_cache(None) else {
        return catalog;
    };
    catalog.status = "cache_unavailable";
    let cache = cache.to_owned();
    let Ok(Ok(cache)) =
        tokio::task::spawn_blocking(move || crate::grype::resolve_cache(&cache)).await
    else {
        return catalog;
    };
    let path = cache.join("6/vulnerability.db");
    catalog.bytes = file_size(&path).await;
    catalog.status = "metadata_unavailable";
    let Ok(Some(built)) =
        tokio::time::timeout(Duration::from_millis(500), catalog_build(&path)).await
    else {
        return catalog;
    };
    let now = Utc::now();
    let expires = crate::grype::catalog_expires_at(built);
    catalog.built_at = Some(built.timestamp());
    catalog.expires_at = expires.map(|date| date.timestamp());
    catalog.status = if built > now || expires.is_none() {
        "invalid_timestamp"
    } else if expires.is_some_and(|date| now > date) {
        "expired"
    } else {
        "current"
    };
    catalog
}

async fn catalog_build(path: &Path) -> Option<DateTime<Utc>> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .immutable(true);
    let mut connection = SqliteConnection::connect_with(&options).await.ok()?;
    let time: String =
        sqlx::query_scalar("SELECT build_timestamp FROM db_metadata WHERE model = 6 LIMIT 1")
            .fetch_one(&mut connection)
            .await
            .ok()?;
    DateTime::parse_from_rfc3339(&time.replacen(' ', "T", 1))
        .ok()
        .map(|time| time.to_utc())
}

async fn system_number(command: &str, arguments: &[&str], directory: Option<&Path>) -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let mut command = tokio::process::Command::new(command);
    command
        .args(arguments)
        .kill_on_drop(true)
        .env_clear()
        .env("LC_ALL", "C");
    if let Some(directory) = directory {
        command.current_dir(directory);
    }
    let output = tokio::time::timeout(Duration::from_millis(250), command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .lines()
        .last()?
        .trim()
        .parse()
        .ok()
}

async fn process_cpu_ticks() -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let stat = tokio::fs::read_to_string("/proc/self/stat").await.ok()?;
    let (_, data) = stat.rsplit_once(')')?;
    // The state is field 3. Fields 14 and 15 are process user and system CPU ticks.
    let mut ticks = data.split_ascii_whitespace().skip(11);
    let user = ticks.next()?.parse::<u64>().ok()?;
    let system = ticks.next()?.parse::<u64>().ok()?;
    user.checked_add(system)
}

async fn resident_bytes() -> Option<u64> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let status = tokio::fs::read_to_string("/proc/self/status").await.ok()?;
    let rss = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    let mut fields = rss.split_ascii_whitespace();
    let kib = fields.next()?.parse::<u64>().ok()?;
    (fields.next()? == "kB").then_some(())?;
    kib.checked_mul(1024)
}
