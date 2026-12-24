mod operations;
pub(crate) mod readiness;
pub(crate) mod scan_health;
pub(crate) mod service;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Connection;
use sqlx::migrate::{Migrate, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

use crate::config::Config;
use crate::provider_setup::LocalProvider;
use crate::store::{self, mysql, postgres};

#[derive(Serialize)]
pub(crate) struct Report {
    product: &'static str,
    version: &'static str,
    pub checks_passed: bool,
    database: Value,
    operations: Option<operations::Operations>,
    local_providers: BTreeMap<&'static str, Value>,
}

#[derive(Serialize)]
pub(crate) struct OperationsReport {
    operations: Option<operations::Operations>,
}

async fn check_schema(connection: &mut impl Migrate, migrator: &Migrator) -> Result<&'static str> {
    if connection
        .dirty_version(&migrator.table_name)
        .await?
        .is_some()
    {
        return Ok("interrupted_migration");
    }
    let applied = connection
        .list_applied_migrations(&migrator.table_name)
        .await?;
    let expected = migrator
        .iter()
        .filter(|m| !m.migration_type.is_down_migration());
    let current = expected
        .map(|m| (m.version, m.checksum.as_ref()))
        .eq(applied.iter().map(|m| (m.version, m.checksum.as_ref())));
    Ok(if current {
        "current"
    } else {
        "migration_mismatch"
    })
}

async fn inspect_connection(
    connection: &mut (impl Migrate + operations::Reader),
    migrator: &Migrator,
    config: &Config,
) -> Result<DatabaseCheck> {
    let started = std::time::Instant::now();
    let status = check_schema(connection, migrator).await?;
    let schema_check_millis = started.elapsed().as_secs_f64() * 1000.0;
    let operations = if status == "current" {
        operations::collect(connection, config).await.ok()
    } else {
        None
    };
    Ok(DatabaseCheck {
        status,
        operations,
        schema_check_millis,
    })
}

struct DatabaseCheck {
    status: &'static str,
    operations: Option<operations::Operations>,
    schema_check_millis: f64,
}

async fn database(config: &Config, path: Option<&Path>) -> (&'static str, Result<DatabaseCheck>) {
    if let Some((driver, settings)) = config.mysql() {
        let result = async {
            let pool =
                mysql::MysqlInventory::connect(&settings.url_env, settings.tls_ca.as_deref())
                    .await?;
            let mut connection = pool.acquire().await?;
            inspect_connection(&mut *connection, &mysql::migrator(), config).await
        }
        .await;
        return (driver, result);
    }
    if let Some(settings) = config.postgres() {
        let result = async {
            let pool =
                postgres::PostgresInventory::connect(&settings.url_env, settings.tls_ca.as_deref())
                    .await?;
            let mut connection = pool.acquire().await?;
            inspect_connection(&mut *connection, &postgres::MIGRATOR, config).await
        }
        .await;
        return ("postgresql", result);
    }
    let options = SqliteConnectOptions::new()
        .filename(path.unwrap_or(config.database_path()))
        .read_only(true);
    let result = async {
        let mut connection = SqliteConnection::connect_with(&options).await?;
        inspect_connection(&mut connection, &store::MIGRATOR, config).await
    }
    .await;
    ("sqlite", result)
}

pub(crate) async fn inspect_operations(config: &Config, path: Option<&Path>) -> OperationsReport {
    let (_, status) = database(config, path).await;
    OperationsReport {
        operations: status.ok().and_then(|check| check.operations),
    }
}

async fn inspect_database(
    config: &Config,
    path: Option<&Path>,
) -> (Value, Option<operations::Operations>, Option<f64>) {
    let (driver, status) = database(config, path).await;
    let (status, operations, latency) = match status {
        Ok(check) => (
            check.status,
            check.operations,
            Some(check.schema_check_millis),
        ),
        Err(_) => ("unavailable", None, None),
    };
    let mut db = json!({"driver": driver, "migration_ledger": status});
    if status != "current" {
        db["action"] = match status {
            "unavailable" => "Check database configuration, access, and initialization.",
            _ => "Review database backups and migration history before applying schema changes.",
        }
        .into();
    }
    if status == "current" && operations.is_none() {
        db["action"] =
            json!("Check read permissions and database availability for monitoring tables.");
    }
    (db, operations, latency)
}

pub(crate) async fn inspect(config: &Config, path: Option<&Path>) -> Report {
    let (db, operations, _) = inspect_database(config, path).await;
    let mut checks_passed = operations
        .as_ref()
        .is_some_and(|operations| operations.checks_passed);
    let mut local_providers = BTreeMap::new();
    for provider in [LocalProvider::Syft, LocalProvider::Grype] {
        let check = if config.providers.configured_executable(provider).is_none() {
            json!({"status": "unconfigured"})
        } else {
            match config.providers.verify_configured(provider).await {
                Ok(evidence) => json!({"status": "verified", "evidence": evidence}),
                Err(_) => {
                    checks_passed = false;
                    json!({"status": "failed", "action": format!("Run provider verify {} with this configuration.", provider.name())})
                }
            }
        };
        local_providers.insert(provider.name(), check);
    }
    if let Some((path, digest)) = config.providers.binary_signature_launcher() {
        let path = path.to_owned();
        let digest = digest.to_owned();
        let check = match tokio::task::spawn_blocking(move || {
            crate::discovery::verify_provider(
                &path,
                &digest,
                crate::binary_identification::PROVIDER,
            )
        })
        .await
        {
            Ok(Ok(())) => json!({"status": "verified", "scope": "launcher_digest"}),
            Ok(Err(_)) | Err(_) => {
                checks_passed = false;
                json!({"status": "failed", "action": "Check the configured binary signature launcher and its SHA-256."})
            }
        };
        local_providers.insert(crate::binary_identification::PROVIDER, check);
    }
    Report {
        product: "A.S.E. V2",
        version: env!("CARGO_PKG_VERSION"),
        checks_passed,
        database: db,
        operations,
        local_providers,
    }
}
