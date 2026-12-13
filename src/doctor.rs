mod operations;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::Connection;
use sqlx::migrate::{Migrate, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};

use crate::config::Config;
use crate::provider_setup::{LocalProvider, ProviderCommand};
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

async fn database(
    config: &Config,
    path: Option<&Path>,
) -> (
    &'static str,
    Result<(&'static str, Option<operations::Operations>)>,
) {
    if let Some((driver, settings)) = config.mysql() {
        let result = async {
            let pool =
                mysql::MysqlInventory::connect(&settings.url_env, settings.tls_ca.as_deref())
                    .await?;
            let mut connection = pool.acquire().await?;
            let status = check_schema(&mut *connection, &mysql::migrator()).await?;
            let operations = if status == "current" {
                operations::collect(&mut *connection, config).await.ok()
            } else {
                None
            };
            Ok((status, operations))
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
            let status = check_schema(&mut *connection, &postgres::MIGRATOR).await?;
            let operations = if status == "current" {
                operations::collect(&mut *connection, config).await.ok()
            } else {
                None
            };
            Ok((status, operations))
        }
        .await;
        return ("postgresql", result);
    }
    let options = SqliteConnectOptions::new()
        .filename(path.unwrap_or(config.database_path()))
        .read_only(true);
    let result = async {
        let mut connection = SqliteConnection::connect_with(&options).await?;
        let status = check_schema(&mut connection, &store::MIGRATOR).await?;
        let operations = if status == "current" {
            operations::collect(&mut connection, config).await.ok()
        } else {
            None
        };
        Ok((status, operations))
    }
    .await;
    ("sqlite", result)
}

pub(crate) async fn inspect(config: &Config, path: Option<&Path>) -> Report {
    let (driver, status) = database(config, path).await;
    let (status, operations) = status.unwrap_or(("unavailable", None));
    let mut checks_passed = status == "current";
    let mut db = json!({"driver": driver, "migration_ledger": status});
    if !checks_passed {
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
    checks_passed &= operations
        .as_ref()
        .is_some_and(|operations| operations.checks_passed);
    let mut local_providers = BTreeMap::new();
    for provider in [LocalProvider::Syft, LocalProvider::Grype] {
        let check = if config.providers.configured_executable(provider).is_none() {
            json!({"status": "unconfigured"})
        } else {
            match config
                .providers
                .execute(ProviderCommand::Verify { provider })
                .await
            {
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
        let check = match crate::discovery::verify_provider(
            path,
            digest,
            crate::binary_identification::PROVIDER,
        ) {
            Ok(()) => json!({"status": "verified", "scope": "launcher_digest"}),
            Err(_) => {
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
