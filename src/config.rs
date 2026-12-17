use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use crate::input::read_limited;
use crate::notify::Destination;
use crate::provider_setup::LocalProviders;
use crate::store::notifications::{MAX_DESTINATIONS, is_destination_name};

pub type NotificationRoutes = BTreeMap<String, OwnerRoute>;

#[derive(Default, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct OwnerRoute {
    pub p1: Vec<String>,
    pub p0: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub grype_summary: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub verified_remediation: Vec<String>,
}

impl OwnerRoute {
    pub fn thresholds(&self) -> BTreeMap<&str, i64> {
        self.p0
            .iter()
            .map(|name| (name.as_str(), 2))
            .chain(self.p1.iter().map(|name| (name.as_str(), 1)))
            .collect()
    }
}

pub(crate) const MAX_CONFIG_BYTES: usize = 64 * 1024;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    database: Database,
    pub providers: LocalProviders,
    pub worker: WorkerConfig,
    pub notifications: BTreeMap<String, Destination>,
    pub notification_routes: NotificationRoutes,
    pub business_risk: Vec<crate::risk_policy::Activation>,
    pub remediation_sla: Option<RemediationSla>,
    pub(crate) project_api: crate::project_access::ManagedAccounts,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationSla {
    pub version: String,
    pub default_days: u16,
    #[serde(default)]
    pub owner_days: BTreeMap<String, u16>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkerConfig {
    pub trusted_local_providers: bool,
}

#[derive(Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct Database {
    driver: Driver,
    path: Option<PathBuf>,
    postgresql: Option<ServerDatabaseConfig>,
    mysql: Option<ServerDatabaseConfig>,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Driver {
    #[default]
    Sqlite,
    Postgresql,
    Mysql,
    Mariadb,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerDatabaseConfig {
    pub url_env: String,
    pub tls_ca: Option<PathBuf>,
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let input = read_limited(path, MAX_CONFIG_BYTES)?;
        Self::parse(&input, path)
    }

    pub fn check_database(&self, active: &Self) -> Result<()> {
        ensure!(
            self.database == active.database,
            crate::profile::Conflict("profile database changed; restart the service")
        );
        Ok(())
    }

    pub fn parse(input: &[u8], path: &Path) -> Result<Self> {
        let input = std::str::from_utf8(input).context("configuration must be UTF-8")?;
        let mut config: Self = toml::from_str(input).map_err(|error: toml::de::Error| {
            // TOML's formatted error can include the source line verbatim.
            if let Some(span) = error.span() {
                anyhow::anyhow!("invalid configuration at byte {}", span.start)
            } else {
                anyhow::anyhow!("invalid configuration")
            }
        })?;
        config.project_api.validate()?;
        if let Some(sla) = &config.remediation_sla {
            ensure!(
                !sla.version.trim().is_empty()
                    && (1..=3650).contains(&sla.default_days)
                    && sla
                        .owner_days
                        .iter()
                        .all(|(owner, days)| !owner.trim().is_empty() && (1..=3650).contains(days)),
                "remediation SLA requires a version and deadlines of 1 to 3650 days"
            );
        }
        let base = path.parent().context("configuration path has no parent")?;
        ensure!(
            config.database.postgresql.is_none()
                || matches!(config.database.driver, Driver::Postgresql),
            "PostgreSQL settings require driver = \"postgresql\""
        );
        ensure!(
            config.database.mysql.is_none()
                || matches!(config.database.driver, Driver::Mysql | Driver::Mariadb),
            "MySQL settings require driver = \"mysql\" or \"mariadb\""
        );
        let server =
            match config.database.driver {
                Driver::Sqlite => {
                    let database = config.database.path.get_or_insert_with(|| "ase.db".into());
                    if !database.is_absolute() {
                        *database = base.join(&database);
                    }
                    None
                }
                Driver::Postgresql => Some((
                    "PostgreSQL",
                    config.database.postgresql.as_mut().context(
                        "PostgreSQL requires a database.postgresql configuration section",
                    )?,
                )),
                Driver::Mysql | Driver::Mariadb => Some((
                    "MySQL or MariaDB",
                    config.database.mysql.as_mut().context(
                        "MySQL and MariaDB require a database.mysql configuration section",
                    )?,
                )),
            };
        if let Some((name, server)) = server {
            ensure!(
                config.database.path.is_none(),
                "{name} uses a URL environment variable instead of a database path"
            );
            ensure!(
                !server.url_env.is_empty()
                    && server.url_env.len() <= 128
                    && server.url_env.bytes().all(|byte| byte == b'_'
                        || byte.is_ascii_uppercase()
                        || byte.is_ascii_digit())
                    && !server.url_env.as_bytes()[0].is_ascii_digit(),
                "invalid {name} URL environment variable name"
            );
            if let Some(path) = &mut server.tls_ca
                && !path.is_absolute()
            {
                *path = base.join(&path);
            }
        }
        for destination in config.notifications.values() {
            destination.validate_dashboard_base()?;
        }
        for (owner, route) in &config.notification_routes {
            ensure!(
                !owner.trim().is_empty(),
                "notification route owner cannot be blank"
            );
            let destinations: std::collections::BTreeSet<_> = route
                .p0
                .iter()
                .chain(&route.p1)
                .chain(&route.grype_summary)
                .chain(&route.verified_remediation)
                .map(String::as_str)
                .collect();
            ensure!(
                (1..=MAX_DESTINATIONS).contains(&destinations.len()),
                "an owner route needs between 1 and {MAX_DESTINATIONS} distinct destinations"
            );
            ensure!(
                destinations
                    .iter()
                    .all(|name| is_destination_name(name)
                        && config.notifications.contains_key(*name)),
                "notification route references an unknown destination"
            );
            ensure!(
                route.grype_summary.iter().all(|name| matches!(
                    config.notifications.get(name),
                    Some(Destination::Slack(_))
                )),
                "Grype summaries require a Slack destination"
            );
        }
        Ok(config)
    }

    pub fn is_sqlite(&self) -> bool {
        self.database.driver == Driver::Sqlite
    }

    pub fn database_path(&self) -> &Path {
        self.database.path.as_deref().unwrap_or(Path::new("ase.db"))
    }

    pub fn postgres(&self) -> Option<&ServerDatabaseConfig> {
        self.database.postgresql.as_ref()
    }

    pub fn mysql(&self) -> Option<(&'static str, &ServerDatabaseConfig)> {
        let driver = match self.database.driver {
            Driver::Mysql => "mysql",
            Driver::Mariadb => "mariadb",
            _ => return None,
        };
        self.database.mysql.as_ref().map(|config| (driver, config))
    }
}
