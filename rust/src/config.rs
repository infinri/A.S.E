use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::input::read_limited;
use crate::notify::Destination;

const MAX_CONFIG_BYTES: usize = 64 * 1024;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    database: Database,
    pub notifications: BTreeMap<String, Destination>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Database {
    driver: Driver,
    path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Driver {
    Sqlite,
}

impl Default for Database {
    fn default() -> Self {
        Self {
            driver: Driver::Sqlite,
            path: "ase.db".into(),
        }
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let input = read_limited(path, MAX_CONFIG_BYTES)?;
        let input = std::str::from_utf8(&input).context("configuration must be UTF-8")?;
        let mut config: Self = toml::from_str(input).map_err(|error: toml::de::Error| {
            // TOML's formatted error can include the source line verbatim.
            if let Some(span) = error.span() {
                anyhow::anyhow!("invalid configuration at byte {}", span.start)
            } else {
                anyhow::anyhow!("invalid configuration")
            }
        })?;
        if !config.database.path.is_absolute() {
            let base = path.parent().context("configuration path has no parent")?;
            config.database.path = base.join(&config.database.path);
        }
        Ok(config)
    }

    pub fn database_path(&self) -> &Path {
        match self.database.driver {
            Driver::Sqlite => &self.database.path,
        }
    }
}
