use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::input::read_limited;

const MAX_CONFIG_BYTES: usize = 64 * 1024;

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    database: Database,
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
        let mut config: Self = toml::from_str(input).context("invalid configuration")?;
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
