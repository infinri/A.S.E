use std::path::Path;

use anyhow::Result;

use crate::{AdvisoryStore, Config, MysqlInventory, PostgresInventory, Store};

pub enum Database {
    Sqlite(Store),
    Postgres(PostgresInventory),
    Mysql(MysqlInventory),
}

impl Database {
    pub async fn open(config: &Config, path: Option<&Path>) -> Result<Self> {
        Ok(if let Some((_, db)) = config.mysql() {
            Self::Mysql(MysqlInventory::open(&db.url_env, db.tls_ca.as_deref()).await?)
        } else if let Some(db) = config.postgres() {
            Self::Postgres(PostgresInventory::open(&db.url_env, db.tls_ca.as_deref()).await?)
        } else {
            Self::Sqlite(Store::open(path.unwrap_or(config.database_path())).await?)
        })
    }

    pub(crate) async fn open_without_migrations(
        config: &Config,
        path: Option<&Path>,
    ) -> Result<Self> {
        Ok(if let Some((_, db)) = config.mysql() {
            Self::Mysql(
                MysqlInventory::open_without_migrations(&db.url_env, db.tls_ca.as_deref()).await?,
            )
        } else if let Some(db) = config.postgres() {
            Self::Postgres(
                PostgresInventory::open_without_migrations(&db.url_env, db.tls_ca.as_deref())
                    .await?,
            )
        } else {
            Self::Sqlite(Store::open_read_only(path.unwrap_or(config.database_path())).await?)
        })
    }

    pub fn advisory(&self) -> AdvisoryStore<'_> {
        match self {
            Self::Sqlite(db) => db.into(),
            Self::Postgres(db) => db.into(),
            Self::Mysql(db) => db.into(),
        }
    }
}

pub fn unix_seconds() -> Result<i64> {
    Ok(i64::try_from(std::time::UNIX_EPOCH.elapsed()?.as_secs())?)
}
