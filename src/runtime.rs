use std::path::Path;

use anyhow::Result;

use crate::{AdvisoryStore, Config, InventoryDatabase, MysqlInventory, PostgresInventory, Store};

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

    pub fn inventory(&self) -> InventoryDatabase<'_> {
        match self {
            Self::Sqlite(db) => InventoryDatabase::Sqlite(db),
            Self::Postgres(db) => InventoryDatabase::Postgres(db),
            Self::Mysql(db) => InventoryDatabase::Mysql(db),
        }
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
