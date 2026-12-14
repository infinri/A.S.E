// Expand inside each adapter so SQLx retains its concrete connection and bind types.
// The adapter owns the insert, generated ID and timestamp representation.
macro_rules! target_operations {
    ($created_at:literal) => {
        #[cfg(test)]
        pub async fn add_target(
            &self,
            name: &str,
            source: &str,
            owner: Option<&str>,
        ) -> Result<Target> {
            self.register_target(name, source, owner, $crate::store::Registration::Target)
                .await
        }

        pub(in crate::store) async fn register_target(
            &self,
            name: &str,
            source: &str,
            owner: Option<&str>,
            registration: $crate::store::Registration<'_>,
        ) -> Result<Target> {
            anyhow::ensure!(!name.trim().is_empty(), "target name must not be empty");
            anyhow::ensure!(!source.trim().is_empty(), "target source must not be empty");

            let mut transaction = self.pool.begin().await?;
            let target = Self::insert_target_in(&mut transaction, name, source, owner).await?;
            match registration {
                $crate::store::Registration::Target => {}
                $crate::store::Registration::Declaration(raw) => {
                    Self::import_inventory_in(
                        &mut transaction,
                        target.id,
                        raw,
                        1,
                        InventoryOrigin::Import,
                        InventoryContext::Declared,
                    )
                    .await?;
                }
                $crate::store::Registration::LocalMonitor(now) => {
                    Self::set_schedule_in(
                        &mut transaction,
                        target.id,
                        $crate::store::schedule::LOCAL_MONITOR_INTERVAL,
                        now,
                        None,
                        $crate::store::schedule::ScheduledActions::LOCAL_MONITOR,
                    )
                    .await?;
                }
            }
            transaction.commit().await?;
            Ok(target)
        }

        pub(in crate::store) async fn assign_owner(
            &self,
            target: i64,
            owner: &str,
        ) -> Result<bool> {
            let result = sqlx::QueryBuilder::new("UPDATE targets SET owner = ")
                .push_bind(owner)
                .push(" WHERE id = ")
                .push_bind(target)
                .build()
                .execute(&self.pool)
                .await?;
            Ok(result.rows_affected() == 1)
        }

        pub(in crate::store) async fn list_targets(&self) -> Result<Vec<Target>> {
            sqlx::query_as::<_, Target>(concat!(
                "SELECT id, name, source, owner, ",
                $created_at,
                " FROM targets ORDER BY id"
            ))
            .fetch_all(&self.pool)
            .await
            .context("could not list targets")
        }

        pub(in crate::store) async fn target_source(&self, target: i64) -> Result<String> {
            sqlx::QueryBuilder::new("SELECT source FROM targets WHERE id = ")
                .push_bind(target)
                .build_query_scalar()
                .fetch_optional(&self.pool)
                .await?
                .ok_or(sqlx::Error::RowNotFound)
                .with_context(|| format!("target {target} does not exist"))
        }

        pub async fn import_inventory(
            &self,
            target_id: i64,
            raw: &[u8],
            component_count: usize,
            origin: InventoryOrigin,
            context: InventoryContext,
        ) -> Result<Snapshot> {
            let mut transaction = self.pool.begin().await?;
            let snapshot = Self::import_inventory_in(
                &mut transaction,
                target_id,
                raw,
                component_count,
                origin,
                context,
            )
            .await?;
            transaction.commit().await?;
            Ok(snapshot)
        }
    };
}

pub(super) use target_operations;
