macro_rules! change_routing {
    ($db:ty, $connection:ty, $encode:expr, $occurrence_keys:literal, $clock:literal, $material_upsert:literal, $priority_upsert:literal) => {
        use crate::store::notifications::changes::{
            Candidate, Change as FindingChange, Material, Reason as ChangeReason,
            grype_candidates, merge_osv_changes, osv_candidate, prepare_change,
        };

        async fn load_material(
            connection: &mut $connection,
            target: i64,
            destination: &str,
            keys: &[[u8; 32]],
        ) -> Result<std::collections::BTreeMap<Vec<u8>, Vec<u8>>> {
            let mut previous = std::collections::BTreeMap::new();
            for batch in keys.chunks(500) {
                let mut query = sqlx::QueryBuilder::<$db>::new(
                    "SELECT selector_digest, report FROM notification_finding_watermarks
                     WHERE target_id = ",
                );
                query.push_bind(target).push(" AND destination = ").push_bind($encode(destination))
                    .push(" AND selector_digest IN (");
                let mut items = query.separated(", ");
                for digest in batch {
                    items.push_bind(digest.as_slice());
                }
                items.push_unseparated(")");
                previous.extend(query.build_query_as::<(Vec<u8>, Vec<u8>)>()
                    .fetch_all(&mut *connection).await?);
            }
            Ok(previous)
        }

        async fn save_material(
            connection: &mut $connection,
            target: i64,
            destination: &str,
            watermarks: &[([u8; 32], Vec<u8>)],
        ) -> Result<()> {
            for batch in watermarks.chunks(500) {
                let mut query = sqlx::QueryBuilder::<$db>::new(
                    "INSERT INTO notification_finding_watermarks (target_id, destination, selector_digest, report) ",
                );
                query.push_values(batch, |mut row, (digest, report)| {
                    row.push_bind(target).push_bind($encode(destination))
                        .push_bind(digest.as_slice()).push_bind(report.as_slice());
                });
                query.push($material_upsert).build().execute(&mut *connection).await?;
            }
            Ok(())
        }

        async fn queue_changes(
            connection: &mut $connection,
            evaluation: i64,
            destination: &str,
            now: i64,
            priority: Option<i64>,
            changes: &[FindingChange],
        ) -> Result<()> {
            if !changes.is_empty() {
                let report = serde_json::to_vec(changes)?;
                let mut query = sqlx::QueryBuilder::<$db>::new(
                    "INSERT INTO notification_deliveries
                     (evaluation_id, destination, queued_at, next_attempt_at, urgent_priority, change_report) ",
                );
                query.push_values([()], |mut row, ()| {
                    row.push_bind(evaluation).push_bind($encode(destination)).push_bind(now)
                        .push_bind(now).push_bind(priority).push_bind(report.as_slice());
                });
                query.build().execute(&mut *connection).await?;
            }
            Ok(())
        }

        fn compare_candidate(
            digest: [u8; 32],
            mut candidate: Candidate,
            previous: Option<Vec<u8>>,
            legacy: Option<&Material>,
            reopened: &std::collections::BTreeSet<(&str, &str)>,
            watermarks: &mut Vec<([u8; 32], Vec<u8>)>,
        ) -> Result<Option<FindingChange>> {
            if candidate.occurrence_purl().is_some_and(|purl| {
                reopened.contains(&(candidate.change.advisory.as_str(), purl))
            }) {
                candidate.change.reasons.remove(&ChangeReason::Discovered);
                candidate.change.reasons.insert(ChangeReason::Reopened);
            }
            let baseline = previous.as_ref()
                .map(|report| serde_json::from_slice::<Material>(report)).transpose()?;
            let (changed, report) = prepare_change(&mut candidate, baseline, legacy)?;
            if previous.as_ref() != Some(&report) {
                watermarks.push((digest, report));
            }
            Ok(changed.then_some(candidate.change))
        }

        async fn queue_grype_changes(
            connection: &mut $connection,
            target: i64,
            evaluation: i64,
            now: i64,
            destinations: &[String],
            reopened: &std::collections::BTreeSet<(&str, &str)>,
        ) -> Result<()> {
            use futures_util::TryStreamExt;
            let destinations: std::collections::BTreeSet<_> =
                destinations.iter().map(String::as_str).collect();
            if destinations.is_empty() {
                return Ok(());
            }
            let mut scan = sqlx::QueryBuilder::<$db>::new(
                "SELECT scan.report, snapshot.raw, project.source FROM advisory_evaluations AS evaluation
                 JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
                 JOIN inventory_snapshots AS snapshot ON snapshot.id = scan.snapshot_id
                 JOIN targets AS project ON project.id = snapshot.target_id
                 WHERE evaluation.id = ",
            );
            let (raw, inventory, source): (Vec<u8>, Vec<u8>, String) = scan.push_bind(evaluation).build_query_as()
                .fetch_one(&mut *connection).await?;
            let mut exceptions = sqlx::QueryBuilder::<$db>::new(concat!(
                "SELECT ", $occurrence_keys,
                " FROM advisory_occurrences AS occurrence
                 JOIN advisory_exceptions AS active ON active.occurrence_id = occurrence.id
                 WHERE occurrence.last_match_evaluation_id = "
            ));
            let exceptions: std::collections::BTreeSet<(String, String)> = exceptions
                .push_bind(evaluation).push(" AND active.revoked_at IS NULL AND active.expires_at > ")
                .push_bind(now).build_query_as::<(String, String)>()
                .fetch_all(&mut *connection).await?.into_iter().collect();
            let exceptions: std::collections::BTreeSet<_> = exceptions.iter()
                .map(|(advisory, purl)| (advisory.as_str(), purl.as_str())).collect();
            let inventory = crate::store::inventory_blob::decode(&inventory)?;
            let inventory = crate::inventory::parse_inventory(&inventory).ok();
            let mut candidates = grype_candidates(&raw, inventory.as_ref().map(|inventory| (inventory, source.as_str())))?;
            candidates.retain(|_, candidate| {
                !candidate.occurrence_purl().is_some_and(|purl| {
                    exceptions.contains(&(candidate.change.advisory.as_str(), purl))
                })
            });
            let keys: Vec<_> = candidates.keys().copied().collect();
            for destination in destinations {
                let mut previous = load_material(connection, target, destination, &keys).await?;
                let mut legacy = std::collections::BTreeMap::new();
                if previous.len() < candidates.len() {
                    let mut query = sqlx::QueryBuilder::<$db>::new(
                        "SELECT scan.report FROM notification_deliveries AS delivery
                         JOIN advisory_evaluations AS previous ON previous.id = delivery.evaluation_id
                         JOIN provider_scans AS scan ON scan.id = previous.scan_id
                         JOIN inventory_snapshots AS snapshot ON snapshot.id = scan.snapshot_id
                         WHERE delivery.change_report IS NULL AND delivery.remediation_id IS NULL AND scan.provider = ",
                    );
                    let mut reports = query.push_bind($encode(crate::grype::NAME))
                        .push(" AND snapshot.target_id = ").push_bind(target)
                        .push(" AND delivery.destination = ").push_bind($encode(destination))
                        .push(" ORDER BY delivery.evaluation_id DESC")
                        .build_query_scalar::<Vec<u8>>().fetch(&mut *connection);
                    let missing = candidates.len() - previous.len();
                    while legacy.len() < missing {
                        let Some(report) = reports.try_next().await? else { break };
                        if let Ok(prior) = grype_candidates(&report, None) {
                            for (digest, candidate) in prior {
                                if candidates.contains_key(&digest) && !previous.contains_key(digest.as_slice()) {
                                    legacy.entry(digest).or_insert(candidate.material);
                                }
                            }
                        }
                    }
                }
                let mut watermarks = Vec::new();
                let mut changes = Vec::new();
                for (digest, candidate) in &candidates {
                    if let Some(change) = compare_candidate(
                        *digest, candidate.clone(), previous.remove(digest.as_slice()),
                        legacy.get(digest), reopened, &mut watermarks,
                    )? {
                        changes.push(change);
                    }
                }
                save_material(connection, target, destination, &watermarks).await?;
                queue_changes(connection, evaluation, destination, now, None, &changes).await?;
            }
            Ok(())
        }

        pub(super) async fn route_evaluation(
            connection: &mut $connection,
            target: i64,
            evaluation: i64,
            routing: crate::store::lifecycle::RoutingEvidence<'_>,
            reopened: &std::collections::BTreeSet<(&str, &str)>,
        ) -> Result<()> {
            let mut query = sqlx::QueryBuilder::<$db>::new(concat!(
                "SELECT owner, ", $clock, " FROM targets WHERE id = "
            ));
            let (owner, now): (Option<String>, i64) =
                query.push_bind(target).build_query_as().fetch_one(&mut *connection).await?;
            let Some(route) = owner.as_deref().and_then(|owner| routing.routes.get(owner)) else {
                return Ok(());
            };
            let Some(priorities) = routing.priorities else {
                return queue_grype_changes(connection, target, evaluation, now, &route.grype_summary, reopened).await;
            };
            let thresholds = route.thresholds();
            if thresholds.is_empty() || priorities.is_empty() {
                return Ok(());
            }
            let mut report = sqlx::QueryBuilder::<$db>::new(
                "SELECT evaluation.report, scan.report FROM advisory_evaluations AS evaluation
                 JOIN provider_scans AS scan ON scan.id = evaluation.scan_id WHERE evaluation.id = ",
            );
            let (raw, scan): (Vec<u8>, Vec<u8>) = report.push_bind(evaluation).build_query_as()
                .fetch_one(&mut *connection).await?;
            let report: serde_json::Value = serde_json::from_slice(&raw)?;
            let advisories: std::collections::BTreeMap<_, _> = report["advisories"].as_array()
                .into_iter().flatten()
                .filter_map(|entry| Some((entry["advisory"]["id"].as_str()?, entry)))
                .collect();
            let scan: serde_json::Value = if advisories.values().any(|entry| {
                entry["advisory"]["published_fixes"].as_object().is_some_and(|fixes| !fixes.is_empty())
                    || entry["advisory"]["aliases"].as_array().is_some_and(|aliases| !aliases.is_empty())
            }) {
                serde_json::from_slice(&scan)?
            } else {
                serde_json::Value::Null
            };
            let revisions: std::collections::BTreeMap<_, _> =
                scan["provider_report"]["findings"].as_array().into_iter().flatten()
                    .filter_map(|finding| Some((
                        (finding["id"].as_str()?, finding["purl"].as_str()?),
                        finding["modified"].as_str()?,
                    )))
                    .collect();
            for (destination, threshold) in thresholds {
                let mut query = sqlx::QueryBuilder::<$db>::new(concat!(
                    "SELECT occurrence.id, ", $occurrence_keys, ", watermark.urgent_priority,
                       CASE WHEN watermark.urgent_priority IS NULL THEN
                         (SELECT history.reopened_evaluation_id FROM advisory_remediations AS history
                          WHERE history.occurrence_id = occurrence.id ORDER BY history.id DESC LIMIT 1)
                       END
                     FROM advisory_occurrences AS occurrence
                     LEFT JOIN notification_watermarks AS watermark
                       ON watermark.occurrence_id = occurrence.id AND watermark.destination = ",
                ));
                let rows: Vec<(i64, String, String, Option<i64>, Option<i64>)> = query
                    .push_bind($encode(destination))
                    .push(" WHERE occurrence.last_match_evaluation_id = ").push_bind(evaluation)
                    .push(" AND occurrence.state = 'observed' AND NOT EXISTS (
                        SELECT 1 FROM advisory_exceptions AS active
                        WHERE active.occurrence_id = occurrence.id AND active.revoked_at IS NULL
                          AND active.expires_at > ")
                    .push_bind(now).push(")")
                    .build_query_as().fetch_all(&mut *connection).await?;
                let mut candidates = Vec::new();
                for (occurrence, advisory, purl, old, latest_reopening) in rows {
                    let rank = priorities.get(advisory.as_str()).and_then(|packages| packages.get(purl.as_str()));
                    let Some(&rank) = rank.filter(|&&rank| rank >= threshold) else { continue };
                    let revision = revisions.get(&(advisory.as_str(), purl.as_str())).copied();
                    let (digest, mut candidate) = osv_candidate(
                        advisories.get(advisory.as_str()).copied(), revision, advisory, purl,
                    )?;
                    if old.is_some_and(|old| rank > old) {
                        candidate.change.reasons.insert(ChangeReason::PriorityEscalated);
                    } else if latest_reopening.is_some() {
                        candidate.change.reasons.insert(ChangeReason::Reopened);
                    } else if old.is_none() {
                        candidate.change.reasons.insert(ChangeReason::Discovered);
                    }
                    candidates.push((digest, candidate, occurrence, rank, old));
                }
                let keys: Vec<_> = candidates.iter().map(|row| row.0).collect();
                let mut previous = load_material(connection, target, destination, &keys).await?;
                let mut highest = None;
                let mut watermarks = Vec::new();
                let mut priorities = Vec::new();
                let mut changes = Vec::new();
                for (digest, candidate, occurrence, rank, old) in candidates {
                    let prior = previous.remove(digest.as_slice());
                    let legacy = old.is_some().then(|| candidate.material.clone());
                    let material = candidate.material.clone();
                    if let Some(change) = compare_candidate(
                        digest, candidate, prior, legacy.as_ref(), reopened, &mut watermarks,
                    )? {
                        highest = Some(highest.map_or(rank, |old: i64| old.max(rank)));
                        changes.push((change, material));
                    }
                    if old.is_none_or(|old| rank > old) {
                        priorities.push((occurrence, rank));
                    }
                }
                for batch in priorities.chunks(500) {
                    let mut query = sqlx::QueryBuilder::<$db>::new(
                        "INSERT INTO notification_watermarks (occurrence_id, destination, urgent_priority) ",
                    );
                    query.push_values(batch, |mut row, (occurrence, rank)| {
                        row.push_bind(*occurrence).push_bind($encode(destination)).push_bind(*rank);
                    });
                    query.push($priority_upsert).build().execute(&mut *connection).await?;
                }
                save_material(connection, target, destination, &watermarks).await?;
                let changes = merge_osv_changes(changes, &advisories, &revisions);
                queue_changes(connection, evaluation, destination, now, highest, &changes).await?;
            }
            Ok(())
        }
    };
}
pub(in crate::store) use change_routing;

macro_rules! remediation_routing {
    ($db:ty, $connection:ty, $encode:expr) => {
        pub(super) async fn queue_remediation(
            connection: &mut $connection,
            candidate: &crate::store::remediation::RemediationCandidate,
            remediation: i64,
            routes: &crate::config::NotificationRoutes,
        ) -> Result<()> {
            if routes
                .values()
                .all(|route| route.verified_remediation.is_empty())
            {
                return Ok(());
            }
            let owner: Option<String> =
                sqlx::QueryBuilder::<$db>::new("SELECT owner FROM targets WHERE id = ")
                    .push_bind(candidate.target_id)
                    .build_query_scalar()
                    .fetch_one(&mut *connection)
                    .await?;
            let Some(route) = owner
                .as_deref()
                .and_then(|name| routes.get(name))
                .filter(|route| !route.verified_remediation.is_empty())
            else {
                return Ok(());
            };
            let destinations: std::collections::BTreeSet<_> = route
                .verified_remediation
                .iter()
                .map(String::as_str)
                .collect();
            let now = crate::runtime::unix_seconds()?;
            let mut query = sqlx::QueryBuilder::<$db>::new(
                "INSERT INTO notification_deliveries
                 (evaluation_id, remediation_id, destination, queued_at, next_attempt_at) ",
            );
            query.push_values(destinations, |mut row, destination| {
                row.push_bind(candidate.affected_evaluation)
                    .push_bind(remediation)
                    .push_bind($encode(destination))
                    .push_bind(now)
                    .push_bind(now);
            });
            query.build().execute(&mut *connection).await?;
            Ok(())
        }
    };
}
pub(in crate::store) use remediation_routing;
