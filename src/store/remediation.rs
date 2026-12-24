use std::collections::BTreeMap;

use anyhow::{Context, Result};
use packageurl::PackageUrl;
use serde::Serialize;
use sqlx::{Sqlite, SqliteConnection, Transaction};

use super::{Store, StoredScan, lifecycle::OccurrenceUpdate};
use crate::config::NotificationRoutes;
use crate::remediation::package_key;

#[derive(sqlx::FromRow)]
pub struct RemediationCandidate {
    pub(crate) id: i64,
    pub(super) target_id: i64,
    pub purl: String,
    pub advisory_id: String,
    pub provider: String,
    pub affected_report: Option<Vec<u8>>,
    pub(super) affected_evaluation: i64,
    pub affected_observation: i64,
    pub affected_scan: i64,
}

pub struct RemediationProof<'a> {
    pub package_key: &'a str,
    pub advisory_modified: &'a str,
    pub fixed_purls: &'a [u8],
    pub checked_grype: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Remediation {
    pub id: i64,
    pub occurrence_id: i64,
    provider: String,
    affected_purl: String,
    advisory_id: String,
    affected_evaluation_id: i64,
    fixed_scan_id: i64,
    fixed_observation_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grype_check_scan_id: Option<i64>,
    advisory_modified: String,
    #[serde(skip)]
    fixed_purls: Vec<u8>,
    resolved_at: String,
    reopened_evaluation_id: Option<i64>,
}

macro_rules! remediation_insert_sql {
    ($head:literal) => {
        remediation_insert_sql!($head, "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$10", "BIGINT", "RETURNING id")
    };
    (mysql) => {
        remediation_insert_sql!("snapshot.target_id = head.target_id AND snapshot.id = head.snapshot_id", "?", "?", "?", "?", "?", "?", "?", "?", "?", "?", "SIGNED", "")
    };
    ($head:literal, $p1:literal, $p2:literal, $p3:literal, $p4:literal, $p5:literal, $p6:literal, $p7:literal, $p8:literal, $p9:literal, $p10:literal, $integer:literal, $returning:literal) => { concat!("INSERT INTO advisory_remediations
                (occurrence_id, package_key, affected_evaluation_id, fixed_scan_id, advisory_modified, fixed_purls, grype_check_scan_id)
             SELECT occurrence.id, ", $p1, ", occurrence.last_match_evaluation_id, scan.id, ", $p2, ", ", $p3, ", verified.grype_scan_id
             FROM advisory_occurrences AS occurrence
             JOIN advisory_evaluations AS affected ON affected.id = occurrence.last_match_evaluation_id
             JOIN inventory_heads AS head ON head.target_id = occurrence.target_id
             JOIN inventory_snapshots AS snapshot
               ON ", $head, "
             JOIN provider_scans AS scan
               ON scan.snapshot_id = snapshot.id AND scan.observation_id = head.observation_id
             JOIN inventory_observations AS observation ON observation.id = scan.observation_id
             CROSS JOIN (SELECT CAST(", $p10, " AS ", $integer, ") AS grype_scan_id) AS verified
             WHERE occurrence.target_id = ", $p9, " AND occurrence.id = ", $p4, " AND occurrence.last_match_evaluation_id = ", $p5, "
               AND occurrence.state <> 'withdrawn' AND occurrence.provider IN ('OSV', 'grype')
               AND scan.id = ", $p6, " AND scan.provider = occurrence.provider AND observation.context = 'deployed'
               AND observation.id <> ", $p7, " AND scan.id > ", $p8, "
               AND NOT EXISTS (SELECT 1 FROM provider_scans AS newer
                   WHERE newer.observation_id = observation.id AND newer.provider = scan.provider AND newer.id > scan.id)
               AND (verified.grype_scan_id IS NULL OR (
                   occurrence.provider = 'OSV' AND verified.grype_scan_id > affected.scan_id AND verified.grype_scan_id = (
                       SELECT MAX(checked_scan.id) FROM provider_scans AS checked_scan
                       WHERE checked_scan.observation_id = scan.observation_id
                         AND checked_scan.snapshot_id = scan.snapshot_id AND checked_scan.provider = 'grype'
                   )
               ))
               AND NOT EXISTS (SELECT 1 FROM advisory_remediations
                   WHERE occurrence_id = occurrence.id AND reopened_evaluation_id IS NULL)
               AND NOT EXISTS (
                   SELECT 1 FROM advisory_remediations AS prior
                   JOIN advisory_evaluations AS reopened ON reopened.id = prior.reopened_evaluation_id
                   WHERE prior.occurrence_id = occurrence.id
                     AND (reopened.scan_id >= scan.id OR reopened.scan_id >= verified.grype_scan_id
                          OR (prior.grype_check_scan_id IS NOT NULL AND verified.grype_scan_id IS NULL))
               )
             ", $returning, "") };
}
pub(super) use remediation_insert_sql;

impl Store {
    pub(super) async fn remediation_candidate(
        &self,
        target: i64,
        occurrence: i64,
    ) -> Result<RemediationCandidate> {
        sqlx::query_as(CANDIDATE_SQL)
            .bind(target)
            .bind(occurrence)
            .fetch_optional(&self.pool)
            .await?
            .context("occurrence requires an unresolved provider match on a deployed inventory")
    }

    pub(super) async fn record_remediation(
        &self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        proof: RemediationProof<'_>,
        routes: &NotificationRoutes,
    ) -> Result<i64> {
        let mut transaction = self.pool.begin().await?;
        // This statement revalidates the affected evidence and selected fixed
        // scan under the write lock after the upstream evidence lookup.
        let id = sqlx::query_scalar(remediation_insert_sql!(
            "snapshot.target_id = head.target_id AND snapshot.digest = head.digest"
        ))
        .bind(proof.package_key)
        .bind(proof.advisory_modified)
        .bind(proof.fixed_purls)
        .bind(candidate.id)
        .bind(candidate.affected_evaluation)
        .bind(scan.id)
        .bind(candidate.affected_observation)
        .bind(candidate.affected_scan)
        .bind(candidate.target_id)
        .bind(proof.checked_grype)
        .fetch_optional(&mut *transaction)
        .await?
        .context("selected scans or affected evidence changed during verification")?;
        super::notifications::queue_remediation(&mut transaction, candidate, id, routes).await?;
        transaction.commit().await?;
        Ok(id)
    }
}

// The caller holds the target's evaluation transaction. Read immutable alias
// evidence only for a package with a current, direct Grype match.
macro_rules! reopen_episodes {
    ($db:ty, $active:expr, $provider:ident, $columns:literal, $target_bind:literal, $scan_bind:literal) => {
        async fn read_osv_aliases(
            transaction: &mut Transaction<'_, $db>,
            evaluation: i64,
        ) -> Result<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>> {
            let (scan_id, report) = sqlx::query_as::<_, (i64, Vec<u8>)>(concat!(
                "SELECT scan_id, report FROM advisory_evaluations WHERE id = ",
                $scan_bind
            ))
            .bind(evaluation)
            .fetch_one(&mut **transaction)
            .await?;
            Ok(crate::correlation::affected_aliases(&report, scan_id))
        }

        pub(super) async fn reopen<'a>(
            transaction: &mut Transaction<'_, $db>,
            target: i64,
            scan: &StoredScan,
            evaluation: i64,
            evidence: &crate::store::lifecycle::EvaluationEvidence<'a>,
        ) -> Result<std::collections::BTreeSet<(&'a str, &'a str)>> {
            let mut reopened = std::collections::BTreeSet::new();
            if scan.provider == crate::grype::NAME
                && scan.provenance.context == "deployed"
                && !evidence.grype_rollbacks.is_empty()
            {
                let mut positives =
                    std::collections::BTreeMap::<String, std::collections::BTreeSet<(&str, &str)>>::new();
                for &(purl, advisory) in evidence.grype_rollbacks {
                    let package = purl.parse::<packageurl::PackageUrl>()?;
                    positives
                        .entry(crate::remediation::package_key(&package))
                        .or_default()
                        .insert((advisory, purl));
                }
                let episodes = sqlx::query_as::<_, (i64, String, String, i64)>(concat!(
                    "SELECT history.id, ",
                    $columns,
                    ", history.affected_evaluation_id
                     FROM advisory_remediations AS history
                     JOIN advisory_occurrences AS occurrence ON occurrence.id = history.occurrence_id
                     JOIN provider_scans AS fixed ON fixed.id = history.fixed_scan_id
                     JOIN provider_scans AS regression ON regression.id = ",
                    $scan_bind,
                    "
                     WHERE occurrence.target_id = ",
                    $target_bind,
                    " AND occurrence.provider = 'OSV'
                       AND occurrence.state <> 'withdrawn' AND history.grype_check_scan_id IS NOT NULL
                       AND history.reopened_evaluation_id IS NULL
                       AND regression.id > fixed.id AND regression.id > history.grype_check_scan_id
                       AND regression.observation_id <> fixed.observation_id
                     ORDER BY history.affected_evaluation_id"
                ))
                .bind(scan.id)
                .bind(target)
                .fetch_all(&mut **transaction)
                .await?;
                let mut cached_evaluation = None;
                let mut aliases = std::collections::BTreeMap::new();
                for (id, purl, advisory, affected) in episodes {
                    let Ok(purl) = purl.parse::<packageurl::PackageUrl>() else { continue };
                    let key = crate::remediation::package_key(&purl);
                    let Some(identities) = positives.get(&key) else {
                        continue;
                    };
                    if !identities.iter().any(|(matched, _)| *matched == advisory) {
                        if cached_evaluation != Some(affected) {
                            aliases = read_osv_aliases(transaction, affected).await?;
                            cached_evaluation = Some(affected);
                        }
                        if !aliases
                            .get(&advisory)
                            .is_some_and(|known| identities.iter().any(|(id, _)| known.contains(*id)))
                        {
                            continue;
                        }
                    }
                    reopen_episode(transaction, id, evaluation, &[]).await?;
                    let known = aliases.get(&advisory).filter(|_| cached_evaluation == Some(affected));
                    reopened.extend(identities.iter().copied().filter(|(matched, _)| {
                        *matched == advisory || known.is_some_and(|aliases| aliases.contains(*matched))
                    }));
                }
            }

            let matches = evidence.matches;
            if !can_reopen(scan, matches) {
                return Ok(reopened);
            }
            let active = sqlx::query_as::<_, (i64, String, String, String, i64)>($active)
                .bind(target)
                .bind(scan.id)
                .bind(scan.provider.$provider())
                .fetch_all(&mut **transaction)
                .await?;
            if active.is_empty() {
                return Ok(reopened);
            }
            let regressed = regressed_matches(&scan.provider, matches);
            let current = if scan.provider == "OSV" {
                read_osv_aliases(transaction, evaluation).await?
            } else {
                Default::default()
            };
            let mut cached_evaluation = None;
            let mut affected_aliases = std::collections::BTreeMap::new();
            for (id, stored_key, purl, advisory, affected) in active {
                let key = if scan.provider == "OSV" {
                    let Ok(purl) = purl.parse::<packageurl::PackageUrl>() else { continue };
                    crate::remediation::package_key(&purl)
                } else {
                    stored_key
                };
                let Some(positives) = regressed.get(&key) else { continue };
                if scan.provider == "OSV" && cached_evaluation != Some(affected) {
                    affected_aliases = read_osv_aliases(transaction, affected).await?;
                    cached_evaluation = Some(affected);
                }
                let known = affected_aliases.get(&advisory);
                let regressions: Vec<_> = positives.iter().copied().filter(|(matched, _)| {
                    *matched == advisory
                        || known.is_some_and(|aliases| aliases.contains(*matched))
                        || current.get(*matched).is_some_and(|aliases| {
                            aliases.contains(&advisory)
                                || crate::store::remediation::shares_unique_cve(&advisory, known, matched, aliases)
                        })
                }).collect();
                if !regressions.is_empty() {
                    reopen_episode(transaction, id, evaluation, &regressions).await?;
                    reopened.extend(regressions);
                }
            }
            Ok(reopened)
        }
    };
}
pub(super) use reopen_episodes;

pub(super) fn shares_unique_cve(
    former: &str,
    former_aliases: Option<&std::collections::BTreeSet<String>>,
    current: &str,
    current_aliases: &std::collections::BTreeSet<String>,
) -> bool {
    fn unique<'a>(id: &'a str, aliases: impl Iterator<Item = &'a String>) -> Option<&'a str> {
        let mut cves = std::iter::once(id)
            .chain(aliases.map(String::as_str))
            .filter(|id| crate::providers::is_cve(id));
        let cve = cves.next()?;
        cves.all(|other| other == cve).then_some(cve)
    }
    unique(former, former_aliases.into_iter().flatten())
        .is_some_and(|cve| Some(cve) == unique(current, current_aliases.iter()))
}

reopen_episodes!(
    Sqlite,
    ACTIVE_SQL,
    as_str,
    "occurrence.purl, occurrence.advisory_id",
    "?",
    "?"
);

async fn reopen_episode(
    connection: &mut SqliteConnection,
    id: i64,
    evaluation: i64,
    regressions: &[(&str, &str)],
) -> Result<()> {
    sqlx::query("UPDATE advisory_remediations SET reopened_evaluation_id = ? WHERE id = ?")
        .bind(evaluation)
        .bind(id)
        .execute(&mut *connection)
        .await?;
    // Rearm the original occurrence and any current matches for this
    // regression. Previous deliveries remain in the outbox.
    sqlx::query(
        "DELETE FROM notification_watermarks WHERE occurrence_id IN (
            SELECT occurrence_id FROM advisory_remediations WHERE id = ?
            UNION ALL
            SELECT observed.id FROM advisory_occurrences AS observed
            JOIN advisory_remediations AS history ON history.id = ?
            JOIN advisory_occurrences AS previous ON previous.id = history.occurrence_id
            JOIN json_each(?) AS packages ON json_extract(packages.value, '$[0]') = observed.advisory_id
                AND json_extract(packages.value, '$[1]') = observed.purl
            WHERE observed.target_id = previous.target_id AND observed.provider = previous.provider
              AND observed.last_match_evaluation_id = ?
        )",
    )
    .bind(id)
    .bind(id)
    .bind(serde_json::to_string(regressions)?)
    .bind(evaluation)
    .execute(connection)
    .await?;
    Ok(())
}

#[cfg(test)]
impl RemediationCandidate {
    pub fn fixture() -> Self {
        Self {
            id: 1,
            target_id: 1,
            purl: "pkg:npm/example@1.0.0".into(),
            advisory_id: "FIXTURE-1".into(),
            provider: "OSV".into(),
            affected_report: None,
            affected_evaluation: 1,
            affected_observation: 1,
            affected_scan: 1,
        }
    }
}

macro_rules! candidate_sql {
    ($identity:literal, $p1:literal, $p2:literal) => { concat!("SELECT occurrence.id, occurrence.target_id, ", $identity, ",
                    CASE WHEN occurrence.provider = 'grype' THEN scan.report ELSE NULL END AS affected_report,
                    evaluation.id AS affected_evaluation, observation.id AS affected_observation,
                    scan.id AS affected_scan
             FROM advisory_occurrences AS occurrence
             JOIN advisory_evaluations AS evaluation ON evaluation.id = occurrence.last_match_evaluation_id
             JOIN provider_scans AS scan ON scan.id = evaluation.scan_id
             JOIN inventory_observations AS observation ON observation.id = scan.observation_id
             WHERE occurrence.target_id = ", $p1, " AND occurrence.id = ", $p2, "
               AND occurrence.provider IN ('OSV', 'grype') AND occurrence.state <> 'withdrawn'
               AND observation.context = 'deployed'
               AND NOT EXISTS (SELECT 1 FROM advisory_remediations
                               WHERE occurrence_id = occurrence.id AND reopened_evaluation_id IS NULL)") };
}
pub(super) const CANDIDATE_SQL: &str = candidate_sql!(
    "occurrence.purl, occurrence.advisory_id, occurrence.provider",
    "$1",
    "$2"
);
pub(super) const MYSQL_CANDIDATE_SQL: &str = candidate_sql!(
    "CONVERT(occurrence.purl USING utf8mb4) AS purl, CONVERT(occurrence.advisory_id USING utf8mb4) AS advisory_id, CONVERT(occurrence.provider USING utf8mb4) AS provider",
    "?",
    "?"
);

macro_rules! history_sql {
    ($projection:literal, $p1:literal, $p2:literal, $p3:literal, $predicate:literal, $limit:literal) => {
        concat!(
            "SELECT ",
            $projection,
            " FROM advisory_remediations AS history
         JOIN advisory_occurrences AS occurrence ON occurrence.id = history.occurrence_id
         JOIN provider_scans AS fixed ON fixed.id = history.fixed_scan_id
         WHERE occurrence.target_id = ",
            $p1,
            " AND occurrence.id = ",
            $p2,
            " AND history.id ",
            $predicate,
            $p3,
            " ORDER BY history.id LIMIT ",
            $limit
        )
    };
}
macro_rules! remediation_history_sql {
    (mysql, $predicate:literal, $limit:literal) => {
        history_sql!(
            "history.id, history.occurrence_id, CONVERT(occurrence.provider USING utf8mb4) AS provider,
             CONVERT(occurrence.purl USING utf8mb4) AS affected_purl, CONVERT(occurrence.advisory_id USING utf8mb4) AS advisory_id,
             history.affected_evaluation_id, history.fixed_scan_id, fixed.observation_id AS fixed_observation_id,
             history.grype_check_scan_id, history.advisory_modified, history.fixed_purls,
             CONCAT(LEFT(DATE_FORMAT(history.resolved_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS resolved_at, history.reopened_evaluation_id",
            "?", "?", "?", $predicate, $limit
        )
    };
    ($predicate:literal, $limit:literal) => {
        history_sql!(
            "history.*, occurrence.provider, occurrence.purl AS affected_purl, occurrence.advisory_id,
             fixed.observation_id AS fixed_observation_id",
            "$1", "$2", "$3", $predicate, $limit
        )
    };
}

macro_rules! active_sql {
    ($coordinates:literal, $p1:literal, $p2:literal, $p3:literal) => {
        concat!(
            "SELECT history.id, history.package_key, ",
            $coordinates,
            ", history.affected_evaluation_id
         FROM advisory_occurrences AS occurrence
         JOIN advisory_remediations AS history ON history.occurrence_id = occurrence.id
         WHERE occurrence.target_id = ",
            $p1,
            " AND history.reopened_evaluation_id IS NULL AND history.fixed_scan_id < ",
            $p2,
            " AND occurrence.provider = ",
            $p3,
            " ORDER BY history.affected_evaluation_id"
        )
    };
}
pub(super) const ACTIVE_SQL: &str =
    active_sql!("occurrence.purl, occurrence.advisory_id", "$1", "$2", "$3");
pub(super) const MYSQL_ACTIVE_SQL: &str = active_sql!(
    "CONVERT(occurrence.purl USING utf8mb4), CONVERT(occurrence.advisory_id USING utf8mb4)",
    "?",
    "?",
    "?"
);

pub(super) fn can_reopen(scan: &StoredScan, matches: &[OccurrenceUpdate<'_>]) -> bool {
    !matches.is_empty()
        && matches!(scan.provider.as_str(), "OSV" | crate::grype::NAME)
        && scan.provenance.context == "deployed"
}

pub(super) fn regressed_matches<'a>(
    provider: &str,
    matches: &[OccurrenceUpdate<'a>],
) -> BTreeMap<String, Vec<(&'a str, &'a str)>> {
    let mut regressed = BTreeMap::<_, Vec<_>>::new();
    for matched in matches.iter().filter(|matched| !matched.withdrawn) {
        if let Ok(purl) = matched.purl.parse::<PackageUrl>() {
            let key = if provider == crate::grype::NAME {
                let Some(key) = crate::grype_remediation::dpkg_package_key(&purl) else {
                    continue;
                };
                key
            } else {
                package_key(&purl)
            };
            regressed
                .entry(key)
                .or_default()
                .push((matched.advisory_id, matched.purl));
        }
    }
    regressed
}

fn render_history(
    target: i64,
    occurrence: i64,
    mut rows: Vec<Remediation>,
) -> Result<serde_json::Value> {
    let next_after = super::page_cursor(&mut rows, 100, |row| row.id);
    let rows = rows
        .into_iter()
        .map(|row| {
            let mut object = serde_json::to_value(&row)?;
            object["fixed_purls"] = serde_json::from_slice(&row.fixed_purls)?;
            Ok(object)
        })
        .collect::<Result<Vec<serde_json::Value>>>()?;
    Ok(
        serde_json::json!({ "target": target, "occurrence": occurrence, "remediations": rows, "next_after": next_after }),
    )
}

impl super::advisory::AdvisoryStore<'_> {
    pub async fn remediation_candidate(
        self,
        target: i64,
        occurrence: i64,
    ) -> Result<RemediationCandidate> {
        with_store!(
            self,
            store,
            store.remediation_candidate(target, occurrence).await
        )
    }

    pub async fn record_remediation(
        self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        proof: RemediationProof<'_>,
        routes: &NotificationRoutes,
    ) -> Result<i64> {
        with_store!(
            self,
            store,
            store
                .record_remediation(candidate, scan, proof, routes)
                .await
        )
    }

    pub async fn remediation_history(
        self,
        target: i64,
        occurrence: i64,
        after: i64,
    ) -> Result<serde_json::Value> {
        self.remediation_history_selection(target, occurrence, after, false)
            .await
    }

    pub async fn remediation_verification(
        self,
        target: i64,
        occurrence: i64,
        verification: i64,
    ) -> Result<serde_json::Value> {
        self.remediation_history_selection(target, occurrence, verification, true)
            .await
    }

    async fn remediation_history_selection(
        self,
        target: i64,
        occurrence: i64,
        selector: i64,
        exact: bool,
    ) -> Result<serde_json::Value> {
        let sql = match (self, exact) {
            (Self::Mysql(_), false) => remediation_history_sql!(mysql, "> ", "101"),
            (Self::Mysql(_), true) => remediation_history_sql!(mysql, "= ", "1"),
            (Self::Sqlite(_) | Self::Postgres(_), false) => remediation_history_sql!("> ", "101"),
            (Self::Sqlite(_) | Self::Postgres(_), true) => remediation_history_sql!("= ", "1"),
        };
        let rows = with_store!(
            self,
            store,
            sqlx::query_as(sql)
                .bind(target)
                .bind(occurrence)
                .bind(selector)
                .fetch_all(&store.pool)
                .await?
        );
        render_history(target, occurrence, rows)
    }
}

// Exercise stale-write, evidence, and routing guarantees across database
// profiles. Reopen persistence before retrying a claimed delivery.
#[cfg(test)]
macro_rules! exercise_remediation {
    ($store:expr, $placeholder:literal, $reopen:expr) => {{
        use crate::store::{
            InventoryContext, InventoryOrigin, Snapshot, StoredScan, advisory::AdvisoryStore,
            lifecycle::{EvaluationEvidence, OccurrenceUpdate, RoutingEvidence},
                notifications::{schedule_delivery_retry, verify_reopened_retry},
            remediation::RemediationProof,
        };

    async fn scan(store: AdvisoryStore<'_>, snapshot: &Snapshot) -> Result<StoredScan> {
        let target = snapshot.target_id;
        let previous = store.latest_osv_scan_id(snapshot.provenance.id).await?;
        store.record_osv_scan(snapshot, previous, b"{}", None)
            .await?;
        store
            .latest_scan(target, Some("OSV"))
            .await?
            .context("fixture scan was not saved")
    }

        let store = $store;
        let target = store
            .add_target("remediation", "fixture:remediation", Some("quality"))
            .await?
            .id;
        let advisory = AdvisoryStore::from(store);
        let routes = toml::from_str("[quality]\nverified_remediation = ['confirmation', 'confirmation']")?;
        let create = async |bytes: &[u8], context| {
            store
                .import_inventory(target, bytes, 1, InventoryOrigin::Import, context)
                .await
        };
        let affected = create(b"affected", InventoryContext::Deployed).await?;
        let observed = scan(advisory, &affected).await?;
        let matches = [OccurrenceUpdate {
            purl: "pkg:nuget/Fixture.Library@1.0.0",
            advisory_id: "FIXTURE-1",
            withdrawn: false,
        }];
        let evaluate = async |report: &StoredScan, updates: &[OccurrenceUpdate<'_>]| {
            let report_json = serde_json::to_vec(&serde_json::json!({
                "provider":"OSV", "scan_id":report.id, "advisories":[{
                    "advisory":{"id":"FIXTURE-1","aliases":["FIXTURE-ALIAS"],"withdrawn":null}
                }]
            }))?;
            advisory
                .record_evaluation(
                    target,
                    report,
                    0,
                    &report_json,
                    EvaluationEvidence {
                        grype_rollbacks: &[],
                        matches: updates,
                        queried_purls: None,
                        routing: None,
                    },
                    None,
                )
                .await
        };
        let initial = evaluate(&observed, &matches).await?;
        let occurrence: i64 =
            crate::evaluation::lifecycle(advisory, target, 0, 1, false).await?["occurrences"][0]["id"].as_i64().context("fixture occurrence was not saved")?;
        let candidate = store.remediation_candidate(target, occurrence).await?;
        let fixed = create(b"fixed", InventoryContext::Deployed).await?;
        let stale = scan(advisory, &fixed).await?;
        let current = scan(advisory, &fixed).await?;
        let key = "nuget:0:Fixture.Library";
        let proof = |checked_grype| RemediationProof {
            package_key: key,
            advisory_modified: "2026-12-04T00:00:00Z",
            fixed_purls: br#"["pkg:nuget/fixture.library@1.1.0"]"#,
            checked_grype,
        };
        assert!(
            store
                .record_remediation(&candidate, &stale, proof(None ), &routes)
                .await
                .is_err()
        );
        let prior_grype = advisory.record_scan(&affected, crate::grype::NAME, b"{}").await?;
        let superseded_grype = advisory.record_scan(&fixed, crate::grype::NAME, b"{}").await?;
        let checked_grype = advisory.record_scan(&fixed, crate::grype::NAME, b"{}").await?;
        for rejected in [current.id, prior_grype, superseded_grype] {
            assert!(
                store
                    .record_remediation(&candidate, &current, proof(Some(rejected) ), &routes)
                    .await
                    .is_err()
            );
        }
        assert!(advisory.notification_deliveries(initial).await?.is_empty());
        let (left, right) = tokio::join!(
            store.record_remediation(&candidate, &current, proof(Some(checked_grype)), &routes),
            store.record_remediation(&candidate, &current, proof(Some(checked_grype)), &routes),
        );
        assert_ne!(left.is_ok(), right.is_ok());
        let resolved = left.or(right)?;
        let deliveries = advisory.notification_deliveries(initial).await?;
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].remediation_id, Some(resolved));
        let (now, claim) = schedule_delivery_retry(advisory, &deliveries[0]).await?;
        let restarted = ($reopen).await?;
        verify_reopened_retry(AdvisoryStore::from(&restarted), now, &claim).await?;
        let destinations = ["confirmation".into()];
        let manual = advisory.enqueue_notification(initial, &destinations, now + 123).await?;
        assert_ne!(manual, [claim.id]);
        assert_eq!(advisory.enqueue_notification(initial, &destinations, now + 124).await?, manual);
        let minimum = async |packages| {
            crate::store::exposure::confirmed(advisory, "FIXTURE-1", target, &current, &packages)
                .await
                .minimum
                .context("fixture project exposure was unavailable")
        };
        let exact = minimum([matches[0].purl].into()).await?;
        let another_package = minimum([matches[0].purl, "pkg:nuget/other@1.0.0"].into()).await?;
        assert_eq!(another_package, exact + 1);
        assert!(
            store
                .record_remediation(&candidate, &current, proof(None ), &routes)
                .await
                .is_err()
        );

        sqlx::query(concat!("INSERT INTO notification_watermarks (occurrence_id, destination, urgent_priority) VALUES (", $placeholder, ", 'fixture', 1)"))
            .bind(occurrence)
            .execute(&store.pool)
            .await?;

        for (bytes, context, selector, should_reopen) in [
            (b"declared".as_slice(), InventoryContext::Declared, "pkg:nuget/fixture.library@0.9.0", false),
            (b"other-package".as_slice(), InventoryContext::Deployed, "pkg:nuget/other@0.9.0", false),
            (b"affected".as_slice(), InventoryContext::Deployed, "pkg:nuget/fixture.library@0.9.0", true),
        ] {
            let snapshot = create(bytes, context).await?;
            let report = scan(advisory, &snapshot).await?;
            let evaluation = evaluate(&report, &[OccurrenceUpdate {
                purl: selector, advisory_id:"FIXTURE-ALIAS", withdrawn:false,
            }]).await?;
            let history = advisory.remediation_history(target, occurrence, 0).await?;
            let reopened = &history["remediations"][0]["reopened_evaluation_id"];
            let portfolio = advisory.portfolio_remediations(&[target]).await?;
            let episode = portfolio.iter().find(|record| record.id == resolved).unwrap();
            assert_eq!(episode.reopened_evaluation, should_reopen.then_some(evaluation));
            assert_eq!(episode.reopened_at.is_some(), should_reopen);
            assert_eq!(history["remediations"][0]["grype_check_scan_id"], checked_grype);
            let watermark: i64 = sqlx::query_scalar(concat!(
                "SELECT COUNT(*) FROM notification_watermarks WHERE occurrence_id = ", $placeholder,
            ))
            .bind(occurrence)
            .fetch_one(&store.pool)
            .await?;
            assert_eq!(watermark, i64::from(!should_reopen));
            let status = if should_reopen { "reopened" } else { "resolved" };
            let view = crate::evaluation::lifecycle(advisory, target, 0, 1, false).await?;
            assert_eq!(view["occurrences"][0]["remediation_status"], status);
            if should_reopen {
                assert_eq!(history["remediations"][0]["id"], resolved);
                assert_eq!(
                    history["remediations"][0]["reopened_evaluation_id"],
                    evaluation
                );
                assert_eq!(
                    history["remediations"][0]["affected_evaluation_id"],
                    initial
                );
                assert_eq!(
                    history["remediations"][0]["fixed_purls"],
                    serde_json::json!(["pkg:nuget/fixture.library@1.1.0"])
                );
            } else {
                assert!(reopened.is_null());
            }
        }
        let purl = matches[0].purl;
        let sbom = serde_json::to_vec(&serde_json::json!({
            "bomFormat":"CycloneDX", "specVersion":"1.6", "version":1,
            "components":[{"type":"library","name":"Fixture.Library","version":"1.0.0","purl":purl}]
        }))?;
        let affected = create(&sbom, InventoryContext::Deployed).await?;
        let observed = scan(advisory, &affected).await?;
        let alias = "CVE-2026-10000";
        let report = serde_json::to_vec(&serde_json::json!({
            "provider":"OSV", "scan_id":observed.id, "advisories":[
                {"advisory":{"id":"FIXTURE-1","aliases":[alias],"withdrawn":null}}
            ]
        }))?;
        advisory
            .record_evaluation(
                target,
                &observed,
                0,
                &report,
                EvaluationEvidence {
                    matches: &matches,
                    grype_rollbacks: &[],
                    queried_purls: None,
                    routing: None,
                },
                None,
            )
            .await?;
        let candidate = store.remediation_candidate(target, occurrence).await?;
        let fixed = create(b"fixed", InventoryContext::Deployed).await?;
        let fixed_scan = scan(advisory, &fixed).await?;
        let checked = advisory
            .record_scan(&fixed, crate::grype::NAME, b"{}")
            .await?;
        let guarded = store
            .record_remediation(&candidate, &fixed_scan, proof(Some(checked) ), &routes)
            .await?;

        for (context, id, match_type, version, reopen) in [
            (
                InventoryContext::Declared,
                alias,
                "exact-direct-match",
                "1.0.0",
                false,
            ),
            (
                InventoryContext::Deployed,
                alias,
                "cpe-match",
                "1.0.0",
                false,
            ),
            (
                InventoryContext::Deployed,
                "CVE-2026-10001",
                "exact-direct-match",
                "1.0.0",
                false,
            ),
            (
                InventoryContext::Deployed,
                alias,
                "exact-direct-match",
                "1.0.1",
                false,
            ),
            (
                InventoryContext::Deployed,
                alias,
                "exact-direct-match",
                "1.0.0",
                true,
            ),
        ] {
            let regression_purl = if reopen { "pkg:nuget/fixture.library@0.9.0" } else { purl };
            let version = if reopen { "0.9.0" } else { version };
            let name = if reopen { "fixture.library" } else { "Fixture.Library" };
            let deployed = if reopen {
                serde_json::to_vec(&serde_json::json!({
                    "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                    "components":[{"type":"library","name":name,"version":version,"purl":regression_purl}]
                }))?
            } else {
                sbom.clone()
            };
            let snapshot = create(&deployed, context).await?;
            let now: chrono::DateTime<chrono::Utc> = std::time::SystemTime::now().into();
            let raw = serde_json::to_vec(&serde_json::json!({
                "status":"provider_report", "provider_report":{
                    "provider":"grype","provider_version":"test",
                    "database":{"schema_version":"v6","built":now.to_rfc3339()},
                    "coverage":{"inventory_components":1,"provider_matches":1,"provider_ignored_matches":0},
                    "findings":[{
                        "vulnerability":{"id":id,"namespace":"github:language:dotnet","severity":"High",
                            "fix":{"state":"fixed","versions":["1.1.0"]}},
                        "artifact":{"name":name,"version":version,"type":"dotnet","purl":regression_purl},
                        "match_types":[match_type]
                    }]
                }
            }))?;
            advisory
                .record_scan(&snapshot, crate::grype::NAME, &raw)
                .await?;
            let evaluation = crate::grype_remediation::evaluate_scan(advisory, target, None).await?;
            let rows = advisory
                .remediation_history(target, occurrence, resolved)
                .await?;
            let episode = &rows["remediations"][0];
            assert_eq!(episode["id"], guarded);
            if reopen {
                assert_eq!(
                    episode["reopened_evaluation_id"].as_i64(),
                    Some(evaluation.evaluation_id)
                );
            } else {
                assert!(episode["reopened_evaluation_id"].is_null());
            }
        }
        let reported_again = create(&sbom, InventoryContext::Deployed).await?;
        let osv_scan = scan(advisory, &reported_again).await?;
        let unrelated = "FIXTURE-UNRELATED";
        let routed_matches = [matches[0].advisory_id, unrelated].map(|advisory_id| OccurrenceUpdate {
            purl,
            advisory_id,
            withdrawn: false,
        });
        let urgent_routes = toml::from_str("[quality]\np1 = ['fixture']")?;
        let publish_urgent = async |rank| {
            let priorities = std::collections::BTreeMap::from([
                (matches[0].advisory_id, std::collections::BTreeMap::from([(purl, rank)])),
                (unrelated, std::collections::BTreeMap::from([(purl, 1)])),
            ]);
            let previous = advisory.evaluation_generation(osv_scan.id).await?;
            advisory.record_evaluation(
                target, &osv_scan, previous, b"{}",
                EvaluationEvidence {
                    matches: &routed_matches,
                    grype_rollbacks: &[],
                    queried_purls: None,
                    routing: Some(RoutingEvidence { routes: &urgent_routes, priorities: Some(&priorities) }),
                },
                None,
            ).await
        };
        let followup = publish_urgent(1).await?;
        let deliveries = advisory.notification_deliveries(followup).await?;
        assert_eq!(deliveries.len(), 1);
        let reported = advisory.notification_changes(deliveries[0].id).await?.unwrap();
        assert_eq!(reported.len(), 2);
        let reasons = |id| reported.iter().find(|change| change.advisory == id)
            .map(|change| serde_json::to_value(&change.reasons))
            .transpose();
        assert_eq!(reasons(matches[0].advisory_id)?, Some(serde_json::json!(["reopened"])));
        assert_eq!(reasons(unrelated)?, Some(serde_json::json!(["discovered"])));
        let unchanged = publish_urgent(1).await?;
        assert!(advisory.notification_deliveries(unchanged).await?.is_empty());
        let promoted = publish_urgent(2).await?;
        let deliveries = advisory.notification_deliveries(promoted).await?;
        assert_eq!(deliveries.len(), 1);
        assert_eq!(deliveries[0].urgent_priority, Some(2));
        let promoted = advisory.notification_changes(deliveries[0].id).await?.unwrap();
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].advisory, matches[0].advisory_id);
        assert_eq!(serde_json::to_value(&promoted[0].reasons)?, serde_json::json!(["priority_escalated"]));

        let candidate = store.remediation_candidate(target, occurrence).await?;
        let fixed_again = create(b"fixed", InventoryContext::Deployed).await?;
        let fixed_scan = scan(advisory, &fixed_again).await?;
        assert!(
            store
                .record_remediation(&candidate, &fixed_scan, proof(Some(checked) ), &routes)
                .await
                .is_err()
        );
        assert!(store.record_remediation(&candidate, &fixed_scan, proof(None ), &routes).await.is_err());
        let fresh_check = advisory
            .record_scan(&fixed_again, crate::grype::NAME, b"{}")
            .await?;
        let verified_again = store
            .record_remediation(&candidate, &fixed_scan, proof(Some(fresh_check)), &routes)
            .await?;
        assert_ne!(verified_again, guarded);
        let ids: Vec<i64> = sqlx::query_scalar(concat!(
            "SELECT remediation_id FROM notification_deliveries WHERE evaluation_id IN
             (SELECT e.id FROM advisory_evaluations e
             JOIN provider_scans s ON s.id = e.scan_id JOIN inventory_snapshots i ON i.id = s.snapshot_id
             WHERE i.target_id = ", $placeholder, ") AND remediation_id IS NOT NULL ORDER BY remediation_id"
        )).bind(target).fetch_all(&store.pool).await?;
        assert_eq!(ids, [resolved, guarded, verified_again]);

        assert!(
            advisory.remediation_history(target + 1, occurrence, 0).await?["remediations"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        Ok(())
    }};
}

#[cfg(test)]
pub(super) use exercise_remediation;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_cve_reopens_only_when_both_records_identify_one_cve() {
        use std::collections::BTreeSet;
        let first = BTreeSet::from(["CVE-2099-1000".to_owned()]);
        let second = BTreeSet::from(["CVE-2099-1000".to_owned(), "CVE-2099-1001".to_owned()]);
        assert!(shares_unique_cve("TEST-1", Some(&first), "TEST-2", &first));
        assert!(!shares_unique_cve(
            "TEST-1",
            Some(&first),
            "TEST-2",
            &second
        ));
        assert!(!shares_unique_cve(
            "CVE-2099-1001",
            Some(&first),
            "TEST-2",
            &first
        ));
    }

    #[tokio::test]
    async fn sqlite_remediation_fences_stale_scans_and_reopens_on_deployed_matches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("remediation.db")).await?;
        exercise_remediation!(&store, "?", Store::open(&dir.path().join("remediation.db")))
    }
}
