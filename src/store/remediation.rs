use std::collections::BTreeMap;

use anyhow::{Context, Result};
use packageurl::PackageUrl;
use serde::Serialize;
use sqlx::{Sqlite, SqliteConnection, Transaction};

use super::{Store, StoredScan, lifecycle::OccurrenceUpdate};
use crate::remediation::package_key;

#[derive(sqlx::FromRow)]
pub struct RemediationCandidate {
    pub(super) id: i64,
    pub(super) target_id: i64,
    pub purl: String,
    pub advisory_id: String,
    pub provider: String,
    pub affected_report: Option<Vec<u8>>,
    pub(super) affected_evaluation: i64,
    pub affected_observation: i64,
    pub affected_scan: i64,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct Remediation {
    pub id: i64,
    pub occurrence_id: i64,
    provider: String,
    affected_evaluation_id: i64,
    fixed_scan_id: i64,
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
    pub async fn remediation_candidate(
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

    pub async fn record_remediation(
        &self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        key: &str,
        advisory_modified: &str,
        fixed_purls: &[u8],
        checked_grype: Option<i64>,
    ) -> Result<i64> {
        // This statement revalidates the affected evidence and selected fixed
        // scan under the write lock after the upstream evidence lookup.
        sqlx::query_scalar(remediation_insert_sql!(
            "snapshot.target_id = head.target_id AND snapshot.digest = head.digest"
        ))
        .bind(key)
        .bind(advisory_modified)
        .bind(fixed_purls)
        .bind(candidate.id)
        .bind(candidate.affected_evaluation)
        .bind(scan.id)
        .bind(candidate.affected_observation)
        .bind(candidate.affected_scan)
        .bind(candidate.target_id)
        .bind(checked_grype)
        .fetch_optional(&self.pool)
        .await?
        .context("selected scans or affected evidence changed during verification")
    }

    pub async fn remediation_history(
        &self,
        target: i64,
        occurrence: i64,
        after: i64,
    ) -> Result<serde_json::Value> {
        let rows = history(&self.pool, target, occurrence, after).await?;
        render_history(target, occurrence, rows)
    }
}

async fn history(
    pool: &sqlx::SqlitePool,
    target: i64,
    occurrence: i64,
    after: i64,
) -> Result<Vec<Remediation>> {
    Ok(sqlx::query_as(HISTORY_SQL)
        .bind(target)
        .bind(occurrence)
        .bind(after)
        .fetch_all(pool)
        .await?)
}

// The caller holds the target's evaluation transaction. Read immutable alias
// evidence only for a package with a current, direct Grype match.
macro_rules! reopen_guarded {
    ($transaction:expr, $target:expr, $scan:expr, $evaluation:expr, $matches:expr,
     $columns:literal, $target_bind:literal, $scan_bind:literal, $evaluation_bind:literal) => {{
        if $scan.provider == crate::grype::NAME
            && $scan.provenance.context == "deployed"
            && !$matches.is_empty()
        {
            let mut positives =
                std::collections::BTreeMap::<String, std::collections::BTreeSet<&str>>::new();
            for &(purl, advisory) in $matches {
                let package = purl.parse::<packageurl::PackageUrl>()?;
                positives
                    .entry(crate::remediation::package_key(&package))
                    .or_default()
                    .insert(advisory);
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
            .bind($scan.id)
            .bind($target)
            .fetch_all(&mut **$transaction)
            .await?;
            let mut cached_evaluation = None;
            let mut aliases = std::collections::BTreeMap::new();
            for (id, key, advisory, affected) in episodes {
                let Some(identities) = positives.get(&key) else {
                    continue;
                };
                if !identities.contains(advisory.as_str()) {
                    if cached_evaluation != Some(affected) {
                        let (scan_id, report) = sqlx::query_as::<_, (i64, Vec<u8>)>(concat!(
                            "SELECT scan_id, report FROM advisory_evaluations WHERE id = ",
                            $evaluation_bind
                        ))
                        .bind(affected)
                        .fetch_one(&mut **$transaction)
                        .await?;
                        aliases = crate::correlation::affected_aliases(&report, scan_id);
                        cached_evaluation = Some(affected);
                    }
                    if !aliases
                        .get(&advisory)
                        .is_some_and(|known| identities.iter().any(|id| known.contains(*id)))
                    {
                        continue;
                    }
                }
                reopen_episode($transaction, id, $evaluation, &[]).await?;
            }
        }
    }};
}
pub(super) use reopen_guarded;

pub(super) async fn reopen(
    transaction: &mut Transaction<'_, Sqlite>,
    target: i64,
    scan: &StoredScan,
    evaluation: i64,
    evidence: &crate::store::lifecycle::EvaluationEvidence<'_>,
) -> Result<()> {
    crate::store::remediation::reopen_guarded!(
        transaction,
        target,
        scan,
        evaluation,
        evidence.grype_rollbacks,
        "history.package_key, occurrence.advisory_id",
        "?",
        "?",
        "?"
    );
    let matches = evidence.matches;
    if !can_reopen(scan, matches) {
        return Ok(());
    }
    let active = sqlx::query_as::<_, (i64, String, String)>(ACTIVE_SQL)
        .bind(target)
        .bind(scan.id)
        .bind(&scan.provider)
        .fetch_all(&mut **transaction)
        .await?;
    if active.is_empty() {
        return Ok(());
    }
    let regressed = regressed_matches(&scan.provider, matches);
    for (id, key, advisory) in active {
        if let Some(purls) = regressed.get(&(key, advisory.as_str())) {
            reopen_episode(transaction, id, evaluation, purls).await?;
        }
    }
    Ok(())
}

async fn reopen_episode(
    connection: &mut SqliteConnection,
    id: i64,
    evaluation: i64,
    purls: &[&str],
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
            JOIN json_each(?) AS packages ON packages.value = observed.purl
            WHERE observed.target_id = previous.target_id AND observed.provider = previous.provider
              AND observed.advisory_id = previous.advisory_id AND observed.last_match_evaluation_id = ?
        )",
    )
    .bind(id)
    .bind(id)
    .bind(serde_json::to_string(purls)?)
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
    ($projection:literal, $p1:literal, $p2:literal, $p3:literal) => {
        concat!(
            "SELECT ",
            $projection,
            " FROM advisory_remediations AS history
         JOIN advisory_occurrences AS occurrence ON occurrence.id = history.occurrence_id
         WHERE occurrence.target_id = ",
            $p1,
            " AND occurrence.id = ",
            $p2,
            " AND history.id > ",
            $p3,
            "
         ORDER BY history.id LIMIT 101"
        )
    };
}
pub(super) const HISTORY_SQL: &str =
    history_sql!("history.*, occurrence.provider", "$1", "$2", "$3");
pub(super) const MYSQL_HISTORY_SQL: &str = history_sql!(
    "history.id, history.occurrence_id, CONVERT(occurrence.provider USING utf8mb4) AS provider, history.affected_evaluation_id, history.fixed_scan_id, history.grype_check_scan_id, history.advisory_modified, history.fixed_purls, CONCAT(LEFT(DATE_FORMAT(history.resolved_at, '%Y-%m-%dT%H:%i:%s.%f'), 23), 'Z') AS resolved_at, history.reopened_evaluation_id",
    "?",
    "?",
    "?"
);

macro_rules! active_sql {
    ($advisory:literal, $p1:literal, $p2:literal, $p3:literal) => {
        concat!(
            "SELECT history.id, history.package_key, ",
            $advisory,
            "
         FROM advisory_occurrences AS occurrence
         JOIN advisory_remediations AS history ON history.occurrence_id = occurrence.id
         WHERE occurrence.target_id = ",
            $p1,
            " AND history.reopened_evaluation_id IS NULL AND history.fixed_scan_id < ",
            $p2,
            " AND occurrence.provider = ",
            $p3
        )
    };
}
pub(super) const ACTIVE_SQL: &str = active_sql!("occurrence.advisory_id", "$1", "$2", "$3");
pub(super) const MYSQL_ACTIVE_SQL: &str = active_sql!(
    "CONVERT(occurrence.advisory_id USING utf8mb4)",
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
) -> BTreeMap<(String, &'a str), Vec<&'a str>> {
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
                .entry((key, matched.advisory_id))
                .or_default()
                .push(matched.purl);
        }
    }
    regressed
}

pub(super) fn render_history(
    target: i64,
    occurrence: i64,
    mut rows: Vec<Remediation>,
) -> Result<serde_json::Value> {
    let next_after = (rows.len() == 101).then(|| rows[99].id);
    rows.truncate(100);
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
        match self {
            Self::Sqlite(store) => store.remediation_candidate(target, occurrence).await,
            Self::Postgres(store) => store.remediation_candidate(target, occurrence).await,
            Self::Mysql(store) => store.remediation_candidate(target, occurrence).await,
        }
    }

    pub async fn record_remediation(
        self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        key: &str,
        advisory_modified: &str,
        fixed_purls: &[u8],
    ) -> Result<i64> {
        self.record_remediation_with_check(
            candidate,
            scan,
            key,
            advisory_modified,
            fixed_purls,
            None,
        )
        .await
    }

    pub async fn record_remediation_with_check(
        self,
        candidate: &RemediationCandidate,
        scan: &StoredScan,
        key: &str,
        advisory_modified: &str,
        fixed_purls: &[u8],
        checked_grype: Option<i64>,
    ) -> Result<i64> {
        match self {
            Self::Sqlite(store) => {
                store
                    .record_remediation(
                        candidate,
                        scan,
                        key,
                        advisory_modified,
                        fixed_purls,
                        checked_grype,
                    )
                    .await
            }
            Self::Postgres(store) => {
                store
                    .record_remediation(
                        candidate,
                        scan,
                        key,
                        advisory_modified,
                        fixed_purls,
                        checked_grype,
                    )
                    .await
            }
            Self::Mysql(store) => {
                store
                    .record_remediation(
                        candidate,
                        scan,
                        key,
                        advisory_modified,
                        fixed_purls,
                        checked_grype,
                    )
                    .await
            }
        }
    }

    pub async fn remediation_history(
        self,
        target: i64,
        occurrence: i64,
        after: i64,
    ) -> Result<serde_json::Value> {
        match self {
            Self::Sqlite(store) => store.remediation_history(target, occurrence, after).await,
            Self::Postgres(store) => store.remediation_history(target, occurrence, after).await,
            Self::Mysql(store) => store.remediation_history(target, occurrence, after).await,
        }
    }
}

// Exercise stale-write, evidence, and routing guarantees across database
// profiles. The bind marker is the only dialect difference.
#[cfg(test)]
macro_rules! exercise_remediation {
    ($store:expr, $placeholder:literal) => {{
        use crate::store::{
            InventoryContext, InventoryOrigin, Snapshot, StoredScan, advisory::AdvisoryStore,
            lifecycle::{EvaluationEvidence, OccurrenceUpdate},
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
            .add_target("remediation", "fixture:remediation", None)
            .await?
            .id;
        let advisory = AdvisoryStore::from(store);
        let create = async |bytes: &[u8], context| {
            store
                .import_inventory(target, bytes, 1, InventoryOrigin::Import, context)
                .await
        };
        let affected = create(b"affected", InventoryContext::Deployed).await?;
        let observed = scan(advisory, &affected).await?;
        let matches = [OccurrenceUpdate {
            purl: "pkg:npm/example@1.0.0",
            advisory_id: "FIXTURE-1",
            withdrawn: false,
        }];
        let evaluate = async |report: &StoredScan| {
            advisory
                .record_evaluation(
                    target,
                    report,
                    0,
                    b"{}",
                    EvaluationEvidence {
                        grype_rollbacks: &[],
                        matches: &matches,
                        queried_purls: None,
                        routing: None,
                    },
                    None,
                )
                .await
        };
        let initial = evaluate(&observed).await?;
        let occurrence: i64 =
            crate::evaluation::lifecycle(advisory, target, 0, 1, false).await?["occurrences"][0]["id"].as_i64().context("fixture occurrence was not saved")?;
        let candidate = store.remediation_candidate(target, occurrence).await?;
        let fixed = create(b"fixed", InventoryContext::Deployed).await?;
        let stale = scan(advisory, &fixed).await?;
        let current = scan(advisory, &fixed).await?;
        let key = crate::remediation::package_key(&matches[0].purl.parse()?);
        let proof = br#"["pkg:npm/example@1.1.0"]"#;
        let modified = "2026-12-04T00:00:00Z";
        assert!(
            store
                .record_remediation(&candidate, &stale, &key, modified, proof, None)
                .await
                .is_err()
        );
        let prior_grype = advisory.record_scan(&affected, crate::grype::NAME, b"{}").await?;
        let superseded_grype = advisory.record_scan(&fixed, crate::grype::NAME, b"{}").await?;
        let checked_grype = advisory.record_scan(&fixed, crate::grype::NAME, b"{}").await?;
        for rejected in [current.id, prior_grype, superseded_grype] {
            assert!(
                store
                    .record_remediation(&candidate, &current, &key, modified, proof, Some(rejected))
                    .await
                    .is_err()
            );
        }
        let resolved = store
            .record_remediation(&candidate, &current, &key, modified, proof, Some(checked_grype))
            .await?;
        assert!(
            store
                .record_remediation(&candidate, &current, &key, modified, proof, None)
                .await
                .is_err()
        );

        sqlx::query(concat!("INSERT INTO notification_watermarks (occurrence_id, destination, urgent_priority) VALUES (", $placeholder, ", 'fixture', 1)"))
            .bind(occurrence)
            .execute(&store.pool)
            .await?;

        for (bytes, context, should_reopen) in [
            (b"declared".as_slice(), InventoryContext::Declared, false),
            (b"affected".as_slice(), InventoryContext::Deployed, true),
        ] {
            let snapshot = create(bytes, context).await?;
            let report = scan(advisory, &snapshot).await?;
            let evaluation = evaluate(&report).await?;
            let history = store.remediation_history(target, occurrence, 0).await?;
            let reopened = &history["remediations"][0]["reopened_evaluation_id"];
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
                    serde_json::json!(["pkg:npm/example@1.1.0"])
                );
            } else {
                assert!(reopened.is_null());
            }
        }
        let purl = matches[0].purl;
        let sbom = serde_json::to_vec(&serde_json::json!({
            "bomFormat":"CycloneDX", "specVersion":"1.6", "version":1,
            "components":[{"type":"library","name":"example","version":"1.0.0","purl":purl}]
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
            .record_remediation(
                &candidate,
                &fixed_scan,
                &key,
                modified,
                proof,
                Some(checked),
            )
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
            let regression_purl = if reopen { "pkg:npm/example@0.9.0" } else { purl };
            let version = if reopen { "0.9.0" } else { version };
            let deployed = if reopen {
                serde_json::to_vec(&serde_json::json!({
                    "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                    "components":[{"type":"library","name":"example","version":version,"purl":regression_purl}]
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
                        "vulnerability":{"id":id,"namespace":"github:language:javascript","severity":"High",
                            "fix":{"state":"fixed","versions":["1.1.0"]}},
                        "artifact":{"name":"example","version":version,"type":"npm","purl":regression_purl},
                        "match_types":[match_type]
                    }]
                }
            }))?;
            advisory
                .record_scan(&snapshot, crate::grype::NAME, &raw)
                .await?;
            let evaluation = crate::grype_remediation::evaluate(advisory, target).await?;
            let rows = store
                .remediation_history(target, occurrence, resolved)
                .await?;
            let episode = &rows["remediations"][0];
            assert_eq!(episode["id"], guarded);
            if reopen {
                assert_eq!(
                    episode["reopened_evaluation_id"],
                    evaluation["evaluation_id"]
                );
            } else {
                assert!(episode["reopened_evaluation_id"].is_null());
            }
        }
        let candidate = store.remediation_candidate(target, occurrence).await?;
        let fixed_again = create(b"fixed", InventoryContext::Deployed).await?;
        let fixed_scan = scan(advisory, &fixed_again).await?;
        assert!(
            store
                .record_remediation(
                    &candidate,
                    &fixed_scan,
                    &key,
                    modified,
                    proof,
                    Some(checked)
                )
                .await
                .is_err()
        );
        assert!(store.record_remediation(&candidate, &fixed_scan, &key, modified, proof, None).await.is_err());
        let fresh_check = advisory
            .record_scan(&fixed_again, crate::grype::NAME, b"{}")
            .await?;
        store
            .record_remediation(
                &candidate,
                &fixed_scan,
                &key,
                modified,
                proof,
                Some(fresh_check),
            )
            .await?;

        assert!(
            store.remediation_history(target + 1, occurrence, 0).await?["remediations"]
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

    #[tokio::test]
    async fn sqlite_remediation_fences_stale_scans_and_reopens_on_deployed_matches() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(&dir.path().join("remediation.db")).await?;
        exercise_remediation!(&store, "?")
    }
}
