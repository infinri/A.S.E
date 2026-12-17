# A.S.E. product capability qualification

December 16, 2026

**Yes, for the qualified scenarios.** A.S.E. matched the independently established disposition in all 38 external-application scenarios after correction. It identified the tested affected versions, gave urgent findings the expected priority, separated a scoped negative from unknown reachability, and preserved the exact evidence required for a fix or reopening. It also identified when the evidence called for investigation rather than automatic escalation or closure.

The oracle was recorded before the scoring runs. It combines published affected and fixed version boundaries, actual harmless calls or independently checked static graphs, exact dependency scope and deployment records, controlled business rules, and known provider responses. The product processed real inventory imports, provider scans, enrichment, risk evaluation, persisted lifecycle operations and scheduled delivery. Browser assertions exercised the packaged dashboard against its authenticated API. The real advisory pair and pinned Grype tests were supplemented by loopback TLS responses for reproducible missing scores, disputed fixes and outages. This qualification concerns applications assessed by A.S.E.

## Results and denominators

| Measurement | Before | After |
| --- | --- | --- |
| Named advisory applicability, external intelligence suite | 11/11. 10 true positives, one true negative, zero false positives or false negatives. | 11/11 with the same counts. |
| Exact priority in affected or retained intelligence cases | 9/10. One deployed production finding missed P1. | 10/10. |
| Combined action and priority, external intelligence cases | 9/11. The missed P1 and a proposed update despite conflicting fix evidence. | 11/11. |
| Reachability and business-risk priority | 14/14. Scope and exact evidence explanation usable in 10/14. | 14/14. Five expected urgent and nine expected undetermined outcomes. Zero false urgent or missed urgent decisions. Exact explanation traceable in 14/14. |
| Named advisory applicability, presentation suite | 6/6. Five true positives, one true negative, zero false positives or false negatives. | 6/6 with the same counts. |
| Exact priority or correctly absent priority, presentation suite | 5/6. One P1 was undetermined. | 6/6. |
| Authenticated dashboard decision, presentation suite | 1/7. The patched negative control passed. | 7/7, including the current view during a failed metadata refresh. |
| Alert presence, scheduled presentation suite | Two expected alerts delivered, one missed, four correctly silent, zero spurious alerts. | Three expected alerts delivered and four correctly silent, with matching priority, scope, action, reason and fix evidence on delivered items. |
| Verified remediation, regression and guardrails | All six expected lifecycle dispositions, with one related OSV webhook incorrectly labeling a reopening as newly discovered. | All six lifecycle dispositions. Actual Slack and webhook messages agree on reopening. |

Urgency means P0 or P1 in these cases. An affected dependency with undetermined priority is an affected finding awaiting context. A stale assessment remains open with its prior evidence. A patched negative control applies to the named advisory. Case counts are fixture outcomes, with overlapping advisory subjects and paired workloads, and give no fleet-wide rate. Actions in the reachability and lifecycle tables include the independently specified operator response to structured output. The presentation suite checks action text delivered by the product.

## Scope, business context and presentation

The applications use the same exact lodash advisory boundary. The fixture supplies a low EPSS score and absence from its valid KEV sample so deployment and business context can be observed independently. The configured route alerts at P0 and P1. [Published lodash advisory](https://github.com/advisories/GHSA-35jh-r3h4-6jhm) · [Presentation fixture](../../qualification/intelligence_presentation.py)

| Case | Expected conclusion, action and priority | Actual from pipeline, dashboard and delivery |
| --- | --- | --- |
| P01 · Public storefront | Affected production dependency. Apply a fixed version urgently. **P0** under the approved public-service rule. | Exact deployed finding, **P0**, “Prioritize remediation,” approved policy rule and 4.17.21 displayed. HTTPS webhook matched these fields and evaluation 1. The authenticated saved-evaluation link returned the same decision. |
| P02 · Internal processor | Affected production dependency, published CVSS 7.2. Prioritize remediation. **P1** under the deployed high-severity rule. | Exact deployed finding, **P1**, high severity on an installed component, fixed version and matching webhook. The baseline left priority undetermined and skipped the alert. |
| P03 · Build tools | Affected development-only dependency. Review and address build or test use. Priority **undetermined** under the production rule. | The dashboard shows a development dependency match and “Review build or test exposure.” It retained the exact advisory, fix candidate and unknown reachability. No urgent delivery. |
| P04 · Mixed storefront tooling | Same exact package in runtime and development. Production action still applies. **P0** under the approved rule. | Exact exposure grouped once, marked mixed, and shown as **P0** with the same required action and fixed version in the corresponding webhook. |
| P05 · Unclassified checkout | Affected declared version with unknown dependency scope. Review and plan remediation, establish deployment status. Priority **undetermined**. | Potential deployment exposure, unknown scope and reachability, review action and exact package shown. No urgent delivery. |
| P06 · Patched storefront | 4.17.21 outside the named affected range. No action or priority for this advisory. | One exact query, empty named match, no vulnerability row and no notification for the named advisory. |
| P07 · Metadata failure after rematch | Keep the internal finding open at its last successful **P1**. Mark the assessment earlier, retry enrichment, and send no new alert. | New scan 7 received OSV HTTP 503 at enrichment. Evaluation 2 remained earlier on observation 2. The current dashboard retained the open finding with an explicit earlier-assessment warning. The worker scheduled retry and the outbox sent nothing new. The baseline omitted the finding from Current. |


## External application intelligence qualification

The oracle was written before the scoring run. Apache and CISA establish that Log4j Core 2.14.1 is affected by CVE-2021-44228 with evidence of exploitation in the wild. The tested 2.17.1 selector is outside that CVE's affected intervals. RustSec establishes that regex 1.5.4 is affected by CVE-2022-24713, 1.5.5 is the first fixed version, and the high-impact case involves untrusted regex patterns. The production regex fixture represents a service that parses externally supplied patterns and counts a version and production finding as grounds for prompt patch triage. An actual call or local exploit was not inferred. [Apache Log4j](https://logging.apache.org/security.html#cve-2021-44228) · [CISA joint advisory](https://www.cisa.gov/sites/default/files/publications/AA22-117A_Joint_CSA_2021_Top_Routinely_Exploited_Vulnerabilities_Final.pdf) · [RustSec](https://rustsec.org/advisories/RUSTSEC-2022-0013.html)

The external service manifests were imported via the CLI. A.S.E. actually queried OSV, CISA, and FIRST endpoints using normal HTTPS logic against local, bounded fixture responses. Low and high EPSS scores, optional feed failures, and the conflicting OSV fix were controlled inputs. The conflict scenario also ran the pinned Grype 0.122.0 executable and real local catalog on the same exact deployment observation. No exploit inputs were used. Exact scan and observation IDs, evaluation receipts, per-source lookups, scheduled failures, and remediation plans were retained.

| Case | Expected conclusion and action | Pre-fix actual | Candidate actual and evidence |
| --- | --- | --- | --- |
| I1 · Known exploitation, low EPSS | Affected Log4j 2.14.1. Expedite patch, P0 because KEV is positive even with EPSS 0.001. | P0. | P0 with explicit CISA KEV reason, exact observation and raw EPSS. |
| I2 · Patched control | Log4j 2.17.1 outside the selected CVE range. No action or priority for that CVE. | No match or urgency. | Complete one-selector coverage, exact patched PURL and absent named match. |
| I3 · Partial inventory coverage | Expedite patch for matched Log4j, P0. Separately investigate the unmappable vendor dependency. | P0 with partial coverage. | P0 retained, one skipped component, `partial` on the same observation. |
| I4 · Valid FIRST reply lacks score | Affected regex in declared inventory. Investigate and complete evidence, priority undetermined. | Match and undetermined. | Exact match, EPSS null, partial source coverage and zero scores. |
| I5 · KEV and EPSS unavailable | Affected regex in declared inventory. Preserve finding and retry enrichment, priority undetermined. | Match and undetermined. | CISA primary and mirror and FIRST returned 503, both sources unavailable, signals null, and positive OSV match retained. |
| I6 · OSV rematch unavailable | Preserve last successful Log4j P0 and retry the rematch. | Prior P0 retained, retry scheduled. | 503 attempt committed no new scan or evaluation. Existing finding retained with prior receipt. |
| I7 · OSV metadata unavailable after match | Preserve prior Log4j P0 as earlier evidence, keep latest scan unevaluated, retry enrichment. | Prior P0 retained, retry scheduled. | New scan exists, no new evaluation, prior assessment `current:false` and occurrence observed. |
| I8 · Conflicting published fixes | Both providers confirm regex 1.5.4 affected, P1 for controlled high EPSS. Reconcile the fix with RustSec before approving an update. | P1 and correlation displayed both provider claims, but planner emitted a Grype 1.5.5 rule without the conflict. | P1 preserved, exact evidence links Grype 1.5.5 and controlled OSV 1.5.6. Planner held the candidate, returned both scan IDs and the OSV evaluation ID, and requested publisher verification. |
| I9 · High severity, deployed production | Affected regex 1.5.4 in the production deployment. Prompt remediation triage, P1 under the installed-high policy despite low EPSS. | Undetermined, reason signals insufficient. | Exact PURL assessment P1 with explicit installed reason, supported by deployed observation and production scope. |
| I10 · Same high severity, declared production | Affected package version in declarations. Confirm deployment, priority undetermined. | Undetermined. | Exact matched selector and production dependency scope retained without deployed priority. |
| I11 · Same high severity, development only | Same affected version in build inventory evidence. Review build exposure, priority undetermined under production rule. | Undetermined. | Exact positive finding and development-only scope retained, with no installed production priority. |

Exact named applicability was 11/11 (10 TP and one TN, no FP or FN) before and after. Priority on ten affected or retained cases improved 9/10 to 10/10, treating `undetermined` as a valid result where expected. Combined action and priority matched 9/11 before and 11/11 after. I8 records a false proposed update action before the fix, and I9 records a missed P1 escalation. These are separate from dependency applicability errors. Actions are interpreted from explicit product outputs and source states using the scenario rubric. Every candidate row resolves to a saved evidence receipt or a previous receipt plus an explicit failed scheduled attempt. These results measure the tested decision paths, not fleet accuracy.

Reproduce with `qualification/intelligence_decisions.py /path/to/ase --artifacts /new/empty/path --grype /path/to/grype --grype-sha256 <digest> --grype-db-cache /path/to/catalog`. Before/after binaries used the same fixture oracle and identical local scanner and catalog.

An independent authenticated API and real Chromium check passed for I7 and I8 on the rebuilt product. The dashboard kept the observed I7 finding visible and displayed the earlier-assessment warning. For I8, **Plan update** returned the same receipt through the CLI and API. Both providers and their differing fix versions appeared in a visible table, with the action to verify publisher evidence before approval. The raw plan remains available. The ordinary scoped Renovate regression passed all eight ecosystem configurations; the conflict fixture withheld a rule only where evidence actually disagreed.

An additional I8 delivery replay preserved P1 and the exact package while withholding the disputed recommendation. The OSV HTTPS payload carried both fix claims and the same review action as the plan. The Grype Slack message identified the affected installed version and asked the operator to verify publisher evidence before approval.

## Reachability and business policy

Truth was authored before the run. The harmless signed Java fixture application's main method calls Library.called through a bridge and calls Library.initialized through its static initializer. No fixture entrypoint calls Library.unused, and Library.missing is absent. Direct WALA 1.6.12 on the exact Java 21 classpath independently agreed on both paths and the scoped negative. The authored packages and loopback OSV metadata have no exploit content. For the external lodash application, the reviewed NPM advisory establishes the affected package and release boundary. Official, SHA-256-pinned 4.17.20 and 4.17.21 archives were measured on two benign applications (CommonJS and TypeScript per release). Direct V8 precise coverage counted 15,000 calls to the named function on the calling path and zero on the unrelated path. The affected and patched release replays both deliberately feed an affected OSV match so the test can distinguish ordinary function use from trustworthy security applicability.

| Case | Expected independent conclusion and action | Actual product conclusion, priority and evidence |
| --- | --- | --- |
| R1 | Signed static graph excludes the mapped method within its scope. Keep the affected finding open, plan a fix and verify wider entrypoints before deciding urgency. Priority undetermined. | Positive package match retained. Exact receipt 2 was `scoped_negative`. Both urgency rules unknown, possible P0, priority undetermined and zero outbox rows. Evaluation 1. |
| R2 | The mapped method is unresolved. Keep affected finding open, obtain valid attribution and rerun. Priority undetermined. | Positive package match retained. Receipt 4 was `unknown`. Both urgency rules unknown, possible P0, priority undetermined and zero outbox rows. Evaluation 2. |
| R3 | Receipt scoped to a different advisory cannot authorize a promotion. Keep affected finding and require correct evidence. Priority undetermined. | Applied review rejected the unrelated receipt, retained the match, stayed undetermined and queued zero rows. Evaluation 3. |
| R4 | Confirmed call in low-criticality internal production meets the authored P1 rule. Schedule the fix. | Same exact application receipt 1, package and observation. P0 rule unmatched and P1 rule matched. One priority-1 outbox entry. Evaluation 4. |
| R5 | Confirmed production call with unknown internet exposure still warrants P1. Verify the missing fact because P0 remains possible. | P0 rule unknown and P1 rule matched. Priority P1, possible higher P0 and no repeat delivery for the same known P1. Evaluation 5. |
| R6 | Same confirmed call in a critical public production target meets P0. Start immediate mitigation or fix. | Both reviewed rules matched, package P0 and priority-2 escalation queued. Evaluation 6. |
| R7/Lodash affected CJS calling | 4.17.20 is affected by GHSA-35jh-r3h4-6jhm. Harmless input reached mapped function. P0 under the qualification policy. | Reachable, P0. Exact release and signed receipt ID bound to matched policy. |
| R8/Lodash affected CJS unrelated | Affected release with zero calls in the sampled workload. Retain unresolved exposure and collect representative traces. Priority undetermined. | Unknown call path and priority undetermined. Signed receipt and pending condition retained. |
| R9/Lodash affected TypeScript calling | Same affected range and independently observed call, with TypeScript entrypoint. P0 under the qualification policy. | Reachable, P0. Exact release and signed receipt ID bound to matched policy. |
| R10/Lodash affected TypeScript unrelated | Affected release. No observed call; further workload evidence needed. Priority undetermined. | Unknown call path and priority undetermined. Signed receipt remained bound to the assessment. |
| R11/Lodash patched CJS calling | The 4.17.21 artifact is patched for the named advisory. The deliberate positive provider claim conflicts with signed attribution. Preserve both and investigate applicability. Priority undetermined. | Call observed; abstained from urgency promotion. Retained exact signed receipt, `patched` attribution and explicit applicability conflict. |
| R12/Lodash patched CJS unrelated | Same provider conflict and zero calls. Preserve evidence and reconcile applicability. Priority undetermined. | Call path unknown; exact patched receipt and provider conflict preserved. Priority undetermined. |
| R13/Lodash patched TypeScript calling | Same deliberate provider conflict with independently observed call on patched artifact. Reconcile applicability. Priority undetermined. | Call observed on signed patched artifact. Conflict reported with the bound receipt and priority undetermined. |
| R14/Lodash patched TypeScript unrelated | Same provider conflict with no observed call and exact patched attribution. Reconcile applicability. Priority undetermined. | Call path unknown; exact patched receipt and provider conflict preserved. Priority undetermined. |

Decisions 14/14 and exact priorities 14/14 after correction. Urgency confusion matrix P0/P1 positive and undetermined non-urgent pending investigation gives TP 5, TN 9, FP 0, FN 0. This measures urgency, not affected-package prevalence. Six Java cases independently asserted lifecycle state, observation, package, advisory, priority, reviewed rule result and outbox decision. Expected binding or explicit refusal and its supporting context were usable in 10/14 baseline cases and all 14 corrected cases. The four prior patched cases gave a misleading observation mismatch and discarded the exact receipt at the policy layer. The corrected policy retains the receipt and role while keeping reachability-based rules unknown for an affected-provider/patch-attribution conflict. An unrelated or unauthorized receipt still cannot change the risk decision. Required operational actions in the table were authored independently and scored against the product’s structured outcomes.


[Published lodash advisory](https://github.com/advisories/GHSA-35jh-r3h4-6jhm)

## External Maven application pair and lifecycle

Independently preregistered before provider invocation, scenario SHA-256 `91c1de1cc7dda42c811ba1456725f61de743a945c590478f1fbedda15c7039e3`. Apache puts the `log4j-core` 2.14.1 version in the affected range for CVE-2021-44228 and sets 2.15.0 as this branch's fixed boundary. CISA confirmed exploitation and listed that CVE. P0 is the qualification's expected priority for a KEV-listed exact affected package in the specified deployment. The fixtures use independent application names and passively supplied, exact CycloneDX deployment inventories. Grype 0.122.0 and the public OSV, KEV and EPSS services ran; application and vulnerable library code never ran. [Apache security advisories](https://logging.apache.org/security.html) · [CISA's original KEV announcement](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/30058f1)

| Scenario | Expected conclusion, action and priority | Actual conclusion, action and priority | Linked supporting evidence |
| --- | --- | --- | --- |
| VER-01 affected deployment | CVE-2021-44228 affects deployed log4j-core 2.14.1. Apply an approved fixed release. **P0** based on KEV. | Exact affected occurrence, priority **P0** and reason “listed in CISA KEV.” Grype's direct match records 2.15.0 as the selected CVE's branch boundary. | Target 1 observation 1, OSV scan 1, Grype scan 2, OSV evaluation 1; exact PURL and OSV alias revision. |
| VER-02 patched negative control | Separate deployed application on 2.15.0. No action or priority for this named CVE; independently applicable vulnerabilities remain. | Complete query of the exact new PURL had zero matches for this CVE. No occurrence or priority for this CVE. CVE-2021-45046 separately remained **P0**. | Target 2 observation 2, OSV scan 3 and evaluation 2. |
| VER-03 declared fix | A declared 2.15.0 candidate cannot establish remediation. Require deployed evidence; prior P0 retained as history. | Remediation rejected with instruction to scan a newer deployed observation. The tracked occurrence did not resolve. | Target 1 declared observation 3, OSV scan 4, and failed command receipt. |
| VER-04 stale cross-check | 2.15.0 deployed and OSV queried, required Grype check is stale. Refresh Grype on that same deployed observation; no verified closure. | Remediation rejected with instruction to scan the same current deployed inventory with Grype. The tracked occurrence did not resolve. | Target 1 deployed observation 4, OSV scan 5, stale Grype scan 2. |
| VER-05 verified remediation | 2.15.0 deployed and named CVE absent in complete OSV query, with same-observation Grype cross-check. Resolve the named occurrence; no open priority for it. | Verified resolution of occurrence 6, linking affected evaluation 1, fixed OSV scan 5, Grype check 6 and fixed PURL. Grype assurance remained correctly labeled unknown coverage with no relevant positive match. | Remediation episode 1, advisory revision 2025-10-22T19:37:02.616807Z. |
| VER-06 subsequent regression | Rollback to previously observed 2.14.1. Reopen the same verified episode and restore **P0** once fresh OSV/KEV evidence is evaluated. Redeploy a fixed release. | Fresh Grype evaluation 3 reopened verified episode 1 for occurrence 6. Fresh OSV evaluation 4 restored **P0**, with KEV reason. | Same exact deployed PURL and observation on rollback, with new provider evidence and reopened evaluation recorded. |

Six of six conclusion, action-state and evidence-chain expectations passed. Two of two positive exact-version decisions and both P0 decisions passed. There were zero false urgent positives for the tested CVE in the isolated patched and verified-resolution cases and zero false closures in the two insufficient-evidence cases. OSV's advisory-level published-fix field does not select among multiple maintenance branches; the direct Grype match and the later verification receipt supply the branch-specific boundary in this replay. The patched control is deliberately scoped to one CVE, since Apache separately documents CVE-2021-45046 on 2.15.0.


### Browser and delivery consistency

The live notification replay used the scheduled OSV and Grype paths and sent actual HTTP requests to isolated TLS webhook and Slack receivers. All five expected outbound jobs delivered on the corrected run. Authenticated Chrome loaded the actual dashboard twice from independent copies of the live SQLite database, once immediately after verification and once after rollback. Both dashboard histories linked the same fixed package and fixed scan, with the appropriate verified or reopened status.

| Decision surface | Expected | Baseline actual | Corrected actual |
| --- | --- | --- | --- |
| Verified/remediated dashboard | Status “Verified remediation,” fixed `log4j-core@2.15.0` and exact verification scan | — | Displayed verified state, fixed PURL and scan #3. |
| Reopened dashboard | Status “Reopened after verification,” historical proof intact | — | Displayed reopened state, same fixed PURL and same scan #3; stored reopening evaluation #3. |
| Grype Slack reopening | Reopened, exact advisory/package, fixed boundary and current priority | Reopened, P0, exact Maven coordinates and branch-specific Grype fix | Same. |
| Scheduled OSV P0 webhook after Grype already reopened | Reopened with KEV reason and exact affected PURL | **Incorrect event label** `finding_changes: {"discovered":1}`; correct P0 and package | `finding_changes: {"reopened":1}`, P0, exact same affected PURL, KEV reason and “Prioritize remediation.” |
| Verified-remediation webhook | Independent positive verification event, exact fixed/affected PURLs and receipt ID | Delivered `ase.remediation.verified` with remediation #1 and both selectors | Same. |

The shared routing path now consults the latest verified episode for exactly the urgent occurrence when its destination watermark was cleared. The underlying regression failed before this fix and passed after. It also asserts that unrelated same-PURL evidence is still discovered, unchanged repeats are quiet, and subsequent P0 escalation remains distinct. The fixture uses only the checked-in persistence API and backend contract shared across SQLite, PostgreSQL, MySQL and MariaDB.


## What changed and what still requires judgment

- An exact affected version in a deployed production or mixed dependency now reaches the existing high-severity installed-package rule. Declared, development-only and unknown deployment evidence keep their own classification.
- Conflicting fixes remain attached to the exact provider scans. The remediation planner withholds the automated update rule and the dashboard explains what to verify.
- The policy preserves signed patched-release evidence when an advisory source claims the same release is affected. That conflict carries no reachability-based promotion without resolution.
- The dashboard and opt-in finding samples use the recorded package assessment for priority, reason and action. They identify unknown or scoped reachability without treating it as a closed finding. The dashboard retains the previous open finding while the next assessment is incomplete.
- The first OSV urgent message after a Grype-triggered rollback carries the exact occurrence's reopening state and preserves unrelated discoveries, quiet repeats and later escalations.

The tested evidence supports decisions about the selected artifact and deployment under the configured policy. Unobserved paths, unverified scope, contradictory advisory evidence, and unevaluated scans can require independent investigation. Hosted delivery and fleet accuracy remain outside this controlled qualification.

## Run the qualification

The final locked regression suite passed 194 default Rust tests. Formatting, all-target Clippy with warnings denied, and the isolated Slack regression passed. SQLite lifecycle checks and the eight contracts per TLS server passed on PostgreSQL 17.12, MySQL 8.4.10 and MariaDB 11.8.9, followed by package behavior, monitoring lifecycle and portable transfer.

```sh
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
bash qualification/database_contracts.sh
python3 qualification/intelligence_presentation.py "$ASE" "$RESULTS" --browser-executable "$CHROME"
python3 qualification/intelligence_decisions.py "$ASE" --artifacts "$INTELLIGENCE" \
  --grype "$GRYPE" --grype-sha256 "$GRYPE_SHA256" --grype-db-cache "$GRYPE_CACHE" --check-notifications
```

Use the existing WALA, V8 and lifecycle reproductions with the matching release pairs. [Runtime reachability](../rebuild/function-reachability.md) · [Java qualification](../rebuild/go-reachability.md) · [Remediation and rollback](../rebuild/remediation.md)
