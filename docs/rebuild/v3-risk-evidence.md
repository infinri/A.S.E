# SSVC decisions and CycloneDX VEX evidence

Both commands run offline. Supply evidence files obtained through a trusted channel. The SHA-256 digest in the output identifies the input bytes for audit or replay.

## Business impact and CI

Use a published CVE List 5.x record containing a CISA ADP assessment. The expected CVE, CISA organization identifier, assessment timestamp, coordinator role, model version and three decision points are checked. The operator supplies the combined mission and public well-being impact. Omitting it shows all three scenarios and leaves the selected decision unknown.

```sh
ase ssvc --record CVE-2024-25522.json --cve CVE-2024-25522 --mission high --fail-on Attend
```

The gate prints JSON and exits unsuccessfully on a decision at or above the selected level, missing evidence or invalid input. Levels in ascending order are Track, Track*, Attend and Act. Quote `'Track*'` in shell commands. The assessment describes the published vulnerability. Determining whether a particular deployment contains affected code still requires evidence about that deployment.

The embedded 36-row table projects the decisions in the CERT/CC CISA Coordinator 2.0.3 JSON model at revision `c0503d9a611abcb64a02049480e3700beaf4e65d`. The upstream file has SHA-256 `edcb64fefad1e1214a75e3c8ca1911f15943b3f661f3120b4b7d34f662bc648f`. [Decision table](https://github.com/CERTCC/SSVC/blob/c0503d9a611abcb64a02049480e3700beaf4e65d/docs/ssvc-calc/CISA-Coordinator.json), [CISA enrichment records](https://github.com/cisagov/vulnrichment)

## Compare a VEX statement with a snapshot

```sh
ase vex --target 1 --document vendor.cdx.json --advisory CVE-2024-25522
```

The command returns the selected snapshot and the vendor's statements for the exact advisory ID. A statement must reference a component in the VEX document with the same versioned package URL as a component in the selected inventory. When the VEX document specifies a product, both products must have matching package URLs. An unresolved reference, a version constraint, an unknown state or a rejected statement receives an explicit classification. Multiple claims are reported individually. An empty list means no analyzed claim was found.

Claims carry the authority label `operator_supplied_unverified`. A package identity match permits the operator to inspect the issuer's state and justification. Deployment exploitability, publisher authentication and finding lifecycle transitions require separate evidence.

## Simulate business priority

Use the same baseline as OSV evaluation and P0/P1 notification routing. A simulation can raise a priority based on reviewed deployment evidence. It writes the decision to standard output and leaves the database and notification queue untouched.

```sh
ase prioritize --cvss 7.5 --epss 0.12 --risk-policy ops-policy.json --context checkout.json
```

Example `ops-policy.json`:

```json
{
  "version": "payments-3",
  "rules": [{
    "name": "reachable critical production service",
    "priority": "p0",
    "when": {
      "business_criticality": "high",
      "deployment": "production",
      "internet_exposed": true,
      "reachable": true
    }
  }]
}
```

Example `checkout.json`:

```json
{"business_criticality":"high","deployment":"production","internet_exposed":true}
```

Here the baseline is P1 and the P0 rule is unknown because the deployment context lacks reachability evidence. Adding a verified `"reachable": true` makes the rule match. Only supply facts for the selected deployment and finding. Dependency paths indicate inventory relationships. Reachability requires separate evidence of affected code execution or a provider analysis.

Rules match all their supplied conditions. The remaining predicates are `compensating_control_verified`, `remediation_available` (booleans), `min_affected_projects` (compared against `affected_projects`), and `ssvc` (an exact coordinator decision). Criticality accepts low, medium or high. Deployment accepts development, test, staging or production. Omitted or null evidence stays unknown. A known false condition rules out a match even if other inputs are missing. The strongest matching priority wins and the output reports any unresolved rule that could still increase it.

To use SSVC, add the expected `cve` and local `mission` to the context file and pass `--ssvc-record <record.json>`. The built-in coordinator evaluator validates the record and supplies the decision. Preserve policy files in version control alongside the evidence and output for replay. Every result includes the policy version, input digests, baseline, matched and unresolved conditions, and effective priority.

The dashboard's **Simulate business risk** form and authenticated `POST /api/risk/simulate` use the same evaluator. The API accepts a JSON object with `signals`, `context`, `policy` and optional `ssvc_record`. Supply JSON documents inline. Signals accept `cvss` or `vector`, plus `epss`, `kev`, `ransomware` and `installed`. API digests identify each nested JSON value as transmitted, excluding surrounding whitespace. The request limit is 512 KiB.

### Activate a reviewed deployment rule

The OSV evaluator and scheduled worker can use a policy in the operator-controlled A.S.E. profile. Each entry approves target-wide facts for one exact advisory on one deployed inventory observation. Use the IDs returned by inventory and findings. Set a review expiry and evidence reference. The following values are examples:

```toml
[[business_risk]]
target = 12
observation = 89
advisory = "GHSA-35jh-r3h4-6jhm"
approved_by = "payments-oncall"
evidence_reference = "deployment-review/42"
expires_at = "2027-01-15T00:00:00Z"
policy = '{"version":"payments-3","rules":[{"name":"public critical service","priority":"p0","when":{"business_criticality":"high","internet_exposed":true}}]}'

[business_risk.context]
business_criticality = "high"
deployment = "production"
internet_exposed = true
```

Target-wide configuration accepts reviewed business criticality, deployment tier and internet exposure. Provider evidence requires a package-specific approval. An active match can raise the existing urgent priority for that advisory throughout the selected target. Legacy routing, owner destinations, exceptions and repeat delivery watermarks still apply. Expired and conflicting reviews leave the baseline priority intact. Reselect the deployed observation and update the review when its scope changes.

Use `ase lifecycle --target 12 --report` to see the latest result. `ase risk-history --target 12`, the dashboard's **View business policy history** and authenticated `GET /api/targets/12/risk-history` return batches of ten OSV evaluations with their applied or rejected reviews. Pass the returned `next_after` as `after` to continue. Historical entries retain the baseline, effective assessment, policy version, decision trace and the review and policy digests captured at evaluation time.

### Activate package-specific provider evidence

For an approved deployment, add the exact versioned package URL from the stored OSV finding and a pinned evidence bundle to the same `[[business_risk]]` entry. Set these fields before `[business_risk.context]` in TOML:

```toml
package_purl = "pkg:golang/example.org/lib@v1.0.0"
evidence = { file = "/var/lib/ase/reviews/build-42.json", sha256 = "<64 hexadecimal digits>" }
```

The bundle is a local JSON file up to 512 KiB. Use the original govulncheck JSON stream as the string `govulncheck`, plus the matching `go_advisory`. For a CISA assessment supply `ssvc_record` as a nested CVE record, the expected `cve` and a reviewed `mission`. A VEX bundle supplies `cve`, the original document text in `vex_document` and its detached Ed25519 signature in `vex_signature_hex`. Set the authorized publisher key and exact product in the approved policy. The evaluator loads the selected deployed inventory from A.S.E. itself. Optional inputs can be omitted. Example bundle preparation for Go:

```sh
jq -n --arg go_advisory GO-2025-1000 --rawfile govulncheck govulncheck.json \
  '{go_advisory:$go_advisory,govulncheck:$govulncheck}' > build-42.json
sha256sum build-42.json
```

Authorize the digest of the reviewed bundle, deployment observation, target, advisory and package in the profile. Go module/version comes from the matched package URL. The enriched OSV record must confirm each requested CVE and Go identifier directly or via an explicit alias. The worker checks the review's expiry and digest on each evaluation. A mismatched file leaves the effective tier at the existing baseline. Unrelated versions and packages retain their own priority and notification watermark. Package decisions appear under `package_policies` in the evaluation and policy history.

### Reviewed controls and portfolio exposure

A package-specific live review can also attest `compensating_control_verified` and `remediation_available` in `[business_risk.context]`. The selected target, deployed observation, advisory, versioned package, reviewer, evidence reference and expiry bind these facts. Record false only when the reviewer verified a negative finding. Omit a fact when the review did not establish its value. A target-wide review containing either occurrence-level fact is marked unapplied. For example, to prioritize a reviewed, available fix when at least two projects are affected:

```toml
policy = '{"version":"fleet-2","rules":[{"name":"reviewed repair","priority":"p1","when":{"min_affected_projects":2,"compensating_control_verified":false,"remediation_available":true}}]}'

[business_risk.context]
compensating_control_verified = false
remediation_available = true
```

In production, `min_affected_projects` uses the organization's selected database. The count is a **lower bound** on distinct targets with confirmed current matches for the exact advisory. The exposure report supplies the classification: the selected inventory must be deployed, the occurrence observed, and its scan current for that provider. Verified-resolved episodes and stale matches are excluded. A current deployed match in the evaluation being recorded can contribute its target once, subject to the normal commit fence. An outstanding verified resolution for that target and advisory prevents this additional count until reopening is established.

The decision records the advisory, count source, observation time and evaluated scan ID under `evidence.portfolio`. Meeting the minimum satisfies the condition. A lower count or unavailable query leaves it unknown because the portfolio may have unscanned or incomplete coverage. Other targets' IDs, names and owners stay out of the policy receipt. The count describes the recorded read time and can change on a later evaluation.

### Replay policy history and reachability evidence

Use `git log -- ops-policy.json` to list reviewed policy changes. Replay any commit with `ase prioritize --risk-policy ops-policy.json --policy-commit <full-sha> --policy-repository <repo> --context checkout.json` and the same baseline signals. A.S.E. reads the committed regular file through libgit2, including when the working copy has moved on. The report records the exact commit and blob-content SHA-256.

For Go, supply the original govulncheck JSON stream with `--govulncheck report.json`. Set `go_component` in the context to an object with `advisory`, `module` and exact `version`; omit the manual `reachable` assertion. A matching source-level called-symbol finding sets `reachable` to true. Missing evidence stays unknown. When context also selects a CVE, the OSV ID or its alias metadata in the same stream must bind the finding to that CVE. The result includes the original provider authority and digest. The API accepts the stream as the optional JSON string `govulncheck`.

### Verify a publisher signature

Use a raw Ed25519 signature over the original CycloneDX document. Obtain the publisher's 32-byte public key from an independent trusted source. Keep that key in operator-controlled configuration. The CLI accepts its 64 hexadecimal digits and reports the SHA-256 fingerprint of the verified key.

```sh
ase vex --target 1 --advisory CVE-2024-25522 --document vendor.cdx.json \
  --trusted-key "$PUBLISHER_PUBLIC_KEY_HEX" --signature vendor.cdx.json.sig
```

A changed document, wrong key or invalid signature fails the command. Successful verification authenticates the document bytes. Product context, package references and claim state retain their own classifications. Publisher authorization for a particular product, claim freshness and supersession still require review.

A simulation can use the verified issuer's claim. In the policy set `vex_publisher` to `{"public_key":"<64 hex digits>","product_purl":"pkg:cargo/app@1"}` and add a condition such as `"publisher_reports_exploitable": true`. The policy author scopes the trusted publisher to an exact versioned product. Supply a selected component, expected CVE, reviewed inventory and the original signed document in the deployment context. For example, combine the files without reserializing the signed bytes:

```sh
jq --arg cve CVE-2024-25522 --arg package 'pkg:cargo/lib@1' \
  --rawfile document vendor.cdx.json --slurpfile inventory deployment.cdx.json \
  --arg signature "$(od -An -v -tx1 vendor.cdx.json.sig | tr -d ' \n')" \
  '. + {cve:$cve,signed_vex:{package_purl:$package,inventory:$inventory[0],document:$document,signature_hex:$signature}}' \
  checkout.json > checkout-vex.json
```

The publisher signature must verify. A missing or mismatched product, ambiguous claim, unresolved package reference, unsupported range or absent claim leaves the predicate unknown. Conflicting statements stay unknown. Resolution and non-affected claims describe the publisher's assertion. Simulations preserve the P0/P1 floor and leave occurrence state unchanged. When combining Go and VEX evidence, the selected package must also identify the Go module and version.

### Malicious package reports

An active, directly matched OSV MAL record receives at least P1 during evaluation, including when CVSS and EPSS are unavailable. A withdrawn report carries no urgent assessment. Other identifiers leave malicious-package status unknown. This uses the existing evaluation, lifecycle and notification pipeline. [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages)

### Reproduce deployment evidence validation

`cargo test --locked --bin ase deployment_requires_provider_confirmed_cve` exercises a combined CISA and signed VEX rule against a deployed snapshot, including a different product and an unconfirmed CVE alias. `cargo test --locked --bin ase approved_deployment_policy_routes_only_the_current_review` runs the SQLite worker with two versions of a Go module matched to the same advisory. It verifies the digest, package-specific priority, suppressed sibling routing and the P0 outbox after revoking the reviewed occurrence's exception. The live server profile contract runs the same worker fixture on PostgreSQL, MySQL and MariaDB. [Server fixture](database-transfer.md#api-audit-and-risk-history)

A development replay imported a CycloneDX library component with PURL `pkg:npm/js-tokens-array@1.0.0`, then ran the ordinary OSV scan, evaluation and `lifecycle --report` commands in the [development guide](development-testing.md). OSV returned MAL-2026-15556. A.S.E. reported `provider_reported_malicious` and P1. The replay used package metadata only. It exercised the published-report path without downloading the package. [Public OSV record](https://osv.dev/vulnerability/MAL-2026-15556)
