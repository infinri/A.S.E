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
