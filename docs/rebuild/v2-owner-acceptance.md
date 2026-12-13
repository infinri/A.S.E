# A.S.E. V2 owner acceptance

Use the [eight owner actions and required receipts](engineering-completion.md#owner-controlled-acceptance) for the reviewed commit. The checklist covers private sources, notification delivery, remediation, identity and organization isolation, licensed comparisons, recovery, native package approval and independent review.
See the [Infinri pilot plan](infinri-pilot.md) for the isolated trial, operator handoff and cost worksheet.

Record each result privately with the full commit, operator, date, environment, expected and observed behavior, and a redacted evidence reference. Keep unavailable credentials, entitlements and specialist reviews pending. For O7, retain a separate [native bundle](release.md#prepare-a-private-candidate) for each of the five platforms and record the approving signer and independently verified public-key fingerprint.

Record the owner’s acceptance decision against the reviewed commit. Public distribution requires separate authorization.

## Publish v2.0.0

| Action and purpose | Who | Instructions and acceptance evidence |
| --- | --- | --- |
| Accept the operating environment | Owner and independent specialist | Complete O1 through O8 in the linked engineering record. Retain a signed decision and redacted receipts for each item, including specialist scope and findings. |
| Select the production source | Maintainer and owner | After candidate acceptance, change the A.S.E. package version in Cargo.toml and its own Cargo.lock entry to 2.0.0. Update current version text in the README, getting-started guide, changelog and release notes. Review and merge the final diff. Record the full master SHA and green general and five-platform checks for that SHA. |
| Produce five matching bundles | Native build operators | On each qualified host, check out the exact approved SHA. Run the [private build](release.md#prepare-a-private-candidate) into a separate restricted directory. Check the executable version, archive contents, notices, SBOM, checksums and manifest. Retain all five sets and the native installation, upgrade and rollback receipts. |
| Authorize and verify signatures | Owner with release key and native operators | Follow [owner signature and trust](release.md#owner-signature-and-trust) on each manifest. Distribute the trusted public key and commit independently. Run the documented verifier on each matching native host. Retain five successful verification receipts and the authorized fingerprint. |
| Publish the reviewed release | Owner | Only after explicit publication approval, create the v2.0.0 tag on the approved master SHA. In GitHub Releases edit the v2.0.0 draft, remove candidate-only wording, and attach one container per platform holding its archive, checksum, SBOM, manifest and detached signature with their original names. This avoids duplicate asset names. Select the verified tag, publish as the latest release, download each bundle and repeat verification. Retain the release URL, tag SHA and five download verification receipts. |

### Repository presentation and controls

In repository **Settings > General > Social preview**, select **Edit > Upload an image**, choose `docs/assets/ase-v2-social.jpg` from the reviewed checkout and save. Check the preview preserves the whole banner.

In **Settings > Code security and analysis** (also labeled **Advanced Security**), confirm private vulnerability reporting, dependency graph, Dependabot alerts and security updates, secret scanning and push protection. To evaluate code scanning, review the proposed languages, runner time and billing before enabling CodeQL default setup. In **Settings > Rules > Rulesets**, review the impact on maintainers and automated updates before requiring pull requests or status checks on master. Select the exact job names from a successful pull request and test the rule with a maintenance branch before enforcing it.
