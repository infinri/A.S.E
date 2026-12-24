# A.S.E. V2 owner acceptance

Use the [eight owner actions and required receipts](engineering-completion.md#owner-controlled-acceptance) for the reviewed commit. The checklist covers private sources, notification delivery, remediation, identity and organization isolation, licensed comparisons, recovery, native package approval and independent review.
See the [Infinri pilot plan](infinri-pilot.md) for the isolated trial, operator handoff and cost worksheet.

Record each result privately with the full commit, operator, date, environment, expected and observed behavior, and a redacted evidence reference. Keep unavailable credentials, entitlements and specialist reviews pending. For O7, retain a separate [native bundle](release.md#prepare-a-private-candidate) for each of the five platforms and record the approving signer and independently verified public-key fingerprint.

Record the owner’s acceptance decision against the reviewed commit. Public distribution requires separate authorization.

## Owner handoff for `bb29b5a`

- [ ] Confirm the full candidate SHA, merged source and CI receipts. Choose the Ubuntu host profile and capture the version, first successful scheduled evaluation, dashboard sign-in and independent recovery point. [Candidate record](v2-candidate.md) · [Ubuntu 24.04 installation](ubuntu-24-04.md)
- [ ] O1. Enroll an authorized private Git source and digest-pinned OCI image. Record the read-only scope and verified source identities.
- [ ] O2. Collect receiver-side Slack, Teams, SMTP and HTTPS receipts, including delivery recovery and the stable HTTPS delivery key.
- [ ] O3. Approve a scoped remediation, require protected CI, deploy the fix, verify resolution, then roll back and verify reopening.
- [ ] O4. Exercise the target identity provider, operator and auditor roles, membership changes and cross-organization denial.
- [ ] O5. Record results and limits of authorized licensed comparisons.
- [ ] O6. Restore owner data separately, rotate credentials and verify inventory, worker recovery, schedules and audit history.
- [ ] O7. Stage and verify all five exact native bundles. Record the owner signer, independent key fingerprint and per-platform verification receipts.
- [ ] O8. Record the independent specialist's scope, findings and signed disposition.
- [ ] Record the owner's production acceptance against the reviewed SHA. Obtain separate authorization before publishing stable `v2.0.0`.

## Native distribution follow-up

The owner published the source-only v2.0.0 tag at `f979acf2cc826e99330e951aafc0aaafdc99d488`. The historical checklist below describes the intended full native distribution process; source publication is complete and the stable tag must not be moved. Remaining native signing, platform qualification and deployment receipts are tracked separately.

| Action and purpose | Who | Instructions and acceptance evidence |
| --- | --- | --- |
| Accept the operating environment | Owner and independent specialist | Complete the applicable deployment and distribution gates in the linked engineering record. Record unverified integrations. Independent specialist review and extended production monitoring continue after release under the V2.0.0 release decision. |
| Select the production source | Maintainer and owner | After candidate acceptance, change the A.S.E. package version in Cargo.toml and its own Cargo.lock entry to 2.0.0. Update current version text in the README, getting-started guide, changelog and release notes. Review and merge the final diff. Record the full master SHA and green general and five-platform checks for that SHA. |
| Produce five matching bundles | Native build operators | On each qualified host, check out the exact approved SHA. Run the [private build](release.md#prepare-a-private-candidate) into a separate restricted directory. Check the executable version, archive contents, notices, SBOM, checksums and manifest. Retain all five sets and the native installation, upgrade and rollback receipts. |
| Authorize and verify signatures | Owner with release key and native operators | Follow [owner signature and trust](release.md#owner-signature-and-trust) on each manifest. Distribute the trusted public key and commit independently. Run the documented verifier on each matching native host. Retain five successful verification receipts and the authorized fingerprint. |
| Publish the reviewed release | Owner | Only after explicit publication approval, create the v2.0.0 tag on the approved master SHA. In GitHub Releases edit the v2.0.0 draft, remove candidate-only wording, and attach one container per platform holding its archive, checksum, SBOM, manifest and detached signature with their original names. This avoids duplicate asset names. Select the verified tag, publish as the latest release, download each bundle and repeat verification. Retain the release URL, tag SHA and five download verification receipts. |

### Repository presentation and controls

In repository **Settings > General > Social preview**, select **Edit > Upload an image**, choose `docs/assets/ase-v2-social.jpg` from the reviewed checkout and save. Check the preview preserves the whole banner.

In **Settings > Code security and analysis** (also labeled **Advanced Security**), confirm private vulnerability reporting, dependency graph, Dependabot alerts and security updates, secret scanning and push protection. To evaluate code scanning, review the proposed languages, runner time and billing before enabling CodeQL default setup. In **Settings > Rules > Rulesets**, review the impact on maintainers and automated updates before requiring pull requests or status checks on master. Select the exact job names from a successful pull request and test the rule with a maintenance branch before enforcing it.
