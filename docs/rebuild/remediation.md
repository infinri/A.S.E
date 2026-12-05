# Verify a deployed OSV fix

A.S.E. can resolve an occurrence when a later selected deployed inventory
contains an explicit fixed version published in the same OSV advisory and
a complete scan confirms that the advisory and its published aliases do
not match the fixed package. A.S.E. records the affected evaluation, fixed
scan, package URLs and advisory revision. A declared inventory, removal,
partial scan, withdrawn advisory or a version without an explicit fixed
event leaves the occurrence unresolved.

Import the affected deployed SBOM, run an authorized OSV scan, and evaluate
it to obtain the occurrence ID. After rollout, capture another SBOM from
the deployed artifact or environment. The deployment context is an
operator assertion about that independent capture.

```sh
ase import updated-deployment.cdx.json --target 1 --context deployed
ase scan --target 1 --allow-provider-upload
ase remediate --target 1 --occurrence 42 --allow-advisory-lookup
ase lifecycle --target 1
ase remediation-history --target 1 --occurrence 42
```

The latest remediation status is shown independently of historical match
evidence. A later positive OSV evaluation of the same advisory and package
on a deployed observation reopens the episode, including when the affected
version comes from a rollback to an earlier inventory. Reopening and
automatic notification routing commit together. Urgent occurrences may
notify again while their existing exceptions and delivery history retain
their ordinary behavior.

This path verifies exact OSV `fixed` events from SEMVER and ECOSYSTEM
ranges using the published package URL. Confirmation for later versions
without an exact event, records without a usable affected package URL,
distro provider verification, and cross-provider reopening remain open.
Use the same deployment scope in the affected and updated captures.
[OSV schema](https://ossf.github.io/osv-schema/)

```sh
cargo test --locked remediation
cargo test --locked --test cli live_osv_verifies_deployed_fix_and_reopens_after_rollback -- --ignored --test-threads=1
```

## PostgreSQL evidence

PostgreSQL migration 0006 persists the same verified OSV evidence. The
resolution write takes the target lock before verifying that the selected
scan and affected evaluation are still current. Reopening is part of
the evaluation transaction and clears the notification watermark for
the regressed occurrence while preserving previous deliveries.

Run the opt-in contract against a dedicated verified-TLS PostgreSQL fixture
with `ASE_TEST_POSTGRES_URL` and `ASE_TEST_POSTGRES_CA_FILE` as documented
in [the PostgreSQL setup](postgresql-inventory.md).

```sh
cargo test --locked postgres_remediation_fences_stale_scans_and_reopens_on_deployed_matches -- --ignored
```
