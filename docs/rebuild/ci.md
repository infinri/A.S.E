# Commit and pull request security gate

Run a trusted A.S.E. binary on an isolated runner with the approved Syft and Grype executables and a preseeded Grype cache. Store the provider profile outside the scanned checkout. The job needs read-only source access. Keep remediation credentials in a separate job. Configure branch protection to require the completed gate.

`ase ci` reads two full SHA-1 commit objects from a local Git repository. The runner must fetch both. A.S.E. stages supported regular manifests from each tree, generates CycloneDX inventories with pinned Syft, then evaluates both with pinned offline Grype. Changes in the working tree do not affect either input. Use the merge base and PR head for a branch comparison, or compare the target tip with its synthetic merge commit to check the proposed merged result.

## Generic pipeline

```sh
ase --config /etc/ase/ci.toml ci --repository . \
  --base "$BASE_COMMIT" --head "$HEAD_COMMIT" \
  --inventory-archive "$RUNNER_OUTPUT/ase-inventories.tar" \
  --trusted-local-providers > "$RUNNER_OUTPUT/ase.sarif"
```

Provide full commit IDs from trusted event metadata and a runner-owned output directory outside the scanned checkout. The job exits successfully when no new package/advisory identities appear. Every new identity blocks, including findings with unknown severity. A blocked comparison still emits SARIF 2.1.0 on stdout. Scanning errors, missing commits, inventories with zero components, ignored matches or changes to the provider database between scans fail the job without a completed report. Preserve stderr for diagnosis.

The optional archive preserves both exact provider input SBOMs. Its filenames identify each role and commit, and the corresponding SHA-256 hashes appear in the SARIF run properties. Choose a new filename per job.

An identity includes the advisory namespace and ID, package type, name, version and available PURL. A vulnerable version change can introduce a new identity for the same advisory. Repeated provider matches for one identity produce one result. Results include commit IDs at run level, a stable fingerprint and the source manifest URI when provider evidence identifies the staged manifest. SARIF does not invent line numbers. The gate covers the packages the existing manifest selection and providers can identify. Unsupported formats, runtime reachability and deployment state remain outside this comparison. See [manifest coverage](discovery-sources.md) and [provider configuration](local-providers.md).

## GitHub Actions

Install the binary and profile in the trusted runner image. Use an ephemeral runner approved for the repository and protect the workflow definition. This example compares the target tip with GitHub’s proposed merge result. SARIF can be uploaded to an authorized analysis service in a separate publishing step.

```yaml
name: A.S.E. dependency gate
on: pull_request
permissions:
  contents: read
jobs:
  dependencies:
    runs-on: [self-hosted, ase-ephemeral]
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          fetch-depth: 0
          persist-credentials: false
      - name: Scan proposed merge
        env:
          BASE_COMMIT: ${{ github.event.pull_request.base.sha }}
          HEAD_COMMIT: ${{ github.sha }}
        run: |
          /opt/ase/bin/ase --config /etc/ase/ci.toml ci --base "$BASE_COMMIT" \
            --head "$HEAD_COMMIT" --trusted-local-providers > "$RUNNER_TEMP/ase.sarif"
      - name: Preserve gate report
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: ase-sarif
          path: ${{ runner.temp }}/ase.sarif
```

[GitHub Actions event contexts](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts)

## GitLab CI

In a detached merge-request pipeline, the predefined comparison base and source commit describe the proposed branch changes. Use a runner with the same trusted provider profile.

```yaml
ase-gate:
  tags: [ase-ephemeral]
  variables:
    GIT_DEPTH: "0"
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event" && $CI_MERGE_REQUEST_EVENT_TYPE == "detached"'
  script:
    - /opt/ase/bin/ase --config /etc/ase/ci.toml ci --base "$CI_MERGE_REQUEST_DIFF_BASE_SHA" --head "$CI_COMMIT_SHA" --trusted-local-providers
```

The runner captures SARIF on stdout. [GitLab predefined CI variables](https://docs.gitlab.com/ci/variables/predefined_variables/)

## Jenkins

Add the stage to a protected pipeline definition. Configure the SCM checkout to fetch the target and PR history. Bind `BASE_COMMIT` and `HEAD_COMMIT` to the exact revisions from the triggering event. Use a runner-owned temporary directory for the report.

```groovy
stage('A.S.E. dependency gate') {
  steps {
    script {
      def outputDir = pwd(tmp: true)
      withEnv(["RUNNER_OUTPUT=${outputDir}"]) {
        sh '''
          mkdir -p "$RUNNER_OUTPUT"
          /opt/ase/bin/ase --config /etc/ase/ci.toml ci \
            --base "$BASE_COMMIT" --head "$HEAD_COMMIT" \
            --trusted-local-providers > "$RUNNER_OUTPUT/ase.sarif"
        '''
      }
    }
  }
}
```

[Jenkins Pipeline syntax](https://www.jenkins.io/doc/book/pipeline/syntax/)

## Local qualification

```sh
python3 qualification/ci.py /absolute/path/to/ase --config /etc/ase/ci.toml
```

The fixture creates two local commits and exercises the providers against a versioned Cargo lockfile. It requires the Grype database to contain GHSA-m5pq-gvj9-9vr8.

The native install qualification runs this fixture against its freshly installed, verified providers and existing catalog on each native matrix runner. The optional Linux `--benchmark` arm also runs direct Syft and Grype against the same manifest bytes. [Recorded trial](competitors.md#commit-gate-against-direct-syft-and-grype)

## Require the reviewed fix in a candidate commit

For a remediation PR, save the planner output from the affected repository target. Keep it in protected runner storage and associate it with the reviewed repository, base commit and PR in the CI system. Provide the base and head SHAs from trusted event metadata. Existing plan files without a fixed version require a fresh export.

```sh
ase --config "$ORG_PROFILE" remediation-plan --target "$REPO_ID" \
  --advisory "$ADVISORY" --purl "$PURL" > "$RUNNER_PRIVATE_DIR/plan.json"
ase --config "$CI_PROFILE" ci --repository "$CHECKOUT" \
  --base "$BASE_COMMIT" --head "$HEAD_COMMIT" --trusted-local-providers \
  --verify-remediation "$RUNNER_PRIVATE_DIR/plan.json" > "$RUNNER_OUTPUT/gate.sarif"
```

The additional gate rechecks the direct advisory, package, fix and Renovate rule against the baseline commit scan. It requires the scoped package to appear at the exact fix in the candidate inventory. A residual affected version, ambiguous identity, missing package or continuing match blocks the gate. The existing new-advisory check also applies. The SARIF run records the plan digest, both commit and inventory identities, the observed versions and the outcome. Evidence describes the staged manifests across the repository. Deployment and ticket resolution still use the independently captured deployed observation.

The repository fixture exercises a passing fixed commit and a blocked unchanged affected commit using a separately generated plan. It also exercises ordinary comparison with an unchanged baseline. Replay with the configured pinned tools and an up-to-date offline catalog.

```sh
python3 qualification/ci.py target/debug/ase --config /absolute/path/to/providers.toml
```

## Required master check

The stable check is **A.S.E. required checks**, supplied by GitHub Actions.
Every PR verifies package guides, CI classification, ticket fixtures, and
Compose configuration. The check then requires the coverage below on the
proposed merge result.

| Change | Coverage |
| --- | --- |
| Documentation and images | Package and syntax preflight |
| Code, test, packaging or workflow changes | Locked Rust tests on Linux x64, Windows x64, and Apple silicon macOS. Each runs authorization and organization isolation fixtures. Linux formatting and Clippy run in a separate parallel job. |
| Push to master | The same classified checks on the integrated commit. |
| Manual release qualification | Four hosted native platforms, packaged installation, restart, provider and cross-platform fixtures, signed upgrade and restore. Supply the full SHA of the previous reviewed revision as the baseline. |

Changes to persistence, migrations, correlation or scheduling can also
trigger the separate **Server database contracts** workflow. It runs live,
certificate-verified PostgreSQL 17, MySQL 8.4 and MariaDB 11.8 fixtures.
SQLite contracts run in the locked Rust suite. Check the server workflow
separately when it applies to the proposed change.

Ordinary test and lint jobs cache Cargo downloads and debug build artifacts
by runner, architecture, toolchain and lockfile. Release builds retain their
clean, commit-specific target directories. Superseded PR jobs are canceled.
Compose smoke is automatic for container packaging changes and can be
dispatched on an exact candidate before release.

The earlier [baseline run](https://github.com/infinri/A.S.E/actions/runs/49059585761)
took 32m 35s on Intel macOS and 27m 18s on Windows, excluding queue time. A
[first revision](https://github.com/infinri/A.S.E/actions/runs/49113707215)
still sent a workflow-only PR through full release qualification. The normal
PR lane now runs without candidate packaging, live provider downloads,
baseline rebuilds. Intel macOS qualification runs separately on a native
Intel Mac before distributing that build. Record cold and warm run timings
with queue time broken out.

Before enforcing the rule, verify the check on a branch with an intentional
failing job and on a documentation-only PR. In a master branch ruleset,
require pull requests, require one independent approval, dismiss stale
approvals, require approval of the most recent reviewable push by someone
other than its author and require conversation resolution. Require
**A.S.E. required checks** from the GitHub Actions app and require the branch
to be up to date. Disallow deletion, force pushes and routine bypasses.
Keep tag creation and release signing restricted to the authorized owner.

Assign an active reviewer with write access for workflow and signing
changes, and independent maintainers for authentication, credential
handling, and organization isolation. Add their verified GitHub identities
as CODEOWNERS for the corresponding workflows, release and packaging
scripts, API/auth, provider acquisition and organization-sensitive paths.
Enable required code-owner approval after verifying those identities and
coverage. The repository administrator applies the ruleset and validates
it against a maintenance PR.

## Reusable workflow and inventory submission

Call `infinri/A.S.E/.github/workflows/ase-scan.yml@<reviewed-commit>` from a
protected caller workflow. Supply the full base and head commits from trusted
event metadata. Provision the `ase-ephemeral` runner with the reviewed binary
at `/opt/ase/bin/ase` and its pinned provider profile at `/etc/ase/ci.toml`.
Restrict runner access to approved repositories and use disposable runners
for pull request jobs. The GitLab template is
[`integrations/ci/gitlab.yml`](../../integrations/ci/gitlab.yml).

For a protected push, optionally supply `inventory_origin` as the HTTPS
origin of the approved ASE gateway, `target_id` as the pre-registered target,
and `ASE_INVENTORY_TOKEN` as a dedicated upload credential. To restrict the
credential to that target, the gateway must enforce the exact inventory POST
route and forward the request with write authorization. A.S.E.'s built-in
project credentials grant read access. The instance operator token grants
write access across the organization. Omit the upload inputs when a suitably
scoped gateway credential is unavailable.
The workflow submits only the exact push head SBOM and requires a 2xx response.
The inventory API records
it with unknown deployment context. Keep deployment evidence in the
separately scoped deployed-inventory workflow. Omit the upload inputs and
secret in pull request callers. The surrounding worker still owns scheduled
assessment and notifications.
