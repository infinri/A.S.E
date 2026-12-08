# Competitive capability candidates

The table identifies documented strengths and candidates to adopt or implement.
Accuracy, coverage by ecosystem, performance, offline behavior, entitlement,
licensing and packaging must be verified against the actual versions and
deployment profiles. No vendor claims below constitute comparative measurements.

| Tool | Documented differentiator | A.S.E. candidate and qualification | Primary source |
| --- | --- | --- | --- |
| OWASP Dependency-Track | Continuous portfolio analysis from CycloneDX and VEX, policy, license and triage | Optional API interoperability, first-party lifecycle and policy. Current 5.x profile uses PostgreSQL and separate API and frontend. Apache-2.0 | [Project](https://owasp.github.io/www-project-dependency-track/), [deployment](https://www.dependencytrack.org/download/) |
| OSV-Scanner | Multi-ecosystem lockfile/SBOM matching and offline DB mode | Executable or API adapter. Prefetch and record database freshness. Qualify exact offline input modes | [Source scan](https://github.com/google/osv-scanner/blob/main/docs/scan-source.md), [offline](https://google.github.io/osv-scanner/usage/offline-mode/) |
| Trivy | OCI, filesystem, rootfs and SPDX/CycloneDX workflows | Optional executable, validate offline database artifacts and distro contexts | [SBOM](https://trivy.dev/docs/latest/supply-chain/sbom/), [containers](https://trivy.dev/docs/latest/target/container_image/) |
| Syft | Package inventory across filesystems and OCI, standards export | Default discovery executable candidate. Record per-cataloger coverage and verify passive mode | [Anchore OSS docs](https://oss.anchore.com/docs/) |
| Grype | Reusable SBOM scanning and distro/upstream matching | Optional offline matching executable with [read-only OSV correlation](correlation.md) for exact selectors. Distro coverage and CPE confidence require separate qualification | [Architecture](https://oss.anchore.com/docs/architecture/grype/) |
| Renovate | Update grouping, compatibility constraints and PR automation | Opt-in repository adapter. Validate PR scopes and license obligations before distribution. AGPL-3.0-only | [Configuration](https://docs.renovatebot.com/configuration-options/), [license](https://github.com/renovatebot/renovate/blob/main/license) |
| Dependabot | Minimum patched updates and advisory-linked PRs | Optional provider-native remediation. Exercise unsupported and no-compatible-patch cases. MIT core and separate hosted feature terms | [Updates](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependabot-security-updates), [core license](https://github.com/dependabot/dependabot-core/blob/main/LICENSE) |
| GitHub Advanced Security / Code Security | Dependency diff, review and PR policy gates | Provider-neutral dependency delta with optional GitHub checks. Validate plan and host coverage | [Review action](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/configure-dependency-review-action) |
| Snyk | Ecosystem-specific fixes and license workflows | Integrate or benchmark by ecosystem/plan, require data-sharing opt-in for private metadata | [Java and Kotlin support](https://docs.snyk.io/supported-languages/supported-languages-list/java-and-kotlin), [data handling](https://docs.snyk.io/snyk-data-and-governance/how-snyk-handles-your-data) |
| Mend | Library- and finding-level reachability | Optional evidence provider, represent scope and unknown results | [Reachability](https://docs.mend.io/platform/latest/view-your-sca-reachability-results) |
| Black Duck | Binary component analysis | Optional authorized inventory import. Compare identification against known binaries | [Binary analysis](https://docs.blackduck.com/r/polaris/black-duck-polaris-platform/binary-analysis.html) |
| Sonatype Lifecycle | Compliant replacement, waivers and fix PRs | Build policy explanations and dated exceptions, delegate change generation to approved tools | [Automated PRs](https://help.sonatype.com/en/automated-pull-requests.html) |
| JFrog Xray | Scoped policy watches across artifacts and builds | First-party scoped policies and advisory-triggered reevaluation. Evaluate Artifactory import | [Watches](https://docs.jfrog.com/security/docs/watches-in-jfrog-xray) |
| GitLab Dependency Scanning | Reevaluates recorded default-branch CycloneDX inventory as advisories change | Reevaluate snapshots without restarting discovery. Optional GitLab import | [Continuous scanning](https://docs.gitlab.com/user/application_security/continuous_vulnerability_scanning/) |
| OWASP Dependency-Check | Evidence-based CPE matching with suppressions | Optional comparison or import. Preserve heuristic confidence and expiry | [OWASP guide](https://devguide.owasp.org/en/05-implementation/02-dependencies/01-dependency-check/), [suppressions](https://jeremylong.github.io/DependencyCheck/general/suppression.html) |
| RustSec / cargo-audit | Advisory matching for Cargo lockfiles | Candidate RustSec library and external parity reference | [RustSec](https://rustsec.org/) |
| cargo-deny | Graph-based Cargo licenses, bans, advisory and source policies | Use as release gate candidate and optional provider output | [Checks](https://embarkstudios.github.io/cargo-deny/checks/index.html) |
| Safety | Python inventory and vulnerability and malicious-package intelligence | Optional authenticated provider. Compare offline PyPI coverage separately | [Scanning](https://docs.safetycli.com/safety-docs/safety-cli/scanning-for-vulnerable-and-malicious-packages) |
| pip-audit | Python audit and fix versions from PyPI or OSV | Optional executable against pre-resolved inventories. Keep package resolution outside passive discovery | [Project](https://github.com/pypa/pip-audit) |
| Socket | Supply-chain signals and dependency reachability | Optional authorized intelligence API. Track behavioral signals separately from vulnerabilities | [Package issues](https://docs.socket.dev/docs/package-issues), [reachability](https://docs.socket.dev/docs/dependency-reachability) |
| OpenSSF Scorecard | Published repository security posture checks | Optional published-result adapter with timestamp and source | [Service](https://origin.scorecard.dev/) |
| Semgrep Supply Chain | Code-aware reachability, malware intelligence and upgrade PRs | Optional provider, retain unknown status where analysis is unsupported | [Product](https://semgrep.dev/products/semgrep-supply-chain/) |
| Endor Labs | Dependency- and function-level reachability | Track separate levels with provenance and confidence | [Reachability](https://kb.endorlabs.com/articles/7846588832-why-are-some-of-my-findings-marked-as-unreachable-dependency-or-potentially-reachable-dependency) |

Comparison trials use the same inventory fixtures, pinned advisory data where
available and recorded acquisition dates otherwise. Record input and output
versions, expected findings, false positives, false negatives, unsupported
targets, steps, prerequisite services, elapsed time and aggregate resource use.
Credit matching performed by integrated engines to those engines. Feature
availability by license or subscription is part of the trial record.

### Debian OCI comparative trial

Pinned standalone Syft 1.57.2 and Grype 0.122.0 and the A.S.E. local
worker produced identical sets of (namespace, advisory ID, package URL)
on both Debian fixtures. CVE-2024-2511 matched the affected OpenSSL and
was absent at the documented fix. Other findings lack independently
labelled truth. Detection in this trial belongs to Syft and Grype.
A.S.E. additionally persisted inventory, provenance and evaluation and
recovered a failed scheduled job. The standalone tools required no
A.S.E. database or worker. The wall-time ranges overlap. Comparative
evidence for the other engines, hosted products and the legacy
Dependency-Track stack is still open. [Workload, times and comparison command](monitoring.md#recovery-memory-and-equivalent-provider-runs).
