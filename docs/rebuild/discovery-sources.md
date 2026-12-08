# Repository, registry and declared infrastructure sources

## Find and register sources

`ase sources` returns one JSON page of metadata. It sends the source name to the named provider when `--allow-source-lookup` is present. Copy a source identifier from the response into `ase add` to register it. Registration works offline.

```sh
ase sources github:octokit --allow-source-lookup
ase sources gitlab:gitlab-org --page 2 --allow-source-lookup
ase sources bitbucket:atlassian --allow-source-lookup
ase sources azure:dnceng/public --allow-source-lookup
ase sources container:docker.io/library/alpine --allow-source-lookup

ase add github:octokit/rest.js --owner platform
ase add gitlab:group/subgroup/repository
ase add bitbucket:workspace/repository
ase add azure:organization/project/repository
ase add git+https://git.example.com/team/repository.git
ase add container:registry.example.com/team/application:stable
```

GitHub and GitLab return up to 100 repositories per page. A full page includes the next page number to try, which can return an empty list. GitLab returns public projects owned directly by the requested group. Bitbucket returns repositories in the requested public workspace. Azure DevOps returns the public repositories visible in an organization or project in one response. Docker Hub returns tags and their content digests when available. Registry discovery identifies images for registration. Digest-pinned images with a supported published SBOM can be inventoried directly. A trusted local OCI archive supports Syft discovery.

Hosted repository catalogs use fixed HTTPS hosts, a 30-second request deadline and a 4 MiB response limit. Scoped OCI registry requests use the explicitly selected registry and a 1 MiB metadata limit. Redirects are disabled. A failed request leaves registration unchanged. Generic HTTPS Git URLs and canonical OCI references identify targets for later imports. Store credentials separately from source identifiers.

## Register a catalog page

`ase add-batch` reads a local JSON file containing a `sources` array. Pass an exported catalog page directly, or build a manifest with supported repository and container identifiers from several catalogs. Each page can contain up to 1,000 entries in a file of up to 4 MiB. The maximum source identifier length is 4,096 bytes. Register additional pages separately.

```sh
ase sources github:example-org --allow-source-lookup > repos.json
ase add-batch repos.json --owner platform
ase targets
```

Repeat the export and import to register newly added repositories. The command applies the same remote identifier normalization as single-target registration, including GitHub HTTPS aliases. It matches stored canonical identifiers exactly, preserving case-sensitive image tags. The receipt counts input entries, duplicates in the page, existing targets and newly created targets. Existing names, owners and multiple historical records for the same identifier are preserved. `--owner` applies to new targets only.

The command validates the entire page before inserting targets in one transaction. Concurrent batch imports of overlapping pages coordinate in the database. Retrying a committed page creates zero targets. Registration operates offline and adds no schedules. Source lookups, provider execution, and any external inventory upload require their usual separate authorization.

The batch contract passed on SQLite, PostgreSQL 18, MySQL 8.0.44 and MariaDB 11.4.14 with SQLx 0.9.1. It covers malformed entries, replay, exact source matching, owner preservation and four concurrent imports. SQLite also exercised a database error after insertion began and verified rollback. To reproduce, run `python3 rust/tests/fixtures/catalog_batch.py target/debug/ase`. Add `--config PROFILE.toml` for a fresh, dedicated server database.

## Capture an inventory

Use the target ID returned by `add`.

```sh
ase discover --target 1 --allow-source-lookup
ase inventory --target 1
ase inventory --target 1 --raw
ase coverage --target 1
```

For a registered GitHub repository, discovery requests its dependency graph SBOM and saves the SPDX document bytes with imported origin and declared context. Repository code stays on GitHub. GitHub dependency graph availability and supported manifests determine coverage. An empty graph can produce a valid inventory with zero components. Run `coverage` to inspect component eligibility before deciding whether to authorize a provider upload.

GitLab.com, Bitbucket Cloud and Azure DevOps can read a committed `sbom.json` from the root of the default branch. The file must contain a supported CycloneDX or SPDX document. For another Git host or a repository without this document, discover a trusted local checkout with the configured Syft executable or import an externally generated SBOM. For an image, discover a local OCI archive. These commands associate inventory with the registered target. Only mark inventory as deployed after capturing it from that deployment.

```sh
ase discover /trusted/checkouts/application --target 2 --trusted-source
ase discover /trusted/images/application.tar --target 3 --source-kind oci-archive --trusted-source
ase import inventory.spdx.json --target 2 --context declared
```

## Private repository and OCI acquisition

Supply a read-only bearer token in `ASE_SOURCE_BEARER_TOKEN` through your secret manager. Set `ASE_SOURCE_SCOPE` to the exact catalog argument for organization discovery or to the exact stored source for inventory. Each request checks this binding before sending credentials. Reuse tokens only within their issuer, resource and authorized read permissions. GitHub, GitLab.com, Bitbucket Cloud and Azure DevOps support organization discovery with a suitable provider-issued bearer token. Use GitHub dependency graph read access, repository read access for committed SBOMs, and a repository-scoped pull token for a registry. Token issuance and renewal belong to the provider or the operator's secret manager.

```sh
export ASE_SOURCE_SCOPE=github:example-org
ase sources "$ASE_SOURCE_SCOPE" --allow-source-lookup
ase add github:example-org/application
export ASE_SOURCE_SCOPE=github:example-org/application
ase discover --target 1 --allow-source-lookup
```

GitLab, Bitbucket and Azure aliases are normalized at registration. Use the `source` returned by `ase add` or `ase targets` for an exact credential scope. Database snapshots retain the source target, original document bytes, imported origin and declared context. Run `ase coverage` to inspect unsupported components.

List OCI Distribution tags, then resolve the chosen tag using the registry manifest bytes. A page with a final tag includes a cursor. Continue until the registry returns an empty page. Registry metadata and content use HTTPS on the chosen host. Redirects, external descriptor URLs and authentication challenge destinations receive no requests.

```sh
export ASE_SOURCE_SCOPE=container:registry.example.com/team/app
ase sources "$ASE_SOURCE_SCOPE" --allow-source-lookup
ase sources "$ASE_SOURCE_SCOPE" --after-tag stable --allow-source-lookup
export ASE_SOURCE_SCOPE=container:registry.example.com/team/app:stable
ase sources "$ASE_SOURCE_SCOPE" --resolve-digest --allow-source-lookup
```

Register the digest-pinned identifier from `sources`. Set `ASE_SOURCE_SCOPE` to that exact identifier for registry lookup, including for anonymous registries. Direct acquisition uses the OCI 1.1 referrers endpoint. It requires a unique supported JSON SBOM on the returned page, a matching subject digest, and a single SPDX or CycloneDX JSON layer. The manifest and SBOM bytes must match the descriptors' SHA-256 digests and sizes. No image layers or programs execute. This proves the bytes returned by the registry match the descriptors. Issuer signature and attestation verification require separate evidence. For images with no supported referrer, use Syft against a trusted OCI archive.

Recurring acquisition requires a source-authorized schedule and a worker authorized for its exact stored identifier.

```sh
ase schedule set --target 1 --every-seconds 3600 --refresh-inventory --allow-source-lookup
ase start --once --refresh-source "$ASE_SOURCE_SCOPE"
ase schedule show --target 1
```

For a combined Grype job, select `--scan-grype` during schedule setup and authorize the offline Grype provider for the worker. OSV upload consent stays bound to the individual inventory observation. Changed SBOM bytes produce a new selection. Identical bytes refresh the same observation.

## Register a monitored local path

```sh
export ASE_CONFIG=/absolute/path/to/ase.toml
ase add /srv/applications/storefront --monitor-local --owner storefront
ase start --once
```

Use a profile with verified Syft and Grype executables, a preseeded Grype cache, and the local worker enabled. Alternatively, pass `--trusted-local-providers` to the worker. Add `--source-kind oci-archive` when the path is an OCI archive. The registration authorizes recurring local discovery and scanning for that path. It verifies provider pins and cache layout, then atomically registers the target and an immediately due hourly schedule. The schedule keeps OSV uploads and advisory lookups disabled. Without `--monitor-local`, registration retains its ordinary manual behavior. Use `schedule show --target ID` to inspect or `schedule pause --target ID` to stop the schedule.

## Declare an infrastructure product

```sh
ase add nginx --version 1.28.0 --owner operations
ase inventory --target 4
ase coverage --target 4
```

This command creates the target and a single-component CycloneDX inventory in one database transaction. Its version is an operator declaration. Coverage reports the missing package identity. An authoritative package identifier or an independent deployed observation can be supplied through the ordinary inventory workflow.

## Validation

```sh
cargo build --locked
python3 rust/qualification/private_registry.py target/debug/ase
cargo test --locked --test cli sqlite_inventory_database_contract
cargo test --locked --test cli public_source_catalogs_and_github_declared_inventory -- --ignored
```

The database contract also runs with each dedicated server profile. The opt-in public test reads catalog metadata and a real GitHub SPDX export. Names and component counts can change upstream. The same private-source TLS fixture passed with SQLite, PostgreSQL 18, MySQL 8.0.44 and MariaDB 11.4.14. To reproduce the server run, supply a dedicated fresh TLS database profile with `python3 rust/qualification/private_registry.py target/debug/ase --config DATABASE.toml`. The Linux TLS fixture exercises authenticated GitHub catalog and hosted repository API responses, exact-source worker claims, registry tag resolution, referrer content verification, redirect rejection and preservation of a prior selection. Live private tenants, arbitrary Git checkouts, branch overrides, different OCI attestation formats, registry layers and proprietary authentication exchanges require independent qualification or additional implementation.

[GitHub repository catalog](https://docs.github.com/en/rest/repos/repos#list-organization-repositories), [GitHub SBOM exports](https://docs.github.com/en/rest/dependency-graph/sboms), [GitLab group projects](https://docs.gitlab.com/api/groups/#list-projects), [Bitbucket workspace repositories](https://developer.atlassian.com/cloud/bitbucket/rest/api-group-repositories/), [Azure DevOps Git repositories](https://learn.microsoft.com/en-us/rest/api/azure/devops/git/repositories/list?view=azure-devops-rest-7.1), [Docker Hub tag catalog](https://docs.docker.com/reference/api/hub/latest/operations/ListRepositoryTags/).
