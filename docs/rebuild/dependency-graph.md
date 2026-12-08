# Dependency graph

`ase graph` inspects the selected inventory for one target. It reads stored CycloneDX or SPDX bytes and returns the snapshot ID, digest and provenance together with the dependency evidence. It makes no network requests.

```sh
ase graph --target 1
ase graph --target 1 --root 'SPDXRef-Package-app' --direction dependencies
ase graph --target 1 --root 'SPDXRef-Package-lib' --direction dependents --depth 8 --limit 100
```

Open **Explore dependency graph** in the dashboard for a selected target to inspect references, direct dependencies within the displayed set, paths, cycles and coverage gaps. Select **Dependencies** or **Dependents** on a reference to traverse in either direction. The authenticated API accepts the same parameters at `GET /api/targets/{target}/graph`.

## Reading a result

The overview orders references lexically. Continue with `--after` using the exact `next_after` cursor. A root must match the SBOM's own reference. Package names and PURLs can occur more than once in one inventory. Components without a reference count toward coverage but cannot anchor a path.

With a root, breadth-first traversal returns one shortest path per visible reference. Lexical ordering breaks ties. Each path contains indexes into `nodes`, beginning at the query root. Each `edges` pair contains the dependent index followed by the dependency index, including in reverse queries. Cycle groups identify strongly connected components across the full normalized graph, including self-loops. Cycle group numbers are local to an inventory.

The default view covers four edges of depth and 100 references. The allowed ranges are 1–32 and 1–256. A response includes up to 512 distinct edges among the visible references. `depth_limited`, `node_limited` and `edges_truncated` identify omitted results. The full-graph analysis accepts up to 100,000 references or declarations and 250,000 reported dependency edges. These bounds apply to graph queries; existing inventory records remain readable.

CycloneDX `dependsOn` and normalized SPDX package dependency relationships supply edges. Containment and CycloneDX `provides` describe different relationships and are excluded. Service references retain their identity. External or undefined references appear as unresolved. An omitted outgoing declaration, an explicit empty list, an unavailable reference and an absent dependency section have distinct coverage fields. Unmapped SPDX dependency assertions, including `NOASSERTION`, are counted separately. SPDX relations involving non-package elements can contribute to this count.

Graph paths describe declared package relationships. Runtime reachability remains unknown, including for a package marked as a runtime dependency by an SPDX document. The graph supplies no execution, exploitability or remediation proof.

## Reproduction

```sh
cargo test --locked graph::tests
cargo build --locked
python3 rust/qualification/graph.py target/debug/ase --api
```

Pass `--config PROFILE` for a dedicated PostgreSQL, MySQL or MariaDB test database. The qualification adds a separate fixture target and verifies the selected snapshot, cycles, deterministic paths, missing references, reverse traversal, bounds and overview paging. SQLite, PostgreSQL 18, MySQL 8.0.44 and MariaDB 11.4.14 passed the CLI fixture. The SQLite loopback API returned the same graph as the CLI and rejected an unauthenticated request.
