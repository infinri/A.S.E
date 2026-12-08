# Inventory license and lifecycle policy

Use the current inventory for a registered target and a local, owner-supplied policy file. The command reads the selected snapshot and writes a JSON report to stdout. It takes the same database profile as other CLI commands, including SQLite, PostgreSQL, MySQL and MariaDB. A caller can grant SELECT access on an initialized server database. SQLite opens in read-only mode. Policy evaluation runs offline from registries and advisory services.

```sh
ase --config monitor.toml inventory-policy --target 1 --policy team-policy.json --as-of 2026-12-15
```

This example policy uses a fictional package and evidence source. Supply your own dates and source references.

```json
{
  "allow": ["MIT", "Apache-2.0"],
  "deny": ["ISC"],
  "lifecycle": [
    {
      "purl": "pkg:cargo/example@1.0.0",
      "source": "fixture-owner/decision-17",
      "observed_on": "2026-12-01",
      "end_of_support": "2027-01-01"
    }
  ]
}
```

Each top-level list is optional. Policy license entries identify single SPDX requirements. A named exception applies only to the complete requirement listed, such as `GPL-2.0-only WITH Classpath-exception-2.0`. Conflicting entries in the allow and deny lists fail the command.

The report covers the inventory subject, when identified, and each component. It preserves CycloneDX license IDs, names, expressions and acknowledgement values, together with SPDX package declared and concluded expressions. `MIT OR ISC` evaluates to `allowed` under the example policy because one alternative is permitted. `MIT AND ISC` evaluates to `denied` because one required term is denied. Unknown terms keep an expression unresolved when they can change the outcome. Missing licenses, descriptive names, unlisted requirements, and SPDX `NONE` or `NOASSERTION` give `unknown` as individual evidence. Multiple separate entries must agree for a definitive component status. The report retains their individual statuses so an owner can review disagreement. These statuses express the supplied policy and carry no legal interpretation.

Lifecycle matching uses the full canonical versioned Package URL, including qualifiers and subpath where present. The source and both ISO calendar dates are required. Duplicate selectors fail the command. A missing exact match or observation later than the report date gives `unknown`. The report includes a matching record even when its observation is too recent to use. Once the record is observable, dates before the reported end give `before_reported_end`. The reported end date itself and later dates give `end_reached`. An adjacent package version requires its own evidence.

Keep the output's target, snapshot ID, inventory digest, acquisition provenance, policy file SHA-256 and report date with the decision. The digest identifies the inventory bytes used and the policy hash identifies the exact supplied file. Evaluation reads imported evidence and leaves dependency versions and target state intact.

Run the focused CLI qualification against an isolated SQLite file or an initialized disposable server profile. The fixture writes synthetic target and inventory records during setup.

```sh
python3 rust/qualification/inventory_policy.py /path/to/ase
python3 rust/qualification/inventory_policy.py /path/to/ase --config test-monitor.toml
```

Local qualification passed on SQLite and TLS server profiles for PostgreSQL 18, MySQL 8.0.44 and MariaDB 11.4.14. A second server run created a separate SELECT-only account on each initialized database and successfully evaluated an existing target through that account. The SQLite fixture also verified that requesting a missing database leaves the path absent.
