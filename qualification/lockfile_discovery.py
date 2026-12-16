"""Compare discovered package identities, dependency edges and scopes against lockfiles."""

import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def npm(name, dependencies, entries, dev=None):
    return {"lockfileVersion": 3, "name": name, "version": "1.0.0",
            "packages": {"": {"name": name, "version": "1.0.0", "dependencies": dependencies,
                              "devDependencies": dev or {}}, **entries}}


def fixture(project):
    write(project / "frontend/package-lock.json", npm("frontend", {"alpha": "1", "beta": "1"}, {
        "node_modules/alpha": {"version": "1.0.0", "dependencies": {"common": "1"}},
        "node_modules/alpha/node_modules/common": {"version": "1.0.0"},
        "node_modules/beta": {"version": "1.0.0", "dependencies": {"common": "2"}},
        "node_modules/common": {"version": "2.0.0"},
        "node_modules/check": {"version": "3.0.0", "dev": True},
    }, {"check": "3"}))
    write(project / "publish/package-lock.json", npm("publisher", {"shadowed": "4"}, {
        "node_modules/shadowed": {"version": "4.0.0"},
    }))
    write(project / "publish/npm-shrinkwrap.json", npm("publisher", {"shipping": "3"}, {
        "node_modules/shipping": {"version": "3.0.0"},
    }))
    write(project / "node_modules/embedded/npm-shrinkwrap.json", npm("embedded", {"embedded-dep": "1"}, {
        "node_modules/embedded-dep": {"version": "1.0.0"},
    }))
    write(project / "legacy/npm-shrinkwrap.json", {"lockfileVersion": 1, "name": "legacy", "version": "1.0.0",
          "dependencies": {"old-child": {"version": "1.1.0"}}})
    write(project / "legacy/package.json", {"name": "legacy", "version": "1.0.0",
          "devDependencies": {"old-child": "1.1.0"}})
    # A v1 lock carries the package's installed scope in the dev flag.
    lock_path = project / "legacy/npm-shrinkwrap.json"
    lock = json.loads(lock_path.read_text())
    lock["dependencies"]["old-child"]["dev"] = True
    write(lock_path, lock)
    write(project / "php/composer.json", {"name": "fixture/website", "require": {"fixture/web": "^1"},
          "require-dev": {"fixture/test": "^2"}})
    write(project / "php/composer.lock", {
        "packages": [{"name": "fixture/web", "version": "1.0.0",
                      "require": {"fixture/common": "^1", "ext-json": "*", "virtual/feature": "*"},
                      "require-dev": {"fixture/test": "^2"}},
                     {"name": "fixture/common", "version": "1.1.0"}],
        "packages-dev": [{"name": "fixture/test", "version": "2.0.0",
                         "require": {"fixture/common": "^1"}}],
    })
    write(project / "python/Pipfile.lock", {
        "default": {"idna": {"version": "==3.10"}},
        "develop": {"idna": {"version": "==3.10"}, "pytest": {"version": "==8.3.3"},
                    "unpinned": {"git": "https://example.invalid/fixture", "ref": "deadbeef"}},
    })


def expected_fixture():
    identities = {
        "pkg:npm/frontend@1.0.0", "pkg:npm/alpha@1.0.0", "pkg:npm/beta@1.0.0",
        "pkg:npm/common@1.0.0", "pkg:npm/common@2.0.0", "pkg:npm/check@3.0.0",
        "pkg:npm/publisher@1.0.0", "pkg:npm/shipping@3.0.0",
        "pkg:npm/legacy@1.0.0", "pkg:npm/old-child@1.1.0",
        "pkg:composer/fixture/web@1.0.0", "pkg:composer/fixture/common@1.1.0",
        "pkg:composer/fixture/test@2.0.0", "pkg:pypi/idna@3.10", "pkg:pypi/pytest@8.3.3",
    }
    development = {
        "pkg:npm/check@3.0.0", "pkg:npm/old-child@1.1.0",
        "pkg:composer/fixture/test@2.0.0", "pkg:pypi/pytest@8.3.3",
    }
    dev_edges = {
        ("pkg:npm/frontend@1.0.0", "pkg:npm/check@3.0.0"),
        ("pkg:npm/legacy@1.0.0", "pkg:npm/old-child@1.1.0"),
        ("fixture/website", "pkg:composer/fixture/test@2.0.0"),
    }
    edges = dev_edges | {
        ("pkg:npm/frontend@1.0.0", "pkg:npm/alpha@1.0.0"),
        ("pkg:npm/frontend@1.0.0", "pkg:npm/beta@1.0.0"),
        ("pkg:npm/alpha@1.0.0", "pkg:npm/common@1.0.0"),
        ("pkg:npm/beta@1.0.0", "pkg:npm/common@2.0.0"),
        ("pkg:npm/publisher@1.0.0", "pkg:npm/shipping@3.0.0"),
        ("fixture/website", "pkg:composer/fixture/web@1.0.0"),
        ("pkg:composer/fixture/web@1.0.0", "pkg:composer/fixture/common@1.1.0"),
        ("pkg:composer/fixture/test@2.0.0", "pkg:composer/fixture/common@1.1.0"),
    }
    return identities, edges, development, dev_edges


def inspect(components, dependencies, reference, children, scope):
    refs = {row[reference]: row.get("purl") or row["name"] for row in components if row.get(reference)}
    packages = {row["purl"] for row in components if row.get("purl")}
    source = "ref" if reference == "bom-ref" else "source_ref"
    edges = {(refs[row[source]], refs[target]) for row in dependencies
             for target in row.get(children, []) if row[source] in refs and target in refs
             and refs[target].startswith("pkg:")}
    scoped = {}
    dev_edges = set()
    for row in components:
        metadata = scope(row)
        if metadata and row.get("purl"):
            scoped.setdefault(row["purl"], set()).add(metadata["scope"])
        if metadata:
            dev_edges.update((row.get("purl") or row["name"], refs[target])
                             for target in metadata.get("development_dependencies", []))
    return packages, edges, scoped, dev_edges


def raw_scope(row):
    props = row.get("properties", [])
    scope = next((prop["value"] for prop in props if prop["name"] == "ase:lockfile:scope"), None)
    return {"scope": scope, "development_dependencies": [
        prop["value"] for prop in props if prop["name"] == "ase:lockfile:development-dependency"
    ]} if scope else None


def qualify(binary, syft, sha, work, profile, before):
    project = work / "repo"
    fixture(project)
    command = [binary] + (["--config", profile] if profile else [])
    def cli(*args, fail=False):
        result = subprocess.run([*command, *args], cwd=work, text=True, capture_output=True, timeout=100)
        if fail:
            assert result.returncode != 0 and "npm-shrinkwrap.json" in result.stderr, result.stderr
            return
        assert result.returncode == 0, (args, result.stderr)
        return json.loads(result.stdout)

    target = str(cli("add", str(project))["id"])
    discover = ("discover", "--target", target, "--trusted-source", "--syft", syft, "--syft-sha256", sha)
    cli(*discover)
    stored = cli("inventory", "--target", target)
    raw = cli("inventory", "--target", target, "--raw")
    actual = inspect(raw["components"], raw.get("dependencies", []), "bom-ref", "dependsOn", raw_scope)
    packages, edges, scoped, dev_edges = actual
    expected, expected_edges, expected_dev, expected_dev_edges = expected_fixture()
    print(json.dumps({"binary": "baseline" if before else "corrected", "expected_packages": len(expected),
                      "correct_packages": len(packages & expected), "missing_packages": sorted(expected - packages),
                      "unexpected_packages": sorted(packages - expected), "expected_edges": len(expected_edges),
                      "correct_edges": len(edges & expected_edges), "missing_edges": sorted(expected_edges - edges),
                      "unexpected_edges": sorted(edges - expected_edges),
                      "classified_packages": len(scoped), "development_edges": len(dev_edges)}), flush=True)
    if before:
        return
    assert packages == expected
    assert edges == expected_edges
    assert scoped == {purl: {"development" if purl in expected_dev else "production"} for purl in expected}
    assert dev_edges == expected_dev_edges
    inventory = stored.get("inventory", stored)
    normalized = inspect(inventory["components"], inventory["dependencies"], "bom_ref", "depends_on",
                         lambda row: row.get("lockfile"))
    assert normalized == actual
    (project / "publish/npm-shrinkwrap.json").write_text("{broken", encoding="utf-8")
    cli(*discover, fail=True)
    assert cli("inventory", "--target", target, "--raw") == raw

    instances = work / "instances"
    write(instances / "package-lock.json", npm("instances", {"workspace": "*", "branch": "1"}, {
        "node_modules/workspace": {"link": True, "resolved": "packages/workspace"},
        "packages/workspace": {"name": "workspace", "version": "1.0.0",
                               "dependencies": {"repeat": "1"}},
        "packages/workspace/node_modules/repeat": {"version": "1.0.0",
                                                   "dependencies": {"common": "1"}},
        "packages/workspace/node_modules/common": {"version": "1.0.0"},
        "node_modules/branch": {"version": "1.0.0", "dependencies": {"repeat": "1"}},
        "node_modules/branch/node_modules/repeat": {"version": "1.0.0",
                                                    "dependencies": {"common": "2"}},
        "node_modules/common": {"version": "2.0.0"},
    }))
    target = str(cli("add", str(instances))["id"])
    cli("discover", "--target", target, *discover[3:])
    inventory = cli("inventory", "--target", target)
    paths = {row["bom_ref"]: row["lockfile"]["installed_path"] for row in inventory["components"]
             if row.get("lockfile") and row["lockfile"].get("installed_path")}
    edges = {(paths[row["source_ref"]], paths[key]) for row in inventory["dependencies"]
             for key in row["depends_on"] if row["source_ref"] in paths and key in paths}
    assert edges == {
        (".", "packages/workspace"), (".", "node_modules/branch"),
        ("packages/workspace", "packages/workspace/node_modules/repeat"),
        ("packages/workspace/node_modules/repeat", "packages/workspace/node_modules/common"),
        ("node_modules/branch", "node_modules/branch/node_modules/repeat"),
        ("node_modules/branch/node_modules/repeat", "node_modules/common"),
    }


def qualify_local_selectors(binary, syft, sha, work, before, grype=None):
    project = work / "local"
    write(project / "package.json", {"name": "lodash", "version": "4.17.20", "private": True,
                                    "workspaces": ["packages/*"], "dependencies": {"branch": "1"},
                                    "devDependencies": {"branch": "1", "check": "3"}})
    write(project / "packages/workspace/package.json",
          {"name": "minimist", "version": "1.2.5", "private": True})
    lock = npm("lodash", {"branch": "1"}, {
        "node_modules/minimist": {"link": True, "resolved": "packages/workspace"},
        "packages/workspace": {"name": "minimist", "version": "1.2.5"},
        "node_modules/branch": {"version": "1.0.0", "dependencies": {"lodash": "4.17.21"}},
        "node_modules/branch/node_modules/lodash": {"version": "4.17.21"},
        "node_modules/check": {"version": "3.0.0", "dev": True},
    }, {"branch": "1", "check": "3"})
    lock["version"] = lock["packages"][""]["version"] = "4.17.20"
    lock["packages"][""]["workspaces"] = ["packages/*"]
    write(project / "package-lock.json", lock)

    def cli(*args):
        result = subprocess.run([binary, *args], cwd=work, check=True, text=True,
                                capture_output=True, timeout=100)
        return json.loads(result.stdout)

    target = str(cli("add", str(project))["id"])
    cli("discover", "--target", target, "--trusted-source", "--syft", syft, "--syft-sha256", sha)
    stored = cli("inventory", "--target", target)
    inventory = stored.get("inventory", stored)
    rows = [row for row in inventory["components"] if row.get("lockfile")]
    by_path = {row["lockfile"]["installed_path"]: row for row in rows}
    root = by_path["."]
    workspace = by_path["packages/workspace"]
    branch = by_path["node_modules/branch"]
    dev = by_path["node_modules/check"]
    patched = by_path["node_modules/branch/node_modules/lodash"]
    dev_edges = root["lockfile"].get("development_dependencies", [])
    coverage = cli("coverage", "--target", target)["osv_eligibility"]
    link_stand_ins = [row for row in inventory["components"] if row["reported_purl"] == "pkg:npm/minimist"]
    print(json.dumps({
        "binary": "baseline" if before else "corrected",
        "osv_selectors": coverage["distinct_eligible_selectors"],
        "local_projects_with_registry_identity": sum(bool(row.get("purl")) for row in [root, workspace]),
        "versionless_link_stand_ins": len(link_stand_ins),
        "production_edges_mislabeled_development": int(branch["bom_ref"] in dev_edges),
    }), flush=True)
    if grype:
        def scan_grype():
            cli("scan", "--target", target, "--provider", "grype", "--trusted-provider-data", *grype)
            report = cli("findings", "--target", target, "--provider", "grype")
            return [(row["artifact"]["purl"], row["vulnerability"]["id"])
                    for row in report["report"]["provider_report"]["findings"]]

        findings = scan_grype()
        local = {"pkg:npm/lodash@4.17.20", "pkg:npm/minimist@1.2.5", "pkg:npm/minimist"}
        irrelevant = [(purl, advisory) for purl, advisory in findings if purl in local]
        print(json.dumps({
            "binary": "baseline" if before else "corrected",
            "irrelevant_grype_findings": len(irrelevant),
            "duplicate_workspace_advisories": len(
                {advisory for purl, advisory in irrelevant if purl == "pkg:npm/minimist"}
                & {advisory for purl, advisory in irrelevant if purl == "pkg:npm/minimist@1.2.5"}),
        }), flush=True)
        if not before:
            assert not irrelevant
            vulnerable = ("pkg:npm/lodash@4.17.20", "GHSA-35jh-r3h4-6jhm")
            lock["packages"]["node_modules/branch"]["dependencies"]["lodash"] = "4.17.20"
            lock["packages"]["node_modules/branch/node_modules/lodash"]["version"] = "4.17.20"
            write(project / "package-lock.json", lock)
            cli("discover", "--target", target, "--trusted-source", "--syft", syft, "--syft-sha256", sha)
            assert scan_grype().count(vulnerable) == 1
    if before:
        return
    assert [(row["version"], row["purl"], row["cpe"]) for row in [root, workspace]] == [
        ("4.17.20", None, None), ("1.2.5", None, None)]
    assert patched["purl"] == "pkg:npm/lodash@4.17.21"
    assert not link_stand_ins
    assert dev["lockfile"]["scope"] == "development"
    assert dev_edges == [dev["bom_ref"]]
    assert coverage["distinct_eligible_selectors"] == 3, coverage


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--before", type=Path)
    parser.add_argument("--syft", required=True, type=Path)
    parser.add_argument("--syft-sha256", required=True)
    parser.add_argument("--profile", type=Path, help="disposable database profile")
    parser.add_argument("--grype", type=Path)
    parser.add_argument("--grype-sha256")
    parser.add_argument("--grype-db-cache", type=Path)
    args = parser.parse_args()
    optional_grype = (args.grype, args.grype_sha256, args.grype_db_cache)
    if any(optional_grype) and not all(optional_grype):
        parser.error("supply --grype, --grype-sha256 and --grype-db-cache together")
    grype = (("--grype", args.grype.resolve(), "--grype-sha256", args.grype_sha256,
              "--grype-db-cache", args.grype_db_cache.resolve()) if args.grype else None)
    if args.before:
        with TemporaryDirectory() as temp:
            qualify(args.before.resolve(), args.syft.resolve(), args.syft_sha256, Path(temp), None, True)
        with TemporaryDirectory() as temp:
            qualify_local_selectors(args.before.resolve(), args.syft.resolve(), args.syft_sha256,
                                    Path(temp), True, grype)
    with TemporaryDirectory() as temp:
        qualify(args.ase.resolve(), args.syft.resolve(), args.syft_sha256, Path(temp),
                args.profile.resolve() if args.profile else None, False)
    with TemporaryDirectory() as temp:
        qualify_local_selectors(args.ase.resolve(), args.syft.resolve(), args.syft_sha256,
                                Path(temp), False, grype)
