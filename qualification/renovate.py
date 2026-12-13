"""Exercise CLI exports for eight ecosystems using synthetic direct Grype matches."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile


def check_lookup(renovate, root, config, language, package, fixed):
    files = {
        "php": {
            "composer.json": json.dumps({"require": {"symfony/http-foundation": "^6.4"}}),
            "composer.lock": json.dumps({"packages": [{"name": "symfony/http-foundation", "version": "v6.4.28"}], "packages-dev": []}),
        },
        "python": {
            "requirements.txt": "flask==0.12.2\nclick==6.0\n",
            "Pipfile": '[packages]\nflask = "==0.12.2"\n',
            "pep621/pyproject.toml": '[project]\nname = "fixture"\nversion = "1.0.0"\ndependencies = ["flask==0.12.2"]\n',
            "pep621/uv.lock": 'version = 1\nrevision = 1\n[[package]]\nname = "flask"\nversion = "0.12.2"\n'
                              'source = { registry = "https://pypi.org/simple" }\n',
            "poetry/pyproject.toml": '[tool.poetry]\nname = "fixture"\nversion = "1.0.0"\n[tool.poetry.dependencies]\nflask = "0.12.2"\n',
        },
        "java": {
            "pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>dev.test</groupId><artifactId>fixture</artifactId>"
                       "<version>1.0</version><dependencies><dependency><groupId>org.apache.logging.log4j</groupId>"
                       "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
            "build.gradle": "repositories { mavenCentral() }\ndependencies { implementation 'org.apache.logging.log4j:log4j-core:2.14.1' }\n",
        },
        "dotnet": {"test.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework>'
                                  '</PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>'},
        "go": {"go.mod": "module example.invalid/fixture\n\ngo 1.22\n\nrequire golang.org/x/net v0.7.0\n"},
        "ruby": {
            "Gemfile": 'source "https://rubygems.org"\ngem "rack", "~> 2.2"\n',
            "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.2)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (~> 2.2)\n",
        },
    }
    if language not in files:
        return
    runner = root / language
    repo = runner / "project"
    repo.mkdir(parents=True)
    for name, content in files[language].items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    local = dict(config, platform="local", dryRun="lookup", baseDir=str(runner / "cache"))
    local.pop("repositories")
    path = runner / "config.json"
    path.write_text(json.dumps(local))
    env = {"HOME": str(runner), "PATH": os.environ["PATH"], "LOG_LEVEL": "debug",
           "LOG_FORMAT": "json", "RENOVATE_CONFIG_FILE": str(path), "GIT_CONFIG_NOSYSTEM": "1"}
    for args in [["init", "-q"], ["add", "."], ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                                                "-c", "commit.gpgsign=false", "commit", "-qm", "fixture"]]:
        subprocess.run(["git", *args], cwd=repo, env=env, check=True)
    result = subprocess.run([renovate, "--platform=local"], cwd=repo, env=env, timeout=180,
                            check=True, stdout=subprocess.PIPE, text=True)
    reports = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
    updates = [(manager, dep["depName"], update["newVersion"])
               for report in reports if report.get("msg") == "packageFiles with updates"
               for manager, manifests in report["config"].items() for manifest in manifests
               for dep in manifest["deps"] for update in dep.get("updates", [])]
    managers = config["enabledManagers"]
    expected = [(m, package, ("v" if language == "go" else "") + fixed) for m in managers]
    assert sorted(updates) == sorted(expected), updates
    print("Local Renovate lookup:", updates, flush=True)


def qualify(binary, output, validator, renovate):
    advisory = "GHSA-m5pq-gvj9-9vr8"
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/regex-provider-snapshot.json"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        db_path = root / "dev.db"
        def run(*args):
            return json.loads(subprocess.check_output([binary, "--database", db_path, *args]))
        for coordinate, name, kind, language, current, fixed in [
            ("cargo/regex", "regex", "rust-crate", "rust", "1.5.4", "1.5.5"),
            ("npm/lodash", "lodash", "npm", "javascript", "4.17.20", "4.17.21"),
            ("composer/symfony/http-foundation", "symfony/http-foundation", "php-composer", "php", "6.4.28", "6.4.29"),
            ("pypi/flask", "flask", "python", "python", "0.12.2", "0.12.3"),
            ("maven/org.apache.logging.log4j/log4j-core", "log4j-core", "java-archive", "java", "2.14.1", "2.15.0"),
            ("nuget/Newtonsoft.Json", "Newtonsoft.Json", "dotnet", "dotnet", "12.0.1", "13.0.1"),
            ("golang/golang.org/x/net", "golang.org/x/net", "go-module", "go", "v0.7.0", "0.17.0"),
            ("gem/rack", "rack", "gem", "ruby", "2.2.2", "2.2.8.1"),
        ]:
            target = run("add", f"github:fixture/{language}")["id"]
            purl = f"pkg:{coordinate}@{current}"
            data = json.loads(fixture.read_text())
            inventory = data["inventory"]
            inventory["components"] = [dict(type="library", name=name, version=current, purl=purl)]
            path = root / "inventory.json"
            path.write_text(json.dumps(inventory))
            snapshot = run("import", path, "--target", str(target))
            report = data["grype"]
            report.update(target=target, snapshot_id=snapshot["id"], inventory_provenance=snapshot["provenance"])
            provider = report["provider_report"]
            provider["database"]["built"] = datetime.now(timezone.utc).isoformat()
            provider["coverage"]["inventory_components"] = 1
            finding = provider["findings"][0]
            finding["artifact"].update(name=name, type=kind, version=current, purl=purl)
            finding["direct_package_name"] = coordinate.split("/", 1)[1].replace("/", ":") if language == "java" else name
            finding["vulnerability"].update(namespace="github:language:" + language, fix=dict(state="fixed", versions=[fixed]))
            with closing(sqlite3.connect(db_path)) as db, db:
                scan_id = db.execute("INSERT INTO provider_scans(snapshot_id,observation_id,provider,report) VALUES(?,?,'grype',?)",
                                     (snapshot["id"], snapshot["provenance"]["id"], json.dumps(report).encode())).lastrowid
            args = ["--target", str(target), "--purl", purl, "--advisory", advisory]
            config = run("renovate-config", *args)
            assert config["dryRun"] == "full" and config["repositories"] == [f"fixture/{language}"]
            approved = run("renovate-config", *args, "--approve-scan", str(scan_id))
            assert config == {**approved, "dryRun": "full"}
            deny, grant = config["packageRules"]
            assert deny == {"matchManagers": config["enabledManagers"], "enabled": False}
            assert grant["dependencyDashboardApproval"] and not grant["automerge"]
            assert config["enabledManagers"] == grant["matchManagers"]
            dest = output / f"{language}.json"
            dest.write_text(json.dumps(config))
            if language == "rust":
                plan = run("remediation-plan", *args)
                profile = root / "profile.toml"
                profile.write_text('[database]\npath = "dev.db"\n')
                receipt = root / "plan.json"
                receipt.write_text(json.dumps(plan))
                runner = Path(__file__).resolve().parents[1] / "bin/ase-run-renovate"
                invocation = [sys.executable, runner, "--ase", binary, "--config", profile,
                              "--plan", receipt, "--renovate", sys.executable]
                native = [binary, "--config", profile, "run-renovate", "--plan", receipt, "--renovate", sys.executable]
                env = {**os.environ, "ASE_RENOVATE_TOKEN": "disposable-fixture",
                       "ASE_RENOVATE_SCOPE": "github:fixture/rust"}
                # Python reads this probe from stdin when launched in place of the bot.
                probe = ('import json,os; c=json.load(open(os.environ["RENOVATE_CONFIG_FILE"])); '
                         'assert "ASE_RENOVATE_TOKEN" not in os.environ and "RENOVATE_AUTOMERGE" not in os.environ; '
                         'assert os.environ["RENOVATE_TOKEN"]=="disposable-fixture"; print(c.get("dryRun","approved"))')
                env["RENOVATE_AUTOMERGE"] = "true"
                for approval, expected in [([], "full"), (["--approve-scan", str(scan_id)], "approved")]:
                    actual = subprocess.check_output([*native, *approval], input=probe, text=True, env=env)
                    assert actual.strip() == expected
                assert subprocess.check_output(invocation, input=probe, text=True, env=env).strip() == "full"
                for approval, scope in [(["--approve-scan", "999999"], env["ASE_RENOVATE_SCOPE"]), ([], "github:fixture/other")]:
                    denied = subprocess.run([*native, *approval], input=probe, text=True,
                                            capture_output=True, env={**env, "ASE_RENOVATE_SCOPE": scope})
                    assert denied.returncode and not denied.stdout
                receipt.write_text(json.dumps({**plan, "fixed_version": "9.9.9"}))
                stale = subprocess.run(native, input=probe, text=True, capture_output=True, env=env)
                assert stale.returncode and "differs from current evidence" in stale.stderr
            if validator:
                subprocess.run([validator, "--strict", dest], check=True)
            if renovate:
                check_lookup(renovate, root, config, language, finding["direct_package_name"], fixed)
            print(language, grant["matchManagers"], grant["allowedVersions"], flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--output", type=Path, help="new directory for synthetic preview configurations")
    parser.add_argument("--validator", type=Path, help="installed renovate-config-validator executable")
    parser.add_argument("--renovate", type=Path, help="opt in to public registry lookup with local Renovate on Linux")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        output = args.output or Path(tmp)
        if args.output:
            output.mkdir()
        qualify(args.binary.resolve(), output, args.validator, args.renovate.resolve() if args.renovate else None)
