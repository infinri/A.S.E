"""Exercise Remediation and Activity against disposable local projects and browser sessions."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlencode, urlsplit

from data_lifecycle import component, record
from slack_grype_triage import scanner_match


def qualify(binary, root, output):
    fixed, unsupported, unfixed = (component(number) for number in range(3))
    def deb(version):
        return {"type": "library", "name": "fixture-deb", "version": version, "bom-ref": "fixture-deb",
                "purl": f"pkg:deb/debian/fixture-deb@{version}?arch=amd64&distro=debian-12"}

    distribution, patched = deb("1.0.0"), deb("2.0.0")
    advisories = [f"CVE-2026-99999{number}" for number in range(6)]
    matches = [scanner_match(fixed, advisories[0], "/package-lock.json", "2.0.0"),
               scanner_match(fixed, advisories[1], "/package-lock.json", "2.0.0", "High"),
               scanner_match(unsupported, advisories[2], "/package-lock.json", "2.0.0"),
               scanner_match(unfixed, advisories[3], "/package-lock.json", None)]
    matches[2]["vulnerability"]["fix"]["versions"].append("3.0.0")
    distro = {"name": "debian", "version": "12"}
    for advisory in advisories[4:]:
        match = scanner_match(distribution, advisory, "/fixture-dpkg", "2.0.0", "High")
        match["artifact"]["type"] = "deb"
        match["vulnerability"]["namespace"] = "debian:distro:debian:12"
        match["matchDetails"][0]["searchedBy"]["namespace"] = "debian:distro:debian:12"
        matches.append(match)
    cache = root / "cache" / "6"
    cache.mkdir(parents=True)
    provider_db = cache / "vulnerability.db"
    provider_db.touch()
    status = {"schemaVersion": "6", "built": datetime.now(timezone.utc).isoformat(),
              "path": str(provider_db), "valid": True}
    descriptor = {"name": "grype", "version": "fixture", "db": {"status": status}, "configuration": {
        "check-for-app-update": False, "externalSources": {"enable": False},
        "db": {"auto-update": False, "require-update-check": False,
               "validate-by-hash-on-start": True, "validate-age": True},
    }}
    scanner = root / "scanner"
    scanner.write_text(f"""#!{sys.executable}
import json, pathlib, sys
if sys.argv[1] == 'db':
    print(json.dumps({status!r}))
elif pathlib.Path({str(root / "fail-scheduled-assessment")!r}).exists():
    raise SystemExit(1)
else:
    sbom = json.loads(pathlib.Path(sys.argv[1].removeprefix('sbom:')).read_text())
    packages = {{row['purl'] for row in sbom['components']}}
    matches = [item for item in {matches!r} if item['artifact']['purl'] in packages]
    print(json.dumps({{'matches': matches, 'descriptor': {descriptor!r}, 'distro': {distro!r}}}))
""")
    scanner.chmod(0o700)
    profile = root / "fixture.toml"
    profile.write_text(f'''[database]
path = "fixture.db"

[providers.grype]
executable = "{scanner}"
sha256 = "{hashlib.sha256(scanner.read_bytes()).hexdigest()}"
db_cache = "{cache.parent}"

[notifications.fixture]
provider = "slack"
endpoint_env = "ASE_FIXTURE_ENDPOINT"
allowed_host = "hooks.slack.com"
''')
    accounts = root / "accounts.json"
    accounts.write_text(json.dumps([{"name": "fixture", "token_env": "ASE_FIXTURE_SCOPE", "targets": [1]}]))
    env = {key: value for key, value in os.environ.items() if not key.startswith("ASE_")}
    env.update(ASE_API_TOKEN=secrets.token_urlsafe(36), ASE_AUDITOR_TOKEN=secrets.token_urlsafe(36),
               ASE_FIXTURE_SCOPE=secrets.token_urlsafe(36), ASE_PROJECT_ACCOUNTS=str(accounts),
               ASE_BROWSER_AUTH_DB=str(root / "auth.db"), ASE_FIXTURE_PASSWORD=secrets.token_urlsafe(36),
               ASE_RENOVATE_TOKEN=secrets.token_urlsafe(36), ASE_RENOVATE_SCOPE="github:fixture/primary",
               ASE_FIXTURE_ENDPOINT="https://hooks.slack.com/unused-disposable-fixture")
    if os.environ.get("ASE_CHROMIUM"):
        env["ASE_CHROMIUM"] = os.environ["ASE_CHROMIUM"]
    command = [binary, "--config", profile]

    def cli(*args, stdin=None, succeeds=True):
        result = subprocess.run([*command, *map(str, args)], text=True, input=stdin,
                                capture_output=True, env=env, cwd=root, timeout=30)
        assert (result.returncode == 0) == succeeds, (args, result.stderr)
        return result.stdout

    cli("auth", "init", "--username", "fixture-operator", stdin=env["ASE_FIXTURE_PASSWORD"] + "\n")
    assert json.loads(cli("add", "github:fixture/primary", "--name", "Fixture Primary"))["id"] == 1
    assert json.loads(cli("add", "github:fixture/secondary", "--name", "Fixture Secondary"))["id"] == 2

    def deploy(target, *packages):
        sbom = root / "fixture.json"
        record(sbom, packages)
        snapshot = json.loads(cli("import", sbom, "--target", target, "--context", "deployed"))
        scan = json.loads(cli("scan", "--target", target, "--provider", "grype", "--trusted-provider-data"))
        evaluation = json.loads(cli("evaluate", "--target", target, "--provider", "grype"))
        return {"observation": snapshot["provenance"]["id"], "scan": scan["scan_id"],
                "evaluation": evaluation["evaluation_id"]}

    first = deploy(1, fixed, unsupported, unfixed, distribution)
    second = deploy(2, fixed, distribution)
    selected = ("--target", 1, "--purl", fixed["purl"], "--advisory", advisories[0])
    plan = json.loads(cli("remediation-plan", *selected))
    assert plan["status"] == "candidate_for_review" and plan["fixed_version"] == "2.0.0", plan
    unsupported_plan = json.loads(cli("remediation-plan", "--target", 1, "--purl", unsupported["purl"],
                                       "--advisory", advisories[2]))
    assert unsupported_plan["reason"] == "no_unambiguous_supported_fix", unsupported_plan
    plan_file = root / "plan.json"
    plan_file.write_text(json.dumps(plan))
    execute = ("run-renovate", "--plan", plan_file, "--renovate", sys.executable, "--approve-scan", first["scan"])
    cli(*execute, stdin="raise SystemExit(1)\n", succeeds=False)
    cli(*execute, stdin="raise SystemExit(0)\n")

    def occurrence(advisory, target=1):
        results = json.loads(cli("lifecycle", "--target", target))["occurrences"]
        found, = (row for row in results if row["advisory_id"] == advisory)
        return found["id"]

    fixes = [occurrence(advisory) for advisory in advisories[4:]]
    resolved = occurrence(advisories[4], 2)

    def verify(identity, succeeds=True, target=1):
        output = cli("remediate", "--target", target, "--provider", "grype", "--occurrence", identity, succeeds=succeeds)
        return json.loads(output) if succeeds else None

    verify(fixes[0], succeeds=False)
    clean = deploy(1, fixed, unsupported, unfixed, patched)
    verified = [verify(identity) for identity in fixes]
    assert all(row["fixed_scan_id"] == clean["scan"] and row["fixed_purls"] == [patched["purl"]] for row in verified)
    reopened = deploy(1, fixed, unsupported, unfixed, distribution)
    history = json.loads(cli("remediation-history", "--target", 1, "--occurrence", fixes[0]))["remediations"]
    assert history[0]["reopened_evaluation_id"] == reopened["evaluation"]
    deploy(2, fixed, patched)
    resolved_record = verify(resolved, target=2)
    queued, = json.loads(cli("notify", "enqueue", "--evaluation", first["evaluation"],
                             "--destination", "fixture"))["delivery_ids"]
    cli("schedule", "set", "--target", 1, "--every-seconds", 300, "--scan-grype")
    (root / "fail-scheduled-assessment").touch()
    scheduled, = json.loads(cli("run-due", "--trusted-local-providers", succeeds=False))["attempts"]
    assert scheduled["target"] == 1 and scheduled["status"] == "retry_scheduled", scheduled

    fixture = {"first": first, "second": second, "clean": clean, "reopened": reopened, "fixes": fixes,
               "verified": verified, "resolved": resolved_record, "purl": fixed["purl"],
               "delivery": queued, "advisories": advisories, "output": str(output) if output else None}
    with subprocess.Popen([*command, "serve", "--port", "0"], env=env, cwd=root,
                          stderr=subprocess.PIPE, text=True) as server:
        try:
            address = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
            assert address.startswith("http://127.0.0.1:"), address
            port = urlsplit(address).port

            def api(endpoint, token, body, expected):
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    connection.request("POST" if body is not None else "GET", "/api/" + endpoint, body, {
                        "Authorization": "Bearer " + env[token], "Content-Type": "application/json",
                    })
                    response = connection.getresponse()
                    raw = response.read()
                    assert response.status == expected, (endpoint, response.status, raw)
                    return json.loads(raw) if raw else None
                finally:
                    connection.close()

            import_path = "package-behavior?" + urlencode({"provider": "guarddog", "purl": fixed["purl"]})
            marker = "fixture-request-data-must-remain-redacted"
            api(import_path, "ASE_API_TOKEN", marker, 422)
            api("targets/1/owner", "ASE_AUDITOR_TOKEN", json.dumps({"owner": marker}), 403)
            api("targets/1/owner", "ASE_API_TOKEN", json.dumps({"owner": "Fixture Owner"}), 200)
            audit = api("audit", "ASE_API_TOKEN", None, 200)["events"]
            assert [row["http_status"] for row in audit] == [422, 403, 200], audit
            assert marker not in json.dumps(audit)
            for index in range(26):
                api("targets/1/owner", "ASE_API_TOKEN", json.dumps({"owner": f"Fixture Owner {index}"}), 200)
            fixture["audit"] = audit
            fixture["privateMarker"] = marker
            script = Path(__file__).with_suffix(".cjs")
            subprocess.run(["node", script, address, json.dumps(fixture)], check=True, env=env, timeout=120)
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: Path(path).resolve())
    parser.add_argument("--output", type=lambda path: Path(path).resolve(), help="save disposable browser screenshots")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="ase-remediation-activity-") as directory:
        qualify(args.binary, Path(directory), args.output)
