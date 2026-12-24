"""Compare fixture inventory, database rows and portfolio API on a fresh database.

Run with the path to a freshly built A.S.E. binary. For a disposable TLS
server, also pass its database-only profile and set the matching
ASE_TEST_{POSTGRES,MYSQL,MARIADB}_{URL,CA_FILE} variables.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
from urllib.parse import unquote, urlencode, urlsplit

from slack_grype_triage import scanner_match

LEVELS = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")
COUNTS_QUERY = """
SELECT (SELECT COUNT(*) FROM targets), (SELECT COUNT(*) FROM inventory_snapshots),
       (SELECT COUNT(*) FROM inventory_observations),
       (SELECT COUNT(*) FROM inventory_heads),
       (SELECT COUNT(*) FROM provider_scans), (SELECT COUNT(*) FROM advisory_evaluations)
"""


def component(number, version="1.0.0"):
    name = f"lifecycle-fixture-{number}"
    return {"type": "library", "name": name, "version": version,
            "purl": f"pkg:npm/{name}@{version}", "bom-ref": name}


def record(path, packages):
    path.write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": packages,
        "dependencies": [{"ref": packages[0]["bom-ref"], "dependsOn": [packages[-1]["bom-ref"]]}],
    }))


def database_counts(driver, work, query=COUNTS_QUERY):
    if driver == "sqlite":
        with sqlite3.connect(work / "fixture.db") as connection:
            return connection.execute(query).fetchone()
    prefix = {"postgresql": "POSTGRES", "mysql": "MYSQL", "mariadb": "MARIADB"}[driver]
    url = urlsplit(os.environ[f"ASE_TEST_{prefix}_URL"])
    assert url.hostname in ("127.0.0.1", "localhost"), "Use a disposable loopback database"
    ca = os.environ[f"ASE_TEST_{prefix}_CA_FILE"]
    env = os.environ.copy()
    if driver == "postgresql":
        env.update(PGPASSWORD=unquote(url.password), PGSSLMODE="verify-full", PGSSLROOTCERT=ca)
        client = ["psql", "-XAt", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", query]
    else:
        env["MYSQL_PWD"] = unquote(url.password)
        client = ["mariadb", "--batch", "--skip-column-names", f"--ssl-ca={ca}",
                  "--ssl-verify-server-cert", "-e", query]
    result = subprocess.check_output(
        [*client, "-h", url.hostname, "-U" if driver == "postgresql" else "-u",
         unquote(url.username), "-p" if driver == "postgresql" else "-P",
         str(url.port), "-d" if driver == "postgresql" else "-D", url.path[1:]],
        env=env, text=True, timeout=15)
    return tuple(map(int, result.split()))


def qualify(binary, work, profile):
    driver = "sqlite"
    if profile is not None:
        config = tomllib.loads(profile)["database"]
        driver = config["driver"]
        section = "postgresql" if driver == "postgresql" else "mysql"
        prefix = {"postgresql": "POSTGRES", "mysql": "MYSQL", "mariadb": "MARIADB"}[driver]
        url = os.environ[f"ASE_TEST_{prefix}_URL"]
        assert os.environ[config[section]["url_env"]] == url
        assert urlsplit(url).hostname in ("127.0.0.1", "localhost"), "Use a disposable loopback database"
    cache = work / "cache"
    (cache / "6").mkdir(parents=True)
    database = cache / "6" / "vulnerability.db"
    database.touch()
    status = {"schemaVersion": "6", "built": datetime.now(timezone.utc).isoformat(),
              "path": str(database), "valid": True}
    descriptor = {"name": "grype", "version": "fixture", "db": {"status": status}, "configuration": {
        "check-for-app-update": False, "externalSources": {"enable": False},
        "db": {"auto-update": False, "require-update-check": False,
               "validate-by-hash-on-start": True, "validate-age": True},
    }}
    initial = [component(number) for number in range(6)]
    changed = [component(1, "2.0.0"), *initial[2:], component(6)]
    matches = [scanner_match(package, f"CVE-2026-99999{number}", "/fixture.lock", None, severity)
               for number, (package, severity) in enumerate(zip(initial, LEVELS, strict=True))]
    scanner = work / "scanner"
    scanner.write_text(f"""#!{sys.executable}
import json, pathlib, sys
root = pathlib.Path({str(work)!r})
status = {status!r}
descriptor = {descriptor!r}
override = root / 'catalog.json'
if override.exists():
    catalog = json.loads(override.read_text())
    status['built'] = catalog['built']
if sys.argv[1] == 'db':
    print(json.dumps(status))
elif (root / 'fail-provider').exists():
    sys.exit(1)
else:
    report = json.loads(pathlib.Path(sys.argv[1].removeprefix('sbom:')).read_text())
    purls = {{row['purl'] for row in report['components']}}
    entries = catalog['matches'] if override.exists() else {matches!r}
    matches = [match for match in entries if match['artifact']['purl'] in purls]
    if len(matches) == 6:
        duplicate = json.loads(json.dumps(matches[0]))
        duplicate['artifact']['locations'] = [{{'path': '/nested/fixture.lock'}}]
        matches.append(duplicate)
    descriptor['db']['status'] = status
    print(json.dumps({{'matches': matches, 'descriptor': descriptor,
                       'distro': catalog.get('distro') if override.exists() else None}}))
""")
    scanner.chmod(0o700)
    cfg = work / "fixture.toml"
    cfg.write_text((profile or '[database]\npath = "fixture.db"\n') + f"""
[providers.grype]
executable = "{scanner}"
sha256 = "{hashlib.sha256(scanner.read_bytes()).hexdigest()}"
db_cache = "{cache}"
[notifications.fixture]
provider = "slack"
endpoint_env = "ASE_FIXTURE_ENDPOINT"
allowed_host = "hooks.slack.com"
[notification_routes.monitoring]
grype_summary = ["fixture"]
verified_remediation = ["fixture", "fixture"]
""")
    token, scoped_token = secrets.token_urlsafe(36), secrets.token_urlsafe(36)
    accounts = work / "accounts.json"
    accounts.write_text(json.dumps([{"name": "fixture", "token_env": "ASE_FIXTURE_SCOPE", "targets": [1]}]))
    env = dict(os.environ, ASE_API_TOKEN=token, ASE_FIXTURE_SCOPE=scoped_token,
               ASE_PROJECT_ACCOUNTS=str(accounts), ASE_FIXTURE_ENDPOINT="https://hooks.slack.com/unused-fixture")
    command = [binary, "--config", cfg]
    def cli(*args, succeeds=True):
        proc = subprocess.run([*command, *map(str, args)], env=env, cwd=work,
                              text=True, capture_output=True, timeout=30)
        if succeeds is not None:
            assert (proc.returncode == 0) == succeeds, (args, proc.stderr)
        elif proc.returncode:
            assert "one or more scheduled evaluations did not complete" in proc.stderr, proc.stderr
        return json.loads(proc.stdout) if proc.stdout.strip() else None

    @contextmanager
    def server():
        with subprocess.Popen([*command, "serve", "--port", "0"], env=env, cwd=work,
                              stderr=subprocess.PIPE, text=True) as proc:
            try:
                line = proc.stderr.readline()
                match = re.search(r"http://127\.0\.0\.1:(\d+)", line)
                assert match, line
                port = int(match[1])
                def get(path, access=token, expected=200, body=None):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                    headers = {} if access is None else {"Authorization": f"Bearer {access}"}
                    if body is not None:
                        headers["Content-Type"] = "application/json"
                    try:
                        conn.request("POST" if body else "GET", "/api/" + path,
                                     json.dumps(body) if body else None, headers)
                        response = conn.getresponse()
                        raw = response.read()
                        assert response.status == expected, (path, response.status, raw)
                        return json.loads(raw) if raw else None
                    finally:
                        conn.close()
                yield get
            finally:
                proc.terminate()
                proc.wait(timeout=10)

    cli("init")
    assert database_counts(driver, work) == (0, 0, 0, 0, 0, 0)
    assert cli("add", "github:qualification/project-one", "--name", "Project One",
               "--owner", "monitoring")["id"] == 1
    assert cli("add", "github:qualification/project-two", "--name", "Project Two",
               "--owner", "monitoring")["id"] == 2
    path = work / "fixture.json"
    record(path, initial)
    first = cli("import", "--target", 1, "--context", "deployed", path)
    for _ in range(2):
        cli("scan", "--target", 1, "--provider", "grype", "--trusted-provider-data")
        cli("evaluate", "--target", 1, "--provider", "grype")
    cli("evaluate", "--target", 1, "--provider", "grype")
    assert database_counts(driver, work) == (2, 1, 1, 1, 2, 3)
    with server() as get:
        report = get("portfolio/overview?target=1")
        assert get("portfolio/overview?target=1") == report
        counts = report["counts"]
        repositories = get("portfolio/projects?filter=repositories")["rows"]
        assert {row["target_id"]: row["details"]["source"] for row in repositories} == {
            1: "github:qualification/project-one", 2: "github:qualification/project-two"
        }, repositories
        assert report["unassessed_projects"] == 0
        assert get("portfolio/overview")["unassessed_projects"] == 1
        assert all(counts[f"current_{level.lower()}"] == 1 for level in LEVELS), counts
        assert all(counts[f"historical_{level.lower()}"] == 1 for level in LEVELS), counts
        assert counts["provider_matches"] == 14, counts
        evaluated = get("portfolio/evidence?target=1&filter=evaluation")["rows"]
        assert {row["status"] for row in evaluated} == {"Current inventory", "Earlier evaluation"}
        assert sum(row["details"]["current"] for row in evaluated) == 1
        assert all(row["details"]["current_inventory"] for row in evaluated)
        record(path, changed)
        current = cli("import", "--target", 1, "--context", "deployed", path)
        after_selection = get("portfolio/overview?target=1")
        inventory_activity = [row for row in after_selection["recent_activity"]
                              if row["kind"] == "Inventory"]
        assert {(row["id"], row["status"]) for row in inventory_activity} == {
            (f"inventory-{first['provenance']['id']}", "Historical"),
            (f"inventory-{current['provenance']['id']}", "Current"),
        }
        assert after_selection["unassessed_projects"] == 1

    repeat = cli("import", "--target", 1, "--context", "deployed", path)
    assert current["provenance"]["id"] == repeat["provenance"]["id"]
    cli("scan", "--target", 1, "--provider", "grype", "--trusted-provider-data")
    cli("evaluate", "--target", 1, "--provider", "grype")
    (work / "fail-provider").touch()
    cli("scan", "--target", 1, "--provider", "grype", "--trusted-provider-data", succeeds=False)
    assert database_counts(driver, work) == (2, 2, 2, 1, 3, 4)

    with server() as get:
        counts = get("portfolio/overview?target=1")["counts"]
        for index, level in enumerate(LEVELS):
            label = level.lower()
            expected = int(index >= 2)
            assert counts[f"current_{label}"] == expected, counts
            assert counts[f"historical_{label}"] == 1, counts
            for period, total in (("current", expected), ("historical", 1)):
                assert get(f"portfolio/vulnerabilities?target=1&filter={period}-{label}")["total"] == total
        assert counts["provider_matches"] == 18 and counts["packages"] == 6, counts
        packages = get("portfolio/technologies?target=1&filter=package")
        assert counts["packages"] == packages["total"]
        for key, category in (("languages", "language"), ("frameworks", "framework"), ("technologies", "technology")):
            assert counts[key] == get(f"portfolio/technologies?target=1&filter={category}")["total"]
        assert {row["details"]["identity"] for row in packages["rows"]} == {row["purl"] for row in changed}
        assert get("portfolio/technologies?target=1&filter=package&q=pkg%3Anpm%2Flifecycle-fixture-1%402.0.0")["total"] == 1
        inventory = get("targets/1/inventory")
        assert {row["purl"] for row in inventory["inventory"]["components"]} == {row["purl"] for row in changed}
        assert inventory["inventory"]["dependencies"] == [
            {"source_ref": changed[0]["bom-ref"], "depends_on": [changed[-1]["bom-ref"]], "provides": []}
        ]
        archived = get(f"portfolio/evidence/inventory/{first['provenance']['id']}?target=1")
        assert {row["details"]["purl"] for row in archived["rows"]} == {row["purl"] for row in initial}
        evaluations = get("portfolio/evidence?target=1&filter=evaluation")
        assert evaluations["total"] == 4
        current_evaluation = next(row for row in evaluations["rows"] if row["details"]["current"])
        evaluation = current_evaluation["details"]["evaluation"]
        evidence = get(f"portfolio/evidence/evaluation/{evaluation}?target=1")
        assert evidence["details"]["coverage"]["provider_matches"] == evidence["total"] == 4
        get(f"evaluations/{evaluation}/deliveries", body={"destinations": ["fixture"]})
        history = "portfolio/activity?target=1&filter=notification"
        assert get(history)["total"] == 1
        delivery, = get(history + "&destination=fixture&delivery_state=pending")["rows"]
        assert delivery["status"] == "Queued"
        assert get(history + "&destination=FIXTURE&delivery_state=pending")["total"] == 0
        assert get(history + "&destination=fixture&delivery_state=delivered")["total"] == 0
        delivery_detail = f"portfolio/activity/detail/{delivery['id']}"
        details = get(delivery_detail)["details"]
        assert details["evidence"] == evaluation and details["attempts"] == 0
        assert isinstance(details["queued_at"], int)
        get(delivery_detail, scoped_token, expected=403)
        assert get("portfolio/activity?target=2&filter=notification")["total"] == 0
        assert get("portfolio/activity?target=1&filter=notification", scoped_token)["total"] == 0
        get("portfolio/projects?target=2", scoped_token, expected=403)
        get("portfolio/overview", None, expected=401)
        assert get("portfolio/remediation?target=1")["total"] == 0
    assert database_counts(driver, work, "SELECT COUNT(*) FROM notification_deliveries") == (1,)
    print(f"{driver}: 6 current and 6 archived packages for project one, 2 snapshots, 2 observations, "
          "3 scans, 4 evaluations, 18 provider matches, 1 delivery. All scope and severity checks passed.")

    case_variants = [
        {"type": "library", "name": name, "version": "1.0.0",
         "purl": f"pkg:nuget/{name}@1.0.0", "bom-ref": name}
        for name in ("Fixture.Library", "fixture.library")
    ]
    record(path, case_variants)
    case_inventory = cli("import", "--target", 2, "--context", "declared", path)
    with server() as get:
        packages = get("portfolio/technologies?target=2&filter=package")
        assert packages["total"] == 1
        assert packages["rows"][0]["details"]["identity"] == "pkg:nuget/fixture.library@1.0.0"
        observation = case_inventory["provenance"]["id"]
        evidence = get(f"portfolio/evidence/inventory/{observation}?target=2")
        assert {row["details"]["purl"] for row in evidence["rows"]} == {
            row["purl"] for row in case_variants
        }
    print(f"{driver}: equivalent registry spellings display as one package; both source records are retained.")

    (work / "fail-provider").unlink()
    shared, additional = component(10), component(11)
    for target in (1, 2):
        record(path, [shared, additional])
        cli("import", "--target", target, "--context", "deployed", path)
    summary_queries = """
    SELECT (SELECT COUNT(*) FROM provider_scans),
           (SELECT COUNT(*) FROM advisory_evaluations),
           (SELECT COUNT(*) FROM notification_deliveries)
    """
    first_id, second_id = "CVE-2026-9999910", "CVE-2026-9999911"
    base_time = datetime.now(timezone.utc) - timedelta(hours=1)
    base_match = scanner_match(shared, first_id, "/fixture.lock", None, "High")
    second_match = scanner_match(additional, second_id, "/fixture.lock", None, "Low")
    escalated = scanner_match(shared, first_id, "/fixture.lock", None, "Critical")
    fixed = scanner_match(shared, first_id, "/fixture.lock", "2.0.0", "Critical")
    before = database_counts(driver, work, summary_queries)
    first_evaluations = {}
    last_evaluations = {}
    for stage, (name, report, fails, scans, alerts) in enumerate((
        ("first", [base_match, second_match], False, 2, 2),
        ("unchanged, fresh catalog", [base_match, second_match], False, 2, 0),
        ("severity increased", [escalated, second_match], False, 2, 2),
        ("fix available", [fixed, second_match], False, 2, 2),
        ("provider failed", [], True, 0, 0),
        ("recovered, unchanged", [fixed, second_match], False, 2, 0),
        ("unchanged, cached catalog", [fixed, second_match], False, 0, 0),
    )):
        catalog_step = stage - 1 if name.endswith("cached catalog") else stage
        (work / "catalog.json").write_text(json.dumps({
            "built": (base_time + timedelta(seconds=catalog_step)).isoformat(),
            "matches": report,
        }))
        if fails:
            (work / "fail-provider").touch()
        for target in (1, 2):
            cli("schedule", "set", "--target", target, "--every-seconds", 300, "--scan-grype")
        with ThreadPoolExecutor(max_workers=2) as workers:
            attempts = [attempt for result in workers.map(
                lambda _: cli("run-due", "--trusted-local-providers",
                              succeeds=None if fails else True), range(2)
            ) for attempt in result["attempts"]]
        if fails:
            (work / "fail-provider").unlink()
        assert sorted(row["target"] for row in attempts) == [1, 2], (name, attempts)
        assert all(row["status"] == ("retry_scheduled" if fails else "succeeded")
                   for row in attempts), (name, attempts)
        after = database_counts(driver, work, summary_queries)
        delta = tuple(last - first for first, last in zip(before, after, strict=True))
        assert delta == (scans, scans, alerts), (name, delta, before, after)
        before = after
        with server() as get:
            if fails:
                failure, = get("portfolio/activity?target=1&filter=evaluation&outcome=failed")["rows"]
                assert failure["details"]["event"] == "assessment-failure"
                assert get(f"portfolio/activity/detail/{failure['id']}") == failure
            for target in (1, 2):
                if not fails:
                    eval_id = next(row["grype_evaluation_id"] for row in attempts if row["target"] == target)
                    last_evaluations[target] = eval_id
                    first_evaluations.setdefault(target, eval_id)
                counts = get(f"portfolio/overview?target={target}")["counts"]
                severity = "high" if stage < 2 else "critical"
                assert counts[f"current_{severity}"] == 1 and counts["current_low"] == 1, (name, counts)
                if stage >= 2:
                    historical = "high" if stage == 2 else "critical"
                    assert counts[f"historical_{historical}"] >= 1, (name, counts)
                    archived = get(f"portfolio/evidence/evaluation/{first_evaluations[target]}?target={target}")
                    assert any(first_id in row["title"] and row["details"]["severity"] == "high"
                               for row in archived["rows"]), (name, archived)
                current = get(f"portfolio/vulnerabilities?target={target}&filter=occurrence")["rows"]
                occurrence = next(row["details"] for row in current if row["details"]["purl"] == shared["purl"])
                assert occurrence["first_evaluation"] == occurrence["state_evaluation"] == first_evaluations[target]
                assert occurrence["evaluation"] == last_evaluations[target]
                assert occurrence["last_seen"] >= occurrence["first_seen"]
                if not fails:
                    evidence = get(f"portfolio/evidence/evaluation/{eval_id}?target={target}")
                    assert evidence["total"] == 2, (name, evidence)
                    outbox = cli("notify", "status", "--evaluation", eval_id)
                    assert len(outbox) == alerts // 2 and all(
                        row["destination"] == "fixture" and row["state"] == "pending" for row in outbox
                    ), (name, outbox)
        print(f"{driver} | {name} | scans +{delta[0]}, evaluations +{delta[1]}, "
              f"queued deliveries +{delta[2]} | dashboard 1 {severity}, 1 low per project", flush=True)

    def deb(version):
        return {"type": "library", "name": "fixture-deb", "version": version, "bom-ref": "fixture-deb",
                "purl": f"pkg:deb/debian/fixture-deb@{version}?arch=amd64&distro=debian-12"}

    affected, patched = deb("1.0.0"), deb("2.0.0")
    advisory = "CVE-2026-9999920"
    distro = {"name": "debian", "version": "12"}
    match = scanner_match(affected, advisory, "/fixture-dpkg", patched["version"], "High")
    match["artifact"]["type"] = "deb"
    match["vulnerability"]["namespace"] = "debian:distro:debian:12"
    match["matchDetails"][0]["searchedBy"]["namespace"] = "debian:distro:debian:12"
    supplementary = deepcopy(match)
    supplementary["vulnerability"]["namespace"] = "nvd:cpe"
    supplementary["matchDetails"][0]["searchedBy"]["namespace"] = "nvd:cpe"
    (work / "catalog.json").write_text(json.dumps({
        "built": (base_time + timedelta(seconds=10)).isoformat(),
        "matches": [match, supplementary], "distro": distro,
    }))

    def deploy(package):
        record(path, [package])
        cli("import", "--target", 1, "--context", "deployed", path)
        cli("schedule", "set", "--target", 1, "--every-seconds", 300, "--scan-grype")
        attempt, = cli("run-due", "--trusted-local-providers")["attempts"]
        assert attempt["target"] == 1 and attempt["status"] == "succeeded", attempt
        return attempt

    first = deploy(affected)
    occurrence = next(row for row in cli("lifecycle", "--target", 1)["occurrences"]
                      if row["advisory_id"] == advisory)
    occurrence_id = occurrence["id"]
    assert occurrence["first_evaluation_id"] == first["grype_evaluation_id"]
    with server() as get:
        review = "portfolio/remediation?grouped=true&filter=review&target=1&" + urlencode({"q": advisory})
        group, = get(review)["rows"]
        package = urlencode({"software": group["details"]["group_key"]})
        finding, = get(f"{review}&{package}")["rows"]
        assert finding["target_id"] == 1 and finding["details"]["advisory"] == advisory
        assert patched["version"] in finding["details"]["reported_fixes"]
    ticket = ("sync-ticket", "--target", 1, "--occurrence", occurrence_id, "--issue", 17)
    assert cli(*ticket)["desired_label_present"] is None
    resolve_args = ("remediate", "--target", 1, "--provider", "grype", "--occurrence", occurrence_id)
    before_invalid = database_counts(driver, work, summary_queries)
    cli(*resolve_args, succeeds=False)
    assert database_counts(driver, work, summary_queries) == before_invalid
    clean = deploy(patched)
    assert cli("notify", "status", "--evaluation", clean["grype_evaluation_id"]) == []
    before_verify = database_counts(driver, work, summary_queries)
    verified = cli(*resolve_args)
    assert verified["fixed_purls"] == [patched["purl"]] and verified["fixed_scan_id"] == clean["grype_scan_id"]
    cli(*resolve_args, succeeds=False)
    assert database_counts(driver, work, summary_queries) == (*before_verify[:2], before_verify[2] + 1)
    initial_deliveries = cli("notify", "status", "--evaluation", first["grype_evaluation_id"])
    initial_alert, confirmation = initial_deliveries
    assert "remediation_id" not in initial_alert and initial_alert["destination"] == "fixture"
    assert confirmation["remediation_id"] == verified["id"] and confirmation["destination"] == "fixture"
    cli("evaluate", "--target", 1, "--provider", "grype")
    assert cli("notify", "status", "--evaluation", first["grype_evaluation_id"]) == initial_deliveries
    assert cli(*ticket)["desired_label_present"] is True
    with server() as get:
        assert get("portfolio/remediation?target=1&filter=verified")["total"] == 1
        assert get("portfolio/remediation?target=2&filter=verified")["total"] == 0
        event, = get("portfolio/activity?target=1&filter=remediation")["rows"]
        assert event["id"] == f"remediation-{verified['id']}"
        assert event["details"]["verification"] == verified["id"]
        assert event["details"]["relation"] == occurrence_id
        assert event["details"]["evidence"] == first["grype_evaluation_id"]
        assert get(f"portfolio/activity/detail/{event['id']}") == event
        assert get("portfolio/activity?target=2&filter=remediation")["total"] == 0
        verification = f"targets/1/remediations/{occurrence_id}?verification={verified['id']}"
        saved, = get(verification)["remediations"]
        assert saved["id"] == verified["id"] and saved["fixed_scan_id"] == clean["grype_scan_id"]
        assert saved["fixed_purls"] == [patched["purl"]]
    reopened = deploy(affected)
    history = cli("remediation-history", "--target", 1, "--occurrence", occurrence_id)["remediations"]
    assert len(history) == 1 and history[0]["id"] == verified["id"]
    assert history[0]["reopened_evaluation_id"] == reopened["grype_evaluation_id"]
    reopened_evaluation = reopened["grype_evaluation_id"]
    assert len(cli("notify", "status", "--evaluation", reopened_evaluation)) == 1
    change_count = {
        "sqlite": "json_array_length(CAST(change_report AS TEXT))",
        "postgresql": "jsonb_array_length(convert_from(change_report, 'UTF8')::jsonb)",
        "mysql": "JSON_LENGTH(CONVERT(change_report USING utf8mb4))",
        "mariadb": "JSON_LENGTH(CONVERT(change_report USING utf8mb4))",
    }[driver]
    assert database_counts(driver, work, f"""
        SELECT {change_count} FROM notification_deliveries WHERE evaluation_id={reopened_evaluation}
    """) == (1,)
    assert cli(*ticket)["desired_label_present"] is False
    with server() as get:
        assert get("portfolio/remediation?target=1&filter=reopened")["total"] == 1
        events = get("portfolio/activity?target=1&filter=remediation&sort=newest")["rows"]
        assert len(events) == 2 and events[0]["date"] >= events[1]["date"]
        event, = (row for row in events if row["id"] == f"reopened-{verified['id']}")
        assert event["details"]["evidence"] == reopened_evaluation
        assert get(f"portfolio/activity/detail/{event['id']}") == event
        saved, = get(verification)["remediations"]
        assert saved["reopened_evaluation_id"] == reopened_evaluation
        states = get(f"targets/1/lifecycle?occurrence={occurrence_id}")["states"]
        assert [(state["evaluation_id"], state["state"], state["baseline"]) for state in states] == [
            (first["grype_evaluation_id"], "observed", False)
        ], states
        assert get(f"targets/2/lifecycle?occurrence={occurrence_id}")["states"] == []
        import_query = urlencode({"provider": "guarddog", "purl": shared["purl"]})
        marker = "activity-fixture-redacted-input"
        get(f"package-behavior?{import_query}", expected=422, body={"invalid": marker})
        rejected, = get("portfolio/activity?filter=audit&outcome=rejected")["rows"]
        assert rejected["title"] == "Package evidence import rejected"
        assert rejected["details"]["http_status"] == 422
        day = rejected["date"][:10]
        filters = urlencode({"filter": "audit", "actor": rejected["details"]["actor"],
                             "from": day, "to": day, "outcome": "rejected"})
        assert get(f"portfolio/activity?{filters}")["rows"] == [rejected]
        raw = f"portfolio/activity/detail/{rejected['id']}?raw=true"
        technical = get(raw)
        assert technical["http_status"] == 422 and technical["route_template"] == "/api/package-behavior"
        assert marker not in json.dumps(technical)
        get(raw, scoped_token, expected=403)
    assert database_counts(driver, work, "SELECT COUNT(*) FROM advisory_remediations") == (1,)
    deploy(patched)
    verified_again = cli(*resolve_args)
    cli(*resolve_args, succeeds=False)
    reopened_alert, next_confirmation = cli("notify", "status", "--evaluation", reopened_evaluation)
    assert "remediation_id" not in reopened_alert
    assert next_confirmation["remediation_id"] == verified_again["id"] != verified["id"]
    assert next_confirmation["idempotency_key"] != confirmation["idempotency_key"]
    assert database_counts(driver, work, """
        SELECT (SELECT COUNT(*) FROM advisory_remediations),
               (SELECT COUNT(*) FROM notification_deliveries WHERE remediation_id IS NOT NULL)
    """) == (2, 2)
    print(f"{driver} | affected → verified → rollback → verified again | "
          f"2 remediation episodes, 2 confirmations, 1 rollback alert, "
          f"0 confirmations for an unverified fix or repeat", flush=True)
    technology = cli("add", "nginx", "--version", "1.28.0")["id"]
    with server() as get:
        infrastructure, = get(f"portfolio/projects?target={technology}&filter=infrastructure")["rows"]
        assert infrastructure["details"]["source"] == "technology:nginx"
        declared, = get(f"portfolio/technologies?target={technology}&filter=technology")["rows"]
        assert declared["title"] == "nginx" and declared["details"]["version"] == "1.28.0"
        assert declared["details"]["projects"] == [technology]
        assert get("portfolio/technologies?target=1&filter=technology&q=nginx")["total"] == 0
    print(f"{driver} | registered infrastructure | nginx 1.28.0 linked to its own project", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("--profile", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="ase-lifecycle-") as temporary:
        qualify(args.ase.resolve(), Path(temporary), args.profile.read_text() if args.profile else None)
