"""Measure release A.S.E. in a Docker cgroup. See docs/rebuild/server-benchmark.md."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import contextlib
import csv
import hashlib
import http.client
from importlib.util import find_spec
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import threading
import time


CG = Path("/sys/fs/cgroup")
WORK = Path("/work")
ASE = "/runtime/ase"
PROVIDERS = Path("/providers")
PORT = 18779


def counters(path):
    return dict((name, int(value)) for name, value in
                (line.split() for line in path.read_text().splitlines()))


def disk_bytes(path):
    if path.is_file():
        return path.stat().st_size
    total = 0
    for entry in path.rglob("*"):
        try:
            if entry.is_file():
                total += entry.stat().st_size
        except FileNotFoundError:
            continue
    return total


def network_bytes():
    received = transmitted = 0
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        interface, counts = line.split(":", 1)
        if interface.strip() != "lo":
            fields = counts.split()
            received += int(fields[0])
            transmitted += int(fields[8])
    return received, transmitted


class Sampler:
    def __init__(self, track_disk):
        self.started = time.monotonic()
        self.phase = "setup"
        self.rows = []
        self.processes = {}
        self.track_disk = track_disk
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.collect, daemon=True)

    def collect(self):
        while not self.done.is_set():
            now = time.monotonic() - self.started
            memory = counters(CG / "memory.stat")
            cpu = counters(CG / "cpu.stat")
            rss = dict.fromkeys(("ase", "syft", "grype", "mariadbd", "mysqld", "postgres"), 0)
            ase_anon = 0
            for candidate in Path("/proc").iterdir():
                if not candidate.name.isdecimal():
                    continue
                try:
                    name = (candidate / "comm").read_text().strip()
                    if name not in rss:
                        continue
                    status = dict(line.split(":\t", 1) for line in (candidate / "status").read_text().splitlines()
                                  if line.startswith(("VmRSS:\t", "RssAnon:\t")))
                    value = int(status["VmRSS"].split()[0]) * 1024
                except (OSError, KeyError):
                    continue
                rss[name] += value
                if name == "ase":
                    ase_anon += int(status.get("RssAnon", "0").split()[0]) * 1024
                if name in ("syft", "grype"):
                    # PIDs within each short-lived container are unique over a trial.
                    row = self.processes.setdefault(candidate.name, [name, self.phase, now, now, 0])
                    row[3] = now
                    row[4] = max(row[4], value)
            rx, tx = network_bytes()
            self.rows.append({"seconds": now, "phase": self.phase,
                              "current": int((CG / "memory.current").read_text()),
                              "anon": memory["anon"], "kernel": memory["kernel"], "file": memory["file"],
                              "shmem": memory["shmem"], "inactive_file": memory["inactive_file"],
                              "ase_anon": ase_anon, "cpu_us": cpu["usage_usec"],
                              "throttled_us": cpu["throttled_usec"], "rx_bytes": rx, "tx_bytes": tx,
                              "work_disk_bytes": disk_bytes(WORK) if self.track_disk else 0, **rss})
            self.done.wait(0.1)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.done.set()
        self.thread.join()
        if self.rows:
            with (WORK / "resources.csv").open("w") as file:
                writer = csv.DictWriter(file, fieldnames=self.rows[0].keys())
                writer.writeheader()
                writer.writerows(self.rows)
        (WORK / "provider-processes.json").write_text(json.dumps(list(self.processes.values()), indent=2))
        (WORK / "cgroup-final.json").write_text(json.dumps({
            "limits": {key: (CG / key).read_text().strip() for key in
                       ("cpu.max", "cpuset.cpus.effective", "memory.max", "memory.swap.max")},
            "memory_peak": int((CG / "memory.peak").read_text()),
            "memory_events": counters(CG / "memory.events"),
            "cpu": counters(CG / "cpu.stat"),
            "memory_pressure": (CG / "memory.pressure").read_text(),
            "io": (CG / "io.stat").read_text(),
        }, indent=2))


@contextlib.contextmanager
def server(args, env, name):
    with (WORK / (name + ".log")).open("w") as log:
        process = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT, cwd=WORK)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(12)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def execute(args, *, env=None, stdin=None):
    result = subprocess.run(args, cwd=WORK, input=stdin, env=env, capture_output=True,
                            text=True, timeout=720)
    if result.returncode:
        if args[0] == ASE and "start" in args:
            (WORK / "worker-failed.json").write_text(result.stdout)
        raise RuntimeError(f"{args[:5]} exited {result.returncode}: {result.stderr[-4000:]}")
    return result.stdout


@contextlib.contextmanager
def database(driver, env):
    if driver == "sqlite":
        yield '[database]\ndriver = "sqlite"\npath = "ase.db"\n'
        return
    if driver == "postgresql":
        with postgres(env) as config:
            yield config
        return
    data = WORK / driver
    socket = str(data / "bench.sock")
    if driver == "mariadb":
        execute(["mariadb-install-db", "--no-defaults", f"--datadir={data}",
                 "--auth-root-authentication-method=normal", "--skip-test-db"])
    else:
        execute(["mysqld", "--no-defaults", "--initialize-insecure", f"--datadir={data}"])
    daemon = "mariadbd" if driver == "mariadb" else "mysqld"
    command = [daemon, "--no-defaults", f"--datadir={data}", f"--socket={socket}",
               f"--pid-file={data}/bench.pid", "--bind-address=127.0.0.1", "--ssl-ca=/tls/ca.pem",
               "--ssl-cert=/tls/server.pem", "--ssl-key=/tls/server.key",
               "--innodb-buffer-pool-size=128M"]
    if driver == "mysql":
        command.extend(["--mysqlx=OFF", "--skip-log-bin", "--secure-file-priv=NULL"])
    with server(command, env, driver):
        client = [driver, "--no-defaults", f"--socket={socket}", "--user=root", "--batch", "--skip-column-names"]
        for _ in range(100):
            if not subprocess.run([*client, "-e", "SELECT 1"], capture_output=True).returncode:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError(f"{driver} did not start")
        password = secrets.token_hex(24)
        execute(client, stdin="CREATE DATABASE ase;\n"
                f"CREATE USER 'monitor'@'127.0.0.1' IDENTIFIED BY '{password}' REQUIRE SSL;\n"
                "GRANT ALL PRIVILEGES ON ase.* TO 'monitor'@'127.0.0.1';\n")
        env["ASE_BENCH_DATABASE_URL"] = f"mysql://monitor:{password}@127.0.0.1:3306/ase"
        yield (f'[database]\ndriver = "{driver}"\n[database.mysql]\n'
               'url_env = "ASE_BENCH_DATABASE_URL"\ntls_ca = "/tls/ca.pem"\n')
        sql = ("SELECT COUNT(*) FROM provider_scans; SELECT COUNT(*) FROM advisory_evaluations; "
               "SELECT SUM(DATA_LENGTH+INDEX_LENGTH) FROM information_schema.TABLES WHERE TABLE_SCHEMA='ase';")
        (WORK / f"{driver}-sizes.txt").write_text(execute(client, stdin="USE ase; " + sql))


@contextlib.contextmanager
def postgres(env):
    bin_dir = Path(execute(["pg_config", "--bindir"]).strip())
    data = WORK / "postgresql"
    execute([bin_dir / "initdb", "-D", data, "-U", "bench", "--auth-local=peer",
             "--auth-host=scram-sha-256", "--no-locale", "--encoding=UTF8"])
    command = [bin_dir / "postgres", "-D", data, "-h", "127.0.0.1", "-k", data,
               "-c", "ssl=on", "-c", "ssl_cert_file=/tls/server.pem",
               "-c", "ssl_key_file=/tls/server.key", "-c", "shared_buffers=128MB"]
    with server(command, env, "postgresql"):
        client = [bin_dir / "psql", "-At", "-v", "ON_ERROR_STOP=1", "-h", data, "-U", "bench"]
        for _ in range(100):
            if not subprocess.run([*client, "-d", "postgres", "-c", "SELECT 1"], capture_output=True).returncode:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("PostgreSQL did not start")
        password = secrets.token_hex(24)
        execute([*client, "-d", "postgres"], stdin=f"CREATE ROLE monitor LOGIN PASSWORD '{password}';\n"
                "CREATE DATABASE ase OWNER monitor;\n")
        env["ASE_BENCH_DATABASE_URL"] = f"postgresql://monitor:{password}@127.0.0.1:5432/ase"
        yield ('[database]\ndriver = "postgresql"\n[database.postgresql]\n'
               'url_env = "ASE_BENCH_DATABASE_URL"\ntls_ca = "/tls/ca.pem"\n')
        sql = ("SELECT COUNT(*) FROM provider_scans; SELECT COUNT(*) FROM advisory_evaluations; "
               "SELECT pg_database_size(current_database());")
        (WORK / "postgresql-sizes.txt").write_text(execute([*client, "-d", "ase"], stdin=sql))


def create_project(base, n, package_count=None):
    project = base / f"application-{n:02}"
    project.mkdir(parents=True)
    name = project.name
    if package_count is None:
        package_count = [30, 80, 140, 380, 1000][(n - 1) % 5]
    deps = dict(lodash="4.17.20", axios="1.6.0")
    deps.update({f"{name}-fixture-{i}": "1.0.0" for i in range(package_count - len(deps))})
    app = {"name": name, "version": "1.0.0", "dependencies": deps}
    npm = {"name": name, "version": "1.0.0", "lockfileVersion": 3, "packages": {
        "": app, **{"node_modules/" + pkg: {"version": version} for pkg, version in deps.items()}}}
    (project / "package.json").write_text(json.dumps(app))
    (project / "package-lock.json").write_text(json.dumps(npm))
    if n % 2:
        packages = [{"name":"guzzlehttp/psr7", "version":"2.6.1", "require":{"php":">=7.2"}}]
        (project / "composer.lock").write_text(json.dumps({"packages":packages,"packages-dev":[]}))
        (project / "composer.json").write_text(json.dumps({"name": f"bench/{name}", "require":{"guzzlehttp/psr7":"2.6.1"}}))
    if n % 3 == 0:
        (project / "requirements.txt").write_text("requests==2.31.0\nurllib3==1.26.18\n")
    return project


def configure(database_config):
    profile = WORK / "ase.toml"
    config = database_config + '\n[worker]\ntrusted_local_providers = true\n'
    if limit := os.environ.get("ASE_BENCH_SYFT_MEMORY_LIMIT_MIB"):
        config += f'\n[providers]\nsyft_memory_limit_mib = {int(limit)}\n'
    for provider in ("syft", "grype"):
        path, = PROVIDERS.glob(provider + "-*")
        with path.open("rb") as executable:
            digest = hashlib.file_digest(executable, "sha256").hexdigest()
        config += f'\n[providers.{provider}]\nexecutable = "{path}"\nsha256 = "{digest}"\n'
        if provider == "grype":
            config += 'db_cache = "/cache"\n'
    profile.write_text(config)
    profile.chmod(0o600)
    return [ASE, "--config", str(profile)]


def fetch(path, token, payload=None):
    started = time.monotonic()
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=8)
    try:
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        connection.request("GET" if payload is None else "POST", path, payload, headers)
        response = connection.getresponse()
        response.read()
        status = response.status
    except (OSError, http.client.HTTPException):
        status = 0
    finally:
        connection.close()
    return {"path": path, "status": status, "ms": (time.monotonic() - started) * 1000}


@contextlib.contextmanager
def notification_receiver(command, env):
    ca, ca_key, cert, key, csr, extensions = (
        WORK / name for name in ("receiver-ca.pem", "receiver-ca.key", "receiver.pem",
                                 "receiver.key", "receiver.csr", "receiver.extensions"))
    def openssl(*args):
        subprocess.run(["openssl", *args], capture_output=True, check=True)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=A.S.E. benchmark CA", "-keyout", ca_key, "-out", ca,
            "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=hooks.slack.com",
            "-keyout", key, "-out", csr)
    extensions.write_text("extendedKeyUsage=serverAuth\nsubjectAltName=DNS:hooks.slack.com\n")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
            "-out", cert, "-days", "2", "-extfile", extensions)
    env.update(SSL_CERT_FILE=str(ca), NO_PROXY="*", no_proxy="*",
               ASE_BENCH_WEBHOOK="https://hooks.slack.com/alert")
    with Path(command[-1]).open("a") as config:
        config.write('''
[notifications.fixture]
provider = "slack"
endpoint_env = "ASE_BENCH_WEBHOOK"
allowed_host = "hooks.slack.com"
[notification_routes.benchmark]
grype_summary = ["fixture"]
''')
    received = []

    class Webhook(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append({"at": time.monotonic(), "key": self.headers["Idempotency-Key"],
                             "body_bytes": len(json.dumps(payload))})
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    with ThreadingHTTPServer(("127.0.0.1", 443), Webhook) as receiver:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        receiver.socket = tls.wrap_socket(receiver.socket, server_side=True)
        thread = threading.Thread(target=receiver.serve_forever)
        thread.start()
        try:
            yield received
        finally:
            receiver.shutdown()
            thread.join()


def queue_state(db):
    due, leased, succeeded, failed = db.execute("""
        SELECT count(CASE WHEN enabled AND next_due_at <= unixepoch()
                               AND lease_expires_at IS NULL THEN 1 END),
               count(lease_expires_at), count(last_succeeded_at), count(last_failed_at)
        FROM evaluation_schedules
    """).fetchone()
    deliveries = dict(db.execute("SELECT state, count(*) FROM notification_deliveries GROUP BY state"))
    return dict(due=due, leased=leased, succeeded=succeeded, failed=failed, deliveries=deliveries)


def io_boundary():
    return {"block": (CG / "io.stat").read_text(),
            "reaped_logical": Path("/proc/self/io").read_text()}


def browser_probe(token, stop):
    from playwright.sync_api import sync_playwright

    records = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(env=dict(os.environ, HOME=str(WORK)))
        page = browser.new_page(extra_http_headers={"Authorization": f"Bearer {token}"})
        base = f"http://127.0.0.1:{PORT}/"
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        try:
            with page.expect_response(lambda response: response.url.endswith("/api/portfolio/overview")) as loaded:
                started = time.monotonic()
                page.goto(base)
            page.locator("#overviewContent [data-stat]").first.wait_for()
            if not stop.is_set():
                records.append({"phase": "initial_overview", "status": loaded.value.status,
                                "ms": (time.monotonic() - started) * 1000})
            while not stop.is_set():
                for route, selector in (("projects", "#portfolioSearch"),
                                        ("vulnerabilities", "#portfolioSearch"),
                                        ("overview", "#overviewContent [data-stat]")):
                    if stop.is_set():
                        break
                    started = time.monotonic()
                    with page.expect_response(
                            lambda response: response.url.partition("?")[0].endswith(f"/api/portfolio/{route}")) as loaded:
                        page.locator(f'#sidebar a[data-page="{route}"]').click()
                    page.locator(selector).first.wait_for()
                    page.evaluate("() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                    if not stop.is_set():
                        records.append({"phase": route, "status": loaded.value.status,
                                        "ms": (time.monotonic() - started) * 1000})
                stop.wait(0.3)
        except Exception as error:
            raise RuntimeError(f"Browser probe failed: {page.locator('#status').text_content()}; {errors}") from error
        finally:
            browser.close()
    (WORK / "browser.json").write_text(json.dumps(records, indent=2))


def capacity_drain(command, env, projects, workers, token, clients, simultaneous, deadline):
    started = time.monotonic()
    io = {"active_start": io_boundary()}
    rows = []
    if simultaneous:
        settings = json.dumps({"every_seconds": 3600, "scan_grype": True, "refresh_inventory": True})
        with ThreadPoolExecutor(max_workers=clients) as pool:
            scheduled = list(pool.map(
                lambda target: fetch(f"/api/targets/{target}/schedule", token, settings),
                range(1, projects + 1)))
        (WORK / "schedule-requests.json").write_text(json.dumps(scheduled, indent=2))
        if any(row["status"] != 200 for row in scheduled):
            raise RuntimeError("assessment scheduling failed")
    try:
        with contextlib.ExitStack() as stack:
            db = stack.enter_context(contextlib.closing(
                sqlite3.connect(f"file:{WORK / 'ase.db'}?mode=ro", uri=True, timeout=10)))
            rows.append(dict(second=time.monotonic() - started, **queue_state(db)))
            processes = [stack.enter_context(server(
                [*command, "start", "--poll-seconds", "5", "--deliver-to", "fixture"],
                env, f"capacity-worker-{index}")) for index in range(workers)]
            while time.monotonic() - started < deadline:
                state = queue_state(db)
                rows.append(dict(second=time.monotonic() - started, **state))
                if state["succeeded"] == projects and state["deliveries"].get("delivered") == projects:
                    io["drained"] = io_boundary()
                    break
                if state["failed"] or state["deliveries"].get("failed") or any(
                        process.poll() is not None for process in processes):
                    raise RuntimeError(f"capacity worker failed: {state}")
                time.sleep(0.25)
            else:
                raise RuntimeError(f"capacity deadline exceeded: {state}")
    finally:
        io["workers_reaped"] = io_boundary()
        (WORK / "queue.json").write_text(json.dumps(rows, indent=2))
        (WORK / "active-io.json").write_text(json.dumps(io, indent=2))
    reports = []
    decoder = json.JSONDecoder()
    for path in sorted(WORK.glob("capacity-worker-*.log")):
        rest = path.read_text().lstrip()
        while rest:
            report, offset = decoder.raw_decode(rest)
            if "attempts" in report and any("target" in row for row in report["attempts"]):
                reports.append(report)
            rest = rest[offset:].lstrip()
    return reports, rows[-1]["second"]


def verify_capacity(db, received, projects):
    receipts = dict(db.execute("SELECT idempotency_key, evaluation_id FROM notification_deliveries"))
    seen = Counter(row["key"] for row in received)
    result = {
        "journal_mode": db.execute("PRAGMA journal_mode").fetchone()[0],
        "remediations": db.execute("SELECT count(*) FROM advisory_remediations").fetchone()[0],
        "queue": queue_state(db),
        "producer_count": len(receipts),
        "accepted_count": len(received),
        "distinct_accepted": len(seen),
        "schedules": db.execute("""
            SELECT target_id, last_started_at, last_finished_at, last_failed_at
            FROM evaluation_schedules ORDER BY target_id
        """).fetchall(),
    }
    (WORK / "notification-received.json").write_text(json.dumps(received, indent=2))
    (WORK / "consistency.json").write_text(json.dumps(result, indent=2))
    assert len(receipts) == len(received) == len(seen) == projects, result
    assert receipts.keys() == seen.keys()
    assert result["remediations"] == 0 and result["queue"]["leased"] == result["queue"]["due"] == 0
    return result


def trial(driver, projects, sampler, idle_seconds, workers, project_root, source_kind, unchanged, browser, fixture_factory=create_project, clients=1, capacity=False, simultaneous=False, deadline=1200):
    env = dict(os.environ, HOME=str(WORK), ASE_API_TOKEN=secrets.token_urlsafe(32))
    phases = {}
    start = time.monotonic()
    with database(driver, env) as database_config:
        command = configure(database_config)
        execute([*command, "init"], env=env)
        phases["database_and_schema_seconds"] = time.monotonic() - start
        sampler.phase = "cold_dashboard"
        start = time.monotonic()
        token = env["ASE_API_TOKEN"]
        with contextlib.ExitStack() as stack:
            received = stack.enter_context(notification_receiver(command, env)) if capacity else []
            stack.enter_context(server([*command, "serve", "--port", str(PORT)], env, "dashboard"))
            for _ in range(400):
                if fetch("/api/targets", token)["status"] == 200:
                    break
                time.sleep(0.025)
            else:
                raise RuntimeError("dashboard failed to open")
            phases["dashboard_first_api_seconds"] = time.monotonic() - start
            sampler.phase = "cold_worker_empty"
            start = time.monotonic()
            execute([*command, "start", "--once"], env=env)
            phases["empty_worker_first_cycle_seconds"] = time.monotonic() - start
            paths = ("/", "/app.js", "/api/targets", "/api/portfolio/overview", "/api/portfolio/vulnerabilities")
            requests = []

            def probe(phase, stop):
                while not stop.is_set():
                    for path in paths:
                        if stop.is_set():
                            break
                        requests.append(dict(fetch(path, token), phase=phase))
                    stop.wait(0.4)

            def observe(phase, action):
                sampler.phase = phase
                began = time.monotonic()
                stop = threading.Event()
                probes = [threading.Thread(target=probe, args=(phase, stop), daemon=True)
                          for _ in range(clients)]
                for thread in probes:
                    thread.start()
                try:
                    return action()
                finally:
                    stop.set()
                    for thread in probes:
                        thread.join()
                    phases[phase + "_probe_seconds"] = time.monotonic() - began
                    (WORK / "http.json").write_text(json.dumps(requests, indent=2))

            with server([*command, "start", "--poll-seconds", "60"], env, "initial-idle-worker"):
                sampler.phase = "idle"
                time.sleep(idle_seconds)
                observe("idle_http", lambda: time.sleep(4))
            sampler.phase = "register"
            start = time.monotonic()
            for n in range(1, projects + 1):
                project = project_root if project_root is not None else fixture_factory(WORK / "fixtures", n)
                source = ["--source-kind", source_kind] if source_kind is not None else []
                execute([*command, "add", str(project), *source, "--owner", "benchmark", "--monitor-local"], env=env)
            phases["registration_seconds"] = time.monotonic() - start

            def scan(receipt_name):
                start = time.monotonic()
                def batch(_):
                    return json.loads(execute([*command, "start", "--once"], env=env))

                if capacity and receipt_name == "worker":
                    results, elapsed = capacity_drain(
                        command, env, projects, workers, token, clients, simultaneous, deadline)
                    attempts = [attempt for result in results for attempt in result["attempts"]]
                else:
                    results = []
                    attempts = []
                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        while len(attempts) < projects:
                            wave = list(pool.map(batch, range(workers)))
                            completed = [attempt for result in wave for attempt in result["attempts"]]
                            if not completed:
                                break
                            results.extend(wave)
                            attempts.extend(completed)
                    elapsed = time.monotonic() - start
                phases[receipt_name + "_assessment_seconds"] = elapsed
                (WORK / (receipt_name + ".json")).write_text(json.dumps(results, indent=2))
                if len(attempts) != projects or any(x["status"] != "succeeded" for x in attempts):
                    raise RuntimeError("benchmark assessments did not all succeed; see worker.json")
                if len({attempt["target"] for attempt in attempts}) != projects:
                    raise RuntimeError("benchmark assessed a project more than once")
                return attempts

            if not browser:
                attempts = observe("active", lambda: scan("worker"))
            else:
                stop_browser = threading.Event()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    browser_run = pool.submit(browser_probe, token, stop_browser)
                    try:
                        attempts = observe("active", lambda: scan("worker"))
                    finally:
                        stop_browser.set()
                    browser_run.result()
            with server([*command, "start", "--poll-seconds", "60"], env, "recovery-worker"):
                sampler.phase = "recovery"
                time.sleep(idle_seconds)
                observe("post_scan_http", lambda: time.sleep(3))
            if unchanged:
                sampler.phase = "reschedule"
                for attempt in attempts:
                    execute([*command, "schedule", "set", "--target", str(attempt["target"]),
                             "--every-seconds", "3600", "--scan-grype", "--refresh-inventory"], env=env)
                again = observe("active_unchanged", lambda: scan("unchanged"))
                identities = lambda rows: {x["target"]: (x["grype_scan_id"], x["grype_evaluation_id"]) for x in rows}
                if identities(again) != identities(attempts):
                    raise RuntimeError("unchanged run did not reuse its saved scans and evaluations")
            sampler.phase = "verify_disk"
            if capacity:
                connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=12)
                try:
                    connection.request("GET", "/api/portfolio/overview",
                                       headers={"Authorization": f"Bearer {token}"})
                    with connection.getresponse() as response:
                        assert response.status == 200
                        overview = json.load(response)
                finally:
                    connection.close()
                (WORK / "settled-overview.json").write_text(json.dumps(overview, indent=2))
                assert overview["counts"]["projects"] == overview["counts"]["active_projects"] == projects
                unassessed = overview["unassessed_projects"]
                assert unassessed == 0 or (overview["limited"] and unassessed is None)
                with contextlib.closing(sqlite3.connect(f"file:{WORK / 'ase.db'}?mode=ro", uri=True)) as db:
                    verify_capacity(db, received, projects)
            if driver == "sqlite":
                with sqlite3.connect(f"file:{WORK / 'ase.db'}?mode=ro", uri=True) as db:
                    phases["counts"] = db.execute("SELECT count(*), SUM(component_count) FROM inventory_snapshots").fetchone()
                    phases["scans"] = db.execute("SELECT count(*) FROM provider_scans").fetchone()[0]
                    phases["evaluations"] = db.execute("SELECT count(*) FROM advisory_evaluations").fetchone()[0]
                phases["ase_db_bytes"] = sum(file.stat().st_size for file in WORK.glob("ase.db*"))
            if capacity:
                assert phases["counts"][0] == phases["scans"] == phases["evaluations"] == projects
            phases["grype_cache_bytes"] = disk_bytes(Path("/cache"))
            checks = []
            for attempt in attempts:
                target, evaluation = attempt["target"], attempt["grype_evaluation_id"]
                connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=12)
                connection.request("GET", f"/api/targets/{target}/grype-triage?evaluation={evaluation}&all=true",
                                   headers={"Authorization": f"Bearer {token}"})
                response = connection.getresponse()
                body = response.read()
                if response.status != 200:
                    raise RuntimeError(f"saved Grype evaluation {evaluation} could not be opened")
                matches = json.loads(body)["counts"]
                checks.append({"target": target, "evaluation": evaluation, "findings": sum(matches.values())})
                connection.close()
            (WORK / "findings-checked.json").write_text(json.dumps(checks, indent=2))
    if driver != "sqlite":
        phases[f"{driver}_datadir_bytes"] = disk_bytes(WORK / driver)
    phases["fixture_bytes"] = disk_bytes(project_root if project_root is not None else WORK / "fixtures")
    phases["ase_binary_bytes"] = Path(ASE).stat().st_size
    (WORK / "trial.json").write_text(json.dumps(phases, indent=2))
    print(json.dumps(phases))


def catalog(sampler):
    grype, = PROVIDERS.glob("grype-*")
    cache = WORK / "catalog"
    cache.mkdir(exist_ok=True)
    env = dict(os.environ, HOME=str(WORK), TMPDIR=str(WORK), GRYPE_DB_CACHE_DIR=str(cache),
               GRYPE_CHECK_FOR_APP_UPDATE="false")
    result = {}
    for phase in ("download_install", "up_to_date_refresh"):
        sampler.phase = phase
        start = time.monotonic()
        before_rx, before_tx = network_bytes()
        result[phase] = {"initial_cache_bytes": disk_bytes(cache)}
        try:
            result[phase]["output"] = execute([grype, "db", "update"], env=env).strip()
        except RuntimeError as error:
            result[phase]["error"] = str(error)
        after_rx, after_tx = network_bytes()
        result[phase].update(seconds=time.monotonic() - start, rx_bytes=after_rx - before_rx,
                             tx_bytes=after_tx - before_tx, cache_bytes=disk_bytes(cache))
        if "error" in result[phase]:
            break
    sampler.phase = "catalog_status"
    if "error" not in result["download_install"]:
        result["status"] = json.loads(execute([grype, "db", "status", "-o", "json"], env=env))
    (WORK / "catalog.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("sqlite", "postgresql", "mysql", "mariadb", "catalog"))
    parser.add_argument("--projects", type=int, default=1)
    parser.add_argument("--idle-seconds", type=float, default=12)
    parser.add_argument("--workers", type=int, choices=(1, 2, 4, 8), default=1)
    parser.add_argument("--project-root", type=Path, help="read-only input for a one-project trial")
    parser.add_argument("--source-kind", choices=("directory", "oci-archive", "file"))
    parser.add_argument("--unchanged", action="store_true", help="also recheck unchanged inventories and catalog")
    parser.add_argument("--browser", action="store_true", help="include Chromium and measure authenticated rendering")
    parser.add_argument("--mixed", action="store_true", help="use the capacity lockfile mix")
    parser.add_argument("--clients", type=int, default=1)
    parser.add_argument("--capacity", action="store_true", help="use persistent workers, queue sampling and loopback TLS delivery")
    parser.add_argument("--simultaneous", action="store_true", help="POST immediate schedule requests concurrently before draining")
    parser.add_argument("--deadline", type=float, default=1200)
    options = parser.parse_args()
    fixture_factory = create_project
    if options.mixed:
        from capacity_fixtures import create_project as fixture_factory
    if options.clients < 1 or options.projects < 1 or options.deadline <= 0:
        parser.error("projects, clients and deadline must be positive")
    if options.capacity and options.mode != "sqlite":
        parser.error("--capacity currently verifies SQLite")
    if options.simultaneous and not options.capacity:
        parser.error("--simultaneous requires --capacity")
    if options.project_root is not None and options.projects != 1:
        parser.error("--project-root requires --projects 1")
    if options.source_kind is not None and options.project_root is None:
        parser.error("--source-kind requires --project-root")
    if options.browser and find_spec("playwright") is None:
        parser.error("--browser requires the Playwright Python package and compatible Chromium")
    with Sampler(track_disk=options.mode == "catalog") as sampler:
        if options.mode == "catalog":
            catalog(sampler)
        else:
            trial(options.mode, options.projects, sampler, options.idle_seconds,
                  options.workers, options.project_root, options.source_kind, options.unchanged, options.browser, fixture_factory, options.clients,
                  options.capacity, options.simultaneous, options.deadline)


if __name__ == "__main__":
    main()
