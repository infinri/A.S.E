"""Measure release A.S.E. in a Docker cgroup. See docs/rebuild/server-benchmark.md."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import csv
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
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
            rss = dict.fromkeys(("ase", "syft", "grype", "mariadbd"), 0)
            for candidate in Path("/proc").iterdir():
                if not candidate.name.isdecimal():
                    continue
                try:
                    name = (candidate / "comm").read_text().strip()
                    if name not in rss:
                        continue
                    status = (candidate / "status").read_text()
                    value = next(int(line.split()[1]) * 1024 for line in status.splitlines()
                                 if line.startswith("VmRSS:"))
                except (OSError, StopIteration):
                    continue
                rss[name] += value
                if name in ("syft", "grype"):
                    # PIDs within each short-lived container are unique over a trial.
                    row = self.processes.setdefault(candidate.name, [name, self.phase, now, now, 0])
                    row[3] = now
                    row[4] = max(row[4], value)
            rx, tx = network_bytes()
            self.rows.append({"seconds": now, "phase": self.phase,
                              "current": int((CG / "memory.current").read_text()),
                              "anon": memory["anon"], "kernel": memory["kernel"], "file": memory["file"],
                              "inactive_file": memory["inactive_file"], "cpu_us": cpu["usage_usec"],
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
    data = WORK / "mariadb"
    socket = str(data / "bench.sock")
    execute(["mariadb-install-db", "--no-defaults", f"--datadir={data}",
             "--auth-root-authentication-method=normal", "--skip-test-db"])
    command = ["mariadbd", "--no-defaults", f"--datadir={data}", f"--socket={socket}",
               f"--pid-file={data}/bench.pid", "--bind-address=127.0.0.1", "--ssl-ca=/tls/ca.pem",
               "--ssl-cert=/tls/server.pem", "--ssl-key=/tls/server.key",
               "--innodb-buffer-pool-size=128M"]
    with server(command, env, "mariadb"):
        client = ["mariadb", "--no-defaults", f"--socket={socket}", "--user=root", "--batch", "--skip-column-names"]
        for _ in range(100):
            if not subprocess.run([*client, "-e", "SELECT 1"], capture_output=True).returncode:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("MariaDB did not start")
        password = secrets.token_hex(24)
        execute(client, stdin="CREATE DATABASE ase;\n"
                f"CREATE USER 'monitor'@'127.0.0.1' IDENTIFIED BY '{password}' REQUIRE SSL;\n"
                "GRANT ALL PRIVILEGES ON ase.* TO 'monitor'@'127.0.0.1';\n")
        env["ASE_BENCH_DATABASE_URL"] = f"mysql://monitor:{password}@127.0.0.1:3306/ase"
        yield ('[database]\ndriver = "mariadb"\n[database.mysql]\n'
               'url_env = "ASE_BENCH_DATABASE_URL"\ntls_ca = "/tls/ca.pem"\n')
        sql = ("SELECT COUNT(*) FROM provider_scans; SELECT COUNT(*) FROM advisory_evaluations; "
               "SELECT SUM(DATA_LENGTH+INDEX_LENGTH) FROM information_schema.TABLES WHERE TABLE_SCHEMA='ase';")
        (WORK / "mariadb-sizes.txt").write_text(execute(client, stdin="USE ase; " + sql))


def create_project(base, n):
    project = base / f"application-{n:02}"
    project.mkdir(parents=True)
    name = project.name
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


def fetch(path, token):
    started = time.monotonic()
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=8)
    try:
        connection.request("GET", path, headers={"Authorization": f"Bearer {token}"})
        response = connection.getresponse()
        response.read()
        status = response.status
    except OSError:
        status = 0
    finally:
        connection.close()
    return {"path": path, "status": status, "ms": (time.monotonic() - started) * 1000}


def trial(driver, projects, sampler, idle_seconds, workers, project_root, unchanged):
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
        with server([*command, "serve", "--port", str(PORT)], env, "dashboard"):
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
                stop = threading.Event()
                probe_thread = threading.Thread(target=probe, args=(phase, stop), daemon=True)
                probe_thread.start()
                try:
                    return action()
                finally:
                    stop.set()
                    probe_thread.join()
                    (WORK / "http.json").write_text(json.dumps(requests, indent=2))

            with server([*command, "start", "--poll-seconds", "60"], env, "initial-idle-worker"):
                sampler.phase = "idle"
                time.sleep(idle_seconds)
                observe("idle_http", lambda: time.sleep(4))
            sampler.phase = "register"
            start = time.monotonic()
            for n in range(1, projects + 1):
                project = project_root if project_root is not None else create_project(WORK / "fixtures", n)
                execute([*command, "add", str(project), "--owner", "benchmark", "--monitor-local"], env=env)
            phases["registration_seconds"] = time.monotonic() - start

            def scan(receipt_name):
                start = time.monotonic()
                def batch(_):
                    return json.loads(execute([*command, "start", "--once"], env=env))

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
                phases[receipt_name + "_assessment_seconds"] = time.monotonic() - start
                (WORK / (receipt_name + ".json")).write_text(json.dumps(results, indent=2))
                if len(attempts) != projects or any(x["status"] != "succeeded" for x in attempts):
                    raise RuntimeError("benchmark assessments did not all succeed; see worker.json")
                if len({attempt["target"] for attempt in attempts}) != projects:
                    raise RuntimeError("benchmark assessed a project more than once")
                return attempts

            attempts = observe("active", lambda: scan("worker"))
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
            if driver == "sqlite":
                with sqlite3.connect(f"file:{WORK / 'ase.db'}?mode=ro", uri=True) as db:
                    phases["counts"] = db.execute("SELECT count(*), SUM(component_count) FROM inventory_snapshots").fetchone()
                    phases["scans"] = db.execute("SELECT count(*) FROM provider_scans").fetchone()[0]
                    phases["evaluations"] = db.execute("SELECT count(*) FROM advisory_evaluations").fetchone()[0]
                phases["ase_db_bytes"] = sum(file.stat().st_size for file in WORK.glob("ase.db*"))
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
    if driver == "mariadb":
        phases["mariadb_datadir_bytes"] = disk_bytes(WORK / "mariadb")
    phases["fixture_bytes"] = disk_bytes(WORK / "fixtures")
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
    parser.add_argument("mode", choices=("sqlite", "mariadb", "catalog"))
    parser.add_argument("--projects", type=int, default=1)
    parser.add_argument("--idle-seconds", type=float, default=12)
    parser.add_argument("--workers", type=int, choices=(1, 2), default=1)
    parser.add_argument("--project-root", type=Path, help="read-only input for a one-project trial")
    parser.add_argument("--unchanged", action="store_true", help="also recheck unchanged inventories and catalog")
    options = parser.parse_args()
    if options.project_root is not None and options.projects != 1:
        parser.error("--project-root requires --projects 1")
    with Sampler(track_disk=options.mode == "catalog") as sampler:
        if options.mode == "catalog":
            catalog(sampler)
        else:
            trial(options.mode, options.projects, sampler, options.idle_seconds,
                  options.workers, options.project_root, options.unchanged)


if __name__ == "__main__":
    main()
