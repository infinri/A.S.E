"""Measure a disposable offline PHP and Dependency-Track installation on one CPU and 2 GiB."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from urllib.parse import urlencode
import uuid


def docker(*args, data=None, env=None):
    result = subprocess.run(["docker", *args], input=data, capture_output=True, text=True,
                            check=False, env=env, timeout=120)
    if result.returncode:
        raise RuntimeError(f"Docker {args[0]} failed: {result.stderr[:500]}")
    return result.stdout.strip()


def wait(check, deadline):
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        try:
            value = check()
            if value:
                return value
        except (RuntimeError, json.JSONDecodeError):
            pass
        time.sleep(1)
    raise RuntimeError("Timed out waiting for the isolated service")


def qualify(args, fixture):
    tag = "aselegacy" + uuid.uuid4().hex[:12]
    group = tag + ".slice"
    cgroup = Path("/sys/fs/cgroup") / group
    owned = {}
    start = time.monotonic()
    result = {}

    def launch(alias, memory, image, options, command=()):
        owned[alias] = docker("run", "--pull=never", "-d", "--name", tag + alias,
                              "--cgroup-parent", group, "--cpus", "1", "--cpuset-cpus", str(args.cpu),
                              "--memory", f"{memory}m", "--memory-swap", f"{memory}m",
                              "--network", net, "--network-alias", alias, "--dns", "127.0.0.1",
                              "--security-opt", "no-new-privileges", *options, image, *command)

    def metrics():
        cpu = dict(line.split() for line in (cgroup / "cpu.stat").read_text().splitlines())
        events = dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())
        return dict(wall_ms=round((time.monotonic() - start) * 1000), cpu_usec=int(cpu["usage_usec"]),
                    peak_bytes=int((cgroup / "memory.peak").read_text()), oom_kills=int(events["oom_kill"]))

    def request(url, method="GET", payload=None, token=None, form=False):
        config = [("url", url), ("request", method), ("noproxy", "*"), ("max-time", "5")]
        if token:
            config.append(("header", "Authorization: Bearer " + token))
        if payload is not None:
            media = "application/x-www-form-urlencoded" if form else "application/json"
            config.extend([("header", "Content-Type: " + media),
                           ("data-binary", urlencode(payload) if form else json.dumps(payload))])
        lines = [f"{key} = {json.dumps(value)}" for key, value in config]
        return docker("exec", "-i", owned["api"], "curl", "-fsS", "--config", "-",
                      data="\n".join(lines) + "\n")

    def php(command, key, extra=None):
        runtime = ["/rt/ld-linux-x86-64.so.2", "--library-path", "/rt", "/rt/php8.4", "-n",
                   "-d", "variables_order=EGPCS", "-d", "curl.cainfo=/fixture/kev.pem"]
        for extension in ("ctype", "curl", "mbstring"):
            runtime += ["-d", f"extension=/rt/{extension}.so"]
        variables = dict(DTRACK_URL="http://api:8080", DTRACK_API_KEY=key, ASE_SKIP_DOTENV="1",
                         ASE_ALERT_CURSOR_PATH="/tmp/cursor", **(extra or {}))
        flags = [s for name in variables for s in ("-e", name)]
        command = ["docker", "exec", *flags, owned["php"], *runtime, "/app/bin/" + command]
        res = subprocess.run(command, capture_output=True, text=True,
                             env=os.environ | variables, timeout=120)
        if res.returncode:
            raise RuntimeError((res.stderr + res.stdout).replace(key, "[redacted]")[:1000])
        return [json.loads(line) for line in res.stderr.splitlines() if line.startswith("{")]

    kev_path = fixture / "sites/default/files/feeds"
    kev_path.mkdir(parents=True)
    (kev_path / "known_exploited_vulnerabilities.json").write_text('{"vulnerabilities":[]}')
    subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                    "-subj", "/CN=ASE synthetic KEV fixture", "-days", "1",
                    "-addext", "subjectAltName=DNS:www.cisa.gov", "-keyout", fixture / "kev.key",
                    "-out", fixture / "kev.pem"], check=True, capture_output=True)
    net = docker("network", "create", "--internal", tag)
    try:
        password = secrets.token_urlsafe(32)
        launch("db", 320, "postgres:18-alpine", ["-e", "POSTGRES_DB=dtrack",
               "-e", "POSTGRES_USER=dtrack", "-e", "POSTGRES_PASSWORD=" + password])
        wait(lambda: "accepting" in docker("exec", owned["db"], "pg_isready", "-h", "127.0.0.1"), 90)
        launch("web", 64, "ghcr.io/dependencytrack/frontend:5.0.0", ["-e", "API_BASE_URL=http://api:8080"])
        launch("php", 128, "ubuntu:24.04", ["--cap-drop", "ALL", "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", "/usr/share/zoneinfo:/usr/share/zoneinfo:ro", "-v", f"{args.php_runtime}:/rt:ro",
               "-v", f"{args.app}:/app:ro", "-v", f"{fixture}:/fixture:ro", "-v", "/usr/bin/openssl:/opt/openssl:ro",
               "--add-host", "www.cisa.gov:127.0.0.1", "--workdir", "/fixture"],
               ["/rt/ld-linux-x86-64.so.2", "--library-path", "/rt", "/opt/openssl", "s_server",
                "-quiet", "-WWW", "-accept", "127.0.0.1:443", "-cert", "kev.pem", "-key", "kev.key"])
        launch("api", 1536, "ghcr.io/dependencytrack/apiserver:5.0.0", [
            "-e", "DT_DATASOURCE_URL=jdbc:postgresql://db:5432/dtrack",
            "-e", "DT_DATASOURCE_USERNAME=dtrack", "-e", "DT_DATASOURCE_PASSWORD=" + password,
            "-e", "EXTRA_JAVA_OPTIONS=-XX:ActiveProcessorCount=1"])
        base = "http://127.0.0.1:8080/api/"
        for alias, limit in {"db": 320, "web": 64, "php": 128, "api": 1536}.items():
            cg = cgroup / ("docker-" + owned[alias] + ".scope")
            assert (cg / "memory.max").read_text().strip() == str(limit * 1024 * 1024)
            assert (cg / "memory.swap.max").read_text().strip() == "0"
            assert (cg / "cpuset.cpus.effective").read_text().strip() == str(args.cpu)
            assert (cg / "cpu.max").read_text().strip() == "100000 100000"
        result["version"] = wait(lambda: json.loads(request(base + "version"))["version"], 120)
        assert "<html" in request("http://web:8080").lower()
        result["ready"] = metrics()
        base += "v1/"
        password = "Trial1!" + secrets.token_hex(16)
        request(base + "user/forceChangePassword", "POST", dict(username="admin", password="admin",
                newPassword=password, confirmPassword=password), form=True)
        token = request(base + "user/login", "POST", dict(username="admin", password=password), form=True)
        team = json.loads(request(base + "team", "PUT", {"name": "fixture-automation"}, token))["uuid"]
        perms = ["BOM_UPLOAD", "PROJECT_CREATION_UPLOAD", "VIEW_PORTFOLIO", "VIEW_VULNERABILITY"]
        request(base + "permission/team", "PUT", {"team": team, "permissions": perms}, token)
        key = json.loads(request(base + f"team/{team}/key", "PUT", token=token))["key"]
        advisory = dict(vulnId="ASE-FIXTURE-0001", source="INTERNAL", title="Offline fixture",
                        severity="MEDIUM", affectedComponents=[dict(identityType="PURL",
                        identity="pkg:composer/guzzlehttp/psr7@2.4.4", versionType="EXACT", version="2.4.4")])
        request(base + "vulnerability", "PUT", advisory, token)
        versions = {"affected": "2.4.4", "fixed": "2.12.3"}
        for name, version in versions.items():
            (fixture / (name + ".lock")).write_text(json.dumps({"packages": [
                {"name": "guzzlehttp/psr7", "version": version, "type": "library"}], "packages-dev": []}))
        run_start = time.monotonic()
        logs = php("ase-sync", key, {"ASE_PROJECTS": "affected:/fixture/affected.lock,fixed:/fixture/fixed.lock"})
        assert sum(log["message"] == "BOM uploaded" for log in logs) == 2

        def get(path):
            return json.loads(request(base + path, token=token))

        wait(lambda: len(get("project")) == 2, 60)
        result["projects"] = {}
        for project in get("project"):
            name, uid = project["name"], project["uuid"]
            components = wait(lambda: get("component/project/" + uid), 60)
            assert [c["purl"] for c in components] == [f"pkg:composer/guzzlehttp/psr7@{versions[name]}"]
            process = json.loads(request(base + f"finding/project/{uid}/analyze", "POST", token=token))["token"]
            wait(lambda: get("bom/token/" + process)["processing"] is False, 90)
            result["projects"][name] = [f["vulnerability"]["vulnId"] for f in get("finding/project/" + uid)]
        assert result["projects"] == {"affected": ["ASE-FIXTURE-0001"], "fixed": []}, result["projects"]
        logs = php("ase-alert", key)
        result["alert"] = next(log["context"] for log in logs if log["message"] == "ase-alert run complete")
        assert result["alert"]["failures"] == 0
        result["workload_ms"] = round(1000 * (time.monotonic() - run_start))
        result["complete"] = metrics()
        result["images"] = {name: docker("inspect", "--format", "{{.Image}}", cid) for name, cid in owned.items()}
        print(json.dumps(result, indent=2))
    finally:
        for cid in reversed(owned.values()):
            docker("rm", "-f", "-v", cid)
        docker("network", "rm", net)


if __name__ == "__main__":
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("--app", type=lambda path: Path(path).resolve(), required=True)
    options.add_argument("--php-runtime", type=lambda path: Path(path).resolve(), required=True)
    options.add_argument("--cpu", type=int, default=0)
    with tempfile.TemporaryDirectory() as directory:
        qualify(options.parse_args(), Path(directory))
