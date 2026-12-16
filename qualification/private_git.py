"""Qualify no-SBOM inventory against Git's smart HTTP server on loopback."""
import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import subprocess
from threading import Thread


def qualify_git(root, tls, token, env, run):
    repo = root / "private-git"
    repo.mkdir()

    def git(*args, data=None):
        return subprocess.run(["git", *args], input=data, check=True, cwd=repo,
                              capture_output=True).stdout

    git("init", "--quiet")
    project = repo / "application"
    project.mkdir()
    marker = root / "script-ran"
    (project / "package.json").write_text(json.dumps({
        "name": "fixture", "version": "1.0.0", "scripts": {"install": f"touch {marker}"}
    }))
    (repo / "Cargo.lock").symlink_to(root / "outside")
    (repo / "setup.sh").write_text(f"#!/bin/sh\ntouch {marker}\n")
    (repo / "setup.sh").chmod(0o755)

    def commit(version):
        (project / "package-lock.json").write_text(json.dumps({
            "name": "fixture", "version": "1.0.0", "lockfileVersion": 3,
            "packages": {"": {"name": "fixture", "version": "1.0.0",
                              "dependencies": {"is-number": version}},
                         "node_modules/is-number": {"version": version}}
        }))
        git("add", ".")
        git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "Fixture")
        return git("rev-parse", "HEAD").decode().strip()

    first = commit("7.0.0")
    requests = []
    broken = False
    authorization = "Bearer " + token

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, body):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def permitted(self, endpoint):
            requests.append((self.command, self.path))
            if self.headers.get("Authorization") != authorization:
                self.send_error(401)
                return False
            if self.path != "/team/fixture.git/" + endpoint:
                self.send_error(404)
                return False
            return True

        def do_GET(self):
            if self.permitted("info/refs?service=git-upload-pack"):
                self.reply(b"001e# service=git-upload-pack\n0000" +
                           git("upload-pack", "--stateless-rpc", "--advertise-refs", "."))

        def do_POST(self):
            if self.permitted("git-upload-pack"):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                reply = git("upload-pack", "--stateless-rpc", ".", data=body)
                self.reply(reply[:-20] if broken else reply)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        Thread(target=server.serve_forever, daemon=True).start()
        url = f"https://127.0.0.1:{server.server_port}/team/fixture.git"
        source = "git+" + url
        tid = str(run("add", source)["id"])
        cmd = ["discover", "--target", tid, "--allow-source-lookup"]
        run(*cmd, "--trusted-source", error="ASE_SOURCE_SCOPE")
        env["ASE_SOURCE_SCOPE"] = source
        run(*cmd, error="approved local Syft")
        assert not requests
        first_snapshot = run(*cmd, "--trusted-source")
        assert first_snapshot["provenance"]["origin"] == "syft"
        assert first_snapshot["provenance"]["context"] == "unknown"
        inventory = run("inventory", "--target", tid)
        assert inventory["subject"]["version"] == first
        assert any(c["purl"] == "pkg:npm/is-number@7.0.0" for c in inventory["components"])
        run("schedule", "set", "--target", tid, "--every-seconds", "300",
            "--refresh-inventory", "--allow-source-lookup")
        unchanged = run("start", "--once", "--refresh-source", source, "--trusted-local-providers")
        assert unchanged["attempts"][0]["refreshed_snapshot_id"] == first_snapshot["id"], unchanged
        env["ASE_GIT_USERNAME"] = "git-reader"
        env["ASE_GIT_PASSWORD"] = token
        authorization = "Basic " + base64.b64encode(("git-reader:" + token).encode()).decode()
        second = commit("6.0.0")
        run("schedule", "set", "--target", tid, "--every-seconds", "300",
            "--refresh-inventory", "--allow-source-lookup")
        refreshed = run("start", "--once", "--refresh-source", source, "--trusted-local-providers")
        assert refreshed["attempts"][0]["status"] == "succeeded", refreshed
        inventory = run("inventory", "--target", tid)
        assert inventory["subject"]["version"] == second
        assert any(c["purl"] == "pkg:npm/is-number@6.0.0" for c in inventory["components"])
        git("rm", "--quiet", "application/package-lock.json")
        (project / "pom.xml").write_text(
            '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
            '<groupId>org.example.fixture</groupId><artifactId>demo</artifactId><version>1.0.0</version>'
            '<dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>'
            '<version>2.17.1</version></dependency></dependencies></project>'
        )
        git("add", "application/pom.xml")
        git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "Maven-only fixture")
        run(*cmd, "--trusted-source")
        inventory = run("inventory", "--target", tid)
        assert inventory["subject"]["version"] == git("rev-parse", "HEAD").decode().strip()
        purls = {component["purl"] for component in inventory["components"]}
        assert "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1" in purls, purls
        assert not any(purl and purl.startswith("pkg:npm/") for purl in purls)
        (project / "gradle.lockfile").write_text("org.slf4j:slf4j-api:2.0.16=runtimeClasspath\nempty=\n")
        (project / "uv.lock").write_text(
            'version = 1\nrevision = 1\n[[package]]\nname = "idna"\nversion = "3.10"\n'
            'source = { registry = "https://pypi.org/simple" }\n'
        )
        git("add", "application/gradle.lockfile", "application/uv.lock")
        git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "Gradle and uv lockfiles")
        run(*cmd, "--trusted-source")
        inventory = run("inventory", "--target", tid)
        assert inventory["subject"]["version"] == git("rev-parse", "HEAD").decode().strip()
        purls = {component["purl"] for component in inventory["components"]}
        assert {"pkg:maven/org.slf4j/slf4j-api@2.0.16", "pkg:pypi/idna@3.10"} <= purls, purls

        def write_npm_lock(path, dependency):
            path.write_text(json.dumps({
                "name": "fixture", "version": "1.0.0", "lockfileVersion": 3,
                "packages": {
                    "": {"name": "fixture", "version": "1.0.0", "dependencies": {dependency: "1.0.0"}},
                    f"node_modules/{dependency}": {"version": "1.0.0"},
                },
            }))

        bundled = project / "node_modules" / "bundled"
        bundled.mkdir(parents=True)
        write_npm_lock(project / "package-lock.json", "shadowed-lock-dependency")
        write_npm_lock(project / "npm-shrinkwrap.json", "expected-shrinkwrap-dependency")
        write_npm_lock(bundled / "package-lock.json", "nested-vendor-lock-dependency")
        git("add", "application/package-lock.json", "application/npm-shrinkwrap.json",
            "application/node_modules/bundled/package-lock.json")
        git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "npm shrinkwrap and embedded locks")
        run(*cmd, "--trusted-source")
        inventory = run("inventory", "--target", tid)
        npm = {component["purl"] for component in inventory["components"]
               if (component["purl"] or "").startswith("pkg:npm/")}
        assert npm == {"pkg:npm/fixture@1.0.0", "pkg:npm/expected-shrinkwrap-dependency@1.0.0"}, npm
        (project / "npm-shrinkwrap.json").write_text("{malformed")
        git("add", "application/npm-shrinkwrap.json")
        git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "Malformed lockfile")
        run(*cmd, "--trusted-source", error="invalid JSON in lockfile npm-shrinkwrap.json")
        assert run("inventory", "--target", tid)["snapshot"]["id"] == inventory["snapshot"]["id"]
        broken = True
        run(*cmd, "--trusted-source", error="")
        assert run("inventory", "--target", tid)["snapshot"]["id"] == inventory["snapshot"]["id"]
        assert not marker.exists()
        del env["ASE_GIT_USERNAME"], env["ASE_GIT_PASSWORD"]
        server.shutdown()
    print("Verified scoped private Git, passive manifest discovery, npm shrinkwrap precedence and "
          "embedded lock exclusion, immutable commit identity, scheduled refresh and preservation "
          "after a truncated pack.")
