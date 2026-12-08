"""Exercise the CLI against a disposable, bearer-protected TLS OCI registry fixture."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
from socketserver import StreamRequestHandler, ThreadingTCPServer
import ssl
import subprocess
import tempfile
from threading import Thread


def encode(value):
    return json.dumps(value).encode()


def descriptor(media, raw):
    return {"mediaType": media, "size": len(raw),
            "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}


def qualify(binary, root, config):
    ca = root / "ca.pem"
    key = root / "ca.key"
    cert = root / "server.pem"
    csr = root / "server.csr"
    server_key = root / "server.key"
    ext = root / "extensions.cnf"
    ext.write_text("subjectAltName=IP:127.0.0.1,DNS:gitlab.com,DNS:api.github.com,DNS:api.bitbucket.org,DNS:dev.azure.com\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
            "-out", ca, "-days", "1", "-subj", "/CN=ASE Registry Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", server_key,
            "-out", csr, "-subj", "/CN=127.0.0.1")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", key, "-CAcreateserial",
            "-out", cert, "-days", "1", "-extfile", ext)
    mime = "application/vnd.cyclonedx+json"
    manifest_type = "application/vnd.oci.image.manifest.v1+json"
    raw = encode({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "components": [{"type": "library", "name": "fixture", "version": "1.0.0"}]})
    layer = descriptor(mime, raw)
    subject_manifest = encode({"schemaVersion": 2, "mediaType": manifest_type,
                              "config": descriptor("application/vnd.oci.image.config.v1+json", b"{}"), "layers": []})
    subject = descriptor(manifest_type, subject_manifest)
    manifest = encode({"schemaVersion": 2, "mediaType": manifest_type, "artifactType": mime,
                       "subject": subject, "layers": [layer],
                       "config": descriptor("application/vnd.oci.empty.v1+json", b"{}")})
    artifact = dict(descriptor(manifest_type, manifest), artifactType=mime)
    prefix = "/v2/team/example"
    routes = {f"{prefix}/manifests/stable": subject_manifest,
              f"{prefix}/referrers/{subject['digest']}": encode({
                  "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                  "manifests": [artifact]}),
              f"{prefix}/manifests/{artifact['digest']}": manifest,
              f"{prefix}/blobs/{layer['digest']}": raw,
              f"{prefix}/tags/list?n=100": encode({"name": "team/example", "tags": ["stable"]}),
              f"{prefix}/tags/list?n=100&last=stable": encode({"name": "team/example", "tags": []})}
    token = secrets.token_urlsafe(32)
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            requests.append(self.path)
            if self.headers.get("Authorization") != "Bearer " + token:
                self.send_error(401)
                return
            if self.path not in routes:
                self.send_error(404)
                return
            body = routes[self.path]
            if body is None:
                self.send_response(307)
                self.send_header("Location", "/unexpected-redirect")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, server_key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        Thread(target=server.serve_forever, daemon=True).start()
        catalog = f"container:127.0.0.1:{server.server_port}/team/example"
        image = f"{catalog}@{subject['digest']}"
        env = dict(os.environ, SSL_CERT_FILE=str(ca), ASE_SOURCE_SCOPE=catalog,
                   ASE_SOURCE_BEARER_TOKEN=token, NO_PROXY="*", no_proxy="*")
        env.pop("ASE_CONFIG", None)

        def run(*args, error=None):
            database = ["--config", config] if config else ["--database", root / "inventory.db"]
            result = subprocess.run([binary, *database, *args],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=60)
            assert token not in result.stdout + result.stderr
            if error is not None:
                assert result.returncode and error in result.stderr, result.stderr
            else:
                assert result.returncode == 0, result.stderr
                return json.loads(result.stdout)

        assert run("sources", catalog, "--allow-source-lookup")["next_after_tag"] == "stable"
        assert not run("sources", catalog, "--allow-source-lookup", "--after-tag", "stable")["sources"]
        tag = catalog + ":stable"
        env["ASE_SOURCE_SCOPE"] = tag
        resolved, = run("sources", tag, "--resolve-digest", "--allow-source-lookup")["sources"]
        assert resolved.endswith("@" + subject["digest"]) and resolved.startswith(catalog)
        target = str(run("add", image)["id"])
        prior = len(requests)
        run("discover", "--target", target, "--allow-source-lookup", error="ASE_SOURCE_SCOPE")
        assert len(requests) == prior
        env["ASE_SOURCE_SCOPE"] = image
        run("schedule", "set", "--target", target, "--every-seconds", "300",
            "--refresh-inventory", "--allow-source-lookup")
        assert not run("run-due", "--trusted-local-providers")["attempts"]
        assert not run("run-due", "--refresh-source", catalog)["attempts"]
        assert len(requests) == prior
        assert run("start", "--once", "--refresh-source", image)["attempts"][0]["status"] == "succeeded"
        snapshot = run("discover", "--target", target, "--allow-source-lookup")
        assert snapshot["component_count"] == 1 and snapshot["provenance"]["origin"] == "import"
        assert snapshot["provenance"]["context"] == "declared"
        blob = f"{prefix}/blobs/{layer['digest']}"
        routes[blob] = raw.replace(b"fixture", b"changed")
        run("discover", "--target", target, "--allow-source-lookup", error="digest verification")
        routes[blob] = None
        run("discover", "--target", target, "--allow-source-lookup", error="307")
        assert "/unexpected-redirect" not in requests
        assert run("inventory", "--target", target)["components"][0]["name"] == "fixture"
        # A local CONNECT fixture terminates TLS for the documented cloud API names.
        # It never connects to an upstream service.
        hosts = {"api.github.com", "gitlab.com", "api.bitbucket.org", "dev.azure.com"}
        class Proxy(StreamRequestHandler):
            def handle(self):
                request = self.rfile.readline().decode().split()
                if len(request) < 2 or request[0] != "CONNECT" or request[1] not in {h + ":443" for h in hosts}:
                    return
                while self.rfile.readline().strip():
                    pass
                self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                with tls.wrap_socket(self.connection, server_side=True) as tunnel:
                    Handler(tunnel, self.client_address, self.server)

        routes.update({
            "/orgs/team/repos?type=all&sort=full_name&per_page=100&page=1": encode([{"full_name": "team/example"}]),
            "/repos/team/example/dependency-graph/sbom": encode({"sbom": {
                "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
                "name": "fixture", "documentNamespace": "https://example.org/fixture",
                "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: fixture"]}}}),
            "/api/v4/projects/team%2Fexample/repository/files/sbom.json/raw?ref=HEAD": raw,
            "/2.0/repositories/team/example?fields=mainbranch.name": encode({"mainbranch": {"name": "main"}}),
            "/2.0/repositories/team/example/src/main/sbom.json": raw,
            "/team/project/_apis/git/repositories/example/items?path=/sbom.json&download=true&api-version=7.1": raw})
        with ThreadingTCPServer(("127.0.0.1", 0), Proxy) as proxy:
            Thread(target=proxy.serve_forever, daemon=True).start()
            env.update(HTTPS_PROXY=f"http://127.0.0.1:{proxy.server_address[1]}", NO_PROXY="", no_proxy="")
            env["ASE_SOURCE_SCOPE"] = "github:team"
            assert run("sources", "github:team", "--allow-source-lookup")["sources"] == ["github:team/example"]
            for source in ["github:team/example", "gitlab:team/example", "bitbucket:team/example",
                           "azure:team/project/example"]:
                registered = run("add", source)
                env["ASE_SOURCE_SCOPE"] = registered["source"]
                snap = run("discover", "--target", str(registered["id"]), "--allow-source-lookup")
                assert snap["provenance"]["origin"] == "import" and snap["provenance"]["context"] == "declared"
            proxy.shutdown()
        server.shutdown()
    print("Verified scoped bearer transport, cursor, worker permissions, scheduled OCI acquisition, "
          "declared provenance, digest rejection, redirect rejection, inventory preservation, and authenticated repository APIs.")


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("binary", type=Path)
    args.add_argument("--config", type=Path, help="a dedicated fresh database profile")
    options = args.parse_args()
    binary = options.binary.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        qualify(binary, Path(tmp), options.config.resolve() if options.config else None)
