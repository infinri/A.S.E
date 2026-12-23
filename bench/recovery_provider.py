"""Replay provider rate limits and outages on synthetic TLS endpoints."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import json
import socket
import ssl
import subprocess
from threading import Thread
import time
import urllib.parse

from recovery_worker import ASE, ENV, PROFILE, WORK, evidence, execute, schedule, wait_for, stop

HOSTS = ("api.osv.dev", "www.cisa.gov", "raw.githubusercontent.com", "api.first.org")
ID = "GHSA-xxxx-yyyy-zzzz"
CVE = "CVE-2026-1234"
MODIFIED = "2026-12-21T00:00:00Z"
rows = []
mode = "healthy"


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, body, status=200):
        rows.append(dict(time=time.monotonic(), host=self.headers["Host"],
                         path=self.path, status=status, mode=mode))
        data = json.dumps(body).encode()
        self.send_response(status)
        if status == 429:
            self.send_header("Retry-After", "90")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        assert self.path == "/v1/querybatch" and self.headers["Host"] == HOSTS[0]
        query = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert query == {"queries": [{"package": {"purl": "pkg:npm/ase-dev-fixture@1.0.0"}}]}, query
        status = {"rate_limit": 429, "outage": 503}.get(mode)
        if status:
            self.reply({}, status)
        else:
            self.reply({"results": [{"vulns": [{"id": ID, "modified": MODIFIED}]}]})

    def do_GET(self):
        host = self.headers["Host"]
        if host == HOSTS[0]:
            assert self.path == f"/v1/vulns/{ID}", self.path
            self.reply(dict(id=ID, modified=MODIFIED, published=MODIFIED, aliases=[CVE],
                            affected=[{"package": {"ecosystem": "npm", "name": "ase-dev-fixture"},
                                       "ranges": [{"type": "SEMVER", "events": [
                                           {"introduced": "0"}, {"fixed": "2.0.0"}]}]}]))
        elif mode == "intelligence_outage":
            self.reply({}, 503)
        elif host in HOSTS[1:3]:
            self.reply(dict(catalogVersion="test-1", dateReleased=MODIFIED, count=1,
                            vulnerabilities=[dict(cveID=CVE, knownRansomwareCampaignUse="Unknown")]))
        else:
            assert host == HOSTS[3] and urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["cve"] == [CVE]
            self.reply({"status-code": 200, "offset": 0, "total": 1,
                        "data": [dict(cve=CVE, epss="0.5", date=MODIFIED[:10])]})


def tls():
    ca, key, csr, cert, ca_key = [WORK / name for name in
                                 ("ca.pem", "server.key", "request.pem", "server.pem", "ca.key")]
    ext = WORK / "extensions"
    ext.write_text("extendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join("DNS:" + h for h in HOSTS))
    for args in (
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Fixture CA",
         "-keyout", ca_key, "-out", ca, "-addext", "basicConstraints=critical,CA:TRUE"],
        ["req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Fixture TLS", "-keyout", key, "-out", csr],
        ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial",
         "-out", cert, "-days", "1", "-extfile", ext],
    ):
        subprocess.run(["openssl", *args], check=True, capture_output=True)
    ENV.update(SSL_CERT_FILE=str(ca), NO_PROXY="*", no_proxy="*")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


def result_since(start, expected, target):
    def observed():
        current = schedule(target)
        return current if current["last_finished_at"] != start and current["consecutive_failures"] == expected else None
    return observed


def states(target):
    lifecycle = execute("lifecycle", "--target", str(target), "--report")
    return lifecycle


def run(expected_first_delay, natural_intelligence):
    global mode
    PROFILE.write_text('[database]\npath="fault.db"\n')
    target = execute("add", "fixture", "--version", "1")["id"]
    inventory = WORK / "fixture.cdx.json"
    inventory.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                        "components": [{"type": "library", "name": "ase-dev-fixture", "version": "1.0.0",
                                        "purl": "pkg:npm/ase-dev-fixture@1.0.0"}]}))
    execute("import", "--target", str(target), str(inventory))
    args = ("schedule", "set", "--target", str(target), "--every-seconds", "300", "--rematch",
            "--allow-provider-upload", "--allow-advisory-lookup")
    execute(*args)
    execute("run-due", "--allow-advisory-lookup", "--allow-provider-upload")
    baseline = evidence()
    assert len(baseline["states"]) == 1 and baseline["states"][0]["state"] == "observed", baseline
    mode = "rate_limit"
    execute(*args)
    with (WORK / "worker.json").open("w") as output, (WORK / "worker.stderr").open("w") as errors:
        worker = subprocess.Popen([*ASE, "start", "--poll-seconds", "5", "--allow-advisory-lookup",
                                   "--allow-provider-upload"], cwd=WORK, env=ENV, stdout=output, stderr=errors)
    try:
        limited = wait_for(result_since(None, 1, target), 10)
        assert limited["next_due_at"] - limited["last_finished_at"] == expected_first_delay, limited
        assert evidence() == baseline
        mode = "outage"
        failed = wait_for(result_since(limited["last_finished_at"], 2, target), expected_first_delay + 15)
        assert evidence() == baseline
        mode = "intelligence_outage"
        interim = wait_for(result_since(failed["last_finished_at"], 0, target), 135)
        assert evidence()["states"] == baseline["states"]
        degraded = states(target)
        assert all(degraded["evaluation"]["report"]["sources"][source]["state"] == "unavailable"
                   for source in ("cisa_kev", "first_epss")), degraded
        mode = "healthy"
        if not natural_intelligence:
            execute(*args)
        final = wait_for(result_since(interim["last_finished_at"], 0, target),
                         315 if natural_intelligence else 15)
        restored = states(target)
        assert all(restored["evaluation"]["report"]["sources"][source]["state"] == "available"
                   for source in ("cisa_kev", "first_epss")), restored
        after = evidence()
        assert after["states"] == baseline["states"] and after["deliveries"] == baseline["deliveries"]
        assert all(after["scans"][table][i] == digest
                   for table in baseline["scans"] for i,digest in baseline["scans"][table].items())
        assert all(len(after["scans"][table]) == 3 for table in after["scans"])
        requests = [row for row in rows if row["path"] == "/v1/querybatch"]
        assert [request["status"] for request in requests] == [200, 429, 503, 200, 200], requests
        (WORK / "provider-results.json").write_text(json.dumps(dict(
            requests=rows, retry_schedule_429=limited, retry_schedule_503=failed,
            degraded=degraded, restored=restored, final=final,
            natural_intelligence=natural_intelligence,
            first_retry_seconds=requests[2]["time"] - requests[1]["time"],
            second_retry_seconds=requests[3]["time"] - requests[2]["time"]), indent=2) + "\n")
    finally:
        stop(worker)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-first-delay", type=int, default=90)
    parser.add_argument("--natural-intelligence", action="store_true")
    args = parser.parse_args()
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    assert all(socket.gethostbyname(host) == "127.0.0.1" for host in HOSTS)
    context = tls()
    with ThreadingHTTPServer(("127.0.0.1", 443), Provider) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            run(args.expected_first_delay, args.natural_intelligence)
        finally:
            server.shutdown()
