"""Qualify signed function evidence from a real, previously collected controlled provider run."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import tomllib
from urllib.parse import urlencode

from function_risk_fixture import qualify as qualify_risk
from organizations import request


ADVISORY = "ASE-FIXTURE-FUNCTION"
APPLICATION = "pkg:generic/ase-runtime-application@1"


def executable_digest(binary):
    with binary.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exercise(binary, application, library, raw, analysis_file, expected, profile, root, advisory, reference, release_role):
    config = root / "ase.toml"
    config.write_text(profile)
    analysis = json.loads(analysis_file.read_bytes())
    purl = analysis["purl"]

    def run(*args, success=True):
        cmd = subprocess.run(args, cwd=root, capture_output=True, timeout=60)
        if (cmd.returncode == 0) != success:
            raise AssertionError((args[:2], cmd.stderr.decode(errors="replace")))
        return cmd.stdout if success else cmd.stderr.decode(errors="replace")

    def call(*args, success=True):
        value = run(binary, "--config", config, *args, success=success)
        return json.loads(value) if success else value

    def key(name):
        private = root / (name + ".pem")
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", private)
        return private, run("openssl", "pkey", "-in", private, "-pubout", "-outform", "DER")[-32:].hex()

    def sign(name, doc, private):
        document = root / (name + ".json")
        signature = root / (name + ".sig")
        document.write_text(json.dumps(doc))
        run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", private, "-in", document, "-out", signature)
        return document, signature

    def component(kind, coordinates, digest):
        name, version = coordinates.rsplit("/", 1)[-1].rsplit("@", 1)
        return {"type": kind, "name": name, "version": version, "purl": coordinates,
                "hashes": [{"alg": "SHA-256", "content": digest}]}

    def select(target, library_hash):
        inventory = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                     "metadata": {"component": component("application", APPLICATION, analysis["application_sha256"])},
                     "components": [component("library", purl, library_hash)]}
        document = root / "inventory.json"
        document.write_text(json.dumps(inventory))
        return call("import", document, "--target", str(target), "--context", "deployed")

    def show(target):
        return call("function-reachability", "show", "--target", str(target), "--advisory", advisory,
                    "--purl", purl)

    for artifact, field in [(application, "application_sha256"), (library, "library_sha256"), (raw, "report_sha256")]:
        assert hashlib.sha256(artifact.read_bytes()).hexdigest() == analysis[field], field
    # Give the fixture's exact deployment inputs a content-addressed local Git revision.
    run("git", "init", "-q")
    for filename, source in (("application.input", application), ("library.input", library)):
        (root / filename).write_bytes(source.read_bytes())
    run("git", "add", "application.input", "library.input")
    run("git", "-c", "user.name=A.S.E. fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-qm", "Stage exact controlled deployment inputs")
    revision = run("git", "rev-parse", "HEAD").decode().strip()
    call("init")
    suffix = secrets.token_hex(6)
    target = call("add", "fixture:function-" + suffix)["id"]
    other = call("add", "fixture:function-other-" + suffix)["id"]
    snap = select(target, analysis["library_sha256"])
    observation = snap["provenance"]["id"]
    observer, observer_key = key("observer")
    publisher, publisher_key = key("publisher")
    attestation = {"schema": "ase.function-observation.v1", "analysis": analysis, "application_purl": APPLICATION,
                   "source_repository": (root / ".git").as_uri(),
                   "source_revision": revision, "target": target, "observation": observation, "inventory_sha256": snap["digest"]}
    att, att_sig = sign("attestation", attestation, observer)
    mapping = {"schema": "ase.advisory-function.v1", "advisory": advisory,
               "authority": "development_review", "release_role": release_role,
               "advisory_reference": reference, "purl": purl,
               "library_sha256": analysis["library_sha256"], "symbol": analysis["symbol"]}
    mapped, mapped_sig = sign("mapping", mapping, publisher)

    def record(app=application, lib=library, report=raw, observer_pin=observer_key,
               publisher_pin=publisher_key, success=True):
        return call("function-reachability", "record", "--target", str(target), "--observation", str(observation),
                    "--attestation", att, "--attestation-signature", att_sig, "--observer-key", observer_pin,
                    "--mapping", mapped, "--mapping-signature", mapped_sig, "--publisher-key", publisher_pin,
                    "--application", app, "--library", lib, "--report", report, success=success)

    assert show(target)["function_reachability"]["status"] == "unknown"
    record(observer_pin=publisher_key, success=False)
    record(publisher_pin=observer_key, success=False)
    bad = root / "bad"
    bad.write_bytes(b"tampered fixture")
    for altered in ({"app": bad}, {"lib": bad}, {"report": bad}):
        assert "staged bytes differ" in record(**altered, success=False)
    att.write_bytes(att.read_bytes() + b" ")
    record(success=False)
    att, att_sig = sign("attestation", {**attestation, "inventory_sha256": "0" * 64}, observer)
    assert "selected deployment" in record(success=False)
    att, att_sig = sign("attestation", attestation, observer)
    mapped, mapped_sig = sign("mapping", mapping, observer)
    assert "distinct pinned keys" in record(publisher_pin=observer_key, success=False)
    mapped, mapped_sig = sign("mapping", {**mapping, "symbol": mapping["symbol"] + "_other"}, publisher)
    assert "attribution does not identify" in record(success=False)
    mapped, mapped_sig = sign("mapping", mapping, publisher)
    assert show(target)["function_reachability"]["status"] == "unknown"

    receipt = record()
    proof = receipt["report"]
    assert proof["analysis"] == analysis
    assert proof["function_reachability"] == {"status": expected, "provider_outcome": analysis["status"],
                                             "scope": analysis["scope"], "path": analysis["path"]}
    assert proof["inventory_sha256"] == snap["digest"] and proof["observation"] == observation
    assert show(target)["report"] == proof
    changed = select(target, hashlib.sha256(b"unrelated build").hexdigest())
    assert changed["provenance"]["id"] != observation
    assert show(target)["function_reachability"]["status"] == "unknown"
    assert "selected deployment" in record(success=False)
    restored = select(target, analysis["library_sha256"])
    assert restored["provenance"]["id"] == observation
    assert show(target)["evidence_id"] == receipt["evidence_id"] and show(target)["report"] == proof
    select(other, analysis["library_sha256"])
    assert show(other)["function_reachability"]["status"] == "unknown"
    business = qualify_risk(binary, config, root, target, receipt, release_role)
    qualify_api(binary, config, root, target, other, purl, proof, advisory)
    if destination := os.environ.get("ASE_FUNCTION_EVIDENCE_DIR"):
        evidence = Path(destination) / proof["observer_signature"]["document_sha256"]
        evidence.mkdir(parents=True, exist_ok=False)
        run("git", "bundle", "create", evidence.resolve() / "deployment-inputs.bundle", "HEAD")
        for name, source in (("provider.raw", raw), ("analysis.json", analysis_file)):
            shutil.copyfile(source, evidence / name)
        (evidence / "risk.json").write_text(json.dumps(business, indent=2) + "\n")
        index = analysis_file.parent / "release-index.json"
        if proof["analysis"]["provider"] == "phpdbg" and index.is_file():
            expected_pin = hashlib.sha256(index.read_bytes()).hexdigest()
            assert expected_pin in proof["analysis"]["scope"]
            shutil.copyfile(index, evidence / "release-index.json")
        (evidence / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        (evidence / "qualification.json").write_text(json.dumps({
            "database": tomllib.loads(profile)['database'].get('driver', 'sqlite'),
            "candidate_sha256": executable_digest(binary), "browser_checked": os.environ.get("ASE_FUNCTION_BROWSER") == "1",
            "expected": expected, "scope": "controlled deployment and loopback OSV risk fixture",
        }, indent=2) + "\n")
    return receipt


def qualify_api(binary, config, root, target, other, purl, proof, advisory):
    operator, project = secrets.token_hex(32), secrets.token_hex(32)
    browser = os.environ.get("ASE_FUNCTION_BROWSER") == "1"
    grants = root / "accounts.json"
    grants.write_text(json.dumps([{"name": "fixture-reviewer", "token_env": "ASE_FUNCTION_FIXTURE_REVIEWER",
                                   "targets": [target]}]))
    env = {**os.environ, "ASE_API_TOKEN": operator, "ASE_PROJECT_ACCOUNTS": str(grants),
           "ASE_FUNCTION_FIXTURE_REVIEWER": project}
    for name in ("ASE_BROWSER_AUTH_DB", "ASE_BROWSER_ORIGIN", "ASE_TRUSTED_LOCAL"):
        env.pop(name, None)
    if browser:
        env["ASE_BROWSER_AUTH_DB"] = str(root / "browser-auth.db")
        username, password = "fixture-project", secrets.token_urlsafe(32)
        auth = [binary, "--config", config, "auth"]
        subprocess.run([*auth, "init", "--username", "fixture-operator"],
                       input=secrets.token_urlsafe(32) + "\n", env=env, cwd=root,
                       text=True, check=True, capture_output=True, timeout=45)
        subprocess.run([*auth, "user-add", "--username", username, "--role", "project-auditor", "--target", str(target)],
                       input=password + "\n", env=env, cwd=root, text=True,
                       check=True, capture_output=True, timeout=45)
    with subprocess.Popen([binary, "--config", config, "serve", "--port", "0"], cwd=root, env=env,
                          stderr=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True) as server:
        try:
            url = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
            assert url.startswith("http://127.0.0.1:"), url
            query = urlencode({"advisory": advisory, "purl": purl})
            path = f"targets/{target}/function-reachability?{query}"
            other_path = f"targets/{other}/function-reachability?{query}"
            assert request(url, secrets.token_hex(32), path)[0] == 401
            for credential in (operator, project):
                status, body = request(url, credential, path)
                assert status == 200 and json.loads(body)["report"] == proof, status
            if browser:
                subprocess.run(["node", Path(__file__).with_name("runtime_dashboard.cjs"), url, str(target),
                                advisory, purl, proof["function_reachability"]["status"]], check=True, timeout=45,
                               env={**env, "ASE_FUNCTION_FIXTURE_TOKEN": project,
                                    "ASE_FIXTURE_USERNAME": username, "ASE_FIXTURE_PASSWORD": password})
            assert request(url, project, other_path)[0] == 403
            status, body = request(url, operator, other_path)
            assert status == 200 and json.loads(body)["function_reachability"]["status"] == "unknown"
        finally:
            server.terminate()
            server.wait(timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("ase", "application", "library", "raw", "analysis"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--expect", choices=("reachable", "unknown", "unsupported"), required=True)
    parser.add_argument("--release-role", default="affected", choices=("affected", "patched"))
    parser.add_argument("--advisory", default=ADVISORY)
    parser.add_argument("--advisory-reference", default="urn:ase:fixture:function")
    parser.add_argument("--profile", type=Path, help="dedicated test database profile")
    args = parser.parse_args()
    profile = args.profile.read_text() if args.profile else '[database]\npath = "ase.db"\n'
    with tempfile.TemporaryDirectory() as tmp:
        result = exercise(args.ase.resolve(), args.application.resolve(), args.library.resolve(), args.raw.resolve(),
                          args.analysis.resolve(), args.expect, profile, Path(tmp), args.advisory, args.advisory_reference, args.release_role)
        print(json.dumps({"provider": result["report"]["analysis"]["provider"], "outcome": args.expect,
                          "evidence_id": result["evidence_id"], "database": args.profile.name if args.profile else "sqlite"}))
