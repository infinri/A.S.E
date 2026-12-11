"""Exercise signed Java deployment evidence with harmless first-party JARs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
from time import perf_counter
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener


LIBRARY = "pkg:maven/example.fixture/library@1"
FIXED = "pkg:maven/example.fixture/library@2"
APPLICATION = "pkg:maven/example.fixture/application@1"
ADVISORY = "ASE-FIXTURE-CALLED"
NEGATIVE = "ASE-FIXTURE-UNUSED"


def exercise(binary, java, wala, root, profile, compare_wala):
    config = root / "ase.toml"
    config.write_text(profile, encoding="utf-8")

    def run(*args, success=True):
        process = subprocess.run(args, cwd=root, capture_output=True, timeout=120)
        assert (process.returncode == 0) == success, (args, process.stderr.decode(errors="replace"))
        return process.stdout if success else process.stderr.decode()

    def call(*args, success=True):
        result = run(binary, "--config", config, *args, success=success)
        return json.loads(result) if success else result

    def signer(stem):
        key = root / (stem + ".pem")
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", key)
        return key, run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")[-32:].hex()

    def signed(stem, value, key):
        document, signature = root / (stem + ".json"), root / (stem + ".sig")
        document.write_text(json.dumps(value), encoding="utf-8")
        run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", document, "-out", signature)
        return document, signature

    javac, jar = [java.with_name(name + java.suffix) for name in ("javac", "jar")]
    library, application = root / "Library.java", root / "Application.java"
    library.write_text("public final class Library { public static void called() {} public static void unused() {} public static void initialized() {} }\n")
    application.write_text("public final class Application { static { Library.initialized(); } public static void main(String[] args) "
                           "{ bridge(); } static void bridge() { Library.called(); } }\n")
    run("git", "init", "-q")
    run("git", "add", library, application)
    run("git", "-c", "user.name=A.S.E. fixture", "-c", "user.email=fixture@example.invalid",
        "commit", "-qm", "Harmless Java call graph fixture")
    source_revision = run("git", "rev-parse", "HEAD").decode().strip()
    (root / "lib").mkdir()
    (root / "app").mkdir()
    run(javac, "-proc:none", "-d", "lib", library)
    run(javac, "-proc:none", "-cp", "lib", "-d", "app", application)
    lib_jar, app_jar, fixed_jar = [root / name for name in ("library.jar", "app.jar", "fixed.jar")]
    run(jar, "--create", "--file", lib_jar, "-C", "lib", ".")
    run(jar, "--create", "--file", app_jar, "-C", "app", ".")
    library.write_text("public final class Library { public static void called() {} public static void initialized() {} }\n")
    run(javac, "-proc:none", "-d", "lib", library)
    run(jar, "--create", "--file", fixed_jar, "-C", "lib", ".")

    def component(kind, purl, artifact):
        name, version = purl.rsplit("/", 1)[1].split("@")
        return {"type": kind, "name": name, "version": version, "purl": purl,
                "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(artifact.read_bytes()).hexdigest()}]}

    def identity(entry):
        return {"purl": entry["purl"], "sha256": entry["hashes"][0]["content"]}

    app = component("application", APPLICATION, app_jar)
    lib = component("library", LIBRARY, lib_jar)
    fixed = component("library", FIXED, fixed_jar)
    publisher, publisher_key = signer("publisher")
    builder, builder_key = signer("builder")
    manifest, manifest_sig = signed("build", {
        "schema": "ase.java-build.v1", "source_repository": "https://example.invalid/application",
        "source_revision": source_revision, "entrypoint_class": "Application",
        "application": identity(app), "libraries": [identity(lib)],
    }, builder)

    def select(target, dependency):
        path = root / "inventory.json"
        path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                    "metadata": {"component": app}, "components": [dependency]}))
        return call("import", path, "--target", target, "--context", "deployed")["provenance"]["id"]

    call("init")
    target = str(call("add", "fixture:java")["id"])
    another = str(call("add", "fixture:other")["id"])
    observation = select(target, lib)

    def record(advisory, method, artifact=lib_jar, success=True, tamper=False):
        document, signature = signed(advisory, {
            "schema": "ase.maven-advisory-methods.v1", "advisory": advisory, "purl": LIBRARY,
            "library_sha256": identity(lib)["sha256"], "advisory_reference": "urn:ase:fixture:" + advisory,
            "methods": [{"owner": "Library", "name": method, "descriptor": "()V"}],
        }, publisher)
        if tamper:
            document.write_bytes(document.read_bytes() + b"\n")
        return call("java-reachability", "record", "--target", target, "--observation", str(observation),
                    "--java", java, "--wala-libs", wala, "--application", app_jar, "--library", artifact,
                    "--mapping", document, "--mapping-signature", signature, "--publisher-key", publisher_key,
                    "--build-manifest", manifest, "--build-signature", manifest_sig, "--builder-key", builder_key,
                    success=success)

    def show(advisory=ADVISORY, purl=LIBRARY):
        return call("java-reachability", "show", "--target", target, "--advisory", advisory, "--purl", purl)

    mismatch = record(ADVISORY, "called", artifact=fixed_jar, success=False)
    assert "artifact bytes differ" in mismatch, mismatch
    tampered = record(ADVISORY, "called", success=False, tamper=True)
    assert "could not verify signed Java reachability evidence" in tampered, tampered
    assert show()["function_reachability"]["status"] == "unknown"
    start = perf_counter()
    positive = record(ADVISORY, "called")
    positive_seconds = perf_counter() - start
    proof = positive["report"]
    assert proof["applicability"] == "publisher_mapped_exact_artifact", positive
    assert proof["source_to_artifact"] == "builder_signature_verified"
    assert proof["build"]["source_revision"] == source_revision
    for field in ("build_signature", "mapping_signature"):
        receipt = proof[field]
        assert len(receipt["signature_hex"]) == 128
        assert hashlib.sha256(receipt["document"].encode()).hexdigest() == receipt["document_sha256"]
    assert proof["build"]["libraries"] == [identity(lib)] and proof["observation"] == observation
    assert proof["function_reachability"] == {
        "status": "reachable", "method": {"owner": "Library", "name": "called", "descriptor": "()V"},
        "call_path": ["Application.main([Ljava/lang/String;)V", "Application.bridge()V", "Library.called()V"],
    }, positive
    start = perf_counter()
    scoped = record(NEGATIVE, "unused")
    negative_seconds = perf_counter() - start
    assert scoped["report"]["function_reachability"]["status"] == "scoped_negative", scoped
    assert show(NEGATIVE)["evidence_id"] == scoped["evidence_id"]
    start = perf_counter()
    initializer = record("ASE-FIXTURE-INITIALIZER", "initialized")
    initializer_seconds = perf_counter() - start
    assert initializer["report"]["function_reachability"] == {
        "status": "reachable", "method": {"owner": "Library", "name": "initialized", "descriptor": "()V"},
        "call_path": ["Application.<clinit>()V", "Library.initialized()V"],
    }, initializer["report"]["function_reachability"]
    if compare_wala:
        wrapper = Path(__file__).resolve().parents[1] / "providers" / "AseWala.java"
        classpath = os.pathsep.join(str(jar) for jar in sorted(wala.glob("*.jar")))
        for method, integrated, elapsed in (
            ("called", positive, positive_seconds),
            ("unused", scoped, negative_seconds),
            ("initialized", initializer, initializer_seconds),
        ):
            start = perf_counter()
            direct = run(java, "-Xmx768m", "-XX:ActiveProcessorCount=2", "--class-path", classpath,
                         wrapper, "Application", "1", "1", "Library", method, "()V", app_jar, lib_jar)
            direct_seconds = perf_counter() - start
            verdict, *frames = direct.decode().splitlines()
            status, detail = verdict.split("\t")
            expected = integrated["report"]["function_reachability"]
            assert status == expected["status"], (method, direct, expected)
            if status == "reachable":
                assert detail == "0" and frames == expected["call_path"], (method, direct, expected)
            else:
                assert detail == expected["reason"] and not frames, (method, direct, expected)
            print(f"{method}: {status}; direct WALA harness {direct_seconds:.2f}s; A.S.E. {elapsed:.2f}s")

    unknown = record("ASE-FIXTURE-UNKNOWN", "missing")
    assert unknown["report"]["function_reachability"]["status"] == "unknown", unknown
    assert select(target, fixed) != observation
    assert show()["function_reachability"]["status"] == "unknown"
    assert show(purl=FIXED)["function_reachability"]["status"] == "unknown"
    assert select(target, lib) == observation
    assert show()["evidence_id"] == positive["evidence_id"]
    assert show()["report"] == proof
    select(another, lib)
    qualify_api(binary, root, config, target, another, proof)

    nested = root / "nested.jar"
    nested.write_bytes(lib_jar.read_bytes())
    run(jar, "--update", "--file", nested, "-C", root, fixed_jar.name)
    lib = component("library", LIBRARY, nested)
    observation = select(target, lib)
    build = json.loads(manifest.read_bytes())
    build["libraries"] = [identity(lib)]
    manifest, manifest_sig = signed("nested-build", build, builder)
    unsupported = record(ADVISORY, "called", artifact=nested)
    assert unsupported["report"]["function_reachability"] == {
        "status": "unsupported", "reason": "nested_classes_or_jars",
    }
    assert show()["evidence_id"] == unsupported["evidence_id"]


def qualify_api(binary, root, config, target, another, proof):
    token = secrets.token_hex(32)
    env = dict(os.environ, ASE_API_TOKEN=token)
    with subprocess.Popen([binary, "--config", config, "serve", "--port", "0"],
                          cwd=root, env=env, stderr=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, text=True) as server:
        try:
            url = server.stderr.readline().strip().removeprefix("A.S.E. dashboard listening at ")
            assert url.startswith("http://127.0.0.1:"), url
            query = urlencode({"advisory": ADVISORY, "purl": LIBRARY})
            browser = build_opener(ProxyHandler({}))

            def get(path, key=token):
                req = Request(url + path, headers={"Authorization": "Bearer " + key})
                try:
                    with browser.open(req, timeout=10) as response:
                        return response.status, response.read()
                except HTTPError as error:
                    return error.code, error.read()

            path = f"/api/targets/{target}/java-reachability?{query}"
            assert get(path, secrets.token_hex(32))[0] == 401
            status, body = get(path)
            assert status == 200 and json.loads(body)["report"] == proof
            status, body = get(f"/api/targets/{another}/java-reachability?{query}")
            assert status == 200 and json.loads(body)["function_reachability"]["status"] == "unknown"
            assert b"Java reachability" in get("/app.js")[1]
        finally:
            server.terminate()
            server.wait(timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ase", type=Path)
    parser.add_argument("java", type=Path)
    parser.add_argument("wala_libs", type=Path)
    parser.add_argument("profiles", type=Path, nargs="*", help="dedicated empty database profiles with absolute TLS paths")
    parser.add_argument("--compare-wala", action="store_true", help="compare direct WALA and A.S.E. on SQLite fixture bytecode")
    args = parser.parse_args()
    profiles = [("sqlite", '[database]\npath = "java.db"\n')]
    profiles.extend((path.name, path.read_text(encoding="utf-8")) for path in args.profiles)
    for label, profile in profiles:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.ase.resolve(), args.java.resolve(), args.wala_libs.resolve(), Path(directory),
                     profile, args.compare_wala and label == "sqlite")
        print(f"{label}: Java deployment evidence passed reachable, scoped negative, mismatch, unsupported, rollback and authenticated API fixtures")


if __name__ == "__main__":
    main()
