"""Compare artifact bytes and bind runtime evidence to SHA-256 digests."""

import hashlib
import json


def equal_streams(left, right):
    while True:
        block = left.read(256 * 1024)
        if block != right.read(256 * 1024):
            return False
        if not block:
            return True


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(256 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def write_evidence(output, application, library, *, provider, version, invocation, purl,
                   entrypoint, symbol, path, scope, status=None, expected_digests=None):
    application_sha256, library_sha256 = digest(application), digest(library)
    if expected_digests is not None and expected_digests != (application_sha256, library_sha256):
        raise ValueError("deployment changed during observation")
    record = {
        "provider": provider,
        "provider_version": version,
        "invocation": list(map(str, invocation)),
        "scope": scope,
        "purl": purl,
        "entrypoint": entrypoint,
        "symbol": symbol,
        "path": path,
        "status": status or ("observed" if path else "unknown"),
        "application_sha256": application_sha256,
        "library_sha256": library_sha256,
        "report_sha256": digest(output / "report.raw"),
    }
    (output / "analysis.json").write_text(json.dumps(record, indent=2) + "\n")
    return record
