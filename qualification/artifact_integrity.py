"""Compare artifact bytes and bind runtime evidence to SHA-256 digests."""

import hashlib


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


def evidence_digests(application, library, report):
    return {
        "application_sha256": digest(application),
        "library_sha256": digest(library),
        "report_sha256": digest(report),
    }
