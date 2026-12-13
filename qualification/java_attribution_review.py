#!/usr/bin/env python3
"""Prepare and replay the evidence inventory for a human-reviewed attribution."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


REVIEW_RECORDS = (
    "advisory.json",
    "publisher-advisory.json",
    "method-review.md",
    "reproduction-commands.txt",
    "affected-build.log",
    "patched-build.log",
)


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def verify_release_pair(draft, evidence, source):
    if draft["schema"] != "ase.maven-independent-attribution.v1":
        raise ValueError("expected an independent attribution draft")
    if "review_index_sha256" in draft:
        raise ValueError("start with an unbound draft")
    if not draft["methods"]:
        raise ValueError("at least one reviewed JVM method is required")

    advisory_bytes = (evidence / "advisory.json").read_bytes()
    advisory = json.loads(advisory_bytes)
    if draft["advisory"] != advisory["id"] or advisory.get("withdrawn"):
        raise ValueError("OSV advisory identity does not match or the advisory was withdrawn")
    purls = [draft[role]["artifact"]["purl"] for role in ("affected", "patched")]
    packages = [
        re.fullmatch(r"pkg:maven/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)@([A-Za-z0-9_.+-]+)", purl)
        for purl in purls
    ]
    if not all(packages):
        raise ValueError("expected exact Maven package URLs")
    if purls[0] == purls[1] or packages[0].groups()[:2] != packages[1].groups()[:2]:
        raise ValueError("expected two exact versions of the same Maven package")
    coordinate = ":".join(packages[0].groups()[:2])
    if not any(
        item["package"]["ecosystem"] == "Maven" and item["package"]["name"] == coordinate
        for item in advisory["affected"]
    ):
        raise ValueError("Maven package is absent from the OSV affected entries")

    git = ["git", "--no-replace-objects", "-C", source]
    if subprocess.check_output(
        [*git, "rev-parse", "--is-shallow-repository"], text=True
    ).strip() != "false":
        raise ValueError("fix ancestry requires a complete source history")

    def revision(value):
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value):
            raise ValueError("expected a full Git object ID")
        actual = subprocess.check_output(
            [*git, "rev-parse", "--verify", value + "^{commit}"],
            text=True,
        ).strip()
        if actual != value:
            raise ValueError(f"{value} does not identify the commit object")
        return value

    fix = revision(draft["fix_revision"])
    entries = {name: evidence_digest(evidence / name) for name in REVIEW_RECORDS}
    if entries["advisory.json"] != hashlib.sha256(advisory_bytes).hexdigest():
        raise ValueError("OSV advisory changed during review preparation or replay")
    for role, expected_ancestry in (("affected", 1), ("patched", 0)):
        release = draft[role]
        release_revision = revision(release["revision"])
        ancestry = subprocess.run(
            [*git, "merge-base", "--is-ancestor", fix, release_revision],
            check=False,
        )
        if ancestry.returncode != expected_ancestry:
            raise ValueError(f"unexpected fix ancestry for the {role} release")
        for name in (f"{role}-original.jar", f"{role}-rebuild.jar"):
            digest = evidence_digest(evidence / name)
            if digest != release["artifact"]["sha256"]:
                raise ValueError(f"{name} differs from the draft artifact digest")
            entries[name] = digest

    if draft["affected"]["revision"] == draft["patched"]["revision"]:
        raise ValueError("expected distinct release revisions")
    return (json.dumps(entries, indent=2, sort_keys=True) + "\n").encode()


def evidence_digest(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"expected a nonempty evidence file at {path.name}")
    return sha256(path)


def prepare(args):
    draft = json.loads(args.draft.read_bytes())
    index = verify_release_pair(draft, args.evidence, args.source)
    draft["review_index_sha256"] = hashlib.sha256(index).hexdigest()
    args.output.mkdir()
    (args.output / "review-index.json").write_bytes(index)
    (args.output / "attribution.json").write_text(
        json.dumps(draft, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def replay(args):
    statement = json.loads((args.output / "attribution.json").read_bytes())
    index = (args.output / "review-index.json").read_bytes()
    if statement.pop("review_index_sha256") != hashlib.sha256(index).hexdigest():
        raise ValueError("review index differs from the attribution statement")
    if index != verify_release_pair(statement, args.evidence, args.source):
        raise ValueError("review evidence differs from the indexed bytes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command, action in (("prepare", prepare), ("replay", replay)):
        subparser = commands.add_parser(command)
        subparser.add_argument("--evidence", required=True, type=Path)
        subparser.add_argument("--source", required=True, type=Path)
        subparser.add_argument("--output", required=True, type=Path)
        if command == "prepare":
            subparser.add_argument("--draft", required=True, type=Path)
        subparser.set_defaults(action=action)
    args = parser.parse_args()
    try:
        args.action(args)
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
