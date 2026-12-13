"""Select CI coverage from the GitHub event and changed repository paths."""
import json
import os
import subprocess


PR_RUNNERS = ("ubuntu-24.04", "macos-latest", "windows-latest")
FULL_RUNNERS = (*PR_RUNNERS, "ubuntu-24.04-arm", "macos-15-intel")
ROOT_GUIDES = {
    b"README.md", b"CHANGELOG.md", b"HANDBOOK.md",
    b"CONTRIBUTING.md", b"CODE_OF_CONDUCT.md", b"SECURITY.md",
}
DOC_EXTENSIONS = (b".md", b".webp", b".jpg", b".png", b".svg")
RELEASE_PATHS = {
    b"Cargo.toml", b"Cargo.lock", b"build.rs",
    b"rust/qualification/package.py", b"rust/qualification/release.py",
    b"rust/qualification/native_install.py", b"rust/qualification/signed_upgrade.py",
    b".github/workflows/rust-rebuild.yml", b"rust/qualification/ci_scope.py",
}
RELEASE_PREFIXES = (b"rust/packaging/", b"rust/migrations/")


def classify(event, paths):
    if event != "pull_request" or not paths:
        return "full"
    if all(path in ROOT_GUIDES or
           (path.startswith(b"docs/") and path.endswith(DOC_EXTENSIONS)) for path in paths):
        return "docs"
    if any(path in RELEASE_PATHS or path.startswith(RELEASE_PREFIXES) for path in paths):
        return "full"
    return "standard"


def matrix_for(tier):
    platforms = PR_RUNNERS if tier == "standard" else FULL_RUNNERS
    return {
        "include": [
            {"os": platform, "runner": "macos-15" if platform == "macos-latest" else platform}
            for platform in platforms
        ]
    }


def main():
    event = os.environ["EVENT"]
    paths = []
    if event == "pull_request":
        paths = [path for path in subprocess.check_output([
            "git", "diff", "--no-renames", "--name-only", "-z",
            os.environ["BASE"] + "..." + os.environ["HEAD"],
        ]).split(b"\0") if path]
    tier = classify(event, paths)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"tier={tier}", file=output)
        print(f"matrix={json.dumps(matrix_for(tier), separators=(',', ':'))}", file=output)


if __name__ == "__main__":
    main()
