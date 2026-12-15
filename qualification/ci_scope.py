"""Select CI coverage from the GitHub event and changed repository paths."""
import json
import os
import subprocess


PR_RUNNERS = ("ubuntu-24.04", "windows-latest", "macos-latest")
FULL_RUNNERS = (*PR_RUNNERS, "ubuntu-24.04-arm")
ROOT_GUIDES = {
    b"README.md", b"CHANGELOG.md", b"HANDBOOK.md",
    b"CONTRIBUTING.md", b"CODE_OF_CONDUCT.md", b"SECURITY.md",
}
DOC_EXTENSIONS = (b".md", b".webp", b".jpg", b".png", b".svg")

def classify(event, paths):
    if event == "workflow_dispatch":
        return "full"
    if paths and all(path in ROOT_GUIDES or
                     (path.startswith(b"docs/") and path.endswith(DOC_EXTENSIONS)) for path in paths):
        return "docs"
    return "standard"


def matrix_for(tier):
    platforms = PR_RUNNERS if tier == "standard" else FULL_RUNNERS
    macos_runner = "macos-26" if tier == "standard" else "macos-15"
    return {
        "include": [
            {"os": platform, "runner": macos_runner if platform == "macos-latest" else platform}
            for platform in platforms
        ]
    }


def main():
    event = os.environ["EVENT"]
    paths = []
    if event in ("pull_request", "push") and os.environ.get("BASE", "").strip("0"):
        revision_range = "..." if event == "pull_request" else ".."
        paths = [path for path in subprocess.check_output([
            "git", "diff", "--no-renames", "--name-only", "-z",
            os.environ["BASE"] + revision_range + os.environ["HEAD"],
        ]).split(b"\0") if path]
    tier = classify(event, paths)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"tier={tier}", file=output)
        print(f"matrix={json.dumps(matrix_for(tier), separators=(',', ':'))}", file=output)


if __name__ == "__main__":
    main()
