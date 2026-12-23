"""Generate deterministic, offline lockfile workloads for the capacity replay."""

import argparse
import json
from pathlib import Path


# Keep the same mix in each group of five projects, including a polyglot large input.
PROFILES = (
    (30, 0, 0),
    (0, 0, 30),
    (100, 50, 0),
    (0, 150, 0),
    (750, 200, 50),
)


def write_json(path, document):
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def create_project(base, number):
    project = base / f"application-{number:03d}"
    project.mkdir(parents=True)
    npm_count, composer_count, python_count = PROFILES[(number - 1) % len(PROFILES)]
    fixture = f"ase-{project.name}"
    if npm_count:
        npm = {"lodash": "4.17.20", "axios": "1.6.0"}
        npm.update({f"{fixture}-npm-{i}": "1.0.0" for i in range(npm_count - len(npm))})
        manifest = {"name": fixture, "version": "1.0.0", "dependencies": npm}
        lock = {"name": fixture, "version": "1.0.0", "lockfileVersion": 3, "packages": {
            "": manifest,
            **{f"node_modules/{name}": {"version": version} for name, version in npm.items()},
        }}
        write_json(project / "package.json", manifest)
        write_json(project / "package-lock.json", lock)
    if composer_count:
        composer = {"guzzlehttp/psr7": "2.6.1", "symfony/http-foundation": "5.4.18"}
        composer.update({f"ase-bench/{fixture}-php-{i}": "1.0.0"
                         for i in range(composer_count - len(composer))})
        write_json(project / "composer.json", {"name": f"ase-bench/{fixture}", "require": composer})
        write_json(project / "composer.lock", {"packages": [
            {"name": name, "version": version, "type": "library"} for name, version in composer.items()
        ], "packages-dev": []})
    if python_count:
        python = {"requests": "2.31.0", "urllib3": "1.26.18"}
        python.update({f"{fixture}-python-{i}": "1.0.0"
                       for i in range(python_count - len(python))})
        (project / "requirements.txt").write_text(
            "".join(f"{name}=={version}\n" for name, version in python.items()), encoding="utf-8"
        )
    return project


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("projects", type=int)
    options = parser.parse_args()
    if options.projects < 1:
        parser.error("projects must be positive")
    options.output.mkdir(parents=True)
    for number in range(1, options.projects + 1):
        create_project(options.output, number)
