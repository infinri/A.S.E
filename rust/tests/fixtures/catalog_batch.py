"""Run the atomic bulk registration CLI contract against a fresh database."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory


def exercise(binary, config, tmp):
    db = ["--config", config] if config else ["--database", tmp / "inventory.db"]

    def run(*args, expected_error=None):
        result = subprocess.run([binary, *db, *args], capture_output=True, text=True, timeout=40)
        if expected_error:
            assert result.returncode and expected_error in result.stderr, result.stderr
            return
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def page(name, sources):
        path = tmp / (name + ".json")
        path.write_text(json.dumps({"source": "github:demo", "page": 1, "next_page": None,
                                    "sources": sources}))
        return path

    assert not run("targets"), "use a fresh, dedicated database"
    initial = run("add", "github:demo/existing", "--name", "Existing", "--owner", "first")
    first = page("first", ["github:demo/existing", "https://github.com/demo/new.git", "github:demo/new",
                           "gitlab:group/service", "container:registry.example/team/app:Stable",
                           "container:registry.example/team/app:stable"])
    stats = run("add-batch", first, "--owner", "team")
    assert stats == {"submitted": 6, "duplicates_in_page": 1, "created": 4, "already_registered": 1}, stats
    assert run("add-batch", first, "--owner", "other")["created"] == 0
    state = run("targets")
    assert len(state) == 5 and initial in state
    assert all(t["owner"] == "team" for t in state if t["id"] != initial["id"])
    invalid = page("invalid", ["github:demo/not-inserted", "gitlab:invalid", "github:demo/third"])
    run("add-batch", invalid, expected_error="entry 2")
    assert run("targets") == state
    if not config:
        with sqlite3.connect(tmp / "inventory.db") as db_test:
            db_test.execute("""CREATE TRIGGER fail_batch BEFORE INSERT ON targets
                WHEN NEW.source='github:demo/z-rejected' BEGIN SELECT RAISE(ABORT, 'fixture rejection'); END""")
        late = page("late", ["github:demo/a-accepted", "github:demo/z-rejected"])
        run("add-batch", late, expected_error="fixture rejection")
        assert run("targets") == state
    loop = page("loop", ["github:demo/new", "github:demo/newly-added", "https://github.com/demo/newly-added.git"])
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: run("add-batch", loop), range(4)))
    assert sorted(r["created"] for r in results) == [0, 0, 0, 1], results
    assert sorted(r["already_registered"] for r in results) == [1, 2, 2, 2]
    assert run("add-batch", page("empty", []))["created"] == 0
    targets = run("targets")
    assert len(targets) == len({t["source"] for t in targets}) == 6
    for target in targets:
        assert run("schedule", "show", "--target", str(target["id"]))["schedule"] is None
    root = tmp / "projects"
    root.mkdir()
    app = root / "one"
    app.mkdir()
    (app / "package.json").write_text("{}")
    (root / "unrelated").mkdir()
    watch = ["start", "--once", "--watch-root", root]
    assert run(*watch)[0]["created"] == 1
    assert run(*watch)[0]["already_registered"] == 1
    second = root / "two"
    second.mkdir()
    (second / "Cargo.toml").write_text("")
    assert run(*watch)[0]["created"] == 1
    sources = {row["source"] for row in run("targets")}
    assert "ase-directory:" + str(app.resolve()) in sources
    assert "ase-directory:" + str(second.resolve()) in sources
    print("Verified first import, repeated pages, existing metadata, normalized aliases, tag case, "
          "malformed input rollback, four concurrent imports and registration-only consent.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as temp:
        exercise(args.binary.resolve(), args.config.resolve() if args.config else None, Path(temp))
