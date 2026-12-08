"""Run the existing offline monitoring trial with MySQL or MariaDB on Linux x86-64."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory


def run(args, work):
    repo = Path(__file__).resolve().parents[2]
    runtime = work / "runtime"
    runtime.mkdir()
    for name in ("ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6", "libgcc_s.so.1"):
        shutil.copy2(Path("/lib/x86_64-linux-gnu") / name, runtime / name)
    # The Oracle Linux MySQL container has an older libc than this Ubuntu-built binary.
    launcher = work / "ase"
    launcher.write_text('#!/bin/sh\nexec /runtime/ld-linux-x86-64.so.2 --library-path /runtime /opt/native-ase "$@"\n')
    launcher.chmod(0o755)
    image = {"mysql": "mysql:8.4.10", "mariadb": "mariadb:11.8.9"}[args.driver]
    args.output.mkdir()
    cmd = ["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--cpuset-cpus", str(args.cpu), "--cpus", "1",
           "--memory", "2g", "--memory-swap", "2g", "--user", f"{os.getuid()}:{os.getgid()}",
           "--entrypoint", "sh"]
    mounts = [(runtime, "/runtime"), (launcher, "/opt/ase"), (args.binary, "/opt/native-ase"),
              (repo / "rust/bench/mysql-monitor.sh", "/server.sh"),
              (repo / "rust/bench/local-monitor.sh", "/monitor.sh"), (args.cache, "/cache")]
    for name in ("syft.tgz", "grype.tgz"):
        mounts.append((args.archives / name, "/fixture/" + name))
    for name in ("ca.pem", "server.pem", "server.key"):
        mounts.append((args.tls / name, "/tls/" + name))
    if args.project:
        mounts.append((args.project, "/fixture/project"))
        cmd.extend(["-e", "BENCH_INPUT_KIND=directory"])
    else:
        mounts.append((args.image, "/fixture/fixture.oci.tar"))
    for path, dest in mounts:
        cmd.extend(["-v", f"{path.resolve(strict=True)}:{dest}:ro"])
    cmd.extend(["-v", f"{args.output.resolve()}:/evidence", image, "/server.sh", args.driver])
    with (args.output / "metrics.log").open("w") as log:
        subprocess.run(cmd, check=True, stdout=log, stderr=subprocess.STDOUT)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver", choices=["mysql", "mariadb"])
    for arg in ("binary", "archives", "cache", "tls", "output"):
        parser.add_argument(arg, type=Path)
    fixture = parser.add_mutually_exclusive_group(required=True)
    fixture.add_argument("--image", type=Path)
    fixture.add_argument("--project", type=Path)
    parser.add_argument("--cpu", type=int, default=0)
    with TemporaryDirectory() as temp:
        run(parser.parse_args(), Path(temp))
