# PostgreSQL deployment on the constrained host

For the December 16 release, see the [one-vCPU deployment feasibility
benchmark](deployment-feasibility-2026-12.md) for the SQLite and MariaDB
portfolio comparison, catalog refresh measurements and deployment budget.

Two offline trials on December 8, 2026 placed PostgreSQL 18.1, A.S.E., Syft and Grype in the same Ubuntu 24.04 container. Inside each trial, the harness checked CPU 0, `cpu.max=100000 100000`, `memory.max=2147483648` and `memory.swap.max=0`. Docker networking was disabled. SQLx connected over verified TLS on container loopback using an unprivileged database owner and a disposable SCRAM password. PostgreSQL used its default 128 MB shared buffer setting. Each trial started with a fresh database cluster and installed providers from verified local archives. The host page cache was shared.

| Measure | Trial 1 | Trial 2 |
| --- | ---: | ---: |
| Initialize cluster, start PostgreSQL and create database | 1,178 ms | 1,103 ms |
| Install/configure A.S.E. providers and initialize schema | 879 ms | 937 ms |
| Register OCI file and schedule | 131 ms | 140 ms |
| First scheduled inventory and assessment | 4,376 ms | 4,544 ms |
| Reject incorrect provider pin and record retry | 131 ms | 146 ms |
| Recover after restoring the pin and making the schedule due | 2,753 ms | 2,953 ms |
| Aggregate idle CPU over three seconds | 3,207 µs | 2,091 µs |
| Idle worker RSS | 10,088 KiB | 11,716 KiB |
| PostgreSQL parent RSS after recovery | 31,380 KiB | 33,624 KiB |
| Aggregate CPU from container start through final database read | 8.231 s | 8.561 s |
| Peak cgroup memory through recovery | 2,147,487,744 B | 2,147,483,648 B |
| Full memory pressure stall time through recovery | 419 ms | 373 ms |
| OOM kills | 0 | 0 |

Each post-recovery report matched all 55 native Grype namespace/advisory/package keys, including Debian OpenSSL CVE-2024-2511. Each PostgreSQL database contained one scan and one evaluation after retry, consistent with reuse of the unchanged inventory and catalog. `pg_database_size` reported 8,918,719 bytes. The full cluster directory measured 49,595,065 bytes in both trials. Both PostgreSQL servers shut down cleanly.

Both trials reached the cgroup ceiling. The first kernel peak exceeded the configured limit by one 4 KiB page. The largest recovery samples by sum of anonymous, file and kernel charges contained 2,108,440,576 and 2,107,727,872 file bytes, respectively. Inactive file pages accounted for 2,067,689,472 and 2,068,664,320 bytes. Anonymous charges were 26,746,880 and 26,812,416 bytes. Reclaim and pressure stalls were measurable. The preseeded Grype cache occupied 3,762,118,754 bytes. Sampling cannot attribute each page to an individual file or process. This qualifies the small affected OCI workflow on PostgreSQL 18.1. Larger or concurrent deployments, other database engines and host-cold caches need independent measurements.

## Reproduce

Use the [SQLite reference fixture and provider archives](monitoring.md#reproduce-the-constrained-sqlite-deployment). The affected OCI SHA-256 was `4a98dbc18f026e08808b3e3f615022fbfbc067a06acc0b5ecd8af55e0a9b45de`. The pinned candidate executable was `34635a154fa93ec3766804c7e60192be35fe24ddcce80bc640883557502ca7b8`. On an Ubuntu 24.04 x86-64 host with PostgreSQL 18 binaries installed, set `FIXTURE`, `CACHE`, `ARCHIVE` and `TLS`. The TLS directory must contain `ca.pem`, a leaf `server.pem` with IP SAN 127.0.0.1, and `server.key` readable by the current non-root user with mode 0600. Only these three files enter the container. The benchmark sends no external requests.

```bash
set -eu
bench=$(mktemp -d)
mkdir "$bench/rt"
cp target/release/ase "$bench/ase"
printf 'root:x:0:0:root:/root:/bin/sh\nbench:x:%s:%s:bench:/tmp:/bin/sh\n' "$(id -u)" "$(id -g)" > "$bench/passwd"
pg=/usr/lib/postgresql/18/bin
for exe in postgres initdb createdb pg_ctl psql; do
    ldd "$pg/$exe" | sed -nE 's/.* => (\/[^ ]+) .*/\1/p' |
        while read -r lib; do
            case "${lib##*/}" in libc.so.6|libm.so.6|libresolv.so.2) continue;; esac
            cp -L "$lib" "$bench/rt/"
        done
done
sed -e 's@init --setup "$ASE_CONFIG"@init --setup "$ASE_CONFIG" --driver postgresql --tls-ca /tls/ca.pem@' \
    -e 's@ /tmp/ase.db@ /tmp/db@' bench/local-monitor.sh > "$bench/bench.sh"
cat > "$bench/server.sh" <<'SH'
set -eu
umask 077
cd /tmp
export HOME=/tmp LD_LIBRARY_PATH=/pg-rt
pg=/usr/lib/postgresql/18/bin
start=$(date +%s%N)
"$pg/initdb" -D /tmp/db -U bench --auth-local peer --auth-host scram-sha-256 --no-locale --encoding=UTF8 > /tmp/init.log
cat >> /tmp/db/postgresql.conf <<'CONF'
listen_addresses='127.0.0.1'
unix_socket_directories='/tmp'
ssl=on
ssl_cert_file='/tls/server.pem'
ssl_key_file='/tls/server.key'
CONF
"$pg/pg_ctl" -D /tmp/db -l /tmp/pg.log -w start
trap 'LD_LIBRARY_PATH=/pg-rt "$pg/pg_ctl" -D /tmp/db -w stop -m fast' EXIT
export BENCH_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
"$pg/psql" -h /tmp -U bench -d postgres -v ON_ERROR_STOP=1 <<'SQL'
\getenv value BENCH_PASSWORD
CREATE ROLE monitor WITH LOGIN PASSWORD :'value';
SQL
"$pg/createdb" -h /tmp -U bench -O monitor ase
export ASE_DATABASE_URL="postgresql://monitor:$BENCH_PASSWORD@127.0.0.1:5432/ase"
unset BENCH_PASSWORD LD_LIBRARY_PATH
echo "pg_init_start_database_ms=$(( ($(date +%s%N)-start)/1000000 ))"
/bin/sh /bench.sh
LD_LIBRARY_PATH=/pg-rt "$pg/psql" -At -h /tmp -U bench -d ase <<'SQL'
SELECT version(), current_setting('shared_buffers'), pg_database_size(current_database()),
       (SELECT count(*) FROM provider_scans), (SELECT count(*) FROM advisory_evaluations);
SQL
awk '/VmRSS:/{print "postmaster_rss_kib=" $2}' /proc/"$(head -1 /tmp/db/postmaster.pid)"/status
cat /sys/fs/cgroup/cpu.stat
SH

image=ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
for trial in 1 2; do
    out=$(mktemp -d "$bench/run-$trial-XXXXXXXX")
    docker run --rm --network none --cpuset-cpus 0 --cpus 1 --memory 2g --memory-swap 2g \
        --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
        -v "$bench/ase:/opt/ase:ro" -v "$bench/bench.sh:/bench.sh:ro" -v "$bench/server.sh:/server.sh:ro" \
        -v "$bench/passwd:/etc/passwd:ro" -v "$bench/rt:/pg-rt:ro" \
        -v /usr/lib/postgresql/18:/usr/lib/postgresql/18:ro -v /usr/share/postgresql/18:/usr/share/postgresql/18:ro \
        -v /usr/share/zoneinfo:/usr/share/zoneinfo:ro -v "$TLS/ca.pem:/tls/ca.pem:ro" \
        -v "$TLS/server.pem:/tls/server.pem:ro" -v "$TLS/server.key:/tls/server.key:ro" \
        -v "$FIXTURE/syft.tgz:/fixture/syft.tgz:ro" -v "$FIXTURE/grype.tgz:/fixture/grype.tgz:ro" \
        -v "$CACHE:/cache:ro" -v "$ARCHIVE:/fixture/fixture.oci.tar:ro" -v "$out:/evidence" \
        "$image" /bin/sh /server.sh > "$out/metrics.log"
    python3 bench/compare.py affected "$out/report.json" "$NATIVE_AFFECTED/report.json"
done
```

## MySQL and MariaDB on the constrained host

The native Linux package from merged master f4af2651 ran against MySQL 8.4.10 and MariaDB 11.8.9 with their default buffer sizes. Each fresh server, A.S.E., Syft and Grype shared one CPU and 2 GiB with swap and external networking disabled. Each connection used TLS with the fixture CA. The executable SHA-256 was `2a9a2d444115cf9f78033dd84c63dcb27a1cce727dbc520af4d352dc6470a5fa`.

| Input and server | Setup | First scheduled inventory and scan | Recovery after pin failure | Peak cgroup bytes | OOM kills |
| --- | ---: | ---: | ---: | ---: | ---: |
| Debian OCI, MySQL | 1,357 ms | 4,741 ms | 2,430 ms | 2,147,483,648 | 0 |
| Debian OCI, MariaDB | 1,066 ms | 3,934 ms | 2,506 ms | 2,138,226,688 | 0 |
| 1,000 npm dependencies, MySQL | 1,324 ms | 6,348 ms | 4,561 ms | 2,147,483,648 | 0 |
| 1,000 npm dependencies, MariaDB | 1,104 ms | 5,065 ms | 3,055 ms | 2,147,483,648 | 0 |

Both Debian trials matched the 55 native Grype finding keys, including the expected OpenSSL regression. Both npm trials matched the same four advisories on lodash 4.17.20. MariaDB recorded 1,002 inventory components. Each server retained one scan and one evaluation after recovery. Each measurement is one run of that configuration. The larger trials began with zero of 918,486 pages resident in a private copy of vulnerability.db, verified with Linux mincore after fsync and POSIX_FADV_DONTNEED. Other files shared the host cache. These results measure a single scheduled job and cannot establish concurrent fleet capacity.

To reproduce on Linux x86-64, use the pinned local provider archives, Grype cache, TLS fixture and native binary from the PostgreSQL procedure above. Set `OUTPUT` to a new directory name. The harness uses the host loader and libc for the Ubuntu-built binary in the database image. It mounts each input read-only.

```sh
python3 bench/mysql_monitor.py mysql "$ASE" "$FIXTURE" "$CACHE" "$TLS" "$OUTPUT" --image "$ARCHIVE"
```

Select `mariadb` for the other engine. For the large input, pass `--project "$PROJECT"` in place of the image argument. Generate its npm v3 lockfile in an empty project directory:

```python
import json
from pathlib import Path

deps = {f"fixture-{i}": "1.0.0" for i in range(999)}
deps["lodash"] = "4.17.20"
app = {"name": "ase-cold-trial", "version": "1.0.0", "dependencies": deps}
packages = {"": app, **{"node_modules/" + k: {"name": k, "version": v} for k, v in deps.items()}}
Path("package.json").write_text(json.dumps(app))
Path("package-lock.json").write_text(json.dumps({"name": app["name"], "lockfileVersion": 3, "packages": packages}))
```

## Concurrent pilot capacity replay

The December 22 follow-up reports the isolated four-tier SQLite workload and
worker-count experiments. Use its limits and evidence when planning a hosting
trial. [A.S.E. V2 capacity qualification](../audit/capacity-2026-12.md)

For a warmed 100-project SQLite deployment with four paced dashboard clients
and unchanged assessments, use 2 vCPU and 2 GiB when the Overview p95 budget
is 250 ms. Two candidate trials on that tier measured 174–182 ms. A separate
controlled inventory change and rollback measured 206 and 205 ms on the same
tier. The earlier 1 vCPU trial reached 325 ms, and two reruns reached 234 ms.
Use the fixture and workload limits when sizing a production pilot.
[Portfolio scalability follow-up](../audit/scalability-followup-2026-12.md#hardware-sizing-on-the-candidate)

Run on the proposed isolated host with cgroup v2, a copy of the exact
candidate, the pinned provider executables, and enough disk for a fresh
Grype catalog copy per cold trial. Retain the candidate and binary SHA-256,
CPU model, cgroup CPU and memory limits, swap, free disk, filesystem,
provider versions, Grype database build and digest, and input manifests.

Use the pinned shared catalog mode for read-only trials that do not measure
cold page residency. Cold trials can opt into retiring their generated copy
after saving the residency measurement and checking its hash against the
retained seed. [Qualification storage and cleanup](storage-management.md#qualification-and-cleanup)
Use the same relative inputs and catalog in the existing
[direct provider comparison](competitors.md#commit-gate-against-direct-syft-and-grype).
Use [Trivy](binary-inventory.md#reproduce-the-syft-and-trivy-comparison)
on equivalent supported inputs with its own database pinned. Reuse the
[Dependency-Track comparison](https://github.com/infinri/A.S.E/blob/bb426e96777e474a983be5d4a00e3b7065a6e2f7/docs/rebuild/legacy-benchmark.md#historical-php-with-dependency-track)
for the portfolio workflow and record which steps each product supports.

For each of 1, 2 and 4 simultaneous workers, create a fresh SQLite
profile inside a dedicated cgroup and register that many distinct copies of the
same authorized input. Use `ase add PATH --monitor-local --owner NAME`.
Save `ase schedule show --target ID` for each target before launching one
`ase start --once` process per worker against the same profile. Save each
worker report and exit status separately. Record start and end times with
a monotonic clock. Compare the original schedule's `next_due_at` with the
post-run `last_started_at` to measure queue lag at scheduler resolution.
Count unique target IDs, completed attempts, errors and retries. Inspect
`ase findings --target ID --provider grype` and compare advisory, namespace,
and package identity to the direct run using `bench/compare.py` on
the documented Debian fixture. Record individual provider scan timings
separately from worker wall time.

Use one fresh cgroup per trial and place all measured workers and their
children inside it. Sample the recursive process tree's aggregate RSS
(the sum may double-count shared pages), `memory.current` and
`memory.pressure` at a fixed interval. Retain `memory.peak`,
`memory.events`, `cpu.stat` and disk headroom before and after. A cold
catalog run requires a private copy with residency checked before the
trial as above. Repeat with the same cache warmed and a fresh workspace
to separate cache effects from database job reuse. Repeat each condition
with the same inputs and record any timeout, OOM or resource throttling.

Run the lifecycle in its own profile. Stage an affected observation, the
fixed deployment, rollback and a provider-failure case. Record ownership,
receiver-side alerts, time spent by the operator, elapsed machine timing,
advisory disagreements, missing results, duplicate delivery keys and
incorrect closures. Direct scanner agreement measures orchestration fidelity.
Adjudicate disagreements against published advisory evidence and report
unsupported portfolio operations separately.

Use the single-job cold trials to budget catalog I/O. The December 22
follow-up provides measured worker counts and warm portfolio capacity for
four resource tiers. Replay the intended project mix and storage profile on
an isolated copy of the proposed host before setting its operating limits.
