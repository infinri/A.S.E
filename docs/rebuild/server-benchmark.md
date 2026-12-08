# PostgreSQL deployment on the constrained host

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
    -e 's@ /tmp/ase.db@ /tmp/db@' rust/bench/local-monitor.sh > "$bench/bench.sh"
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
    python3 rust/bench/compare.py affected "$out/report.json" "$NATIVE_AFFECTED/report.json"
done
```
