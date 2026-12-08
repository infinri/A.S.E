# Historical standalone assessment on the constrained host

On December 8, 2026, the published standalone PHP release and the candidate Rust CLI queried the same public Composer package against live OSV. Both found the same five CVEs in `guzzlehttp/psr7` 2.4.4 and zero in 2.12.3. The older release was faster on the zero-match input and used less CPU and memory on both inputs. The two affected-input pairs gave opposite wall-time rankings.

Each trial used a fresh Ubuntu 24.04 container, an empty state directory, one pinned CPU, a one-CPU quota, 2 GiB RAM and zero swap. Both arms had their program dependencies already installed. Timing began before the first application process and ended after assessment and persistence. Cgroup CPU includes the measurement shell. Peak memory includes charged file cache. Containers shared host caches and used live public services.

| Package version | Deployment | Wall ms, two runs | Cgroup CPU ms | Peak cgroup bytes | Received bytes | State bytes |
| --- | --- | --- | --- | --- | --- | --- |
| 2.4.4 | PHP v1.0.0 | 4,108 / 2,871 | 190 / 188 | 36,368,384 / 19,320,832 | 69,822 / 70,324 | 653 |
| 2.4.4 | Rust + Syft + SQLite | 3,148 / 5,016 | 1,083 / 1,064 | 231,550,976 / 230,981,632 | 2,042,833 / 2,043,904 | 147,456 |
| 2.12.3 | PHP v1.0.0 | 507 / 519 | 81 / 95 | 9,146,368 / 23,900,160 | 6,288 / 6,543 | 495 |
| 2.12.3 | Rust + Syft + SQLite | 1,539 / 1,575 | 1,066 / 1,068 | 229,150,720 / 230,215,680 | 6,714 / 7,513 | 147,456 |

All eight runs finished with zero OOM kills. The common affected IDs were CVE-2023-29197, CVE-2026-48998, CVE-2026-49214, CVE-2026-55766 and CVE-2026-59882. The PHP OSV feed hydrated five advisories, logged five installed-range matches and wrote its first-run state and heartbeat. Its priority filter produced zero alertable findings. Rust persisted the inventory, scan and one evaluation report covering all five advisories. Their priority was undetermined with unknown deployment context. The Syft lockfile evidence component had no PURL, and the Rust report recorded one queried package plus this explicit coverage gap. Rust also fetched CISA KEV and FIRST EPSS for the five CVEs. The outbound package query in both arms contained only the public fixture name and version.

State bytes measure the PHP state file or SQLite file, excluding logs and exported reports. The different state contents, enrichment policies and discovery implementations limit attribution. These trials cover a fresh one-package assessment. The separate PHP + Dependency-Track stack is measured below. Large portfolios, provider installation, steady-state polling and delivery latency require their own evidence.

## Reproduction

Release inputs were PHP tag `v1.0.0` at `c6d241e377faebc329b8beab55be5e6ddd0ed0af`, PHP CLI 8.4.27, Rust release binary SHA-256 `34635a154fa93ec3766804c7e60192be35fe24ddcce80bc640883557502ca7b8`, Syft 1.57.2 SHA-256 `17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5`, and Ubuntu image digest `sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391`. The following Bash commands require Docker, `php8.4` with curl and mbstring, Composer, and the two executable paths. Run on x86-64 Linux from the repository root.

```bash
set -eu
bench=$(mktemp -d)
mkdir "$bench"/{v1,rt,fixture}
git archive v1.0.0 | tar -x -C "$bench/v1"
composer --working-dir="$bench/v1" install --no-dev --no-plugins --no-scripts --prefer-dist
phpbin=$(command -v php8.4)
ext=$("$phpbin" -n -r 'echo ini_get("extension_dir");')
for file in "$phpbin" "$ext"/{curl,mbstring,ctype}.so; do
    cp -L "$file" "$bench/rt/"
    ldd "$file" | sed -nE 's/.* (\/[^ ]+) \(.*/\1/p' |
        while read -r library; do cp -L "$library" "$bench/rt/"; done
done
cp /lib64/ld-linux-x86-64.so.2 "$bench/rt/"
cp target/release/ase "$bench/ase"
cp "$SYFT_EXE" "$bench/syft"
syft_hash=$(sha256sum "$bench/syft" | cut -d' ' -f1)
image=ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
trial() {
    local arm=$1 version=$2 out
    out=$(mktemp -d "$bench/${arm}-${version}-XXXXXXXX")
    printf '{"require":{"guzzlehttp/psr7":"%s"}}\n' "$version" > "$bench/fixture/composer.json"
    printf '{"packages":[{"name":"guzzlehttp/psr7","version":"%s","type":"library"}],"packages-dev":[]}\n' \
        "$version" > "$bench/fixture/composer.lock"
    docker run --rm --user "$(id -u):$(id -g)" --cap-drop ALL \
        --security-opt no-new-privileges --cpuset-cpus 0 --cpus 1 --memory 2g --memory-swap 2g \
        -v "$bench/rt:/rt:ro" -v "$bench/v1:/v1:ro" -v "$bench/fixture:/fixture:ro" \
        -v "$bench/ase:/bin/ase:ro" -v "$bench/syft:/bin/syft:ro" -v "$out:/out" \
        -v /usr/share/zoneinfo:/usr/share/zoneinfo:ro \
        -v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro \
        "$image" sh -ec '
            cd /out
            cg=/sys/fs/cgroup
            test "$(cat "$cg/cpu.max")" = "100000 100000"
            test "$(cat "$cg/cpuset.cpus.effective")" = 0
            test "$(cat "$cg/memory.max")" = 2147483648
            test "$(cat "$cg/memory.swap.max")" = 0
            cat /proc/net/dev > before.net
            start=$(date +%s%N)
            if [ "$1" = php ]; then
                export ENABLED_FEEDS=osv COMPOSER_LOCK_PATH=/fixture/composer.lock
                export LOG_FILE=/out/legacy.log STATE_FILE=/out/state.json HEARTBEAT_FILE=/out/heartbeat
                /rt/ld-linux-x86-64.so.2 --library-path /rt /rt/php8.4 -n \
                    -d extension=/rt/ctype.so -d extension=/rt/curl.so -d extension=/rt/mbstring.so \
                    /v1/bin/ase --format=json > legacy.json 2> stderr.jsonl
            else
                export HOME=/out SYFT_CHECK_FOR_APP_UPDATE=false
                ase init > init.json
                ase add /fixture > add.json
                ase discover --target 1 --trusted-source --syft /bin/syft --syft-sha256 "$2" > discover.json
                ase scan --target 1 --provider osv --allow-provider-upload > scan.json
                ase evaluate --target 1 --provider osv --allow-advisory-lookup > eval.json
            fi
            echo "elapsed_ms=$(( ($(date +%s%N)-start)/1000000 ))"
            cat /proc/net/dev > after.net
            cat "$cg/memory.peak" "$cg/memory.events" "$cg/cpu.stat"
        ' run "$arm" "$syft_hash" > "$out/metrics"
    printf '%s\n' "$out"
}
trial php 2.4.4; trial rust 2.4.4; trial rust 2.12.3; trial php 2.12.3
trial php 2.12.3; trial rust 2.12.3; trial rust 2.4.4; trial php 2.4.4
```

Compare the CVE sets in each pair with the following commands. Check `OSV: poll complete` in the historical log for one queried package and the expected count. Confirm the legacy heartbeat exists and both state stores were written. Live advisory data can change.

```bash
jq -r 'select(.message=="Installed package matches vulnerable range") | .context.cve' "$PHP_OUT/stderr.jsonl" | sort -u
jq -r '.report.advisories[].cves[]' "$RUST_OUT/eval.json" | sort -u
```

## Historical PHP with Dependency-Track

On December 8, 2026, the historical PHP integration at `210efb58d05f1451cbf885b453831ca999ac54b3` uploaded two one-package Composer lockfiles through `bin/ase-sync` into a fresh Dependency-Track 5.0.0 installation. Both components appeared in their respective projects. After the two analysis tokens completed, Dependency-Track reported the synthetic internal advisory `ASE-FIXTURE-0001` on `guzzlehttp/psr7@2.4.4` and zero findings on `2.12.3`. The seed used a PURL including the exact affected version. The PHP alert command read both projects, processed the finding and completed with zero delivery or mapping failures. Its priority filter sent zero notifications.

| Milestone | Wall ms from start, two runs | Aggregate cgroup CPU µs | Aggregate peak bytes | OOM kills |
| --- | ---: | ---: | ---: | ---: |
| API and frontend ready | 29,897 / 18,857 | 28,000,281 / 16,587,257 | 542,089,216 / 568,078,336 | 0 / 0 |
| Provisioning, two uploads, analysis, alert polling complete | 51,298 / 35,039 | 45,758,797 / 28,308,892 | 611,160,064 / 629,301,248 | 0 / 0 |

The workload took 13,084 and 10,706 ms after database initialization, API readiness and test credential provisioning. The measuring process polled the local API. All four containers shared CPU 0 under one systemd cgroup slice with zero swap. Memory caps were 1,536 MiB for the API, 320 MiB for PostgreSQL, 128 MiB for PHP and its loopback KEV responder, and 64 MiB for the frontend. These hard partitions total 2 GiB. The table uses the shared slice's actual high-water mark, including charged file cache. Docker image pulls, package installation and cleanup are outside the workload timing. Both runs returned the same results for these two projects. The repeat also checked the active cgroup CPU, memory and swap values for each service. A complete live feed mirror and large portfolio were outside this trial.

All images came from the local Docker cache. The isolated network published no ports. The PHP runtime trusted a temporary certificate solely for its loopback synthetic empty KEV catalog. A fresh, scoped test API key authorized upload, project creation and read access. The harness removed its containers, anonymous volumes, network, fixture data and temporary credentials. No production destinations or credentials participated.

| Service | Local Docker image digest |
| --- | --- |
| Dependency-Track API 5.0.0 | `sha256:462f57324cfb1f11ad9499514c34b5952a8e92c715ede586769de850ec6a5b60` |
| Dependency-Track frontend 5.0.0 | `sha256:f950e5556276f520230da84557ffbecceabbde57fe8d0ff5e30591908948030e` |
| PostgreSQL 18 Alpine | `sha256:96d56f7f57c6aacd1fcb908bc83b345ec5f83231ee486dd66a1baadce274db88` |
| Ubuntu 24.04 for PHP 8.4.27 | `sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` |

To reproduce on Linux amd64 with Docker using systemd and cgroup v2, stage the PHP runtime in `rt` as in the standalone trial. Stage the historical PHP integration and its locked production dependencies in a separate directory. Use cached images matching the table. The runtime preparation also needs the host OpenSSL 3 executable and timezone database.

```sh
mkdir "$bench/dtrack-app"
git archive 210efb58d05f1451cbf885b453831ca999ac54b3 src bin composer.json composer.lock | tar -xC "$bench/dtrack-app"
COMPOSER_DISABLE_NETWORK=1 composer --working-dir="$bench/dtrack-app" install --no-dev --no-plugins --no-scripts --prefer-dist
python3 rust/bench/dependency_track.py --app "$bench/dtrack-app" --php-runtime "$bench/rt"
```
