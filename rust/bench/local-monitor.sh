#!/bin/sh
# Run in the isolated Ubuntu container described in docs/rebuild/monitoring.md.
set -eu
cd /tmp
export ASE_CONFIG=/tmp/monitor.toml
ase=/opt/ase
cg=/sys/fs/cgroup
kind=${BENCH_INPUT_KIND:-oci-archive}
case "$kind" in
    oci-archive) fixture=/fixture/fixture.oci.tar; syft_source=oci-archive:$fixture ;;
    directory) fixture=/fixture/project; syft_source=dir:$fixture ;;
    *) exit 2 ;;
esac
test "$(cat "$cg/memory.max")" = 2147483648
test "$(cat "$cg/memory.swap.max")" = 0
test "$(cat "$cg/cpu.max")" = "100000 100000"
case "$(cat "$cg/cpuset.cpus.effective")" in *[!0-9]*|'') exit 1;; esac
memory_sample() {
    awk -v stage="$1" '/^(anon|file|kernel|inactive_file|active_file|file_dirty|workingset_refault_file|pgmajfault|pgscan_direct) / {printf "%s=%s ",$1,$2}
        END {print "stage=" stage}' "$cg/memory.stat"
    cat "$cg/memory.pressure"
}
step() {
    label=$1
    shift
    before=$(date +%s%N)
    "$@" > "/tmp/$label.json" &
    job=$!
    while kill -0 "$job" 2>/dev/null; do
        memory_sample "$label" >> /tmp/memory-samples
        sleep 0.1
    done &
    sampler=$!
    wait "$job"
    after=$(date +%s%N)
    wait "$sampler"
    echo "$label wall_ms=$(( (after-before)/1000000 ))"
}
if [ "${1:-}" = native ]; then
    export HOME=/tmp
    export SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_AUTO_UPDATE=false GRYPE_DB_CACHE_DIR=/cache
    step native_inventory /opt/syft scan "$syft_source" -o cyclonedx-json
    step native_scan /opt/grype sbom:/tmp/native_inventory.json -o json
    if [ -d /evidence ]; then cp /tmp/native_scan.json /evidence/report.json; fi
    echo "native_peak_cgroup_bytes=$(cat "$cg/memory.peak")"
    cat "$cg/memory.events" /tmp/memory-samples
    exit
fi
step install "$ase" init --setup "$ASE_CONFIG" --syft-archive /fixture/syft.tgz --grype-archive /fixture/grype.tgz --grype-cache /cache --enable-local-worker
step register "$ase" add "$fixture" --source-kind "$kind" --monitor-local
step inventory_and_scan "$ase" start --once
cat /tmp/inventory_and_scan.json
step evaluated "$ase" lifecycle --target 1
step notification_status "$ase" notify status --evaluation 1
step idle_check "$ase" start --once
"$ase" start --poll-seconds 60 >/tmp/idle-worker.json &
worker=$!
sleep 1
idle_cpu_start=$(awk '/usage_usec/{print $2}' "$cg/cpu.stat")
sleep 3
idle_cpu_end=$(awk '/usage_usec/{print $2}' "$cg/cpu.stat")
echo "idle_3s_cgroup_cpu_usec=$((idle_cpu_end-idle_cpu_start))"
awk '/VmRSS/{print "idle_worker_rss_kib="$2}' /proc/"$worker"/status
echo "idle_cgroup_bytes=$(cat "$cg/memory.current")"
kill "$worker"
wait "$worker" || :
echo "peak_cgroup_bytes=$(cat "$cg/memory.peak")"
echo "binary_bytes=$(stat -c %s "$ase")"
du -sb /tmp/ase-providers /cache /tmp/ase.db
cat "$cg/memory.events"
cat /proc/net/dev

# Force a pin failure on a due job, then restore the original profile and retry.
sed 's/^sha256 = .*/sha256 = "0000000000000000000000000000000000000000000000000000000000000000"/' "$ASE_CONFIG" > /tmp/invalid.toml
"$ase" schedule set --target 1 --every-seconds 3600 --scan-grype --refresh-inventory >/dev/null
before=$(date +%s%N)
if "$ase" --config /tmp/invalid.toml start --once > /tmp/failed.json; then exit 1; fi
grep -q 'retry_scheduled' /tmp/failed.json
echo "pin_failure_ms=$(( ($(date +%s%N)-before)/1000000 ))"
"$ase" schedule set --target 1 --every-seconds 3600 --scan-grype --refresh-inventory >/dev/null
step recovery "$ase" start --once
grep -q 'succeeded' /tmp/recovery.json
echo "final_peak_cgroup_bytes=$(cat "$cg/memory.peak")"
cat "$cg/memory.events"
if [ -d /evidence ]; then "$ase" findings --target 1 --provider grype > /evidence/report.json; fi
memory_sample final
cat /tmp/memory-samples
