#!/bin/sh
# Run in the isolated Ubuntu container described in docs/rebuild/monitoring.md.
set -eu
cd /tmp
export ASE_CONFIG=/tmp/monitor.toml
ase=/opt/ase
cg=/sys/fs/cgroup
test "$(cat "$cg/memory.max")" = 2147483648
test "$(cat "$cg/memory.swap.max")" = 0
test "$(cat "$cg/cpu.max")" = "100000 100000"
case "$(cat "$cg/cpuset.cpus.effective")" in *[!0-9]*|'') exit 1;; esac
step() {
    label=$1
    shift
    before=$(date +%s%N)
    "$@" > "/tmp/$label.json"
    after=$(date +%s%N)
    echo "$label wall_ms=$(( (after-before)/1000000 ))"
}
step install "$ase" init --setup "$ASE_CONFIG" --syft-archive /fixture/syft.tgz --grype-archive /fixture/grype.tgz --grype-cache /cache --enable-local-worker
step register "$ase" add /fixture/fixture.oci.tar --source-kind oci-archive --monitor-local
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
