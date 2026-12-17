#!/bin/sh
# Send this script over SSH to the confirmed production host. No files are written.
set -eu
samples=${1:-12}
interval=${2:-5}
disk_path=${3:-/}
case "$samples:$interval" in *[!0-9:]*|0:*|*:0|:*) exit 2;; esac

printf 'vcpus=%s\n' "$(getconf _NPROCESSORS_ONLN)"
awk '/^MemTotal:/{printf "ram_kib=%s\n",$2} /^SwapTotal:/{printf "swap_kib=%s\n",$2}' /proc/meminfo
df -Pm -- "$disk_path"
uptime
ps -eo comm,rss --sort=-rss | sed -n '1,12p'
printf 'utc,cpu_busy_percent,cpu_iowait_percent,cpu_steal_percent,mem_available_mib,swap_used_mib\n'

read_cpu() {
    awk '/^cpu / { total=0; for (i=2;i<=9;i++) total+=$i;
        print total, total-$5-$6-$9, $6, $9; exit }' /proc/stat
}

set -- $(read_cpu)
total=$1 busy=$2 wait=$3 steal=$4
while [ "$samples" -gt 0 ]; do
    sleep "$interval"
    set -- $(read_cpu)
    set -- "$@" $(awk '/^MemAvailable:/{a=$2} /^SwapTotal:/{s=$2} /^SwapFree:/{f=$2}
        END {printf "%.1f %.1f\n",a/1024,(s-f)/1024}' /proc/meminfo)
    awk -v timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        -v ticks="$(($1-total))" -v cpu="$(($2-busy))" -v io="$(($3-wait))" -v st="$(($4-steal))" \
        -v available="$5" -v swap="$6" 'BEGIN { if(ticks>0) printf "%s,%.1f,%.1f,%.1f,%.1f,%.1f\n",
            timestamp,100*cpu/ticks,100*io/ticks,100*st/ticks,available,swap }'
    total=$1 busy=$2 wait=$3 steal=$4
    samples=$((samples-1))
done
