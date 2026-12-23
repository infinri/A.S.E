#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -lt 6 ]; then
    echo "Usage: bash $0 sqlite|postgresql|mysql|mariadb OUTPUT CPUSET VCPU RAM PROJECTS [deployment.py options]" >&2
    exit 2
fi
driver=$1
output=$(realpath -m "$2")
cpu_set=$3
vcpu=$4
ram=$5
projects=$6
shift 6
case "$driver" in
    sqlite|postgresql|mysql|mariadb) ;;
    *) exit 2 ;;
esac
bench=$(realpath "$(dirname "$0")")
runtime=$(realpath "${ASE_BENCH_RUNTIME:?set ASE_BENCH_RUNTIME}")
cache=$(realpath "${ASE_BENCH_CACHE:?set ASE_BENCH_CACHE}")
providers=$(realpath "${ASE_BENCH_PROVIDERS:?set ASE_BENCH_PROVIDERS}")
mkdir "$output"
mounts=(-v "$bench:/bench:ro" -v "$runtime:/runtime:ro" -v "$providers:/providers:ro"
        -v "$cache:/cache:ro" -v "$output:/work")
image=ase-local:deployment-bench-mariadb
if [[ "$driver" != sqlite ]]; then
    image=ase-local:deployment-bench-$driver
    tls=$(realpath "${ASE_BENCH_TLS:?set ASE_BENCH_TLS}")
    for file in ca.pem server.pem server.key; do
        mounts+=(-v "$tls/$file:/tls/$file:ro")
    done
fi
if [[ "$driver" == postgresql ]]; then
    printf 'root:x:0:0:root:/root:/bin/sh\nbench:x:%s:%s:bench:/work:/bin/sh\n' "$(id -u)" "$(id -g)" > "$output/passwd"
    mounts+=(-v "$output/passwd:/etc/passwd:ro")
fi
exec docker run --pull never --rm --network none --add-host hooks.slack.com:127.0.0.1 \
    --cpuset-cpus "$cpu_set" --cpus "$vcpu" --memory "$ram" --memory-swap "$ram" \
    --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    --tmpfs "/tmp:mode=1777,exec,size=${ASE_BENCH_TMPFS:-768m}" \
    "${mounts[@]}" -e PYTHONDONTWRITEBYTECODE=1 \
    --entrypoint /usr/bin/python3 "${ASE_BENCH_IMAGE:-$image}" \
    /bench/deployment.py "$driver" --projects "$projects" --mixed --idle-seconds 6 "$@" > "$output/run.log" 2>&1
