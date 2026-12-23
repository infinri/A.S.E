#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 6 ]; then
    echo "Usage: bash $0 OUTPUT CPUSET VCPU RAM PROJECTS WORKERS" >&2
    exit 2
fi
output=$(realpath -m "$1")
cpu_set=$2
vcpu=$3
ram=$4
projects=$5
workers=$6
bench=$(realpath "$(dirname "$0")")
runtime=$(realpath "${ASE_BENCH_RUNTIME:?set ASE_BENCH_RUNTIME}")
providers=$(realpath "${ASE_BENCH_PROVIDERS:?set ASE_BENCH_PROVIDERS}")
seed=$(realpath "${ASE_BENCH_CACHE:?set ASE_BENCH_CACHE}")
digest=${ASE_BENCH_CATALOG_SHA256:?set ASE_BENCH_CATALOG_SHA256 to the pinned database digest}
[[ "$digest" =~ ^[a-f0-9]{64}$ ]]
mkdir "$output"
printf '%s  %s\n' "$digest" "$seed/6/vulnerability.db" | sha256sum --check > "$output/seed-check.txt"
mkdir -p "$output/cache/6"
cp --reflink=auto "$seed/6/vulnerability.db" "$output/cache/6/"
cp "$seed/6/import.json" "$output/cache/6/"
docker run --pull never --rm --network none \
    --cpuset-cpus "$cpu_set" --cpus "$vcpu" --memory "$ram" --memory-swap "$ram" \
    --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    --tmpfs "/tmp:mode=1777,exec,size=${ASE_BENCH_TMPFS:-768m}" \
    -v "$bench:/bench:ro" -v "$runtime:/runtime:ro" -v "$providers:/providers:ro" \
    -v "$seed/6/vulnerability.db:/seed.db:ro" -v "$output/cache:/cache" -v "$output:/work" \
    -e PYTHONDONTWRITEBYTECODE=1 --entrypoint /usr/bin/python3 \
    "${ASE_BENCH_IMAGE:-ase-local:deployment-bench-mariadb}" \
    /bench/capacity_catalog.py "$projects" "$workers" > "$output/run.log" 2>&1
