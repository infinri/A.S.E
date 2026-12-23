#!/usr/bin/env bash
# Run a disposable cgroup v2 trial. Never point a benchmark at production data.
set -euo pipefail
if [ "$#" -ne 4 ]; then
    echo "Usage: $0 sqlite|postgresql|mysql|mariadb|catalog PROJECTS OUTPUT CPU" >&2
    exit 2
fi
driver=$1
projects=$2
output=$(realpath -m "$3")
cpu=$4
shared_catalog=${ASE_BENCH_SHARED_CATALOG:-0}
discard_cold_catalog=${ASE_BENCH_DISCARD_COLD_CATALOG:-0}
if [[ "$driver" = catalog && ( "$shared_catalog" = 1 || "$discard_cold_catalog" = 1 ) ]]; then
    echo "Catalog refresh trials require a private writable cache" >&2
    exit 2
fi
if [[ "$shared_catalog" = 1 && "$discard_cold_catalog" = 1 ]]; then
    echo "Catalog cleanup applies only to a private cold copy" >&2
    exit 2
fi
script=$(realpath "$(dirname "$0")/deployment.py")
providers=$(realpath "${ASE_BENCH_PROVIDERS:?set ASE_BENCH_PROVIDERS}")
mkdir "$output"
limits=(--cpuset-cpus "$cpu" --cpus "${ASE_BENCH_CPUS:-1}" --memory "${ASE_BENCH_MEMORY:-2g}" --memory-swap "${ASE_BENCH_MEMORY:-2g}")
isolated=(--cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)")
mounts=(-v "$providers:/providers:ro" -v "$script:/harness.py:ro" -v "$output:/work")
extra=()
if [ -n "${ASE_BENCH_PROJECT:-}" ]; then
    mounts+=(-v "$(realpath "$ASE_BENCH_PROJECT"):/project:ro")
    extra+=(--project-root /project)
    if [ -n "${ASE_BENCH_SOURCE_KIND:-}" ]; then
        extra+=(--source-kind "$ASE_BENCH_SOURCE_KIND")
    fi
fi
if [ -n "${ASE_BENCH_TMPFS:-}" ]; then
    isolated+=(--tmpfs "/tmp:mode=1777,exec,size=$ASE_BENCH_TMPFS")
fi
if [ -n "${ASE_BENCH_SYFT_MEMORY_LIMIT_MIB:-}" ]; then
    isolated+=(-e ASE_BENCH_SYFT_MEMORY_LIMIT_MIB)
fi
if [ "${ASE_BENCH_UNCHANGED:-0}" = 1 ]; then
    extra+=(--unchanged)
fi
if [ "${ASE_BENCH_BROWSER:-0}" = 1 ]; then
    extra+=(--browser)
fi
network=none
if [ "$driver" = catalog ]; then
    network=bridge
    if [ -n "${ASE_BENCH_CATALOG_SEED:-}" ]; then
        mkdir -p "$output/catalog/6"
        cp -p "${ASE_BENCH_CATALOG_SEED}/6/import.json" "$output/catalog/6/"
        cp --reflink=auto -p "${ASE_BENCH_CATALOG_SEED}/6/vulnerability.db" "$output/catalog/6/"
    fi
else
    runtime=$(realpath "${ASE_BENCH_RUNTIME:?set ASE_BENCH_RUNTIME}")
    seed=$(realpath "${ASE_BENCH_CACHE:?set ASE_BENCH_CACHE}")
    if [[ "$shared_catalog" = 1 || "$discard_cold_catalog" = 1 ]]; then
        digest=${ASE_BENCH_CATALOG_SHA256:?set ASE_BENCH_CATALOG_SHA256 to the pinned database digest}
        [[ "$digest" =~ ^[a-f0-9]{64}$ ]]
        verify_catalog() (
            cd "$1"
            printf '%s  %s\n' "$digest" 6/vulnerability.db | sha256sum --check
        )
        verify_catalog "$seed" > "$output/seed-check.txt"
        printf '%s\n' "$digest" > "$output/catalog-sha256.txt"
    fi
    if [ "$shared_catalog" = 1 ]; then
        cp -p "$seed/6/import.json" "$output/catalog-import.json"
        printf '%s\n' 'Shared read-only catalog. Cold page residency was not checked.' > "$output/cache-residency.txt"
        cache=$seed
    else
        cache=$output/cache
        mkdir -p "$cache/6"
        cp -p "$seed/6/import.json" "$cache/6/"
        cp --reflink=auto -p "$seed/6/vulnerability.db" "$cache/6/"
        python3 - "$cache/6/vulnerability.db" <<'PY' > "$output/cache-residency.txt"
import ctypes
import mmap
import os
import sys

with open(sys.argv[1], "r+b", buffering=0) as file:
    os.fsync(file.fileno())
    length = os.fstat(file.fileno()).st_size
    os.posix_fadvise(file.fileno(), 0, length, os.POSIX_FADV_DONTNEED)
    with mmap.mmap(file.fileno(), length, access=mmap.ACCESS_COPY) as view:
        address = ctypes.addressof(ctypes.c_char.from_buffer(view))
        page_count = (length + mmap.PAGESIZE - 1) // mmap.PAGESIZE
        vector = (ctypes.c_ubyte * page_count)()
        if ctypes.CDLL(None, use_errno=True).mincore(ctypes.c_void_p(address), ctypes.c_size_t(length), vector):
            raise OSError(ctypes.get_errno(), "mincore")
        resident = sum(x & 1 for x in vector)
        print(f"{resident} of {page_count} catalog pages resident")
        if resident:
            raise SystemExit("catalog cache eviction failed; trial would not start cold")
PY
    fi
    mounts+=(-v "$runtime:/runtime:ro" -v "$cache:/cache:ro")
fi
if [[ "$driver" = mariadb || "$driver" = mysql || "$driver" = postgresql ]]; then
    ca=$(realpath "${ASE_BENCH_TLS:?set ASE_BENCH_TLS}")
    for name in ca.pem server.pem server.key; do
        mounts+=(-v "$ca/$name:/tls/$name:ro")
    done
fi
image=ase-local:deployment-bench-mariadb
if [[ "$driver" = mysql || "$driver" = postgresql ]]; then
    image=ase-local:deployment-bench-$driver
fi
if [[ "$driver" = sqlite && "${ASE_BENCH_BROWSER:-0}" = 1 ]]; then
    image=ase-local:deployment-bench-browser
fi
if [ "$driver" = postgresql ]; then
    printf 'root:x:0:0:root:/root:/bin/sh\nbench:x:%s:%s:bench:/work:/bin/sh\n' "$(id -u)" "$(id -g)" > "$output/passwd"
    mounts+=(-v "$output/passwd:/etc/passwd:ro")
fi
image=${ASE_BENCH_IMAGE:-$image}
docker run --rm "${limits[@]}" "${isolated[@]}" --network "$network" \
    "${mounts[@]}" --entrypoint /usr/bin/python3 "$image" /harness.py "$driver" \
    --projects "$projects" --idle-seconds "${ASE_BENCH_IDLE_SECONDS:-12}" \
    --workers "${ASE_BENCH_WORKERS:-1}" "${extra[@]}" > "$output/run.log" 2>&1
cat "$output/run.log"
if [ "$discard_cold_catalog" = 1 ]; then
    verify_catalog "$seed" >> "$output/seed-check.txt"
    verify_catalog "$cache" > "$output/cold-copy-check.txt"
    rm -- "$cache/6/vulnerability.db"
    printf '%s\n' 'Retired the verified cold copy after a successful run.' >> "$output/cold-copy-check.txt"
fi
