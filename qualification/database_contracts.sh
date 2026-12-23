#!/usr/bin/env bash
# Disposable TLS servers on loopback. No production profiles or external credentials.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo +1.100.1 test --locked --no-run --message-format=json >"$work/build.json"
mapfile -t suites < <(jq -r 'select(.profile.test and .executable != null) | .executable' "$work/build.json")
test "${#suites[@]}" -ge 2
python3 qualification/data_lifecycle.py target/debug/ase
python3 qualification/project_purge.py target/debug/ase

qualify() (
    set -euo pipefail
    engine=$1
    image=$2
    dir="$work/$engine"
    mkdir -p "$dir"
    install -d -m 755 "$dir/tls"
    password=$(openssl rand -hex 20)
    echo "::add-mask::$password"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=ase-test-ca \
        -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj /CN=localhost \
        -keyout "$dir/tls/server.key" -out "$dir/request" 2>/dev/null
    printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' >"$dir/extensions"
    openssl x509 -req -in "$dir/request" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
        -CAcreateserial -days 1 -extfile "$dir/extensions" -out "$dir/tls/server.crt"
    chmod 644 "$dir/tls/server.crt"
    port=3306
    driver=$engine
    section=mysql
    scheme=mysql
    client=mysql
    if [[ $engine == postgres ]]; then
        port=5432
        driver=postgresql
        section=postgresql
        scheme=postgresql
        sudo chown 999:999 "$dir/tls/server.key"
        opts=(-e POSTGRES_PASSWORD="$password" -e POSTGRES_USER=ase)
        flags=(-c ssl=on -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key)
        admin=(psql -U ase -d postgres -v ON_ERROR_STOP=1 -c)
    else
        [[ $engine != mariadb ]] || client=mariadb
        # The container user reads this short-lived key inside the private temp directory.
        chmod 644 "$dir/tls/server.key"
        opts=(-e MYSQL_ROOT_PASSWORD="$password" -e MYSQL_USER=ase -e MYSQL_PASSWORD="$password" -e MYSQL_DATABASE=ase)
        flags=(--ssl-cert=/tls/server.crt --ssl-key=/tls/server.key --max-allowed-packet=64M)
        admin=(env MYSQL_PWD="$password" "$client" -uroot -e)
    fi
    container=$(docker run -d -p "127.0.0.1::$port" -v "$dir/tls:/tls:ro" "${opts[@]}" "$image" "${flags[@]}")
    trap 'docker rm -fv "$container" >/dev/null' EXIT
    address=$(docker port "$container" "$port/tcp")
    for attempt in {1..90}; do
        if docker exec "$container" cat /proc/1/comm | grep -Eq '^(postgres|mariadbd|mysqld)$' && \
            docker exec "$container" "${admin[@]}" 'SELECT 1' >/dev/null 2>&1 && \
            (echo >"/dev/tcp/127.0.0.1/${address##*:}") 2>/dev/null; then break; fi
        sleep 1
    done
    docker exec "$container" "${admin[@]}" 'SELECT 1'
    create_database() {
        local sql="CREATE DATABASE $1"
        if [[ $engine != postgres ]]; then
            sql+="; GRANT ALL ON $1.* TO 'ase'@'%'"
        fi
        docker exec "$container" "${admin[@]}" "$sql"
    }
    url_var="ASE_TEST_${engine^^}_URL"
    export "ASE_TEST_${engine^^}_CA_FILE=$dir/ca.pem"
    export ASE_RISK_TEST_PROFILE="$dir/profile.toml"
    printf '[database]\ndriver="%s"\n[database.%s]\nurl_env="%s"\ntls_ca="%s/ca.pem"\n' \
        "$driver" "$section" "$url_var" "$dir" >"$ASE_RISK_TEST_PROFILE"
    count=0
    for suite in "${suites[@]}"; do
        while read -r test_name; do
            count=$((count+1))
            fresh="contract_$count"
            create_database "$fresh"
            if [[ $engine == postgres && $test_name == postgres_inventory_database_contract ]]; then
                docker exec "$container" "${admin[@]}" \
                    "ALTER DATABASE $fresh SET default_transaction_isolation TO 'repeatable read'"
            fi
            export "$url_var=$scheme://ase:$password@$address/$fresh"
            "$suite" --ignored --exact "$test_name"
            if [[ $test_name == *outbox_routing_and_retry_contract ]]; then
                # This fixture intentionally lacks fresh provider evidence.
                target/debug/ase --config "$ASE_RISK_TEST_PROFILE" doctor >"$dir/health.json" || test "$?" = 1
                jq -e '.operations.targets[0].providers.OSV.scan_id > 0' "$dir/health.json"
                target/debug/ase --config "$ASE_RISK_TEST_PROFILE" ticket-candidates --target 1 --destination security |
                    jq -e '.candidates | length > 0'
            fi
        done < <("$suite" --ignored --list | awk -F': test$' -v engine="$engine" 'NF==2 && ($1 ~ ("(^|::)"engine"_") || $1=="schedule::tests::live_approved_deployment_policy") {print $1}')
    done
    test "$count" -ge 8
    export "$url_var=$scheme://ase:$password@$address/ase"
    python3 qualification/package_behavior.py target/debug/ase "$ASE_RISK_TEST_PROFILE"
    create_database lifecycle
    export "$url_var=$scheme://ase:$password@$address/lifecycle"
    python3 qualification/data_lifecycle.py target/debug/ase --profile "$ASE_RISK_TEST_PROFILE"
    create_database lifecycle_transfer
    export "$url_var=$scheme://ase:$password@$address/lifecycle_transfer"
    python3 tests/fixtures/database_transfer.py target/debug/ase "$ASE_RISK_TEST_PROFILE"
    create_database project_purge
    export "$url_var=$scheme://ase:$password@$address/project_purge"
    python3 qualification/project_purge.py target/debug/ase --profile "$ASE_RISK_TEST_PROFILE"
    echo "$image passed $count contracts, package behavior, monitoring lifecycle, portable transfer and project purge"
)
pids=()
for pair in postgres:17 mysql:8.4 mariadb:11.8; do
    qualify "${pair%:*}" "$pair" &
    pids+=("$!")
done
status=0
for pid in "${pids[@]}"; do wait "$pid" || status=1; done
exit "$status"
