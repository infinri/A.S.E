#!/bin/sh
# Run inside the dedicated network-disabled container, under its unprivileged benchmark UID.
set -eu
umask 077
cd /tmp
mkdir -p /tmp/ase-bench-db
case "$1" in
    mariadb)
        server=mariadbd
        client=mariadb
        mariadb-install-db --no-defaults --datadir=/tmp/ase-bench-db --auth-root-authentication-method=normal --skip-test-db >/tmp/db-init.log
        ;;
    mysql)
        server=mysqld
        client=mysql
        mysqld --no-defaults --initialize-insecure --datadir=/tmp/ase-bench-db >/tmp/db-init.log 2>&1
        ;;
    *) exit 2 ;;
esac
"$server" --no-defaults --datadir=/tmp/ase-bench-db --socket=/tmp/bench.sock --pid-file=/tmp/bench.pid \
    --bind-address=127.0.0.1 --ssl-ca=/tls/ca.pem --ssl-cert=/tls/server.pem --ssl-key=/tls/server.key \
    --log-error=/tmp/server.log &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || :; wait "$server_pid" || :' EXIT
i=0
until "$client" --no-defaults --socket=/tmp/bench.sock --user=root -e 'select 1' >/dev/null 2>&1; do
    if ! kill -0 "$server_pid" || [ "$i" -ge 100 ]; then cat /tmp/server.log; exit 1; fi
    i=$((i+1))
    sleep 0.2
done
pw=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
"$client" --no-defaults --socket=/tmp/bench.sock --user=root <<SQL
CREATE DATABASE ase;
CREATE USER 'monitor'@'127.0.0.1' IDENTIFIED BY '$pw' REQUIRE SSL;
GRANT ALL PRIVILEGES ON ase.* TO 'monitor'@'127.0.0.1';
SQL
export ASE_DATABASE_URL="mysql://monitor:$pw@127.0.0.1:3306/ase"
unset pw
sed -e "s@init --setup @init --driver $1 --tls-ca /tls/ca.pem --setup @" -e 's@ /tmp/ase.db@ /tmp/ase-bench-db@' /monitor.sh >/tmp/monitor.sh
sh /tmp/monitor.sh
"$client" --no-defaults --socket=/tmp/bench.sock --user=root ase -e 'SELECT VERSION(),(SELECT MAX(component_count) FROM inventory_snapshots) components,(SELECT COUNT(*) FROM provider_scans) scans,(SELECT COUNT(*) FROM advisory_evaluations) evaluations'
