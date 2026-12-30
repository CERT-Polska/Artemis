#!/bin/sh
set -eu

require_tcp() {
    echo "Waiting for $1:$2"
    timeout 60 sh -c 'until nc -z -w 2 "$1" "$2"; do sleep 1; done' sh "$1" "$2" || {
        echo "Cannot connect to $1:$2 within 60 seconds" >&2
        exit 1
    }
}

require_postgres_isolation() {
    if [ ! -s /check/postgres ]; then
        echo "Missing PostgreSQL addresses" >&2
        exit 1
    fi
    while read -r host address; do
        for target in "$host" "$address"; do
            if nc -z -w 2 "$target" 5432; then
                echo "$1 can reach PostgreSQL directly at $target:5432" >&2
                exit 1
            fi
        done
    done < /check/postgres
}

routes=$(ip -4 route)
echo "$routes"
if [ "$1" = net-trusted ]; then
    ipv6_routes=$(ip -6 route)
    echo "$ipv6_routes"
    # Internal profiles need only directly connected networks.
    if printf '%s\n' "$routes" "$ipv6_routes" | grep -Eq '^(default|0\.0\.0\.0/0|::/0) | via '; then
        echo "Unexpected outbound route on an internal network" >&2
        exit 1
    fi
    echo "No default or gateway routes on the internal network"

    # Only the trusted probe can resolve the database names. Verify each IP before sharing it.
    shift
    : > /check/postgres
    for host in "$@"; do
        address=$(timeout 60 sh -c 'until getent ahostsv4 "$1"; do sleep 1; done' sh "$host" | awk 'NR == 1 {print $1}')
        if [ -z "$address" ]; then
            echo "Cannot resolve $host to IPv4 on the trusted network within 60 seconds" >&2
            exit 1
        fi
        require_tcp "$address" 5432
        echo "$host $address" >> /check/postgres
    done
    exit 0
fi

if ! echo "$routes" | grep -q '^default '; then
    echo "Missing default IPv4 route" >&2
    exit 1
fi

case "$1" in
    net-trusted-egress|net-trusted-egress-test)
        require_tcp redis 6379
        require_tcp postgres 5432
        if [ "$1" = net-trusted-egress-test ]; then
            require_tcp test-redis 6379
            require_tcp postgres-test 5432
        fi
        require_tcp s3mock 9090
        ;;
    net-karton)
        require_tcp redis 6379
        require_tcp karton-db-proxy 8000
        require_postgres_isolation "$1"
        require_tcp s3mock 9090
        ;;
    net-karton-test)
        require_tcp redis 6379
        require_tcp test-redis 6379
        require_tcp karton-db-proxy 8000
        require_postgres_isolation "$1"
        require_tcp s3mock 9090
        require_tcp test-nginx 80
        ;;
    net-test-fixture-egress)
        require_postgres_isolation "$1"
        ;;
    net-test-runner)
        require_tcp test-redis 6379
        require_tcp postgres-test 5432
        require_tcp test-nginx 80
        ;;
    *) exit 1 ;;
esac
