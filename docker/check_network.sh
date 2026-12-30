#!/bin/sh
set -eu

require_tcp() {
    echo "Waiting for $1:$2"
    timeout 60 sh -c 'until nc -z -w 2 "$1" "$2"; do sleep 1; done' sh "$1" "$2" || {
        echo "Cannot connect to $1:$2 within 60 seconds" >&2
        exit 1
    }
}

routes=$(ip -4 route)
echo "$routes"
if [ "$1" = internal ]; then
    ipv6_routes=$(ip -6 route)
    echo "$ipv6_routes"
    # Internal profiles need only directly connected networks.
    if printf '%s\n' "$routes" "$ipv6_routes" | grep -Eq '^(default|0\.0\.0\.0/0|::/0) | via '; then
        echo "Unexpected outbound route on an internal network" >&2
        exit 1
    fi
    echo "No default or gateway routes on the internal network"
    exit 0
fi

if ! echo "$routes" | grep -q '^default '; then
    echo "Missing default IPv4 route" >&2
    exit 1
fi

case "$1" in
    trusted-egress|karton|karton-test)
        require_tcp redis 6379
        case "$1" in
            trusted-egress) require_tcp postgres 5432 ;;
            karton|karton-test) require_tcp karton-db-proxy 8000 ;;
        esac
        require_tcp s3mock 9090
        if [ "$1" = karton-test ]; then
            require_tcp test-nginx 80
        fi
        ;;
    test-fixture-egress)
        # test-nginx itself waits for this default route check.
        exit 0
        ;;
    test-runner)
        require_tcp test-redis 6379
        require_tcp postgres-test 5432
        require_tcp test-nginx 80
        ;;
    *) exit 1 ;;
esac
