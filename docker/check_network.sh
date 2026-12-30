#!/bin/sh
set -eu

require_tcp() {
    echo "Waiting for $1:$2"
    timeout 60 sh -c 'until nc -z -w 2 "$1" "$2"; do sleep 1; done' sh "$1" "$2" || {
        echo "Cannot connect to $1:$2 within 60 seconds" >&2
        exit 1
    }
}

require_unreachable() {
    if nc -z -w 2 "$1" "$2"; then
        echo "Unexpected connection to $1:$2" >&2
        exit 1
    fi
}

# Keep the addresses in sync with Compose. The trusted probe shares only web's postgres network.
check_endpoints() {
    profile=$1
    shift
    for host in "$@"; do
        case "$host" in
            postgres) address=172.30.1.2; port=5432 ;;
            postgres-test) address=172.30.1.3; port=5432 ;;
            web) address=172.30.1.4; port=5000 ;;
            *) exit 1 ;;
        esac
        if [ "$profile" = net-trusted ]; then
            require_tcp "$host" "$port"
            require_tcp "$address" "$port"
        else
            require_unreachable "$host" "$port"
            require_unreachable "$address" "$port"
            if [ "$host" = web ]; then
                require_unreachable 172.30.2.4 5000
                require_unreachable 172.30.3.4 5000
            fi
        fi
    done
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

    check_endpoints "$@"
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
        check_endpoints "$1" postgres
        require_tcp s3mock 9090
        ;;
    net-karton-test)
        require_tcp redis 6379
        require_tcp test-redis 6379
        require_tcp karton-db-proxy 8000
        check_endpoints "$1" postgres postgres-test web
        # A published web port could also be reachable through the Docker host.
        require_unreachable "$(echo "$routes" | awk '/^default / {print $3; exit}')" 5000
        require_tcp s3mock 9090
        require_tcp test-nginx 80
        ;;
    net-test-fixture-egress)
        check_endpoints "$1" postgres postgres-test web
        ;;
    net-test-runner)
        require_tcp test-redis 6379
        require_tcp postgres-test 5432
        require_tcp test-nginx 80
        ;;
    *) exit 1 ;;
esac
