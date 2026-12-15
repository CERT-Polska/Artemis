#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
exec unshare --net bash -seuo pipefail <<'ISOLATED'

port=3690
scratch=$(mktemp -d)
trap 'jobs -pr | xargs -r kill; rm -rf -- "$scratch"' EXIT

unshare --net sleep infinity &
worker=$!
unshare --net sleep infinity &
server=$!
for pid in "$worker" "$server"; do
    for _ in {1..100}; do
        if [[ $(readlink "/proc/$pid/ns/net") != "$(readlink /proc/self/ns/net)" ]]; then
            break
        fi
        sleep .02
    done
done

ip link add artemis-vcs type veth peer name worker netns "$worker"
ip link add external type veth peer name server netns "$server"
ip addr add 198.18.0.1/24 dev artemis-vcs
# This namespace has no Internet interface. The public-looking address exercises the allow policy.
ip addr add 11.0.0.1/24 dev external
ip addr add 10.77.0.1/24 dev external
ip link set artemis-vcs up
ip link set external up
sysctl -qw net.ipv4.ip_forward=1

nsenter -t "$worker" -n ip addr add 198.18.0.2/24 dev worker
nsenter -t "$worker" -n ip link set worker up
nsenter -t "$worker" -n ip route add default via 198.18.0.1
nsenter -t "$server" -n ip addr add 11.0.0.2/24 dev server
nsenter -t "$server" -n ip addr add 10.77.0.2/24 dev server
nsenter -t "$server" -n ip link set server up
nsenter -t "$server" -n ip route add default via 11.0.0.1

svnadmin create "$scratch/repo"
nsenter -t "$server" -n svnserve --daemon --foreground --listen-port "$port" --root "$scratch" &
svn_info() {
    nsenter -t "$worker" -n timeout 3 svn info --non-interactive "svn://$1:$port/repo"
}
for _ in {1..20}; do
    if svn_info 11.0.0.2 > /dev/null 2>&1; then
        break
    fi
    sleep .05
done

# Both addresses serve the same repository on the same port before filtering.
svn_info 11.0.0.2 > /dev/null
svn_info 10.77.0.2 > /dev/null
python3 - <<'PY' | nft -f -
from ipaddress import IPv4Address
from runpy import run_path

print(run_path("scripts/setup-vcs-egress")["rules"](IPv4Address("1.1.1.1"), []), end="")
PY
svn_info 11.0.0.2 > /dev/null
if svn_info 10.77.0.2 > "$scratch/blocked.log" 2>&1; then
    echo "The VCS firewall allowed a checkout from a blocked network" >&2
    exit 1
fi
echo "VCS firewall passed: allowed SVN address reachable, private SVN address blocked"
ISOLATED
