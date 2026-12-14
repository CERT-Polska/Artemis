# Renders /etc/3proxy/3proxy.cfg for the egress proxy (see egress.txt). Runs in the one-shot
# proxy-config service, because the 3proxy image is distroless and can't render it itself,
# and the ACL includes SSRF_ADDITIONAL_BLOCKED_NETWORKS, unknown at build time.
# Same policy as artemis/ssrf.py, which loads the same blocked_networks.txt.
set -e

[ -n "$VCS_EGRESS_CLIENT_IP" ] || { echo "VCS_EGRESS_CLIENT_IP not set" >&2; exit 1; }

nets="$(paste -sd, /blocked_networks.txt)"
[ -z "$SSRF_ADDITIONAL_BLOCKED_NETWORKS" ] || nets="$nets,$SSRF_ADDITIONAL_BLOCKED_NETWORKS"
[ -n "$RUNNING_TESTS" ] || nets="$nets,224.0.0.0/3"  # this is the net used in tests

cat > /etc/3proxy/3proxy.cfg.new <<EOF
nserver 127.0.0.11
nscache 65536
log
auth iponly
deny * * $nets *
EOF

# The ports of the transports the VCS reporter's clone commands need (ssh:// and git://,
# tunneled through the HTTP proxy - see the vcs reporter) - only for the client pinned to
# VCS_EGRESS_CLIENT_IP (autoreporter in production, test-egress-isolated in the test stack -
# both get that IP in docker-compose). Other proxied containers get none of them.
echo "allow * $VCS_EGRESS_CLIENT_IP * 22,9418" >> /etc/3proxy/3proxy.cfg.new

cat >> /etc/3proxy/3proxy.cfg.new <<EOF
deny * * * 22,9418
allow * * * 80,443
deny *
proxy -p3128
EOF

# Atomic rename, so the proxy never reads a partially written config.
mv /etc/3proxy/3proxy.cfg.new /etc/3proxy/3proxy.cfg
