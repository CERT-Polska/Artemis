#!/bin/sh
# Run these checks inside the landrun sandbox (artemis/sandboxing)
# to verify that sandbox is working as intended.
set -e

deny_write_outside_scratch() { for dir in / /opt /tmp /root; do ! echo x > "$dir/artemis-sandbox-check" || return 1; done; }
deny_read_proc() { ! /bin/cat /proc/version; }
deny_python() { ! /usr/local/bin/python3 -c pass; }
deny_listen() { ! /bin/nc -l -p 13337; }
deny_payload_exec() { /bin/cp /bin/echo "$SANDBOX_TMP/payload"; /bin/chmod +x "$SANDBOX_TMP/payload"; ! "$SANDBOX_TMP/payload"; }
deny_connect() { ! /bin/bash -c "exec 3<>/dev/tcp/8.8.8.8/$1"; }
allow_udp() { /bin/bash -c "echo x > /dev/udp/8.8.8.8/$1"; }

# Clone is a less secure operation, so ls-remote.
# -q: quiet; returns 0 on match, 1 on no match
allow_git_public_repo() {
    /usr/bin/git ls-remote https://github.com/github-samples/.github | /bin/grep -q d1534b8
}
deny_scratch_write() { ! echo x > "$SANDBOX_TMP/check"; }
allow_python() { /usr/local/bin/python3 -c 'print(1)' > /dev/null; }
allow_connect() { /bin/bash -c "exec 3<>/dev/tcp/8.8.8.8/$1"; }
allow_scratch_write() { echo x > "$SANDBOX_TMP/check"; }
allow_frozen_binary() { /bin/true; }
allow_git_config() {
    printf '[remote "origin"]\nurl = https://example.invalid/r\n' > "$SANDBOX_TMP/config"
    [ "$(/usr/bin/git config -f "$SANDBOX_TMP/config" --get remote.origin.url)" = "https://example.invalid/r" ]
}

checks_NOTCP_STRICT() {
    allow_frozen_binary
    deny_scratch_write
    # we don't run deny_payload_exec, as already the `cp` step from it dies
    # due to no writeable scratch dir, which is not the intended behaviour of that test

    deny_python

    deny_write_outside_scratch
    deny_read_proc
    deny_listen
    deny_connect 53
    allow_udp 53
    deny_connect 443
}

checks_NOTCP_VCS() {
    allow_frozen_binary
    allow_scratch_write
    deny_payload_exec

    deny_python
    allow_git_config

    deny_write_outside_scratch
    deny_read_proc
    deny_listen
    deny_connect 53
    allow_udp 53
    deny_connect 443
}

checks_NOTCP_PYTHON() {
    allow_frozen_binary
    allow_scratch_write
    deny_payload_exec

    allow_python

    deny_write_outside_scratch
    deny_read_proc

    deny_listen
    deny_connect 53
    allow_udp 53
    deny_connect 443
}

checks_INTERNET() {
    allow_frozen_binary
    allow_python
    allow_scratch_write
    deny_payload_exec

    deny_write_outside_scratch
    deny_read_proc

    deny_listen
    # Note that despite port 53 being used for DNS, UDP being allowed on that port
    # does not mean that DNS will work. Sometimes, /etc/resolv.conf is a symlink to /run/
    # which we don't allow by default in our sandbox.
    allow_udp 53
    # As a more reliable test of internet working, ensure a public git repo is reachable.
    allow_git_public_repo
    # TCP egress is unrestricted - verified on ports 443 and 53 (the latter not being 80/443)
    allow_connect 443
    allow_connect 53
}

case "$1" in
    NOTCP_STRICT) checks_NOTCP_STRICT ;;
    NOTCP_VCS) checks_NOTCP_VCS ;;
    NOTCP_PYTHON) checks_NOTCP_PYTHON ;;
    INTERNET) checks_INTERNET ;;
    *) echo "unknown profile: $1" >&2; exit 1 ;;
esac
