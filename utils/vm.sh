#!/usr/bin/env bash
# Builds a self-contained Artemis test VM as a single qcow2 file (its only storage).
# Debian 13 nocloud + kernel 7.3 from trixie-backports + docker + landrun + Artemis, root password "root".
# The offline phase only seeds the disk; at first boot log in on the serial console and run
# /root/provision.sh (all steps visible live), which reboots into the new kernel when done.
#
# List existing VMs:  ls -lh *.qcow2
# Remove a stale VM:  pkill -f <name>.qcow2; rm <name>.qcow2
#
# After changing code (e.g. after git pull inside the VM):
# docker compose -f docker-compose.test.yaml build test     # after changing artemis code (git pull)
#
# Test that sandbox checks pass on your kernel version:
# docker compose -f docker-compose.test.yaml run --rm --no-deps test python -m unittest -v test.unit.test_sandbox
#
# Run VCS e2e test in Docker:
# docker compose -f docker-compose.test.yaml up -d test-redis postgres-test test-service-with-exposed-git test-service-with-exposed-vcs   # after every VM reboot / compose change
# python3 test/data/svn/generate_wc_db.py
# docker compose -f docker-compose.test.yaml run --rm --no-deps test bash -c "alembic upgrade head && python -m unittest -v test.modules.test_vcs test.unit.test_vcs_worker test.reporting.test_vcs_autoreporter_integration"
#
#
# Usage: ./vm.sh <name or name.qcow2>    # boots the VM, creating it first if missing

set -euo pipefail

mem=8G
smp=4
disk_size=50G

die() { echo "$1" >&2; exit 1; }

boot() {
    qemu-system-x86_64 -enable-kvm -cpu host -m "$mem" -smp "$smp" \
        -drive file="$disk",if=virtio -nic user,model=virtio-net-pci -nographic
}

[ $# -eq 1 ] || die "usage: vm.sh <name or name.qcow2>  (boots the VM, creating it first if missing)"
disk=${1%.qcow2}.qcow2
[ -e "$disk" ] && { echo "starting existing VM: $disk"; boot; exit; }

missing=()
for cmd in qemu-system-x86_64 qemu-img guestfish virt-resize virt-customize wget; do
    command -v "$cmd" >/dev/null || missing+=("$cmd")
done
[ ${#missing[@]} -gt 0 ] && die "missing: ${missing[*]}
install them first: sudo apt-get install -y qemu-system-x86 qemu-utils libguestfs-tools wget"

# the EXIT trap rm -rf's $tmp, so pin the location: an explicit template means mktemp can only
# ever return a freshly created /tmp/artemis-vm.* dir (never /, /root, or anything preexisting)
tmp=$(mktemp -d /tmp/artemis-vm.XXXXXXXXXX)
trap 'rm -rf "$tmp"' EXIT

wget -O "$tmp/base.qcow2" https://cloud.debian.org/images/cloud/trixie/latest/debian-13-nocloud-amd64.qcow2

# grow the guest's root partition to fill the whole disk
root_part=$(guestfish --ro -a "$tmp/base.qcow2" run : list-filesystems | awk -F': ' '$2 == "ext4" {print $1}')
qemu-img create -f qcow2 "$disk" "$disk_size"
virt-resize --expand "$root_part" "$tmp/base.qcow2" "$disk"

cat > "$tmp/provision.sh" <<'EOF'
set -e
echo 'deb http://deb.debian.org/debian/trixie-backports main' > /etc/apt/sources.list.d/backports.list
apt-get update

# Pin the kernel
kernel=$(apt-cache pkgnames "linux-image-7.3." | grep -E -- "-amd64$" | sort -V | tail -1)
[ -n "$kernel" ] || { echo "kernel 7.3 not found in trixie-backports" >&2; exit 1; }
apt-get install -y -t trixie-backports "$kernel"

apt-get install -y ca-certificates curl git golang
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
codename=$(. /etc/os-release && echo "$VERSION_CODENAME")
printf 'Types: deb\nURIs: https://download.docker.com/linux/debian\nSuites: %s\nComponents: stable\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/docker.asc\n' "$codename" > /etc/apt/sources.list.d/docker.sources
# written before docker-ce install, so dockerd's first start (package postinst) already sees it
install -d /etc/docker
cat > /etc/docker/daemon.json <<'JSON'
{
    "mtu": 1300,
    "default-network-opts": {
        "bridge": {
            "com.docker.network.driver.mtu": "1300"
        }
    }
}
JSON
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable docker containerd
# apt's go is older than landrun's go.mod (needs 1.26), but GOTOOLCHAIN=auto fetches the right one
git clone https://github.com/zouuup/landrun /tmp/landrun
(cd /tmp/landrun && CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/landrun ./cmd/landrun)
git clone https://github.com/CERT-Polska/Artemis /root/Artemis
: > /etc/motd   # provisioning done - drop the "run provision.sh" login banner
echo "provisioning done, rebooting into the freshly installed kernel"
systemctl reboot
EOF

cat > "$tmp/motd" <<'EOF'
This VM is not provisioned yet - run /root/provision.sh
EOF

virt-customize -a "$disk" \
    --root-password password:root \
    --timezone UTC \
    --run-command "systemd-machine-id-setup" \
    --upload "$tmp/provision.sh:/root/provision.sh" \
    --run-command "chmod +x /root/provision.sh" \
    --upload "$tmp/motd:/etc/motd"

boot
