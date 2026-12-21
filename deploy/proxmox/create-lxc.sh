#!/usr/bin/env bash
set -euo pipefail

# Run on Proxmox VE host as root:
#   CTID=240 STORAGE=local-lvm BRIDGE=vmbr0 bash create-lxc.sh

CTID="${CTID:-240}"
CT_HOSTNAME="${CT_HOSTNAME:-bastion}"
STORAGE="${STORAGE:-local-lvm}"
BRIDGE="${BRIDGE:-vmbr0}"
TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-local}"

echo "==> Finding Debian 12 standard template..."
pveam update
TEMPLATE=$(pveam available -section system | awk '/debian-12-standard/ {print $2}' | tail -n1)
pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"

echo "==> Creating unprivileged Debian 12 LXC ($CTID - $CT_HOSTNAME)..."
pct create "$CTID" "${TEMPLATE_STORAGE}:vztmpl/${TEMPLATE}" \
  --hostname "$CT_HOSTNAME" \
  --unprivileged 1 \
  --features nesting=1,keyctl=1 \
  --cores 2 \
  --memory 1536 \
  --swap 512 \
  --rootfs "${STORAGE}:8" \
  --net0 "name=eth0,bridge=${BRIDGE},ip=dhcp,ip6=auto" \
  --onboot 1

cat >> "/etc/pve/lxc/${CTID}.conf" <<'EOF'
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
EOF

pct start "$CTID"
sleep 4

echo "==> Hardening container (disabling sshd), installing Node 22 + Tailscale..."
pct exec "$CTID" -- bash -euxc '
  systemctl disable --now ssh.service ssh.socket 2>/dev/null || true
  systemctl mask ssh.service ssh.socket 2>/dev/null || true

  apt-get update
  apt-get install -y ca-certificates curl gnupg openssl

  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs

  curl -fsSL https://tailscale.com/install.sh | sh

  id -u bastion &>/dev/null || useradd --system --home-dir /var/lib/bastion-otp --create-home --shell /usr/sbin/nologin bastion
  chmod 0700 /var/lib/bastion-otp
  chown -R bastion:bastion /var/lib/bastion-otp

  mkdir -p /etc/bastion-otp /opt/bastion-otp /opt/bastion-otp-browsers
  if [ ! -f /etc/bastion-otp/master.key ]; then
    openssl rand -hex 32 > /etc/bastion-otp/master.key
    chmod 0400 /etc/bastion-otp/master.key
    chown root:root /etc/bastion-otp/master.key
  fi
'

echo "==> Container $CTID created. Next:"
echo "  1. Push code bundle with deploy/proxmox/push-release.sh $CTID ./bastion-otp-release.tar.gz"
echo "  2. pct exec $CTID -- tailscale up --hostname=bastion"
echo "  3. pct exec $CTID -- tailscale serve --bg 8787"
echo "  4. Edit /etc/bastion-otp/policy.json inside CT $CTID"
echo "  5. Enroll TOTP: pct exec -it $CTID -- node /opt/bastion-otp/dist/admin/cli.js enroll"
