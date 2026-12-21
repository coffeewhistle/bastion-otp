#!/usr/bin/env bash
set -euo pipefail

# Run on Proxmox host after copying bastion-otp release tarball onto the Proxmox node:
#   bash push-release.sh <CTID> ./bastion-otp-release.tar.gz

CTID="${1:?Usage: push-release.sh <CTID> <release.tar.gz>}"
TARBALL="${2:?Usage: push-release.sh <CTID> <release.tar.gz>}"

pct push "$CTID" "$TARBALL" /tmp/bastion-otp-release.tar.gz
pct exec "$CTID" -- bash -euxc '
  tar -xzf /tmp/bastion-otp-release.tar.gz -C /opt/bastion-otp
  rm -f /tmp/bastion-otp-release.tar.gz
  cd /opt/bastion-otp
  npm ci --omit=dev
  PLAYWRIGHT_BROWSERS_PATH=/opt/bastion-otp-browsers npx playwright install --with-deps chromium
  chmod -R a+rX /opt/bastion-otp-browsers
  cp /opt/bastion-otp/deploy/proxmox/bastion-otp.service /etc/systemd/system/bastion-otp.service
  if [ ! -f /etc/bastion-otp/policy.json ]; then
    cp /opt/bastion-otp/deploy/proxmox/policy.example.json /etc/bastion-otp/policy.json
    chmod 0644 /etc/bastion-otp/policy.json
  fi
  systemctl daemon-reload
'
echo "==> Release pushed to CT $CTID."
