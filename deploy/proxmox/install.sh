#!/usr/bin/env bash
set -euo pipefail

# BastionOTP Proxmox VE LXC Installer
# Run directly on your Proxmox VE host shell as root:
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/coffeewhistle/bastion-otp/main/deploy/proxmox/install.sh)"
#
# Optional env overrides (for unattended runs, set NONINTERACTIVE=1):
#   CTID=240 CT_HOSTNAME=bastion CORES=2 RAM_MB=2048 DISK_GB=8 STORAGE=local-lvm
#   TEMPLATE_STORAGE=local BRIDGE=vmbr0 INSTALL_PLAYWRIGHT=1
#   TAILSCALE_USER=you@example.com MAX_TX_CENTS=2000 MAX_24H_CENTS=2000

REPO_URL="${REPO_URL:-https://github.com/coffeewhistle/bastion-otp.git}"
REPO_BRANCH="${REPO_BRANCH:-main}"

RD="\033[01;31m"
GN="\033[01;32m"
YW="\033[01;33m"
BL="\033[01;36m"
CL="\033[m"

msg_info()  { echo -e "${BL}[INFO]${CL} $*"; }
msg_ok()    { echo -e "${GN}[ OK ]${CL} $*"; }
msg_warn()  { echo -e "${YW}[WARN]${CL} $*"; }
msg_error() { echo -e "${RD}[FAIL]${CL} $*" >&2; exit 1; }

header() {
  clear 2>/dev/null || true
  cat <<'EOF'
   ____            __  _             ____  __________
  / __ )____ _____/ /_(_)___  ____  / __ \/_  __/ __ \
 / __  / __ `/ __/ __/ / __ \/ __ \/ / / / / / / /_/ /
/ /_/ / /_/ (__  ) /_/ / /_/ / / / / /_/ / / / / ____/
\____/\__,_/____/\__/_/\____/_/ /_/\____/ /_/ /_/

  Proxmox VE Unprivileged Debian 12 LXC Installer
EOF
  echo ""
}

require_proxmox_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    msg_error "Run this script as root on your Proxmox VE host."
  fi
  for bin in pct pveam pvesm pvesh; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      msg_error "Missing '$bin'. This script must be run on a Proxmox VE host."
    fi
  done
}

detect_default_storage() {
  local content_type="$1"
  local fallback="$2"
  local found
  found=$(pvesm status -content "$content_type" 2>/dev/null | awk 'NR>1 && $3=="active" {print $1; exit}')
  echo "${found:-$fallback}"
}

prompt_val() {
  local label="$1"
  local default_val="$2"
  local var_name="$3"
  if [[ "${NONINTERACTIVE:-0}" == "1" ]]; then
    printf -v "$var_name" '%s' "$default_val"
    return
  fi
  local input=""
  read -r -p "$(echo -e "${BL}?${CL} ${label} [${default_val}]: ")" input </dev/tty || true
  printf -v "$var_name" '%s' "${input:-$default_val}"
}

header
require_proxmox_root

DEFAULT_CTID="${CTID:-$(pvesh get /cluster/nextid 2>/dev/null || echo 240)}"
DEFAULT_HOSTNAME="${CT_HOSTNAME:-bastion}"
DEFAULT_STORAGE="${STORAGE:-$(detect_default_storage rootdir local-lvm)}"
DEFAULT_TEMPLATE_STORAGE="${TEMPLATE_STORAGE:-$(detect_default_storage vztmpl local)}"
DEFAULT_BRIDGE="${BRIDGE:-vmbr0}"
DEFAULT_CORES="${CORES:-2}"
DEFAULT_RAM="${RAM_MB:-2048}"
DEFAULT_DISK="${DISK_GB:-8}"
DEFAULT_PLAYWRIGHT="${INSTALL_PLAYWRIGHT:-1}"
DEFAULT_TS_USER="${TAILSCALE_USER:-}"
DEFAULT_MAX_TX="${MAX_TX_CENTS:-2000}"
DEFAULT_MAX_24H="${MAX_24H_CENTS:-2000}"

prompt_val "Container ID (CTID)" "$DEFAULT_CTID" CTID
prompt_val "Hostname (also used for Tailscale)" "$DEFAULT_HOSTNAME" CT_HOSTNAME
prompt_val "Rootfs storage pool" "$DEFAULT_STORAGE" STORAGE
prompt_val "Template storage pool" "$DEFAULT_TEMPLATE_STORAGE" TEMPLATE_STORAGE
prompt_val "Network bridge" "$DEFAULT_BRIDGE" BRIDGE
prompt_val "CPU cores" "$DEFAULT_CORES" CORES
prompt_val "Memory (MB, 2048 recommended for Playwright)" "$DEFAULT_RAM" RAM_MB
prompt_val "Disk size (GB)" "$DEFAULT_DISK" DISK_GB
prompt_val "Install headless Chromium for isolated_checkout? (1=yes, 0=no)" "$DEFAULT_PLAYWRIGHT" INSTALL_PLAYWRIGHT
prompt_val "Allowed Tailscale login email (optional, can edit policy.json later)" "$DEFAULT_TS_USER" TAILSCALE_USER

if pct status "$CTID" >/dev/null 2>&1; then
  msg_error "Container $CTID already exists. Choose another CTID."
fi

echo ""
msg_info "Updating Proxmox template list..."
pveam update >/dev/null
TEMPLATE=$(pveam available -section system | awk '/debian-12-standard/ {print $2}' | sort -V | tail -n1)
if [[ -z "$TEMPLATE" ]]; then
  msg_error "Could not find a debian-12-standard template in pveam."
fi

if ! pveam list "$TEMPLATE_STORAGE" | grep -q "$TEMPLATE"; then
  msg_info "Downloading template ${TEMPLATE} to ${TEMPLATE_STORAGE}..."
  pveam download "$TEMPLATE_STORAGE" "$TEMPLATE"
fi
msg_ok "Template ready: ${TEMPLATE}"

msg_info "Creating unprivileged Debian 12 LXC ${CTID} (${CT_HOSTNAME})..."
pct create "$CTID" "${TEMPLATE_STORAGE}:vztmpl/${TEMPLATE}" \
  --hostname "$CT_HOSTNAME" \
  --unprivileged 1 \
  --features nesting=1,keyctl=1 \
  --cores "$CORES" \
  --memory "$RAM_MB" \
  --swap 512 \
  --rootfs "${STORAGE}:${DISK_GB}" \
  --net0 "name=eth0,bridge=${BRIDGE},ip=dhcp,ip6=auto" \
  --onboot 1 >/dev/null

# Enable /dev/net/tun for Tailscale inside the unprivileged LXC
cat >> "/etc/pve/lxc/${CTID}.conf" <<'EOF'
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
EOF
msg_ok "Created LXC ${CTID} with /dev/net/tun passthrough"

msg_info "Starting container ${CTID}..."
pct start "$CTID"

msg_info "Waiting for container network..."
for _ in $(seq 1 30); do
  if pct exec "$CTID" -- bash -c "getent hosts github.com >/dev/null 2>&1"; then
    break
  fi
  sleep 2
done
if ! pct exec "$CTID" -- bash -c "getent hosts github.com >/dev/null 2>&1"; then
  msg_error "Container ${CTID} has no DNS/internet access. Check bridge '${BRIDGE}' and DHCP."
fi
msg_ok "Container network is online"

msg_info "Hardening container (disabling sshd) and installing Node 22 + Tailscale..."
pct exec "$CTID" -- bash -euo pipefail -c '
  systemctl disable --now ssh.service ssh.socket 2>/dev/null || true
  systemctl mask ssh.service ssh.socket 2>/dev/null || true

  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg openssl git

  curl -fsSL https://deb.nodesource.com/setup_22.x | bash - >/dev/null
  apt-get install -y -qq nodejs

  curl -fsSL https://tailscale.com/install.sh | sh >/dev/null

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
msg_ok "Base system hardened, Node 22 + Tailscale installed, master.key generated"

msg_info "Cloning and building BastionOTP from ${REPO_URL} (${REPO_BRANCH})..."
pct exec "$CTID" -- env REPO_URL="$REPO_URL" REPO_BRANCH="$REPO_BRANCH" INSTALL_PLAYWRIGHT="$INSTALL_PLAYWRIGHT" bash -euo pipefail -c '
  rm -rf /opt/bastion-otp
  git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" /opt/bastion-otp
  cd /opt/bastion-otp
  npm ci --no-audit --no-fund
  npm run build
  npm prune --omit=dev

  if [ "$INSTALL_PLAYWRIGHT" = "1" ]; then
    PLAYWRIGHT_BROWSERS_PATH=/opt/bastion-otp-browsers npx playwright install --with-deps chromium
    chmod -R a+rX /opt/bastion-otp-browsers
  fi

  cp /opt/bastion-otp/deploy/proxmox/bastion-otp.service /etc/systemd/system/bastion-otp.service

  cat > /usr/bin/bastion-admin <<'\''WRAP'\''
#!/usr/bin/env bash
set -euo pipefail
/usr/bin/node /opt/bastion-otp/dist/admin/cli.js "$@"
if id -u bastion >/dev/null 2>&1 && [ -d /var/lib/bastion-otp ]; then
  chown -R bastion:bastion /var/lib/bastion-otp
fi
WRAP
  chmod 0755 /usr/bin/bastion-admin

  systemctl daemon-reload
'
msg_ok "BastionOTP built and systemd service installed"

# Write initial root-owned policy.json
TS_USERS_JSON="[]"
if [[ -n "$TAILSCALE_USER" ]]; then
  TS_USERS_JSON="[\"${TAILSCALE_USER}\"]"
fi

EXECUTORS_JSON='["virtual_card", "isolated_checkout", "secret_http"]'
if [[ "$INSTALL_PLAYWRIGHT" != "1" ]]; then
  EXECUTORS_JSON='["virtual_card", "secret_http"]'
fi

pct exec "$CTID" -- bash -euo pipefail -c "cat > /etc/bastion-otp/policy.json <<'EOF'
{
  \"publicBaseUrl\": \"https://${CT_HOSTNAME}.YOUR-TAILNET.ts.net\",
  \"maxPerTransactionCents\": ${DEFAULT_MAX_TX},
  \"maxRolling24hCents\": ${DEFAULT_MAX_24H},
  \"intentTtlSeconds\": 600,
  \"requireTailscaleIdentity\": true,
  \"allowedTailscaleUsers\": ${TS_USERS_JSON},
  \"enabledExecutors\": ${EXECUTORS_JSON}
}
EOF
chmod 0644 /etc/bastion-otp/policy.json
chown root:root /etc/bastion-otp/policy.json
"
msg_ok "Wrote root-owned /etc/bastion-otp/policy.json"

echo ""
echo -e "${GN}================================================================${CL}"
echo -e "${GN} BastionOTP LXC ${CTID} (${CT_HOSTNAME}) is ready!${CL}"
echo -e "${GN}================================================================${CL}"
echo ""
echo "Finish setup in 4 quick commands from this Proxmox host:"
echo ""
echo -e "  ${YW}1. Connect Tailscale HTTPS:${CL}"
echo "     pct exec ${CTID} -- tailscale up --hostname=${CT_HOSTNAME}"
echo "     pct exec ${CTID} -- tailscale serve --bg 8787"
echo ""
echo -e "  ${YW}2. Set your *.ts.net URL and allowed Tailscale user in policy.json:${CL}"
echo "     pct exec -it ${CTID} -- nano /etc/bastion-otp/policy.json"
echo ""
echo -e "  ${YW}3. Enroll your authenticator app & mint your MCP client token:${CL}"
echo "     pct exec -it ${CTID} -- bastion-admin enroll --account admin"
echo "     pct exec ${CTID} -- bastion-admin init-client-token"
echo ""
echo -e "  ${YW}4. Start the hardened BastionOTP daemon:${CL}"
echo "     pct exec ${CTID} -- systemctl enable --now bastion-otp.service"
echo ""
echo "Optional: store host-allowlisted API keys:"
echo "     pct exec -it ${CTID} -- bastion-admin secret-set privacy_api_key - api.privacy.com   # paste key, Enter, Ctrl-D"
echo ""
echo "Kill switches: pct stop ${CTID}  |  pct destroy ${CTID} --purge  |  pct exec ${CTID} -- bastion-admin emergency-lock on"
echo ""
