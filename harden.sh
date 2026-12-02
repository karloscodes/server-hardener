#!/usr/bin/env bash
# Server Hardener — Interactive wizard for Ubuntu VPS hardening.
# https://github.com/karloscodes/server-hardener

set -euo pipefail

# --- Colors & Output ---------------------------------------------------------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; BOLD='\033[1m'; NC='\033[0m'

info()    { echo -e "${BLUE}[INFO]${NC} $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; }
success() { echo -e "${GREEN}[OK]${NC} $*"; }

ask() {
  local prompt="$1" default="${2:-}"
  if [[ -n "$default" ]]; then
    read -rp "$(echo -e "${BOLD}${prompt}${NC} [${default}]: ")" answer
    echo "${answer:-$default}"
  else
    read -rp "$(echo -e "${BOLD}${prompt}${NC}: ")" answer
    echo "$answer"
  fi
}

ask_yn() {
  local prompt="$1" default="${2:-y}"
  local answer
  read -rp "$(echo -e "${BOLD}${prompt} (y/n)${NC} [${default}]: ")" answer
  answer="${answer:-$default}"
  [[ "${answer,,}" == "y" || "${answer,,}" == "yes" ]]
}

# --- Helpers ------------------------------------------------------------------
write_if_changed() {
  local dest="$1"; local tmp; tmp="$(mktemp /tmp/wic.XXXXXX)"
  cat > "$tmp"
  if [[ ! -f "$dest" ]] || ! cmp -s "$tmp" "$dest"; then
    install -m "$(stat -c '%a' "$dest" 2>/dev/null || echo 644)" \
      -o root -g root /dev/null "$dest" 2>/dev/null || true
    mv "$tmp" "$dest"
  else
    rm -f "$tmp"
  fi
}

enable_service_now() {
  local unit="$1"
  systemctl enable --now "$unit" >/dev/null 2>&1 \
    || systemctl restart "$unit" >/dev/null 2>&1 || true
}

apt_update_retry() {
  for i in {1..5}; do
    apt-get update -y && return 0 || { warn "apt update retry $i/5"; sleep 3; }
  done
  return 1
}

# --- Preconditions ------------------------------------------------------------
check_preconditions() {
  if [[ $EUID -ne 0 ]]; then
    error "Run as root: sudo bash $0"
    exit 1
  fi
  . /etc/os-release || { error "Cannot detect OS"; exit 1; }
  if [[ "${ID}" != "ubuntu" ]]; then
    error "Ubuntu only (detected: ${ID})"
    exit 1
  fi
  export DEBIAN_FRONTEND=noninteractive
}

# --- State detection (wizard defaults + doctor/fix) ----------------------------
detect_admin_user() {
  grep -oP '^AllowUsers \K.*' /etc/ssh/sshd_config.d/99-hardening.conf 2>/dev/null || true
}

detect_open_ports() {
  # Exclude port 22 explicitly — SSH is always Tailscale-only via its own
  # dedicated rule, never part of the general Cloudflare-restrict set. A
  # box with pre-existing (wrong) "22/tcp Anywhere" exposure would
  # otherwise get that mistake "preserved" into the Cloudflare allowlist.
  ufw status 2>/dev/null | grep -v tailscale0 | grep -oP '^\d+(?=/tcp\b)' | grep -v '^22$' | sort -un | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true
}

# The web ports (80, 443) that a process or a container listens on, on every
# address. The wizard offers them, and the health check wants a Cloudflare
# rule for each: a box once got "80" as its answer while its proxy listened
# on 443, and nothing said so.
detect_listening_web_ports() {
  ss -Htln 2>/dev/null | awk '{print $4}' | grep -oE '^(0\.0\.0\.0|\[::\]|\*):(80|443)$' | grep -oE '[0-9]+$' | sort -un | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true
}

# The ports the wizard and fix use: the ones UFW allows now, and the web
# ports that something listens on.
suggest_open_ports() {
  echo "$(detect_open_ports) $(detect_listening_web_ports)" | tr ' ' '\n' | grep -v '^$' | sort -un | tr '\n' ' ' | sed 's/[[:space:]]*$//' || true
}

# Security updates restart the box at 04:30 in the users' time zone. The
# server's own clock (UTC on most boxes) says nothing about when its users
# sleep. setup_unattended_upgrades writes the zone in a comment of this file,
# so the wizard and fix read it back. A box hardened before has no comment
# and gets UTC, the 04:30 it had.
REBOOT_CONF="/etc/apt/apt.conf.d/50unattended-upgrades-local"

detect_users_timezone() {
  local zone
  zone="$(sed -n 's|^// server-hardener: restart at 04:30 in \([^ ]*\).*|\1|p' "$REBOOT_CONF" 2>/dev/null | head -1 || true)"
  if [[ -n "$zone" ]] && valid_timezone "$zone"; then echo "$zone"; else echo "UTC"; fi
}

# A zone that tzdata knows, like America/New_York. The pattern keeps "..",
# spaces and quotes out before the name reaches a path or `date`. UTC needs
# no tzdata, so a box without it can still take the default.
valid_timezone() {
  [[ "$1" == "UTC" ]] && return 0
  local re='^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*$'
  [[ "$1" =~ $re ]] && [[ -f "/usr/share/zoneinfo/$1" ]]
}

# 04:30 in the users' zone, on the server's clock: the time unattended-upgrades
# reads. It converts with January's offsets, so a run in summer writes the same
# time as a run in winter. Daylight saving then moves the restart one hour for
# the users (04:30 or 05:30 in New York).
reboot_time_for_zone() {
  date -d "TZ=\"$1\" 2025-01-15 04:30" +%H:%M
}

# "disabled", the date the node key of this device expires, or "" when it
# cannot tell (not connected, or no jq yet). Tailscale itself knows: no API
# token and no marker file needed.
tailscale_key_expiry() {
  command -v jq >/dev/null 2>&1 && tailscale status >/dev/null 2>&1 || return 0
  tailscale status --json 2>/dev/null | jq -r 'if .Self.KeyExpiry then .Self.KeyExpiry else "disabled" end' 2>/dev/null || true
}

KEY_EXPIRY_MARKER="/etc/server-hardener/key-expiry-disabled"

# How long the wizard waits for the Tailscale login link to be approved.
TS_UP_TIMEOUT="${TS_UP_TIMEOUT:-600}"

# --- Wizard -------------------------------------------------------------------
run_wizard() {
  echo -e "\n${BOLD}=== Server Hardener ===${NC}\n"

  ADMIN_USER="$(ask "Admin username" "$(detect_admin_user)")"
  [[ -n "$ADMIN_USER" ]] || ADMIN_USER="ubuntu"

  if tailscale status >/dev/null 2>&1; then
    info "Tailscale already connected — skipping auth key question."
    TS_AUTHKEY=""
  else
    echo -e "  ${BLUE}Tip: Generate an auth key at https://login.tailscale.com/admin/settings/keys${NC}"
    TS_AUTHKEY="$(ask "Tailscale auth key (leave empty to get a login link while the script runs)" "")"
  fi

  if [[ -f "$KEY_EXPIRY_MARKER" || "$(tailscale_key_expiry)" == "disabled" ]]; then
    info "Tailscale key expiry already disabled — skipping."
    DISABLE_KEY_EXPIRY="already"
    TS_API_TOKEN=""
  else
    echo -e "  ${BLUE}Tailscale node keys expire by default (~180 days). Since SSH here is${NC}"
    echo -e "  ${BLUE}Tailscale-only, an expired key disconnects the device and locks you out${NC}"
    echo -e "  ${BLUE}of SSH with no fallback. Disabling expiry removes that risk, at the${NC}"
    echo -e "  ${BLUE}cost of a leaked auth key staying valid until you revoke it by hand.${NC}"
    if ask_yn "Disable Tailscale key expiry for this device?" "y"; then
      DISABLE_KEY_EXPIRY="yes"
      TS_API_TOKEN="$(ask "Tailscale API access token (admin console > Settings > Keys; leave empty to disable manually later)" "")"
    else
      DISABLE_KEY_EXPIRY="no"
      TS_API_TOKEN=""
    fi
  fi

  OPEN_PORTS="$(ask "TCP ports to open publicly" "$(suggest_open_ports)")"
  [[ -n "$OPEN_PORTS" ]] || OPEN_PORTS="80 443"
  local port
  for port in $(detect_listening_web_ports); do
    [[ " $OPEN_PORTS " == *" $port "* ]] || warn "Port ${port} has a listener on every address, and it is not in your list: it gets no Cloudflare rule."
  done

  echo -e "  ${BLUE}When a security update needs a restart, the box restarts at 04:30 in your users' time zone.${NC}"
  USERS_TZ="$(ask "Users' time zone (for example America/New_York)" "$(detect_users_timezone)")"
  until valid_timezone "$USERS_TZ"; do
    warn "Unknown time zone '${USERS_TZ}'. 'timedatectl list-timezones' lists the names."
    USERS_TZ="$(ask "Users' time zone" "$(detect_users_timezone)")"
  done
}

# --- Summary ------------------------------------------------------------------
show_summary() {
  echo -e "\n${BOLD}=== What will happen ===${NC}\n"
  info "Admin user:          ${ADMIN_USER} (sudo, passwordless, key-only)"
  info "SSH access:          Tailscale only (not reachable from public internet)"
  info "Tailscale:           installed and connected"
  if [[ -n "$TS_AUTHKEY" ]]; then
    info "Tailscale auth:      auth key provided"
  elif tailscale status >/dev/null 2>&1; then
    info "Tailscale auth:      already connected"
  else
    info "Tailscale auth:      a login link, shown while the script runs"
  fi
  if [[ "$DISABLE_KEY_EXPIRY" == "already" ]]; then
    info "Tailscale key expiry: already disabled"
  elif [[ "$DISABLE_KEY_EXPIRY" == "yes" ]]; then
    if [[ -n "$TS_API_TOKEN" ]]; then
      info "Tailscale key expiry: disabled via API"
    else
      info "Tailscale key expiry: disable manually (no API token given)"
    fi
  else
    info "Tailscale key expiry: left at default (~180 days)"
  fi
  info "Fail2ban:            removed if installed (redundant behind Tailscale)"
  info "Public TCP ports:    ${OPEN_PORTS} (Cloudflare on the internet, also on tailscale0)"
  info "Firewall:            UFW (deny incoming, allow outgoing)"
  info "Unattended upgrades: enabled (restart at 04:30 ${USERS_TZ}, $(reboot_time_for_zone "$USERS_TZ") $(date +%Z) on this box)"
  info "Sysctl hardening:    enabled"
  echo ""

  if ! ask_yn "Proceed?"; then
    warn "Aborted."
    exit 0
  fi
  echo ""
}

# --- Module: Admin User -------------------------------------------------------
setup_admin_user() {
  info "Setting up admin user '${ADMIN_USER}'..."

  if ! id "$ADMIN_USER" >/dev/null 2>&1; then
    adduser --disabled-password --gecos "" "$ADMIN_USER"
  fi
  usermod -aG sudo "$ADMIN_USER"

  local admin_home admin_ssh_dir admin_auth_keys source_keys
  admin_home="$(getent passwd "$ADMIN_USER" | cut -d: -f6)"
  admin_ssh_dir="${admin_home}/.ssh"
  admin_auth_keys="${admin_ssh_dir}/authorized_keys"
  source_keys="${SOURCE_AUTHORIZED_KEYS:-/root/.ssh/authorized_keys}"

  if [[ -n "$admin_home" ]]; then
    install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "$admin_ssh_dir"

    if [[ -f "$source_keys" && ! -s "$admin_auth_keys" ]]; then
      install -m 600 -o "$ADMIN_USER" -g "$ADMIN_USER" "$source_keys" "$admin_auth_keys"
    elif [[ -f "$admin_auth_keys" ]]; then
      chown "$ADMIN_USER":"$ADMIN_USER" "$admin_auth_keys"
      chmod 600 "$admin_auth_keys"
    fi
  fi

  local sudoers_file="/etc/sudoers.d/90-${ADMIN_USER}-nopasswd"
  mkdir -p /etc/sudoers.d
  write_if_changed "$sudoers_file" <<EOF
${ADMIN_USER} ALL=(ALL) NOPASSWD:ALL
EOF
  chmod 440 "$sudoers_file"
  visudo -cf "$sudoers_file"

  success "Admin user '${ADMIN_USER}' configured."
}

# --- Module: Packages ---------------------------------------------------------
setup_packages() {
  info "Updating system and installing packages..."
  apt_update_retry || true

  command -v add-apt-repository >/dev/null 2>&1 \
    || apt-get install -y software-properties-common || true
  if ! grep -Rq "^deb .*universe" /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null; then
    add-apt-repository -y universe || true
    apt_update_retry || true
  fi

  apt-get -y full-upgrade || true

  apt-get -y install ufw unattended-upgrades systemd-timesyncd jq

  success "Packages installed."
}

# --- Module: Unattended Upgrades ----------------------------------------------
setup_unattended_upgrades() {
  info "Configuring unattended upgrades..."
  write_if_changed /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Verbose "1";
EOF
  # 04:30 (not 03:30) so we don't race with app cron jobs that commonly
  # fire at the top/half of the 3 AM hour.
  local reboot_time
  reboot_time="$(reboot_time_for_zone "$USERS_TZ")"
  write_if_changed "$REBOOT_CONF" <<EOF
// server-hardener: restart at 04:30 in ${USERS_TZ} (the users' time zone)
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "${reboot_time}";
EOF
  enable_service_now unattended-upgrades
  enable_service_now systemd-timesyncd
  success "Unattended upgrades configured."
}

# --- Module: Sysctl -----------------------------------------------------------
setup_sysctl() {
  info "Applying sysctl hardening..."

  write_if_changed /etc/sysctl.d/60-net-hardening.conf <<'EOF'
net.ipv4.ip_forward=1
# Let sshd / ssh.socket bind the Tailscale IP before tailscaled has assigned
# it. Without this, the 04:30 auto-reboot can race: if ssh.socket binds
# 100.x:22 before tailscale0 exists, the bind fails and SSH never comes up.
net.ipv4.ip_nonlocal_bind=1
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.default.accept_source_route=0
net.ipv4.tcp_syncookies=1
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
net.ipv4.conf.all.log_martians=1
net.ipv4.conf.default.log_martians=1
net.ipv6.conf.all.accept_redirects=0
net.ipv6.conf.default.accept_redirects=0
kernel.kptr_restrict=2
kernel.dmesg_restrict=1
fs.protected_hardlinks=1
fs.protected_symlinks=1
EOF
  sysctl --system >/dev/null
  success "Sysctl hardening applied."
}

# --- Module: SSH --------------------------------------------------------------
setup_ssh() {
  info "Hardening SSH (port 22, Tailscale-only)..."

  local ssh_dir="/etc/ssh/sshd_config.d"
  mkdir -p "$ssh_dir"

  local dropin="$ssh_dir/99-hardening.conf"
  local backup="${dropin}.$(date +%F_%H%M%S).bak"
  [[ -f "$dropin" ]] && cp -a "$dropin" "$backup" || true

  # AuthenticationMethods=publickey is the authoritative source of truth;
  # it implies PubkeyAuthentication and forbids everything else, even if a
  # later drop-in tries to re-enable passwords. So we don't list
  # PubkeyAuthentication separately — single source of truth.
  write_if_changed "$dropin" <<EOF
# Managed by server-hardener
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
AuthenticationMethods publickey
AllowUsers ${ADMIN_USER}
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:100
X11Forwarding no
PermitEmptyPasswords no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF

  mkdir -p /run/sshd
  if ! sshd -t; then
    error "sshd config test failed — restoring backup."
    [[ -f "$backup" ]] && cp -a "$backup" "$dropin" || rm -f "$dropin"
    exit 1
  fi
  systemctl reload ssh || systemctl reload sshd
  success "SSH hardened."
}

# --- Module: UFW --------------------------------------------------------------
# Fetches Cloudflare's published IP ranges. Sources:
#   https://www.cloudflare.com/ips-v4
#   https://www.cloudflare.com/ips-v6
# These are the canonical endpoints documented at https://www.cloudflare.com/ips/.
# Plain text, one CIDR per line.
#
# Fails loud if the endpoint is unreachable, returns non-200, or returns
# anything that doesn't look like CIDR blocks, or no block at all. We never
# apply garbage to UFW — better to leave the firewall untouched than to
# enable it with rules that would lock everyone out. An empty list is that
# case too: the web ports would stay closed to every visitor.
fetch_cloudflare_ranges() {
  local v4 v6 n4=0 n6=0 cidr_re='^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$|^[0-9a-fA-F:]+/[0-9]{1,3}$'

  v4="$(curl --fail --silent --show-error --max-time 10 https://www.cloudflare.com/ips-v4)" \
    || { error "Could not fetch https://www.cloudflare.com/ips-v4"; return 1; }
  v6="$(curl --fail --silent --show-error --max-time 10 https://www.cloudflare.com/ips-v6)" \
    || { error "Could not fetch https://www.cloudflare.com/ips-v6"; return 1; }

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    [[ "$line" =~ $cidr_re ]] || { error "Unexpected response from ips-v4 (not a CIDR): $line"; return 1; }
    n4=$((n4 + 1))
  done <<< "$v4"

  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    [[ "$line" =~ $cidr_re ]] || { error "Unexpected response from ips-v6 (not a CIDR): $line"; return 1; }
    n6=$((n6 + 1))
  done <<< "$v6"

  [[ $n4 -gt 0 && $n6 -gt 0 ]] || { error "Cloudflare returned an empty list of ranges"; return 1; }

  CF_V4_RANGES="$v4"
  CF_V6_RANGES="$v6"
}

# The ranges fetch_cloudflare_ranges got, one per line, once each, sorted.
fetched_cloudflare_ranges() {
  printf '%s\n%s\n' "$CF_V4_RANGES" "$CF_V6_RANGES" | grep -v '^$' | sort -u || true
}

# The Cloudflare rules UFW has now, one "port range" per line, sorted:
# "443 173.245.48.0/20". setup_ufw marks each of its rules with the comment
# cloudflare-v4 or cloudflare-v6. Port and range together, because each
# range has a rule on every port: a range missing on one port only is a gap.
applied_cloudflare_rules() {
  ufw status 2>/dev/null | awk '/# cloudflare-v[46]$/ { split($1, port, "/"); print port[1], $3 }' | sort -u || true
}

# The rules UFW should have: each fetched range on each of the given ports.
wanted_cloudflare_rules() {
  local port
  for port in $1; do
    fetched_cloudflare_ranges | sed "s#^#${port} #"
  done | sort -u || true
}

# True when UFW has a rule for each range Cloudflare publishes today, on
# each of its Cloudflare ports, and no other Cloudflare rule.
cloudflare_ranges_current() {
  fetch_cloudflare_ranges && [[ "$(wanted_cloudflare_rules "$(detect_open_ports)")" == "$(applied_cloudflare_rules)" ]]
}

setup_ufw() {
  info "Configuring UFW..."

  # Pre-flight: if the operator chose Cloudflare-only, pull the ranges
  # BEFORE we reset existing rules. A failure here leaves the firewall
  # untouched instead of half-applied.
  fetch_cloudflare_ranges || { error "Aborted; firewall unchanged."; return 1; }

  ufw --force reset
  ufw default deny incoming
  ufw default allow outgoing

  for port in $OPEN_PORTS; do
    while IFS= read -r cidr; do
      [[ -z "$cidr" ]] && continue
      ufw allow from "$cidr" to any port "$port" proto tcp comment "cloudflare-v4"
    done <<< "$CF_V4_RANGES"
    while IFS= read -r cidr; do
      [[ -z "$cidr" ]] && continue
      ufw allow from "$cidr" to any port "$port" proto tcp comment "cloudflare-v6"
    done <<< "$CF_V6_RANGES"
  done

  ufw allow in on tailscale0 to any port 22 proto tcp
  # Same ports as public HTTP(S), but on the tailnet — so a box stays
  # reachable when an ISP blackholes Cloudflare anycast (La Liga / Spain).
  for port in $OPEN_PORTS; do
    ufw allow in on tailscale0 to any port "$port" proto tcp comment "tailscale-ingress"
  done

  ufw --force enable
  success "UFW configured (public ports restricted to Cloudflare ranges; HTTP/S also on tailscale0)."
  info "Cloudflare publishes new ranges now and then. The weekly ${CF_REFRESH_UNIT}.timer applies them."

  harden_docker_forwarding
}

# --- Module: Cloudflare refresh -------------------------------------------------
# A stale list drops the visitors who come through Cloudflare's new edges,
# so a weekly timer runs refresh-cloudflare. The timer runs an installed
# copy of this script, because the copy in /tmp is gone after a reboot.
CF_REFRESH_BIN=/usr/local/sbin/server-hardener
CF_REFRESH_UNIT=server-hardener-cloudflare

setup_cloudflare_refresh() {
  info "Installing the weekly refresh of Cloudflare's ranges..."

  local self
  self="$(readlink -f "${BASH_SOURCE[0]}")"
  [[ "$self" == "$CF_REFRESH_BIN" ]] || install -m 755 -o root -g root "$self" "$CF_REFRESH_BIN"

  write_if_changed "/etc/systemd/system/${CF_REFRESH_UNIT}.service" <<EOF
[Unit]
Description=Apply Cloudflare's current ranges to UFW (server-hardener)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=${CF_REFRESH_BIN} refresh-cloudflare
EOF

  # Monday morning, 05:00 to 06:00 on the server's clock.
  # Persistent runs a missed week at the next boot.
  write_if_changed "/etc/systemd/system/${CF_REFRESH_UNIT}.timer" <<EOF
[Unit]
Description=Weekly refresh of Cloudflare's ranges in UFW (server-hardener)

[Timer]
OnCalendar=Mon 05:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  enable_service_now "${CF_REFRESH_UNIT}.timer"
  success "Cloudflare's ranges refresh every Monday (${CF_REFRESH_UNIT}.timer)."
}

# Docker manipulates iptables directly to publish container ports, inserting
# FORWARD-chain rules that UFW's INPUT-chain rules never see — `ufw status`
# can report traffic restricted to Cloudflare's ranges while a container's
# `-p 80:80` is still reachable from anyone on the internet, because Docker
# ignores UFW's own rules entirely for published ports. DOCKER-USER is the
# empty chain Docker reserves for exactly this kind of admin override.
#
# Mirrors the same Cloudflare-IP allowlist UFW is already trying to
# enforce, at the layer Docker actually respects. Verified live against a
# real Docker/UFW setup: closes external access to published ports while
# leaving container-initiated outbound traffic (updates, API calls)
# untouched via the RELATED,ESTABLISHED allowance.
harden_docker_forwarding() {
  command -v docker >/dev/null 2>&1 || return 0

  local pub_iface
  pub_iface="$(ip route show default 2>/dev/null | awk '/^default/ {print $5; exit}')"
  if [[ -z "$pub_iface" ]]; then
    warn "Could not detect the public network interface — skipping Docker/UFW bypass fix. Docker-published ports may be reachable from the internet regardless of UFW rules."
    return 0
  fi

  # v4 and v6 CIDRs must go into separate rule files: after.rules is
  # applied via iptables-restore (v4 only) and after6.rules via
  # ip6tables-restore (v6 only). Mixing a v6 address into the v4 file
  # would make iptables-restore choke on an invalid address.
  local docker_user_rules_v4="" docker_user_rules_v6=""
  while IFS= read -r cidr; do
    [[ -z "$cidr" ]] && continue
    docker_user_rules_v4+="-A DOCKER-USER -i ${pub_iface} -s ${cidr} -j RETURN
"
  done <<< "$CF_V4_RANGES"
  while IFS= read -r cidr; do
    [[ -z "$cidr" ]] && continue
    docker_user_rules_v6+="-A DOCKER-USER -i ${pub_iface} -s ${cidr} -j RETURN
"
  done <<< "$CF_V6_RANGES"

  write_if_changed /etc/ufw/after.rules <<EOF
#
# rules.input-after
#
# Rules that should be run after the ufw command line added rules. Custom
# rules should be added to one of these chains:
#   ufw-after-input
#   ufw-after-output
#   ufw-after-forward
#

# Don't delete these required lines, otherwise there will be errors
*filter
:ufw-after-input - [0:0]
:ufw-after-output - [0:0]
:ufw-after-forward - [0:0]
# End required lines

# don't log noisy services by default
-A ufw-after-input -p udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp --dport 138 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp --dport 139 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp --dport 445 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp --dport 67 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp --dport 68 -j ufw-skip-to-policy-input

# don't log noisy broadcast
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input

# server-hardener: Docker publishes container ports directly via iptables,
# bypassing ufw's INPUT chain entirely. DOCKER-USER is the placeholder
# chain Docker reserves for admin overrides; iptables-restore replaces its
# contents with just these rules on every apply, so this is idempotent.
# Mirrors the Cloudflare-IP allowlist UFW enforces, since Docker ignores
# UFW's own rules for published ports.
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
${docker_user_rules_v4}-A DOCKER-USER -i ${pub_iface} -j DROP

# don't delete the 'COMMIT' line or these rules won't be processed
COMMIT
EOF

  write_if_changed /etc/ufw/after6.rules <<EOF
#
# rules.input-after for IPv6
#
# Rules that should be run after the ufw command line added rules. Custom
# rules should be added to one of these chains:
#   ufw6-after-input
#   ufw6-after-output
#   ufw6-after-forward
#

# Don't delete these required lines, otherwise there will be errors
*filter
:ufw6-after-input - [0:0]
:ufw6-after-output - [0:0]
:ufw6-after-forward - [0:0]
# End required lines

# server-hardener: IPv6 counterpart to after.rules — see that file for why
# this exists. Applied via ip6tables-restore, so v6 CIDRs must live here,
# not in the v4 file.
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
${docker_user_rules_v6}-A DOCKER-USER -i ${pub_iface} -j DROP

# don't delete the 'COMMIT' line or these rules won't be processed
COMMIT
EOF

  ufw reload >/dev/null
  success "Docker/UFW bypass closed for Cloudflare-restricted ports (public interface: ${pub_iface})."
}

# --- Module: Fail2ban cleanup -------------------------------------------------
# Tailscale is the perimeter — fail2ban on top is redundant and risks
# self-lockout. If a previous run installed it, take it out cleanly and
# remove any leftover iptables chain.
cleanup_fail2ban() {
  if ! dpkg -l fail2ban 2>/dev/null | grep -q '^ii'; then
    return 0
  fi
  info "Removing fail2ban (redundant on tailnet-only SSH)..."
  systemctl disable --now fail2ban >/dev/null 2>&1 || true
  apt-get -y purge fail2ban >/dev/null 2>&1 || true
  iptables -F f2b-sshd 2>/dev/null || true
  iptables -X f2b-sshd 2>/dev/null || true
  rm -f /etc/fail2ban/jail.local
  success "Fail2ban removed."
}

# --- Module: Tailscale --------------------------------------------------------
# Connects Tailscale. main runs this before it closes public SSH: afterwards
# SSH is tailnet-only, so a box that is not on the tailnet would lock
# everyone out. Plain `tailscale up`, never `--ssh`: Tailscale SSH takes over
# port 22 on the tailnet, bypasses the hardened OpenSSH below (AllowUsers,
# keys only), and its default "check" policy asks for a browser login, which
# breaks scripts and deploys.
setup_tailscale() {
  info "Installing Tailscale..."

  if ! command -v tailscale >/dev/null 2>&1; then
    curl -fsSL https://tailscale.com/install.sh | sh
  fi

  if ! tailscale status >/dev/null 2>&1; then
    if [[ -n "${TS_AUTHKEY:-}" ]]; then
      info "Authenticating Tailscale..."
      # Pass the key via file, not argv — CLI args are visible to any local
      # user through `ps` / /proc/<pid>/cmdline for the life of the process.
      local keyfile
      keyfile="$(mktemp /tmp/ts-authkey.XXXXXX)"
      chmod 600 "$keyfile"
      printf '%s' "$TS_AUTHKEY" > "$keyfile"
      tailscale up --reset --authkey="file:${keyfile}" || true
      shred -u "$keyfile" 2>/dev/null || rm -f "$keyfile"
    else
      info "Open the link below to add this server to your tailnet. The script waits up to ${TS_UP_TIMEOUT}s."
      timeout "$TS_UP_TIMEOUT" tailscale up --reset || true
    fi
  fi

  if ! tailscale status >/dev/null 2>&1; then
    error "Tailscale is not connected. SSH and the firewall stay as they are: closing public SSH now would lock you out."
    error "Connect it with 'sudo tailscale up', then run this script again."
    exit 1
  fi
  success "Tailscale connected."
}

# Disables node key expiry via the Tailscale API so SSH (Tailscale-only)
# can't be locked out by an unattended device silently disconnecting.
# Requires the device to already be connected (to read its ID) and an
# API access token (separate from the auth key) supplied in the wizard.
disable_key_expiry() {
  [[ "${DISABLE_KEY_EXPIRY:-no}" == "yes" ]] || return 0

  if [[ -z "${TS_API_TOKEN:-}" ]]; then
    warn "No API token given — disable key expiry manually: admin console > Machines > '...' > Disable key expiry."
    return 0
  fi

  local device_id
  device_id="$(tailscale status --json 2>/dev/null | jq -r '.Self.ID // empty' || true)"
  if [[ -z "$device_id" ]]; then
    warn "Tailscale not connected yet — can't disable key expiry. Re-run this script after 'sudo tailscale up'."
    return 0
  fi

  info "Disabling Tailscale key expiry via API..."

  # Token goes in a netrc file, not a curl argv flag — same reasoning as
  # the auth key: argv is visible to any local user via ps/proc.
  local netrc
  netrc="$(mktemp /tmp/ts-netrc.XXXXXX)"
  chmod 600 "$netrc"
  printf 'machine api.tailscale.com\nlogin %s\npassword\n' "$TS_API_TOKEN" > "$netrc"

  local ok=0
  curl --fail --silent --show-error --netrc-file "$netrc" -X POST \
    -H "Content-Type: application/json" \
    --data '{"keyExpiryDisabled": true}' \
    "https://api.tailscale.com/api/v2/device/${device_id}/key" >/dev/null || ok=1

  shred -u "$netrc" 2>/dev/null || rm -f "$netrc"

  if [[ $ok -eq 0 ]]; then
    install -d -m 755 /etc/server-hardener
    touch "$KEY_EXPIRY_MARKER"
    success "Key expiry disabled for this device."
  else
    error "Failed to disable key expiry via API — do it manually via the admin console."
  fi
}

# Bind sshd to the Tailscale IP (defense-in-depth on top of the UFW
# tailscale0-only allow rule). UFW already prevents public traffic from
# reaching port 22, but if UFW were ever flushed, an unbound sshd would
# accept it. Binding to the tailnet address removes that footgun.
#
# Reboot-safe via net.ipv4.ip_nonlocal_bind=1 (see setup_sysctl): the bind
# succeeds even when tailscale0 hasn't come up yet, so a boot ordering race
# can't lock SSH out.
bind_ssh_to_tailscale() {
  local ts_ip
  ts_ip="$(tailscale ip -4 2>/dev/null | head -1 || true)"
  if [[ -z "$ts_ip" ]]; then
    warn "Tailscale IP not yet assigned — skipping ListenAddress binding."
    warn "After 'sudo tailscale up', re-run this script to apply."
    return 0
  fi

  # Guard against garbage (warning lines, partial output) being written as
  # ListenAddress — a malformed value makes 'sshd -t' fail and can lock SSH.
  # Tailnet IPv4 always lives in 100.64.0.0/10 (CGNAT range).
  if [[ ! "$ts_ip" =~ ^100\.([6-9][4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    warn "Unexpected Tailscale IP '${ts_ip}' — skipping ListenAddress binding."
    return 0
  fi

  local dropin="/etc/ssh/sshd_config.d/99-hardening.conf"
  if grep -qE "^ListenAddress[[:space:]]+${ts_ip}\b" "$dropin" 2>/dev/null; then
    return 0
  fi

  info "Binding sshd to Tailscale IP ${ts_ip}..."
  # Strip any previous ListenAddress and append the current one. Idempotent
  # across re-runs even if the Tailscale IP rotates.
  sed -i '/^ListenAddress\b/d' "$dropin"
  printf '\nListenAddress %s\n' "$ts_ip" >> "$dropin"

  if ! sshd -t; then
    error "sshd config test failed after adding ListenAddress — reverting."
    sed -i '/^ListenAddress\b/d' "$dropin"
    return 1
  fi
  systemctl reload ssh || systemctl reload sshd

  # On socket-activated sshd (Ubuntu 24.04 default), the actual port
  # binding lives in ssh.socket — generated from sshd_config's
  # ListenAddress by systemd-sshd-generator. Generators only run at
  # boot or on daemon-reload, and the socket itself needs a restart
  # to pick up the new bind. Existing SSH sessions survive both.
  if systemctl is-active --quiet ssh.socket; then
    systemctl daemon-reload
    systemctl restart ssh.socket
  fi
  success "sshd now bound to ${ts_ip} only."
}

# --- Health Check -------------------------------------------------------------
run_healthcheck() {
  echo -e "\n${BOLD}=== Health Check ===${NC}\n"
  local passed=0 failed=0

  check() {
    local label="$1"; shift
    local out
    if out="$(eval "$@" 2>&1)"; then
      success "$label"
      passed=$((passed + 1))
    else
      error "FAIL: $label"
      [[ -n "$out" ]] && echo "$out" | sed 's/^/         /' >&2
      failed=$((failed + 1))
    fi
  }

  # SSH
  mkdir -p /run/sshd
  check "SSH config valid" "sshd -t"
  check "Root login disabled" "grep -q 'PermitRootLogin no' /etc/ssh/sshd_config.d/99-hardening.conf"
  check "Password auth disabled" "grep -q 'PasswordAuthentication no' /etc/ssh/sshd_config.d/99-hardening.conf"
  check "AuthenticationMethods=publickey" "grep -q 'AuthenticationMethods publickey' /etc/ssh/sshd_config.d/99-hardening.conf"

  # UFW
  check "UFW active" "ufw status | grep -q 'Status: active'"
  check "UFW has Cloudflare allow rules" "ufw status | grep -q cloudflare-v4"
  check "UFW has Cloudflare's current ranges (if not: sudo ${CF_REFRESH_BIN} refresh-cloudflare)" "cloudflare_ranges_current"
  check "Weekly Cloudflare refresh on (if not: sudo bash harden.sh fix)" "systemctl is-enabled --quiet ${CF_REFRESH_UNIT}.timer"
  check "Last Cloudflare refresh worked (if not: journalctl -u ${CF_REFRESH_UNIT})" "[[ \"\$(systemctl show -p Result --value ${CF_REFRESH_UNIT}.service)\" == success ]]"
  if command -v docker >/dev/null 2>&1; then
    check "Docker/UFW bypass closed" "iptables -L DOCKER-USER -n 2>/dev/null | grep -qE 'DROP.*0\\.0\\.0\\.0/0'"
  fi

  # Admin user
  if [[ -n "$ADMIN_USER" ]]; then
    check "AllowUsers ${ADMIN_USER}" "grep -q 'AllowUsers ${ADMIN_USER}' /etc/ssh/sshd_config.d/99-hardening.conf"
    check "Admin user '${ADMIN_USER}' exists" "id '$ADMIN_USER'"
    check "Admin user has sudo" "groups '$ADMIN_USER' | grep -q sudo"
    check "Sudoers file valid" "visudo -cf '/etc/sudoers.d/90-${ADMIN_USER}-nopasswd'"
  else
    warn "No admin user detected — skipping admin-user checks."
  fi

  # Sysctl
  check "Sysctl hardening applied" "test -f /etc/sysctl.d/60-net-hardening.conf"

  # Unattended upgrades
  check "Unattended upgrades enabled" "systemctl is-enabled unattended-upgrades"
  local reboot_time
  reboot_time="$(sed -n 's|^Unattended-Upgrade::Automatic-Reboot-Time "\(.*\)";|\1|p' "$REBOOT_CONF" 2>/dev/null || true)"
  info "Restart for updates: ${reboot_time:-not set} $(date +%Z) (04:30 in $(detect_users_timezone))"

  # Tailscale
  check "Tailscale installed" "command -v tailscale"
  if tailscale status >/dev/null 2>&1; then
    check "Tailscale connected" "tailscale status"
    local ts_ip
    ts_ip="$(tailscale ip -4 2>/dev/null | head -1 || true)"
    if [[ -n "$ts_ip" ]]; then
      success "Tailscale IP: ${ts_ip}"
      passed=$((passed + 1))
      check "sshd bound to Tailscale IP" "ss -tlnp | grep -q \"${ts_ip}:22\""
    else
      warn "Tailscale IP not assigned yet (run 'sudo tailscale up')"
    fi

    local expiry
    expiry="$(tailscale_key_expiry)"
    if [[ "$expiry" == "disabled" || -f "$KEY_EXPIRY_MARKER" ]]; then
      check "Tailscale key expiry disabled" "true"
    elif [[ -n "$expiry" ]]; then
      warn "Tailscale key expires ${expiry}: SSH stops then. Disable it: admin console > Machines > '...' > Disable key expiry."
    fi
    # Tailscale SSH would take port 22 over from the hardened OpenSSH.
    check "Tailscale SSH off (if not: sudo tailscale set --ssh=false)" "[[ \"\$(tailscale debug prefs 2>/dev/null | jq -r .RunSSH)\" == false ]]"
  else
    warn "Tailscale not connected yet (run 'sudo tailscale up')"
  fi
  check "UFW allows SSH on tailscale0" "ufw status | grep -q '22/tcp on tailscale0'"
  if [[ "$OPEN_PORTS" == *443* ]]; then
    check "UFW allows HTTPS on tailscale0" "ufw status | grep -q '443/tcp on tailscale0'"
  fi
  local port
  for port in $(detect_listening_web_ports); do
    check "Port ${port} listens and has its Cloudflare rule (if not: re-run the wizard with ${port} in the ports)" "[[ \" \$(detect_open_ports) \" == *\" ${port} \"* ]]"
  done
  check "Fail2ban not installed" "! dpkg -l fail2ban 2>/dev/null | grep -q '^ii'"

  echo -e "\n${BOLD}Results: ${GREEN}${passed} passed${NC}, ${RED}${failed} failed${NC}\n"

  if [[ $failed -gt 0 ]]; then
    warn "Some checks failed. Review the output above."
    return 1
  fi
  return 0
}

# --- Main ---------------------------------------------------------------------
main() {
  check_preconditions
  run_wizard
  show_summary

  setup_admin_user
  setup_packages
  setup_unattended_upgrades
  setup_sysctl
  cleanup_fail2ban
  setup_tailscale
  setup_ssh
  setup_ufw
  setup_cloudflare_refresh
  bind_ssh_to_tailscale
  disable_key_expiry

  run_healthcheck

  echo -e "${BOLD}=== Done ===${NC}\n"
  info "Admin user: ${ADMIN_USER}"
  local ts_name
  ts_name="$(tailscale status --json 2>/dev/null | jq -r '.Self.DNSName // empty' 2>/dev/null | cut -d. -f1 || true)"
  ts_name="${ts_name:-<tailscale-host>}"
  echo -e "\n  SSH is OpenSSH on the tailnet, with keys only (Tailscale SSH stays off)."
  echo -e "  Each computer that logs in needs its public key in ~${ADMIN_USER}/.ssh/authorized_keys."
  echo -e "  Its ~/.ssh/config entry (IdentitiesOnly keeps an agent with many keys under MaxAuthTries 3):\n"
  echo -e "    Host ${ts_name}\n      User ${ADMIN_USER}\n      IdentityFile ~/.ssh/<your key>\n      IdentitiesOnly yes\n"
  echo -e "  Test: ${BOLD}ssh ${ts_name}${NC}\n"
}

# --- Doctor / Fix ---------------------------------------------------------------
# doctor: read-only diagnostics using auto-detected state, no prompts, no
# changes. fix: re-applies the self-contained setup_* modules using that
# same detected state, then re-runs the healthcheck. Neither one re-prompts
# for secrets (auth key, API token) that aren't stored anywhere on disk —
# anything that genuinely needs a new secret is left for the full wizard.
run_doctor() {
  check_preconditions
  ADMIN_USER="$(detect_admin_user)"
  OPEN_PORTS="$(detect_open_ports)"
  run_healthcheck
}

run_fix() {
  check_preconditions
  ADMIN_USER="$(detect_admin_user)"
  OPEN_PORTS="$(suggest_open_ports)"
  [[ -n "$OPEN_PORTS" ]] || OPEN_PORTS="80 443"
  USERS_TZ="$(detect_users_timezone)"

  info "Re-applying self-contained hardening steps..."
  setup_packages
  setup_unattended_upgrades
  setup_sysctl

  if [[ -n "$ADMIN_USER" ]]; then
    setup_admin_user
    setup_ssh
  else
    warn "Could not detect admin user (no AllowUsers in sshd config) — skipping admin-user/SSH repair. Run the full wizard instead."
  fi

  cleanup_fail2ban

  if command -v tailscale >/dev/null 2>&1 && tailscale status >/dev/null 2>&1; then
    setup_ufw
    setup_cloudflare_refresh
    bind_ssh_to_tailscale
  else
    warn "Tailscale not connected — the firewall stays as it is, so public SSH is not closed. Run 'sudo tailscale up', then re-run 'fix'."
  fi

  echo ""
  run_healthcheck
}

# refresh-cloudflare: what the weekly timer runs. setup_ufw resets UFW
# first, which leaves the box open for a few seconds, so this applies the
# firewall again only when Cloudflare's list differs from the rules UFW has.
# A fetch that fails or looks wrong changes nothing, and a box with no
# Cloudflare rules is left to the wizard.
run_refresh_cloudflare() {
  check_preconditions
  OPEN_PORTS="$(detect_open_ports)"
  [[ -n "$OPEN_PORTS" ]] || { error "UFW has no Cloudflare ports. Run the wizard. Firewall unchanged."; exit 1; }
  fetch_cloudflare_ranges || { error "Firewall unchanged."; exit 1; }

  if [[ "$(wanted_cloudflare_rules "$OPEN_PORTS")" == "$(applied_cloudflare_rules)" ]]; then
    info "Cloudflare's ranges are unchanged."
    return 0
  fi

  info "Cloudflare's ranges differ from the rules in UFW. Applying them on ports ${OPEN_PORTS}..."
  setup_ufw
}

run() {
  case "${1:-}" in
    ""|wizard) main ;;
    doctor) run_doctor ;;
    fix) run_fix ;;
    refresh-cloudflare) run_refresh_cloudflare ;;
    *) error "Unknown command: '$1' (expected: doctor, fix, refresh-cloudflare, or no argument to run the wizard)"; exit 1 ;;
  esac
}

[[ "${BASH_SOURCE[0]}" == "$0" ]] && run "$@"
