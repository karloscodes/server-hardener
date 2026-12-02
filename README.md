# Server Hardener

Interactive wizard to harden Ubuntu VPS boxes. Tailscale-only.

## Quick Start

```bash
curl -fsSL https://raw.githubusercontent.com/karloscodes/server-hardener/main/harden.sh -o /tmp/harden.sh && sudo bash /tmp/harden.sh
```

## What it does

The wizard asks a handful of questions, shows a summary of changes, and asks for confirmation before touching anything.

> **Looking for Cloudflare Tunnel-only ingress instead of open ports?** That approach was tried and rolled back — see the `cloudflare-tunnel` branch and its history for why. Short version: it surfaced a real Cloudflare edge-routing issue we couldn't resolve, so this branch stays on the open-ports/Cloudflare-IP-restrict model below.

### SSH

- Admin user with key-only SSH + passwordless sudo
- `AllowUsers <admin>` — only the configured admin can SSH
- `AuthenticationMethods publickey` — cannot be silently weakened by another drop-in
- Root login disabled, password auth disabled
- Each computer that logs in needs its own public key in the admin's `authorized_keys`: Tailscale SSH stays off, so the tailnet login alone does not get you in. At the end the script prints the `~/.ssh/config` entry for your computer, with `IdentitiesOnly yes`, so an agent with many keys stays under `MaxAuthTries 3`
- sshd bound to the Tailscale IP (defense-in-depth on top of UFW)

### Network

- Tailscale installed and connected **before** public SSH closes: with an auth key, or with a login link the script shows and waits for. If it does not connect, the script stops and changes neither SSH nor the firewall
- Plain OpenSSH on the tailnet, never Tailscale SSH (`tailscale up --ssh`): Tailscale SSH takes port 22 over from the hardened sshd and asks for a browser login, which breaks scripts and deploys. The health check fails when it is on (`sudo tailscale set --ssh=false` turns it off)
- SSH restricted to the `tailscale0` interface — **not reachable from the public internet**
- UFW: deny incoming, allow outgoing — public ports are always **restricted to Cloudflare's IP ranges**, not opened to the whole internet. The same HTTP/S ports are also allowed on `tailscale0`, so the box stays reachable over the tailnet when an ISP blackholes Cloudflare anycast (La Liga / Spain).
- Fail2ban is **removed if present** — redundant on tailnet-only SSH and risks self-lockout
- If Docker is present, also closes the [Docker/UFW bypass](https://github.com/chaifeng/ufw-docker) — Docker publishes container ports via its own iptables rules that ignore UFW entirely, so a container's `-p 80:80` can stay reachable from the whole internet even while `ufw status` reports traffic restricted to Cloudflare. This mirrors the same Cloudflare-IP allowlist at the `DOCKER-USER` chain, which Docker actually respects.
- A weekly timer (`server-hardener-cloudflare.timer`, Monday 05:00 to 06:00 on the server's clock) fetches Cloudflare's ranges and applies them when they changed. A stale list would drop the visitors who come through Cloudflare's new edges. The refresh resets UFW only when the list differs, because a reset leaves the box open for a few seconds. A fetch that fails, returns no range, or returns anything that is not a range changes nothing. The timer runs a copy of the script in `/usr/local/sbin/server-hardener`, which each run of the wizard or `fix` updates.

### Box

- Kernel/network sysctl hardening
- Unattended security upgrades. When an update needs a restart, the box restarts at 04:30 in your users' time zone. The server's clock stays as it is (UTC on most boxes): the script converts 04:30 to it, with January's offsets. Daylight saving then moves the restart one hour for the users (04:30 or 05:30 in New York). A box hardened before keeps 04:30 UTC until you run the wizard again
- Health check at the end verifies everything, also:
  - every web port (80, 443) that a process or a container listens on has its Cloudflare rule. A box once got `80` as its ports answer while its proxy listened on 443, and nothing said so
  - the Tailscale key expiry, read from Tailscale itself: a warning with the date when the key will expire
  - UFW has the ranges Cloudflare publishes today, the weekly refresh is on, and its last run worked

> **Operational note:** the Tailscale account is the single point of failure for SSH access to every box. Enable 2FA on the Tailscale account and review your tailnet ACLs to ensure only the right devices can reach `port:22`.
>
> **Key expiry:** Tailscale node keys expire by default (~180 days). Since SSH is Tailscale-only, an expired key disconnects the box and locks you out with no fallback. The wizard offers to disable expiry for you (needs an API access token), and skips the question when Tailscale already reports it disabled; if you skip that, disable it manually per-device in the admin console, or re-authenticate (`sudo tailscale up`) before it lapses. Either way, keep your VPS provider's out-of-band console (serial/VNC) enabled as a break-glass path — Tailscale being the sole SSH route means it's also the sole recovery route if something goes wrong with it.

## Wizard

| Question | Default | Notes |
|----------|---------|-------|
| Admin username | `ubuntu` | Created if missing, seeded with root's SSH keys |
| Tailscale auth key | empty | Optional — generate at [Tailscale admin](https://login.tailscale.com/admin/settings/keys). If empty, the script prints a login link and waits up to 10 minutes (`TS_UP_TIMEOUT`) for you to approve the server. |
| Disable Tailscale key expiry? | yes | Avoids SSH lockout when the node key would otherwise expire. Needs an API access token to apply automatically — leave the token empty to disable it manually later instead. |
| TCP ports to open | the ports UFW allows now, plus 80/443 when something listens on them; `80 443` on a new box | Public-facing ports. The wizard warns when you leave out a web port that something listens on — always locked to Cloudflare's [published IP ranges](https://www.cloudflare.com/ips/), including at the Docker/iptables layer if Docker is present |
| Users' time zone | the zone set before; `UTC` on a new box | A name from `timedatectl list-timezones`, for example `America/New_York`. Choose where your users are, not where the server is: a server in Germany can serve the US |

## Re-running

The script is idempotent — re-run it anytime to:

- Roll out new hardening defaults to existing servers
- Refresh Cloudflare IP ranges in UFW (and the Docker/UFW bypass fix, if applicable). The weekly timer does this by itself
- Remove fail2ban from boxes hardened with an older version

It also detects what's already configured and skips re-asking for it: the Tailscale auth key question is skipped if already connected, the key-expiry question is skipped if already disabled, and the admin username / public ports / users' time zone default to whatever's already configured instead of the stock defaults.

## Doctor / Fix

```bash
sudo bash harden.sh doctor   # read-only health check, no prompts, no changes
sudo bash harden.sh fix      # re-applies the self-contained hardening steps, then re-checks
sudo server-hardener refresh-cloudflare   # what the weekly timer runs: applies Cloudflare's ranges when they changed
```

Both auto-detect the admin user (from the existing `AllowUsers` line) and open ports (from existing UFW rules; `fix` adds 80/443 when something listens on them) instead of asking. `fix` re-applies everything that doesn't need a new secret — UFW, sysctl, admin user/SSH, unattended upgrades, fail2ban cleanup, the Tailscale IP binding, the Docker/UFW fix, and the weekly Cloudflare refresh. Anything that genuinely needs a fresh secret (Tailscale auth key, API token) isn't touched — run the full wizard (`sudo bash harden.sh`) for those instead.

## Testing

```bash
bash tests/harden_test.sh
```

Unit tests for the pure detection/validation functions (`detect_admin_user`, `detect_open_ports`, the Cloudflare CIDR and Tailscale-IP regexes) plus a static guard against the exact `set -e`/`((var++))` footgun that has twice caused this script to die silently mid-run. Runs on macOS too, though a few tests skip there (BSD `grep` doesn't support `-P`; `harden.sh` itself only ever runs on Ubuntu, where that's not a concern). This doesn't cover the `setup_*` modules themselves — those mutate a real system (packages, UFW, sshd, sysctl) and can only be meaningfully verified against an actual Ubuntu box.

## Requirements

- Ubuntu 24.04 LTS
- Root access
- SSH key in `/root/.ssh/authorized_keys` (or set `SOURCE_AUTHORIZED_KEYS`)
- Your domain proxied through Cloudflare (orange-cloud DNS) — public ports are locked to Cloudflare's IP ranges, so direct requests to the origin IP won't reach it either way

## License

MIT
