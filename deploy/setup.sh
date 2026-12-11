#!/usr/bin/env bash
# One-time setup of ThreatWatch on a fresh Ubuntu server (e.g. Amazon Lightsail).
#
#   git clone https://github.com/grud73-gif/threatwatch.git
#   sudo bash threatwatch/deploy/setup.sh
#
# It installs Docker, asks for a dashboard password, picks a free HTTPS address
# (<your-ip>.sslip.io) unless you set DOMAIN in .env, and starts everything.
# Safe to run again: it skips what is already done.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo:  sudo bash deploy/setup.sh"; exit 1
fi
cd "$(dirname "$0")/.."
echo
echo "== ThreatWatch setup =="

# 1. Swap space: small servers (1 GB) need it to build containers reliably.
if ! swapon --show | grep -q .; then
  echo "-> Adding 1 GB of swap space"
  if fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile; then
    grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  else
    echo "   (could not add swap; carrying on)"; rm -f /swapfile
  fi
fi

# 2. Automatic security updates. Ubuntu installs them daily; this also lets the server
#    reboot itself at 04:00 UTC, but only on nights when an update needs a restart.
#    ThreatWatch starts again by itself afterwards.
apt-get install -y -qq unattended-upgrades >/dev/null 2>&1 || true
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT
cat > /etc/apt/apt.conf.d/52threatwatch-reboot <<'APT'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
APT

# 3. Docker.
if ! command -v docker >/dev/null 2>&1; then
  echo "-> Installing Docker (about a minute)"
  curl -fsSL https://get.docker.com | sh >/dev/null
fi
systemctl enable --now docker >/dev/null 2>&1 || true
usermod -aG docker "${SUDO_USER:-ubuntu}" 2>/dev/null || true

# 4. Settings and password (.env is never committed to GitHub).
if [ ! -f .env ]; then
  python3 setup_env.py
fi
chmod 600 .env

# 5. Web address. Default: a free sslip.io name that points at this server's IP.
current_domain=$(grep -E '^DOMAIN=' .env | tail -1 | cut -d= -f2- || true)
if [ -z "${current_domain}" ]; then
  ip=$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')
  current_domain="${ip//./-}.sslip.io"
  sed -i '/^DOMAIN=/d' .env
  echo "DOMAIN=${current_domain}" >> .env
  echo "-> Web address: https://${current_domain}"
fi

# 6. Build and start.
echo "-> Building and starting ThreatWatch (2-4 minutes the first time)"
docker compose -f docker-compose.prod.yml up -d --build

echo
echo "Done. Open:  https://${current_domain}"
echo "First load can take a minute while the HTTPS certificate is issued."
echo "Username: admin   Password: the one you just chose."
echo "To update later:  sudo bash deploy/update.sh"
