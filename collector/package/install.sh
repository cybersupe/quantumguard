#!/bin/sh
# Installs the collector as a service with its own user and no special rights. Nothing starts and nothing is scanned
# until you change collector.json and enroll.   sudo ./install.sh        remove: sudo ./install.sh --remove
set -eu
[ "$(id -u)" = 0 ] || { echo "Run this with sudo"; exit 1; }
cd "$(dirname "$0")"
if [ "${1:-}" = --remove ]; then
  systemctl disable --now quantumguard-collector 2>/dev/null || true
  rm -f /etc/systemd/system/quantumguard-collector.service /usr/local/bin/quantumguard-collector
  systemctl daemon-reload 2>/dev/null || true
  echo "Removed. Settings and identity are still in /etc/quantumguard. Delete that folder, and revoke the collector on the website."
  exit 0
fi
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "No program for $(uname -m)"; exit 1;; esac
file="quantumguard-collector-linux-$arch"
grep "[ *]$file\$" SHA256SUMS | sha256sum -c --quiet - || { echo "$file is damaged. Nothing was installed."; exit 1; }
id quantumguard >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin quantumguard
install -m 0755 "$file" /usr/local/bin/quantumguard-collector
# Sticky: the service can add its own files here, but not replace the settings
install -d -m 1770 -o root -g quantumguard /etc/quantumguard
[ -e /etc/quantumguard/collector.json ] || /usr/local/bin/quantumguard-collector init >/dev/null
# The service may read its settings but not change them
chown root:quantumguard /etc/quantumguard/collector.json; chmod 0640 /etc/quantumguard/collector.json
if [ -d /etc/systemd/system ]; then install -m 0644 quantumguard-collector.service /etc/systemd/system/; systemctl daemon-reload 2>/dev/null || true; fi
echo "Installed. Next:
  1. sudo nano /etc/quantumguard/collector.json            set api and allow_networks
  2. sudo -u quantumguard quantumguard-collector preview network       see what would be sent
  3. sudo -u quantumguard quantumguard-collector enroll CODE
  4. sudo systemctl enable --now quantumguard-collector"
