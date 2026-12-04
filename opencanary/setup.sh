#!/usr/bin/env bash
# DecoyOps network honeypot installer — reproduces the live sensor box.
# Tested on a fresh Ubuntu 26.04 (Python 3.14) Hetzner CPX/CX box.
# Stands up OpenCanary presenting FTP/SSH/Telnet/HTTP/SMB/MSSQL/MySQL/RDP/VNC/Redis
# and streams every probe (with captured creds + SMB filenames) to the DecoyOps timeline.
#
# Usage:  sudo OPENCANARY_SECRET='oc-xxxx' bash setup.sh
#         (secret = OPENCANARY_SECRET from the DecoyOps app VPS .env)
#
# NOTE: admin SSH stays on port 22; OpenCanary's decoy SSH runs on 2222. Nothing to lock
# yourself out of. If you'd rather present the decoy SSH on 22, move real sshd first.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run as root (sudo)."; exit 1; fi
if [[ -z "${OPENCANARY_SECRET:-}" ]]; then echo "Set OPENCANARY_SECRET env var first."; exit 1; fi
HERE="$(cd "$(dirname "$0")" && pwd)"
export DEBIAN_FRONTEND=noninteractive

echo "== [1/6] apt deps =="
apt-get update -qq
apt-get install -y -qq python3-venv python3-dev build-essential \
    libpcap-dev libssl-dev libffi-dev \
    samba samba-common-bin samba-vfs-modules smbclient

echo "== [2/6] OpenCanary in an isolated venv (works on Python 3.14) =="
python3 -m venv /opt/oc-venv
/opt/oc-venv/bin/pip install -q --upgrade pip
/opt/oc-venv/bin/pip install -q opencanary scapy

echo "== [3/6] config with the DecoyOps webhook secret =="
mkdir -p /etc/opencanaryd
sed "s|__OPENCANARY_SECRET__|${OPENCANARY_SECRET}|" "${HERE}/opencanary.conf" > /etc/opencanaryd/opencanary.conf
cp /etc/opencanaryd/opencanary.conf /root/.opencanary.conf
chmod 600 /etc/opencanaryd/opencanary.conf /root/.opencanary.conf

echo "== [4/6] Samba decoy share + full_audit =="
mkdir -p /srv/samba/finance
printf 'CONFIDENTIAL - Q4 payroll. Do not distribute.\n' > '/srv/samba/finance/Q4-Payroll-CONFIDENTIAL.xlsx'
cp "${HERE}/smb.conf" /etc/samba/smb.conf
systemctl restart smbd

echo "== [5/6] Samba audit -> file bridge (journald has the events; rsyslog fwd is unreliable) =="
: > /var/log/samba-audit.log
cat > /etc/systemd/system/samba-audit-bridge.service <<'EOF'
[Unit]
Description=Samba full_audit journal -> OpenCanary file bridge
After=systemd-journald.service
[Service]
ExecStart=/bin/sh -c "/usr/bin/journalctl -f -n0 -t smbd_audit -o short >> /var/log/samba-audit.log"
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF

echo "== [6/6] OpenCanary systemd service =="
cat > /etc/systemd/system/opencanary.service <<'EOF'
[Unit]
Description=DecoyOps OpenCanary network honeypot
After=network.target smbd.service samba-audit-bridge.service
[Service]
Environment=HOME=/root
ExecStart=/opt/oc-venv/bin/opencanaryd --dev
Restart=always
RestartSec=5
User=root
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now samba-audit-bridge opencanary

sleep 4
echo
echo "DONE. Honeypot ports listening:"
ss -tlnp | grep -oE ':(21|23|80|139|445|1433|3306|3389|5900|6379|2222) ' | sort -u | tr '\n' ' '; echo
echo
echo "NEXT:"
echo " - No cloud firewall = all ports already open (what a honeypot wants)."
echo " - Test:  from another host  'python3 -c \"import socket;socket.create_connection((\\\"<ip>\\\",3389),2)\"'"
echo "          or  smbclient //<ip>/finance -N -c 'ls'"
echo " - Probes appear on the DecoyOps dashboard within seconds (source: opencanary)."
echo " - Logs:  journalctl -u opencanary -f   ·   tail -f /var/tmp/opencanary.log"
