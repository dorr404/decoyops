# DecoyOps Network Honeypot (OpenCanary)

Self-hosted replacement for the Thinkst Canary bird — no license needed. Presents a
fake internal server (FTP, SSH, Telnet, HTTP, **SMB, RDP**, MSSQL, MySQL, VNC, Redis)
and streams every probe — the usernames/passwords/commands attackers try, and the SMB
files they open — into the DecoyOps timeline via `POST /api/opencanary`.

The DecoyOps receiving side is already built. This box is the sensor.
**Status: LIVE on `<sensor-ip>` (decoyops-netcanary-01) as of 2026-07-23.**

## What you need
A fresh, cheap, **dedicated** Ubuntu VPS (Hetzner CPX12/CX22, ~€4–13/mo). Keep it separate
from the app VPS so the honeypot services are isolated. Tested on Ubuntu 26.04 / Python 3.14.

## Install (3 steps)
```bash
# 1. copy this folder to the new box
scp -r opencanary/ root@<new-box-ip>:/root/

# 2. run the installer with the DecoyOps webhook secret
ssh root@<new-box-ip>
cd opencanary
sudo OPENCANARY_SECRET='oc-…(from the app VPS .env)…' bash setup.sh

# 3. nothing else — a bare Hetzner box has no cloud firewall, so all service
#    ports are already open (which is what a honeypot wants).
```
Admin SSH stays on **port 22**; OpenCanary's decoy SSH runs on **2222** — no lock-out risk.

## Verify it's feeding DecoyOps
From any other machine:
```bash
python3 -c "import socket; socket.create_connection(('<ip>',3389),2)"   # RDP probe
smbclient //<ip>/finance -N -c 'get Q4-Payroll-CONFIDENTIAL.xlsx /tmp/x'  # SMB file read
```
Within seconds a `source: opencanary` alert appears on the DecoyOps dashboard, labelled
**Automated** (or **AI Agent** if the UA matches a known crawler), with captured
credentials / the SMB filename.

## How the pieces fit
```
attacker → fake SMB/RDP/SSH/... on the sensor box
  ├─ OpenCanary (venv, /opt/oc-venv) binds FTP/SSH/Telnet/HTTP/MSSQL/MySQL/RDP/VNC/Redis
  └─ Samba serves the SMB share; full_audit → journal → samba-audit-bridge → file → OpenCanary
       → OpenCanary WebhookHandler (JSON, X-Webhook-Secret header, JSON)
         → https://app.decoyops.io/api/opencanary
           → DecoyOps timeline (source: opencanary, correct service, creds/filename)
```
Two systemd units run it: `opencanary.service` + `samba-audit-bridge.service`.
Completely separate from the personal home-network honeypot + Tines.

## Gotchas already solved (documented for future rebuilds)
- **Python 3.14 (Ubuntu 26.04):** OpenCanary installs fine in a venv; no pinned Python needed.
- **Webhook 400s:** OpenCanary form-encodes unless you set `Content-Type: application/json`
  (done in `opencanary.conf`).
- **MSSQL:** `mssql.version` must be `2008R2`/`2012`/`2014` (not `2019`) or the module silently skips.
- **SMB / Samba 4.23:** full_audit dropped `opendir`/`rename`/etc. — use `connect pread_recv`;
  the op is at prefix field 10, so the prefix must be `%u|%I|%i|%m|%S|%L|%R|%a|%T|%D`; and
  journald→rsyslog forwarding is unreliable, so a `journalctl -f -t smbd_audit` bridge feeds
  the audit file instead.
- **Port-scan noise:** `portscan.enabled: false` — only real service interactions alert.
- **OpenCanary status pings:** DecoyOps drops logtype < 2000 (boot/ping) so only probes alert.
