#!/usr/bin/env python3
"""
DecoyOps auto-blocker.

Reads scanner data from the platform DB and applies UFW deny rules for
IPs that meet threat thresholds. Designed to run as a systemd timer every
10 minutes (see decoyops-autoblock.timer).

Usage:
  python3 autoblock.py             # evaluate and block
  python3 autoblock.py --dry-run   # print candidates without blocking
  python3 autoblock.py --status    # show current block log
"""

import subprocess
import sys
import logging
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).parent / ".env")
except Exception:
    pass

from db import (
    evaluate_block_candidates, get_block_log, get_scanner_profile,
    set_blocked, log_block_action, upsert_scanner_profile,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [autoblock] %(levelname)s %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(Path(__file__).parent / "autoblock.log"),
    ],
)
log = logging.getLogger("autoblock")

# ── Whitelist — never block these ────────────────────────────────────────────
# Cloudflare public ranges (direct TCP comes from these; real IP is in CF-Connecting-IP)
_CF_RANGES = [
    "103.21.244.", "103.22.200.", "103.31.4.", "104.16.", "104.17.", "104.18.",
    "104.19.", "104.20.", "104.21.", "104.22.", "104.23.", "104.24.", "104.25.",
    "104.26.", "104.27.", "104.28.", "108.162.192.", "131.0.72.", "141.101.64.",
    "141.101.65.", "141.101.66.", "141.101.67.", "162.158.", "172.64.", "172.65.",
    "172.66.", "172.67.", "172.68.", "172.69.", "172.70.", "172.71.", "172.72.",
    "172.73.", "172.74.", "172.75.", "172.76.", "172.77.", "172.78.", "172.79.",
    "188.114.", "190.93.", "197.234.", "198.41.",
]

_PRIVATE_RANGES = ["127.", "10.", "192.168.", "::1", "fd", "fe80"]
# Our own VPS
_OWN_IPS = [ip.strip() for ip in os.getenv("OWN_IPS", "").split(",") if ip.strip()]

# Known-good crawler IP ranges — let these hit our traps freely
_KNOWN_CRAWLER_IP_RANGES = [
    "216.73.",   # Anthropic (ClaudeBot / Claude-SearchBot)
    "66.249.",   # Googlebot
    "40.77.",    # Bingbot / Microsoft
]

# AI crawlers are interesting — don't block them, let them hit our traps
_WHITELIST_UA_PATTERNS = [
    "claudebot", "claude-searchbot", "gptbot", "oai-searchbot", "anthropicbot",
    "googlebot", "bingbot", "yandexbot",
]

BLOCK_THRESHOLDS = {
    "multi_path": 3,    # 3+ distinct trap paths probed in 24h
    "hit_count":  20,   # 20+ hits in 24h
    "window_h":   24,
}


def _is_whitelisted(ip: str) -> tuple[bool, str]:
    for r in _CF_RANGES + _PRIVATE_RANGES:
        if ip.startswith(r):
            return True, "Cloudflare/private range"
    if ip in _OWN_IPS:
        return True, "Own VPS IP"
    for r in _KNOWN_CRAWLER_IP_RANGES:
        if ip.startswith(r):
            return True, f"Known crawler IP range: {r}"
    profile = get_scanner_profile(ip)
    if profile:
        ua_str = " ".join(profile.get("user_agents") or []).lower()
        for pattern in _WHITELIST_UA_PATTERNS:
            if pattern in ua_str:
                return True, f"Known crawler: {pattern}"
    return False, ""


def _ufw_rule_exists(ip: str) -> bool:
    try:
        result = subprocess.run(
            ["sudo", "ufw", "status"],
            capture_output=True, text=True, timeout=10,
        )
        return ip in result.stdout
    except Exception:
        return False


def _apply_ufw(ip: str) -> bool:
    if _ufw_rule_exists(ip):
        log.info(f"UFW rule already exists for {ip}")
        return True
    try:
        result = subprocess.run(
            ["sudo", "ufw", "deny", "from", ip, "to", "any", "comment", "decoyops-autoblock"],
            capture_output=True, text=True, timeout=10,
        )
        ok = result.returncode == 0
        if ok:
            log.info(f"UFW deny added for {ip}")
        else:
            log.warning(f"UFW failed for {ip}: {result.stderr.strip()}")
        return ok
    except Exception as e:
        log.error(f"UFW exception for {ip}: {e}")
        return False


def run(dry_run: bool = False) -> list[dict]:
    if os.getenv("AUTOBLOCK_ENABLED", "true").strip().lower() in ("false", "0", "no", "off"):
        log.info("AUTOBLOCK_ENABLED is off — pure-observation mode, no IPs blocked.")
        return []
    candidates = evaluate_block_candidates(
        multi_path_threshold=BLOCK_THRESHOLDS["multi_path"],
        hit_threshold=BLOCK_THRESHOLDS["hit_count"],
        window_hours=BLOCK_THRESHOLDS["window_h"],
    )

    blocked_now = []
    for c in candidates:
        ip = c["ip"]
        whitelisted, why = _is_whitelisted(ip)
        if whitelisted:
            log.debug(f"SKIP {ip}: {why}")
            continue

        if dry_run:
            log.info(f"DRY-RUN would block {ip}: {c['reason']}")
            blocked_now.append(c)
            continue

        ufw_ok = _apply_ufw(ip)
        set_blocked(ip, True)
        log_block_action(ip, c["reason"], method="auto", ufw_applied=ufw_ok)
        log.info(f"BLOCKED {ip} | {c['reason']} | ufw={ufw_ok}")
        blocked_now.append(c)

    if not blocked_now and not dry_run:
        log.info("Autoblock run: no new candidates")

    return blocked_now


def print_status():
    log_entries = get_block_log(50)
    if not log_entries:
        print("No blocks logged.")
        return
    print(f"{'IP':<20} {'Blocked At':<22} {'Method':<8} {'UFW':<5} {'Reason'}")
    print("-" * 90)
    for e in log_entries:
        ufw = "✓" if e["ufw_applied"] else "✗"
        print(f"{e['ip']:<20} {e['blocked_at'][:19]:<22} {e['method']:<8} {ufw:<5} {e['reason']}")


if __name__ == "__main__":
    dry = "--dry-run" in sys.argv
    status = "--status" in sys.argv

    if status:
        print_status()
        sys.exit(0)

    newly_blocked = run(dry_run=dry)
    if newly_blocked:
        print(f"\n{'DRY-RUN: ' if dry else ''}Blocked {len(newly_blocked)} IP(s):")
        for b in newly_blocked:
            print(f"  {b['ip']:20} {b['reason']}")
