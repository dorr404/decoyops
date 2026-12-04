"""
Per-IP tarpit: tracks hit counts in a rolling 1-hour window and injects
async delays on repeat scanners to burn their scan threads.

Tarpit levels:
  0  <5 hits   — no delay
  1  5-9       — 3s delay
  2  10-19     — 12s delay
  3  20+       — 35s delay
"""
import asyncio
import time
from collections import defaultdict

_WINDOW = 3600  # 1-hour rolling window
_hits: dict[str, list[float]] = defaultdict(list)

_LEVELS = [
    (20, 35),
    (10, 12),
    (5,  3),
    (0,  0),
]


def record_hit(ip: str) -> int:
    """Record a hit from ip. Returns current hit count in window."""
    if not ip or ip == "unknown":
        return 0
    now = time.time()
    cutoff = now - _WINDOW
    _hits[ip] = [t for t in _hits[ip] if t > cutoff]
    _hits[ip].append(now)
    return len(_hits[ip])


def get_hit_count(ip: str) -> int:
    if not ip:
        return 0
    now = time.time()
    return sum(1 for t in _hits.get(ip, []) if t > now - _WINDOW)


def get_level(ip: str) -> int:
    count = get_hit_count(ip)
    for i, (threshold, _) in enumerate(_LEVELS):
        if count >= threshold:
            return len(_LEVELS) - 1 - i
    return 0


def get_delay(ip: str) -> int:
    count = get_hit_count(ip)
    for threshold, delay in _LEVELS:
        if count >= threshold:
            return delay
    return 0


async def maybe_delay(ip: str):
    """Await at the start of any trap route to slow repeat scanners."""
    delay = get_delay(ip)
    if delay > 0:
        await asyncio.sleep(delay)


def lure_headers(ip: str) -> dict[str, str]:
    """Return fake server headers designed to look like a poorly secured server."""
    count = get_hit_count(ip)
    base = {
        "Server": "nginx/1.18.0 (Ubuntu)",
        "X-Powered-By": "PHP/8.1.2",
    }
    if count >= 3:
        # Escalate: hint at more juicy paths
        base.update({
            "X-Config-Location": "/config/app.json",
            "X-Backup-Root": "/.snapshots",
            "Link": '</.env.staging>; rel="environment", </admin/config.php>; rel="admin"',
        })
    if count >= 8:
        # Extra lure for persistent scanners
        base.update({
            "X-DB-Host": "db.internal:5432",
            "X-API-Version": "v2",
            "X-Internal-Endpoint": "/api/v2/admin/debug",
        })
    return base
