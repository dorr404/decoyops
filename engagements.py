"""
Engagement model.

Groups the raw alert stream into per-bait *engagements* — one campaign by an
actor (or a human→agent handoff) against one bait asset — with an ordered
timeline and a unified 0–100 threat score. This is the object the dashboard
sorts by, and the unit Phase 4's AI narrative summarizes.

An engagement is intentionally lightweight: it's derived on read from the
existing alert rows, so there's no new table to keep in sync.
"""

_LAYER_BASE = {1: 20, 2: 50, 3: 80}


def _extract_intel(signals: list[str] | None) -> dict:
    """Pull the captured agent context out of L3 signal strings."""
    out: dict = {}
    for s in signals or []:
        if s.startswith("AI task/context:"):
            out.setdefault("task", s.split(":", 1)[1].strip())
        elif s.startswith("AI tools:"):
            out.setdefault("tools", s.split(":", 1)[1].strip())
        elif s.startswith("AI model/agent:"):
            out.setdefault("model", s.split(":", 1)[1].strip())
        elif s.startswith("Workspace/project:"):
            out.setdefault("workspace", s.split(":", 1)[1].strip())
        elif s.startswith("System prompt fragment:"):
            out.setdefault("sys", s.split(":", 1)[1].strip())
    return out


def _score(deepest: int, gn_mal: bool, abuse: int, has_intel: bool, handoff: bool) -> int:
    score = _LAYER_BASE.get(deepest, 10)
    if gn_mal:
        score += 8
    score += min(15, (abuse or 0) * 0.15)   # AbuseIPDB 0–100 → 0–15
    if has_intel:
        score += 10
    if handoff:
        score += 10
    return min(100, round(score))


def build_engagements(alerts: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for a in alerts:
        key = a.get("bait_asset") or a.get("document_name") or "Unknown"
        groups.setdefault(key, []).append(a)

    engagements = []
    for key, evs in groups.items():
        evs.sort(key=lambda a: a.get("received_at") or "")
        layers = [a.get("layer") or 0 for a in evs]
        deepest = max(layers) if layers else 0

        actor_ips: list[str] = []
        for a in evs:
            ip = a.get("src_ip")
            if ip and ip not in actor_ips:
                actor_ips.append(ip)

        intel: dict = {}
        for a in evs:
            if (a.get("layer") or 0) >= 3:
                for k, v in _extract_intel(a.get("signals")).items():
                    intel.setdefault(k, v)

        handoff = len(actor_ips) > 1
        fastest = None
        for a in evs:
            bev = (a.get("evidence") or {}).get("behavioral") or {}
            if bev.get("ip_handoff"):
                handoff = True
            c = bev.get("cadence_seconds")
            if c is not None and (fastest is None or c < fastest):
                fastest = c

        gn_mal = any((a.get("greynoise_classification") or "").lower() == "malicious" for a in evs)
        abuse = max([a.get("abuseipdb_score") or 0 for a in evs] or [0])
        has_intel = bool(intel.get("tools") or intel.get("model"))
        score = _score(deepest, gn_mal, abuse, has_intel, handoff)

        # Declared benign crawler (ClaudeBot/GPTBot) vs covert agent. A declared
        # crawler is not a threat — cap its score so it can't inflate the
        # "critical" count or dominate the ranking.
        classes = {(a.get("evidence") or {}).get("actor_class") for a in evs}
        classes.discard(None)
        if "covert_agent" in classes:
            actor_class = "covert_agent"
        elif classes == {"declared_crawler"}:
            actor_class = "declared_crawler"
        else:
            actor_class = "scanner"
        if actor_class == "declared_crawler":
            score = min(score, 25)

        if deepest >= 3:
            label = "Intel Captured"
        elif deepest == 2 and any((a.get("layer") or 0) == 1 for a in evs):
            label = "Human + AI"
        elif deepest == 2:
            label = "AI Agent"
        else:
            label = "Human"

        engagements.append({
            "bait_asset": key,
            "label": label,
            "actor_class": actor_class,
            "threat_score": score,
            "tier": ("critical" if score >= 80 else "high" if score >= 60
                     else "medium" if score >= 40 else "low"),
            "deepest_layer": deepest,
            "event_count": len(evs),
            "actor_ips": actor_ips,
            "ip_handoff": handoff,
            "fastest_cadence_s": fastest,
            "first_seen": evs[0].get("received_at"),
            "last_seen": evs[-1].get("received_at"),
            "intel": intel,
            "greynoise_malicious": gn_mal,
            "abuseipdb_max": abuse,
            "timeline": [
                {
                    "received_at": a.get("received_at"),
                    "layer": a.get("layer"),
                    "label": a.get("label"),
                    "src_ip": a.get("src_ip"),
                    "intent_signal": a.get("intent_signal"),
                }
                for a in evs
            ],
            "alert_ids": [a.get("id") for a in evs],
        })

    engagements.sort(key=lambda e: (e["threat_score"], e["last_seen"] or ""), reverse=True)
    return engagements
