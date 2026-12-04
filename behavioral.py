"""
Behavioral signal extraction.

Turns the *sequence* of events on a single bait asset into human-vs-AI
discriminators that deterministic token attribution can't see on its own:

  - dwell      time from the first touch on a bait to the current event
  - cadence    time since the immediately-preceding event
  - velocity   a coarse class derived from cadence
  - IP handoff the current actor's IP differs from earlier IPs on the same
               bait — direct evidence of a human→agent handoff (the operator
               browses from one IP, then hands the find to an agent running
               on different infra)

These are computed at capture time from prior alerts, so they cost one indexed
read and attach to the alert as extra signals + structured evidence.
"""

from datetime import datetime


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def _fmt(seconds: float | None) -> str:
    if seconds is None:
        return "?"
    if seconds < 1:
        return f"{int(seconds * 1000)}ms"
    if seconds < 90:
        return f"{seconds:.1f}s"
    if seconds < 5400:
        return f"{seconds / 60:.1f}m"
    return f"{seconds / 3600:.1f}h"


def velocity_class(seconds: float | None) -> str:
    """Coarse cadence bucket. Sub-5s follow-ups are effectively impossible for a
    human reading-then-acting; they indicate an autonomous tool chain."""
    if seconds is None:
        return "unknown"
    if seconds < 5:
        return "machine_instant"   # autonomous tool chain, no human in loop
    if seconds < 60:
        return "machine_fast"      # scripted / agentic
    if seconds < 1800:
        return "operator_paced"    # plausibly human-in-the-loop
    return "delayed"               # revisit / long-running campaign


def analyze(now_iso: str, current_ip: str, related: list[dict]) -> tuple[list[str], dict]:
    """
    related: prior alerts for the SAME bait asset (each a dict with at least
    received_at and src_ip), ascending by time, current event excluded.

    Returns (signals, evidence).
    """
    signals: list[str] = []
    evidence: dict = {}

    now = _parse(now_iso)
    timed = [(_parse(r.get("received_at")), r) for r in related]
    timed = [(t, r) for t, r in timed if t is not None]
    timed.sort(key=lambda x: x[0])

    if now and timed:
        earliest_t, _ = timed[0]
        latest_t, latest_r = timed[-1]
        dwell = (now - earliest_t).total_seconds()
        cadence = (now - latest_t).total_seconds()
        vclass = velocity_class(cadence)
        evidence["dwell_seconds"] = round(dwell, 2)
        evidence["cadence_seconds"] = round(cadence, 2)
        evidence["velocity_class"] = vclass
        evidence["prior_event_count"] = len(timed)
        signals.append(f"Behavioral dwell: {_fmt(dwell)} since first touch on this bait")
        signals.append(
            f"Behavioral cadence: {_fmt(cadence)} after "
            f"L{latest_r.get('layer') or '?'} event — {vclass}"
        )

    prior_ips = sorted({r.get("src_ip") for _, r in timed if r.get("src_ip")})
    evidence["prior_ips"] = prior_ips
    evidence["current_ip"] = current_ip
    if current_ip and prior_ips and current_ip not in prior_ips:
        evidence["ip_handoff"] = True
        shown = ", ".join(prior_ips[:3]) + ("…" if len(prior_ips) > 3 else "")
        signals.append(
            f"IP handoff: earlier access from {shown} → this beacon from "
            f"{current_ip} (human→agent handoff)"
        )
    elif current_ip and prior_ips:
        evidence["ip_handoff"] = False

    return signals, evidence
