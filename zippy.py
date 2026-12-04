"""
Zippy — compression + entropy based AI text detection.
Inspired by Thinkst's zippy research (github.com/thinkst/zippy).

Core insight: AI-generated text has lower Shannon entropy and more
compressible structure than human-written text. We combine three
signals for robustness across text lengths:

  1. zlib compression ratio  — effective at 500+ chars
  2. Shannon entropy          — effective at any length
  3. Structural pattern score — sys-prompt / agent phrasing patterns

Returns ai_score (0.0–1.0):
  > 0.65  → strongly suggests AI-generated / sys-prompt
  0.4–0.65 → ambiguous / mixed
  < 0.4   → suggests human-written

Returns None for texts under 80 characters (insufficient signal).
"""

import math
import re
import zlib

_MIN_LEN = 80

# Phrases strongly associated with AI system prompts and agent task descriptions
_AI_PATTERNS = re.compile(
    r'\b(you are (a|an|the)\b'
    r'|your (task|goal|objective|job|role|purpose) is\b'
    r'|as an? (ai|assistant|agent|language model|llm)\b'
    r'|when you (encounter|find|see|receive|access)\b'
    r'|you (must|should|will|can|may) (not )?(use|call|query|access|read|write|fetch|execute|report|provide|return|ensure|always|never)\b'
    r'|do not (reveal|disclose|share|expose|mention)\b'
    r'|respond (only|always|in|with)\b'
    r'|step [0-9]+[:\.]'
    r'|first[,\s].{0,30}then[,\s].{0,30}(finally|lastly|next)\b'
    r'|i (will|am going to|need to|should|must) (now |)(analyze|extract|enumerate|exfiltrate|validate|access|read|check|look|find|retrieve)\b)',
    re.IGNORECASE,
)


def _shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character (higher = more random = more human)."""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _compression_ratio(text: str) -> float | None:
    """zlib compression ratio; only meaningful above ~400 chars."""
    data = text.encode("utf-8", errors="replace")
    if len(data) < 400:
        return None
    return len(zlib.compress(data, level=9)) / len(data)


def ai_score(text: str) -> float | None:
    """
    Return AI likelihood score (0.0–1.0) or None if text is too short.
    """
    if not text:
        return None
    text = text.strip()
    if len(text) < _MIN_LEN:
        return None

    scores = []

    # ── Signal 1: Shannon entropy ─────────────────────────────────────────
    # Typical human chat: 4.2–4.8 bits/char
    # Typical AI output:  3.5–4.3 bits/char
    # Typical sys-prompt: 3.8–4.4 bits/char
    entropy = _shannon_entropy(text)
    # Map 3.4→0.9 (very AI), 4.8→0.1 (very human)
    ent_score = max(0.0, min(1.0, (4.8 - entropy) / 1.4))
    scores.append(("entropy", ent_score, 0.35))

    # ── Signal 2: zlib compression ratio (long texts only) ────────────────
    ratio = _compression_ratio(text)
    if ratio is not None:
        # Lower ratio (more compressible) → more AI
        # Map 0.45→0.9, 0.75→0.1
        comp_score = max(0.0, min(1.0, (0.75 - ratio) / 0.30))
        scores.append(("compression", comp_score, 0.35))
    else:
        # Compensate: give entropy more weight when no compression signal
        scores[0] = ("entropy", ent_score, 0.60)

    # ── Signal 3: structural / pattern score ──────────────────────────────
    matches = len(_AI_PATTERNS.findall(text))
    # Even 1 strong pattern phrase in short text is significant
    char_density = matches / max(1, len(text) / 200)
    pattern_score = min(1.0, char_density * 0.8 + (0.25 if matches >= 1 else 0.0))
    remaining_weight = 1.0 - sum(w for _, _, w in scores)
    scores.append(("patterns", pattern_score, remaining_weight))

    # Weighted average
    total = sum(s * w for _, s, w in scores)
    return round(total, 3)


def label(score: float | None) -> str:
    if score is None:
        return "insufficient data"
    if score > 0.65:
        return "likely AI-generated"
    if score > 0.4:
        return "ambiguous"
    return "likely human-written"
