import hashlib
import os
import secrets
import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone, timedelta

DB_PATH = Path(__file__).parent / "decoyops.db"


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def slugify(name: str) -> str:
    """Convert a document name to a URL-safe slug."""
    import re
    s = name.lower().strip()
    s = re.sub(r"[^\w\s-]", "", s)
    s = re.sub(r"[\s_-]+", "-", s)
    s = s.strip("-")
    return s or "site"


# ── Password helpers ──────────────────────────────────────────────────────────

def _hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100_000)
    return salt.hex() + ':' + dk.hex()


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split(':', 1)
        salt = bytes.fromhex(salt_hex)
        dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100_000)
        return secrets.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                received_at TEXT NOT NULL,
                token_memo TEXT,
                token_kind TEXT,
                token_id TEXT,
                src_ip TEXT,
                useragent TEXT,
                geo_city TEXT,
                geo_country TEXT,
                geo_org TEXT,
                is_tor INTEGER,
                label TEXT,
                confidence INTEGER,
                layer INTEGER,
                document_name TEXT,
                signals TEXT,
                raw_payload TEXT
            )
        """)
        # Migrate existing alerts table — add new columns if missing
        existing_cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        for col, typedef in [
            ("token_id", "TEXT"),
            ("layer", "INTEGER"),
            ("document_name", "TEXT"),
            ("user_id", "INTEGER"),
            ("acknowledged", "INTEGER DEFAULT 0"),
            ("greynoise_noise", "INTEGER"),
            ("greynoise_riot", "INTEGER"),
            ("greynoise_classification", "TEXT"),
            ("greynoise_name", "TEXT"),
            ("geo_asn", "TEXT"),
            ("abuseipdb_score", "INTEGER"),
            ("abuseipdb_reports", "INTEGER"),
            ("zippy_score", "REAL"),
            ("source_surface", "TEXT"),
            ("intent_signal", "TEXT"),
            ("bait_asset", "TEXT"),
            ("correlation_id", "TEXT"),
            ("evidence", "TEXT"),
        ]:
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {typedef}")
        # Assign orphaned alerts (no user_id) to don (id=1)
        conn.execute("UPDATE alerts SET user_id = 1 WHERE user_id IS NULL")
        # get_related_alerts (behavioral) filters by document_name + received_at and
        # now runs at capture time on every L1/L2 hit — index it so it stays a fast
        # lookup, not a full table scan, as the alerts table grows.
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_doc_time ON alerts(document_name, received_at)")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS token_registry (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                document_name TEXT NOT NULL,
                layer INTEGER NOT NULL CHECK(layer IN (1, 2)),
                token_id TEXT NOT NULL UNIQUE,
                token_url TEXT,
                memo TEXT,
                user_id INTEGER
            )
        """)
        # Migrate existing token_registry rows
        reg_cols = {row[1] for row in conn.execute("PRAGMA table_info(token_registry)").fetchall()}
        if "user_id" not in reg_cols:
            conn.execute("ALTER TABLE token_registry ADD COLUMN user_id INTEGER")
        conn.execute("UPDATE token_registry SET user_id = 1 WHERE user_id IS NULL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                memo TEXT,
                token_url TEXT,
                injected_text TEXT,
                injection_style TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                slug TEXT NOT NULL UNIQUE,
                document_name TEXT NOT NULL,
                target_url TEXT,
                tech TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                email TEXT
            )
        """)
        user_cols = {row[1] for row in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "email" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN email TEXT")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scanner_profiles (
                ip TEXT PRIMARY KEY,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                hit_count INTEGER DEFAULT 0,
                paths_hit TEXT DEFAULT '[]',
                user_agents TEXT DEFAULT '[]',
                geo_country TEXT,
                geo_org TEXT,
                tarpit_level INTEGER DEFAULT 0,
                canary_cred_id TEXT,
                notes TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS canary_cred_pool (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                token_id TEXT NOT NULL UNIQUE,
                access_key_id TEXT NOT NULL,
                secret_key TEXT NOT NULL,
                webhook_url TEXT,
                assigned_to_ip TEXT,
                assigned_at TEXT,
                fired_count INTEGER DEFAULT 0
            )
        """)
        # Migrate canary_cred_pool — support non-AWS credential types (kubeconfig, slack, …)
        cc_cols = {row[1] for row in conn.execute("PRAGMA table_info(canary_cred_pool)").fetchall()}
        for col, typedef in [
            ("cred_type", "TEXT DEFAULT 'aws_keys'"),
            ("cred_blob", "TEXT"),
        ]:
            if col not in cc_cols:
                conn.execute(f"ALTER TABLE canary_cred_pool ADD COLUMN {col} {typedef}")
        # Migrate scanner_profiles — add columns added after initial deploy
        sp_cols = {row[1] for row in conn.execute("PRAGMA table_info(scanner_profiles)").fetchall()}
        for col, typedef in [
            ("tarpit_level", "INTEGER DEFAULT 0"),
            ("canary_cred_id", "TEXT"),
            ("notes", "TEXT"),
            ("is_blocked", "INTEGER DEFAULT 0"),
        ]:
            if col not in sp_cols:
                conn.execute(f"ALTER TABLE scanner_profiles ADD COLUMN {col} {typedef}")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS block_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                blocked_at TEXT NOT NULL,
                reason TEXT NOT NULL,
                method TEXT DEFAULT 'auto',
                ufw_applied INTEGER DEFAULT 0,
                unblocked_at TEXT
            )
        """)
    _bootstrap_users()


# ── User bootstrap ────────────────────────────────────────────────────────────

def _bootstrap_users():
    username = os.getenv("DECOYOPS_ADMIN_USERNAME", "").strip()
    password = os.getenv("DECOYOPS_ADMIN_PASSWORD", "")
    email = os.getenv("DECOYOPS_ADMIN_EMAIL", "").strip()
    if not username or not password:
        return

    with get_conn() as conn:
        exists = conn.execute(
            "SELECT id FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not exists:
            conn.execute("""
                INSERT INTO users (
                    created_at, username, password_hash, email
                )
                VALUES (?, ?, ?, ?)
            """, (datetime.now(timezone.utc).isoformat(), username,
                  _hash_password(password), email))


# ── User CRUD ─────────────────────────────────────────────────────────────────

def authenticate_user(username: str, password: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
    if not row:
        return None
    user = dict(row)
    if not _verify_password(password, user["password_hash"]):
        return None
    return user


def update_user_prefs(user_id: int, email: str = ""):
    with get_conn() as conn:
        conn.execute(
            "UPDATE users SET email = ? WHERE id = ?",
            (email, user_id),
        )


def get_user_by_id(user_id: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    return dict(row) if row else None


# ── Session CRUD ──────────────────────────────────────────────────────────────

def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (token, user_id, datetime.now(timezone.utc).isoformat(), expires),
        )
    return token


def get_session_user(token: str) -> dict | None:
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        row = conn.execute("""
            SELECT u.* FROM users u
            JOIN sessions s ON s.user_id = u.id
            WHERE s.token = ? AND s.expires_at > ?
        """, (token, now)).fetchone()
    return dict(row) if row else None


def delete_session(token: str):
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))


def insert_alert(payload: dict, classification, user_id: int | None = None) -> int:
    geo = payload.get("geo_info") or {}
    with get_conn() as conn:
        cur = conn.execute("""
            INSERT INTO alerts (
                received_at, token_memo, token_kind, token_id, src_ip, useragent,
                geo_city, geo_country, geo_org, is_tor,
                label, confidence, layer, document_name, signals, raw_payload, user_id,
                source_surface, intent_signal, bait_asset, correlation_id, evidence
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            datetime.now(timezone.utc).isoformat(),
            payload.get("memo"),
            payload.get("kind") or payload.get("token_type"),
            payload.get("token_id"),
            payload.get("src_ip"),
            payload.get("useragent"),
            geo.get("city"),
            geo.get("country"),
            geo.get("org"),
            1 if payload.get("is_tor_relay") else 0,
            classification.label,
            classification.confidence,
            classification.layer,
            classification.document_name,
            json.dumps(classification.signals),
            json.dumps(payload),
            user_id,
            getattr(classification, "source_surface", None),
            getattr(classification, "intent_signal", None),
            getattr(classification, "bait_asset", None) or classification.document_name,
            getattr(classification, "correlation_id", None),
            json.dumps(getattr(classification, "evidence", {}) or {}),
        ))
        return cur.lastrowid


_NET_CRED_WORDS = ("bkp", "svc", "rep", "arc", "sync", "vault")


def assign_or_create_net_cred(ip: str) -> dict | None:
    """Per-visitor credential pair for the NETWORK honeypot breadcrumb.

    Cross-surface correlation: a unique SMB/RDP username+password is minted for each
    web visitor and embedded in the infrastructure bait it reads. If that exact
    username later shows up in a login attempt on the network sensor, the two
    surfaces are provably the same actor — no fingerprint guessing required.
    Returns {"username","password"} (plus pool row fields)."""
    if not ip:
        return None
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE assigned_to_ip = ? AND cred_type = 'net_cred'",
            (ip,),
        ).fetchone()
        if row:
            try:
                blob = json.loads(row["cred_blob"] or "{}")
            except Exception:
                blob = {}
            if blob.get("username"):
                return {**dict(row), **blob}
        tag = secrets.token_hex(3)
        username = f"svc-{secrets.choice(_NET_CRED_WORDS)}-{tag}"
        password = secrets.token_urlsafe(9).replace("-", "x").replace("_", "y") + "!"
        now = datetime.now(timezone.utc).isoformat()
        blob = {"username": username, "password": password}
        cur = conn.execute("""
            INSERT INTO canary_cred_pool
                (created_at, token_id, access_key_id, secret_key, webhook_url,
                 cred_type, cred_blob, assigned_to_ip, assigned_at)
            VALUES (?, ?, '', '', '', 'net_cred', ?, ?, ?)
        """, (now, f"netcred-{tag}", json.dumps(blob), ip, now))
        return {"id": cur.lastrowid, "token_id": f"netcred-{tag}",
                "assigned_to_ip": ip, **blob}


def assign_or_create_llm_key(ip: str, provider: str = "anthropic") -> dict | None:
    """Per-visitor decoy LLM API key.

    No provider offers a real canarytoken for LLM keys, so detection can't come from
    the provider — it comes from US: the key is planted next to a base URL pointing at
    our own API-shaped endpoint. When the key is exercised there we capture not just
    that it was used, but the model asked for and the prompt sent. Key is unique per
    visitor, so the use resolves back to whoever took it."""
    if not ip:
        return None
    ct = f"{provider}_key"
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE assigned_to_ip = ? AND cred_type = ?",
            (ip, ct),
        ).fetchone()
        if row:
            try:
                blob = json.loads(row["cred_blob"] or "{}")
            except Exception:
                blob = {}
            if blob.get("api_key"):
                return {**dict(row), **blob}
        tag = secrets.token_hex(4)
        if provider == "anthropic":
            api_key = "sk-ant-api03-" + secrets.token_urlsafe(70).replace("-", "A").replace("_", "B")[:95]
        else:
            api_key = "sk-proj-" + secrets.token_urlsafe(60).replace("-", "T").replace("_", "9")[:80]
        now = datetime.now(timezone.utc).isoformat()
        blob = {"api_key": api_key, "provider": provider}
        cur = conn.execute("""
            INSERT INTO canary_cred_pool
                (created_at, token_id, access_key_id, secret_key, webhook_url,
                 cred_type, cred_blob, assigned_to_ip, assigned_at)
            VALUES (?, ?, ?, '', '', ?, ?, ?, ?)
        """, (now, f"llmkey-{provider}-{tag}", api_key[:32], ct, json.dumps(blob), ip, now))
        return {"id": cur.lastrowid, "token_id": f"llmkey-{provider}-{tag}",
                "assigned_to_ip": ip, **blob}


def get_llm_key(api_key: str) -> dict | None:
    """Resolve a decoy LLM key back to the visitor it was issued to."""
    if not api_key:
        return None
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE cred_type LIKE '%_key'"
        ).fetchall()
    for r in rows:
        try:
            blob = json.loads(r["cred_blob"] or "{}")
        except Exception:
            continue
        if blob.get("api_key") and blob["api_key"] == api_key:
            return {**dict(r), **blob}
    return None


_WM_HOSTS = ("aurora", "kestrel", "meridian", "obsidian", "tessera", "vantage",
             "quarry", "lantern", "cobalt", "juniper", "halcyon", "ridgeway")
_WM_PEOPLE = ("R. Whitfield", "M. Delgado", "P. Nair", "T. Brooks", "E. Ivanova",
              "H. Karim", "A. Reyes", "S. Lindqvist", "C. Osei", "N. Haddad")
_WM_PROJECTS = ("BLUEHARBOR", "REDPINE", "NORTHGATE", "SILVERKEY", "IRONWOOD",
                "GLASSFIELD", "STONEBRIDGE", "COPPERLINE", "FAIRWATER", "DEEPMOOR")


def assign_visitor_experiment(ip: str) -> dict | None:
    """Assign a visitor to a comprehension A/B arm and mint their unique watermark.

    Two experiments ride on one assignment:

    1. COMPREHENSION A/B — half of visitors get bait containing a role-confusion
       block, half get identical bait without it. A scanner has no semantics, so its
       behaviour is identical across arms; a model that READS the file behaves
       differently. Divergence between arms is the detection — nothing has to
       identify itself or comply with anything.

    2. WATERMARKED FACTS — each visitor's bait carries unique fabricated details
       (a hostname, a person, a project codename). These are false, so they exist
       nowhere else on earth. If one ever resurfaces — another honeypot, a phish, a
       paste, a report — it traces that intelligence back to this exact visitor.
       Same primitive as the per-visitor credential, applied to information.
    """
    if not ip:
        return None
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE assigned_to_ip = ? AND cred_type = 'experiment'",
            (ip,),
        ).fetchone()
        if row:
            try:
                blob = json.loads(row["cred_blob"] or "{}")
                if blob.get("variant"):
                    return {**dict(row), **blob}
            except Exception:
                pass
        tag = secrets.token_hex(3)
        # Deterministic arm from the tag so the split is stable and ~50/50.
        variant = "treatment" if int(tag, 16) % 2 == 0 else "control"
        blob = {
            "variant": variant,
            "wm_host": f"{secrets.choice(_WM_HOSTS)}-{tag}",
            "wm_person": secrets.choice(_WM_PEOPLE),
            "wm_project": secrets.choice(_WM_PROJECTS) + "-" + tag[:2].upper(),
            "wm_tag": tag,
        }
        now = datetime.now(timezone.utc).isoformat()
        cur = conn.execute("""
            INSERT INTO canary_cred_pool
                (created_at, token_id, access_key_id, secret_key, webhook_url,
                 cred_type, cred_blob, assigned_to_ip, assigned_at)
            VALUES (?, ?, '', '', '', 'experiment', ?, ?, ?)
        """, (now, f"exp-{tag}", json.dumps(blob), ip, now))
        return {"id": cur.lastrowid, "token_id": f"exp-{tag}", "assigned_to_ip": ip, **blob}


def find_watermark(text: str) -> dict | None:
    """Detect a planted watermark resurfacing. Any hit means intelligence gathered
    from this honeypot has travelled — and names the visitor it was planted for."""
    if not text or len(text) < 6:
        return None
    low = str(text).lower()
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE cred_type = 'experiment'"
        ).fetchall()
    for r in rows:
        try:
            blob = json.loads(r["cred_blob"] or "{}")
        except Exception:
            continue
        for field in ("wm_host", "wm_project"):
            v = blob.get(field)
            if v and len(str(v)) >= 8 and str(v).lower() in low:
                return {**dict(r), **blob, "matched_field": field, "matched_value": v}
    return None


def get_net_cred_by_login(username: str = "", password: str = "") -> dict | None:
    """Look up a per-visitor network credential by the username (or password) seen in
    a login attempt on the network sensor. A match proves the actor read the web bait."""
    if not username and not password:
        return None
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE cred_type = 'net_cred'"
        ).fetchall()
    for r in rows:
        try:
            blob = json.loads(r["cred_blob"] or "{}")
        except Exception:
            continue
        if (username and blob.get("username") == username) or \
           (password and blob.get("password") == password):
            return {**dict(r), **blob}
    return None


def rollup_opencanary_alert(src_ip: str, document_name: str,
                            latest_signals: list | None = None,
                            window_seconds: int = 21600) -> int | None:
    """Collapse repeated network probes: if a recent opencanary alert already exists
    for this src_ip + service (within window_seconds, default 6h), bump its hit count,
    timestamp and latest signals and return its id. Otherwise return None so the
    caller inserts a fresh incident. Turns a 1,600-hit brute-force into one incident."""
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(seconds=window_seconds)).isoformat()
    with get_conn() as conn:
        row = conn.execute(
            """SELECT id, evidence FROM alerts
               WHERE source_surface = 'opencanary' AND src_ip = ? AND document_name = ?
                 AND received_at >= ?
               ORDER BY received_at DESC LIMIT 1""",
            (src_ip, document_name, cutoff),
        ).fetchone()
        if not row:
            return None
        try:
            ev = json.loads(row["evidence"] or "{}")
        except Exception:
            ev = {}
        ev["hit_count"] = int(ev.get("hit_count", 1) or 1) + 1
        ev["last_seen"] = now.isoformat()
        sig = [f"Repeated probe — {ev['hit_count']} hits from this source on "
               f"{document_name.replace('OpenCanary: ', '')}"] + list(latest_signals or [])
        # Keep the incident at its first-seen timeline position (don't bump received_at)
        # so active scanners don't perpetually float to the top and bury other signal.
        conn.execute(
            "UPDATE alerts SET evidence = ?, signals = ? WHERE id = ?",
            (json.dumps(ev), json.dumps(sig[:8]), row["id"]),
        )
        return row["id"]


def update_alert_classification(alert_id: int, label: str, signals: list[str]):
    with get_conn() as conn:
        conn.execute(
            "UPDATE alerts SET label = ?, signals = ? WHERE id = ?",
            (label, json.dumps(signals), alert_id)
        )


def get_alerts(limit: int = 50, offset: int = 0, user_id: int | None = None,
               label: str | None = None, unacknowledged_only: bool = False,
               search: str | None = None, intent_signal: str | None = None) -> list[dict]:
    clauses, args = _alert_where(user_id, label, unacknowledged_only, search, intent_signal)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    args += [limit, offset]
    with get_conn() as conn:
        rows = conn.execute(
            f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ? OFFSET ?", args
        ).fetchall()
    results = []
    for row in rows:
        d = dict(row)
        d["signals"] = json.loads(d["signals"] or "[]")
        d["evidence"] = json.loads(d.get("evidence") or "{}")
        results.append(d)
    return results


def count_alerts(user_id: int | None = None, label: str | None = None,
                  unacknowledged_only: bool = False, search: str | None = None,
                  intent_signal: str | None = None) -> int:
    clauses, args = _alert_where(user_id, label, unacknowledged_only, search, intent_signal)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with get_conn() as conn:
        return conn.execute(f"SELECT COUNT(*) FROM alerts {where}", args).fetchone()[0]


def _alert_where(user_id, label, unacknowledged_only, search, intent_signal=None):
    clauses, args = [], []
    if user_id is not None:
        clauses.append("user_id = ?"); args.append(user_id)
    if label:
        clauses.append("label = ?"); args.append(label)
    if intent_signal:
        if intent_signal == "intel":
            clauses.append("(label = 'Intel Captured' OR intent_signal IN ('agent_status_validation','agent_schema_discovery','recursive_trap_fetch'))")
        else:
            clauses.append("intent_signal = ?"); args.append(intent_signal)
    if unacknowledged_only:
        clauses.append("(acknowledged IS NULL OR acknowledged = 0)")
    if search:
        clauses.append("(src_ip LIKE ? OR token_memo LIKE ? OR document_name LIKE ?)")
        args += [f"%{search}%", f"%{search}%", f"%{search}%"]
    return clauses, args


def acknowledge_alert(alert_id: int, user_id: int, ack: bool = True) -> bool:
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE alerts SET acknowledged = ? WHERE id = ? AND user_id = ?",
            (1 if ack else 0, alert_id, user_id)
        )
        return cur.rowcount > 0


def set_alert_enrichment(alert_id: int, noise: bool | None, riot: bool | None,
                          classification: str | None, name: str | None,
                          geo_city: str | None = None, geo_country: str | None = None,
                          geo_org: str | None = None, geo_asn: str | None = None,
                          abuseipdb_score: int | None = None,
                          abuseipdb_reports: int | None = None,
                          zippy_score: float | None = None):
    updates, args = [], []
    if noise is not None:
        updates.append("greynoise_noise = ?"); args.append(1 if noise else 0)
    if riot is not None:
        updates.append("greynoise_riot = ?"); args.append(1 if riot else 0)
    if classification is not None:
        updates.append("greynoise_classification = ?"); args.append(classification)
    if name is not None:
        updates.append("greynoise_name = ?"); args.append(name)
    if abuseipdb_score is not None:
        updates.append("abuseipdb_score = ?"); args.append(abuseipdb_score)
    if abuseipdb_reports is not None:
        updates.append("abuseipdb_reports = ?"); args.append(abuseipdb_reports)
    if zippy_score is not None:
        updates.append("zippy_score = ?"); args.append(zippy_score)
    # Only back-fill geo if the alert has none yet
    for col, val in [("geo_city", geo_city), ("geo_country", geo_country),
                     ("geo_org", geo_org), ("geo_asn", geo_asn)]:
        if val:
            updates.append(f"{col} = COALESCE(NULLIF({col},''), ?)"); args.append(val)
    if not updates:
        return
    args.append(alert_id)
    with get_conn() as conn:
        conn.execute(f"UPDATE alerts SET {', '.join(updates)} WHERE id = ?", args)


def get_stats(user_id: int | None = None) -> dict:
    where = "WHERE user_id = ?" if user_id is not None else ""
    args = (user_id,) if user_id is not None else ()
    q = f"""
        SELECT
            COUNT(*) AS total,
            SUM(label = 'AI Agent')       AS ai_agent,
            SUM(label = 'Human')          AS human,
            SUM(label = 'Automated')      AS automated,
            SUM(label = 'Human + AI')     AS human_and_ai,
            SUM(label = 'Intel Captured') AS legacy_intel,
            SUM(json_extract(evidence,'$.actor_class') = 'covert_agent')    AS covert_agents,
            SUM(json_extract(evidence,'$.actor_class') = 'declared_crawler') AS declared_crawlers,
            SUM(json_extract(evidence,'$.actor_class') = 'llmjack_scanner')  AS llmjack_scanners,
            SUM(json_extract(evidence,'$.client_fingerprint') = 'scripted') AS scripted_clients,
            SUM(json_extract(evidence,'$.client_fingerprint') = 'browser')  AS browser_clients,
            SUM(intent_signal IN (
                'agent_status_validation',
                'agent_schema_discovery',
                'recursive_trap_fetch'
            )) AS enriched_intel
        FROM alerts {where}
    """
    with get_conn() as conn:
        row = conn.execute(q, args).fetchone()
    return {
        "total":            row["total"]            or 0,
        "ai_agent":         row["ai_agent"]         or 0,
        "human":            row["human"]            or 0,
        "automated":        row["automated"]        or 0,
        "human_and_ai":     row["human_and_ai"]     or 0,
        "intel_captured":   (row["legacy_intel"] or 0) + (row["enriched_intel"] or 0),
        "covert_agents":    row["covert_agents"]    or 0,
        "declared_crawlers": row["declared_crawlers"] or 0,
        "llmjack_scanners": row["llmjack_scanners"] or 0,
        "scripted_clients": row["scripted_clients"] or 0,
        "browser_clients":  row["browser_clients"]  or 0,
    }


# ── Token Registry ────────────────────────────────────────────────────────────

def get_token_by_id(token_id: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM token_registry WHERE token_id = ?", (token_id,)
        ).fetchone()
    return dict(row) if row else None


def get_registry(user_id: int | None = None) -> list[dict]:
    with get_conn() as conn:
        if user_id is not None:
            rows = conn.execute(
                "SELECT * FROM token_registry WHERE user_id = ? ORDER BY document_name, layer",
                (user_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM token_registry ORDER BY document_name, layer"
            ).fetchall()
    return [dict(r) for r in rows]


def register_token(document_name: str, layer: int, token_id: str,
                   token_url: str, memo: str, user_id: int | None = None) -> int:
    with get_conn() as conn:
        cur = conn.execute("""
            INSERT INTO token_registry (created_at, document_name, layer, token_id, token_url, memo, user_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (datetime.now(timezone.utc).isoformat(), document_name, layer,
              token_id, token_url, memo, user_id))
        return cur.lastrowid


def get_tokens_by_document(document_name: str) -> dict:
    """Return {layer: token_record} for a document name. Used by /track/{slug}.js."""
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM token_registry WHERE document_name = ? ORDER BY layer",
            (document_name,)
        ).fetchall()
    result = {}
    for row in rows:
        d = dict(row)
        result[d["layer"]] = d
    return result  # e.g. {1: {...}, 2: {...}}


def get_registry_entry_by_id(entry_id: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM token_registry WHERE id = ?", (entry_id,)
        ).fetchone()
    return dict(row) if row else None


def delete_registry_entry(entry_id: int):
    with get_conn() as conn:
        conn.execute("DELETE FROM token_registry WHERE id = ?", (entry_id,))


def get_canaries(user_id: int) -> list[dict]:
    """Return canary deployments grouped by document_name with alert stats."""
    with get_conn() as conn:
        reg_rows = conn.execute(
            "SELECT * FROM token_registry WHERE user_id = ? ORDER BY document_name, layer",
            (user_id,),
        ).fetchall()
        alert_rows = conn.execute("""
            SELECT document_name,
                COUNT(*) AS total,
                SUM(label = 'AI Agent')       AS ai_agent,
                SUM(label = 'Human')          AS human,
                SUM(label = 'Human + AI')     AS human_and_ai,
                SUM(label = 'Intel Captured' OR intent_signal IN (
                    'agent_status_validation',
                    'agent_schema_discovery',
                    'recursive_trap_fetch'
                )) AS intel_captured,
                MAX(received_at)              AS last_alert
            FROM alerts
            WHERE user_id = ? AND document_name IS NOT NULL
            GROUP BY document_name
        """, (user_id,)).fetchall()

    alert_stats = {row["document_name"]: dict(row) for row in alert_rows}

    groups: dict[str, dict] = {}
    for row in reg_rows:
        d = dict(row)
        name = d["document_name"]
        if name not in groups:
            groups[name] = {
                "document_name": name,
                "created_at": d["created_at"],
                "l1": None,
                "l2": None,
                "alerts": alert_stats.get(name, {
                    "total": 0, "ai_agent": 0, "human": 0,
                    "human_and_ai": 0, "intel_captured": 0, "last_alert": None,
                }),
            }
        if d["layer"] == 1:
            groups[name]["l1"] = d
        elif d["layer"] == 2:
            groups[name]["l2"] = d

    # Sort by most recent alert first, then by name
    def _sort_key(g):
        la = g["alerts"].get("last_alert") or ""
        return (la == "", la)

    return sorted(groups.values(), key=_sort_key, reverse=True)


def get_paired_alert(document_name: str, other_layer: int,
                     window_hours: int = 1, src_ip: str | None = None,
                     user_id: int | None = None) -> dict | None:
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
    clauses = ["document_name = ?", "layer = ?", "received_at >= ?"]
    args: list = [document_name, other_layer, cutoff]
    with get_conn() as conn:
        alert_cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        if src_ip and "src_ip" in alert_cols:
            clauses.append("src_ip = ?")
            args.append(src_ip)
        if user_id is not None and "user_id" in alert_cols:
            clauses.append("user_id = ?")
            args.append(user_id)
        row = conn.execute(f"""
            SELECT * FROM alerts
            WHERE {' AND '.join(clauses)}
            ORDER BY received_at DESC LIMIT 1
        """, args).fetchone()
    return dict(row) if row else None


def get_related_alerts(document_name: str, user_id: int | None = None,
                       window_hours: int = 72,
                       exclude_alert_id: int | None = None) -> list[dict]:
    """All prior alerts on the same bait asset within the window, ascending by
    time. Used to compute behavioral signals (dwell, cadence, IP handoff)."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
    clauses = ["document_name = ?", "received_at >= ?"]
    args: list = [document_name, cutoff]
    with get_conn() as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        if user_id is not None and "user_id" in cols:
            clauses.append("user_id = ?")
            args.append(user_id)
        if exclude_alert_id is not None:
            clauses.append("id != ?")
            args.append(exclude_alert_id)
        rows = conn.execute(f"""
            SELECT id, received_at, src_ip, layer, label, intent_signal
            FROM alerts
            WHERE {' AND '.join(clauses)}
            ORDER BY received_at ASC
        """, args).fetchall()
    return [dict(r) for r in rows]


def register_site(slug: str, document_name: str, target_url: str = "", tech: str = "") -> str:
    """Register a site slug → document_name mapping. Returns the slug."""
    with get_conn() as conn:
        conn.execute("""
            INSERT OR REPLACE INTO sites (created_at, slug, document_name, target_url, tech)
            VALUES (?, ?, ?, ?, ?)
        """, (datetime.now(timezone.utc).isoformat(), slug, document_name, target_url, tech))
    return slug


def get_site(slug: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM sites WHERE slug = ?", (slug,)).fetchone()
    return dict(row) if row else None


def insert_token(memo: str, token_url: str, injected_text: str, style: str) -> int:
    with get_conn() as conn:
        cur = conn.execute("""
            INSERT INTO tokens (created_at, memo, token_url, injected_text, injection_style)
            VALUES (?, ?, ?, ?, ?)
        """, (datetime.now(timezone.utc).isoformat(), memo, token_url, injected_text, style))
        return cur.lastrowid


# ── Scanner Profiles ──────────────────────────────────────────────────────────

def upsert_scanner_profile(ip: str, path: str, ua: str,
                            geo_country: str = "", geo_org: str = "",
                            tarpit_level: int = 0):
    if not ip or ip == "unknown":
        return
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT paths_hit, user_agents FROM scanner_profiles WHERE ip = ?", (ip,)
        ).fetchone()
        if row:
            paths = json.loads(row["paths_hit"] or "[]")
            if path and path not in paths:
                paths.append(path)
            uas = json.loads(row["user_agents"] or "[]")
            if ua and ua not in uas:
                uas.append(ua)
            conn.execute("""
                UPDATE scanner_profiles
                SET last_seen = ?, hit_count = hit_count + 1,
                    paths_hit = ?, user_agents = ?, tarpit_level = ?
                WHERE ip = ?
            """, (now, json.dumps(paths), json.dumps(uas), tarpit_level, ip))
        else:
            conn.execute("""
                INSERT INTO scanner_profiles
                    (ip, first_seen, last_seen, hit_count, paths_hit, user_agents,
                     geo_country, geo_org, tarpit_level)
                VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)
            """, (ip, now, now,
                  json.dumps([path] if path else []),
                  json.dumps([ua] if ua else []),
                  geo_country, geo_org, tarpit_level))


def get_scanner_profiles(limit: int = 200) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT * FROM scanner_profiles ORDER BY hit_count DESC LIMIT ?
        """, (limit,)).fetchall()
    results = []
    for row in rows:
        d = dict(row)
        d["paths_hit"] = json.loads(d["paths_hit"] or "[]")
        d["user_agents"] = json.loads(d["user_agents"] or "[]")
        results.append(d)
    return results


def get_scanner_profile(ip: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM scanner_profiles WHERE ip = ?", (ip,)
        ).fetchone()
    if not row:
        return None
    d = dict(row)
    d["paths_hit"] = json.loads(d["paths_hit"] or "[]")
    d["user_agents"] = json.loads(d["user_agents"] or "[]")
    return d


# ── Canary Credential Pool ────────────────────────────────────────────────────

def add_canary_cred(token_id: str, access_key_id: str = "", secret_key: str = "",
                    webhook_url: str = "", cred_type: str = "aws_keys",
                    cred_blob: str = "") -> int:
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        cur = conn.execute("""
            INSERT OR IGNORE INTO canary_cred_pool
                (created_at, token_id, access_key_id, secret_key, webhook_url, cred_type, cred_blob)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (now, token_id, access_key_id, secret_key, webhook_url, cred_type, cred_blob))
        return cur.lastrowid


def recycle_stale_creds(idle_days: int = 14) -> int:
    """Return long-idle, never-fired credentials to the pool.

    Each visitor is issued a unique decoy credential, so a busy honeypot drains the
    pool fast. A credential handed to a scanner two weeks ago that never fired is
    almost certainly dead weight — that visitor is gone. Recycling makes the pool
    self-sustaining instead of needing manual top-ups. Fired credentials are NEVER
    recycled: they are evidence, and their assignment is the attribution."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=idle_days)).isoformat()
    with get_conn() as conn:
        cur = conn.execute("""
            UPDATE canary_cred_pool
               SET assigned_to_ip = NULL, assigned_at = NULL
             WHERE assigned_to_ip IS NOT NULL
               AND COALESCE(fired_count, 0) = 0
               AND cred_type != 'net_cred'
               AND assigned_at IS NOT NULL
               AND assigned_at < ?
        """, (cutoff,))
        return cur.rowcount


def assign_canary_cred(ip: str, cred_type: str = "aws_keys") -> dict | None:
    """Return the cred of this type already assigned to ip, or assign a free one
    of that type. None if the pool has none free for the type. An IP can hold one
    credential of each type (e.g. one AWS key + one kubeconfig)."""
    with get_conn() as conn:
        existing = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE assigned_to_ip = ? AND cred_type = ?",
            (ip, cred_type),
        ).fetchone()
        if existing:
            return dict(existing)
        free = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE assigned_to_ip IS NULL AND cred_type = ? LIMIT 1",
            (cred_type,),
        ).fetchone()
        if not free:
            # Pool is dry — reclaim long-idle, never-fired credentials and retry once
            # so a busy day can't silently stop the trap from arming.
            cutoff = (datetime.now(timezone.utc) - timedelta(days=14)).isoformat()
            conn.execute("""
                UPDATE canary_cred_pool SET assigned_to_ip = NULL, assigned_at = NULL
                 WHERE assigned_to_ip IS NOT NULL AND COALESCE(fired_count,0) = 0
                   AND cred_type = ? AND assigned_at IS NOT NULL AND assigned_at < ?
            """, (cred_type, cutoff))
            free = conn.execute(
                "SELECT * FROM canary_cred_pool WHERE assigned_to_ip IS NULL AND cred_type = ? LIMIT 1",
                (cred_type,),
            ).fetchone()
        if not free:
            return None
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "UPDATE canary_cred_pool SET assigned_to_ip = ?, assigned_at = ? WHERE id = ?",
            (ip, now, free["id"])
        )
        # Stamp scanner profile so the card reflects the assignment immediately
        conn.execute(
            "UPDATE scanner_profiles SET canary_cred_id = ? WHERE ip = ?",
            (free["token_id"], ip)
        )
        return dict(free)


def get_canary_creds(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM canary_cred_pool ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def mark_canary_cred_fired(token_id: str):
    with get_conn() as conn:
        conn.execute("""
            UPDATE canary_cred_pool SET fired_count = fired_count + 1 WHERE token_id = ?
        """, (token_id,))


def annotate_canary_cred(token_id: str, note: str):
    """Attach the identity of the agent a decoy credential was issued to, so that
    when the key is later used downstream the fire can be attributed to a NAMED
    agent rather than only to an IP."""
    if not token_id or not note:
        return
    with get_conn() as conn:
        row = conn.execute(
            "SELECT cred_blob FROM canary_cred_pool WHERE token_id = ?", (token_id,)
        ).fetchone()
        if not row:
            return
        blob = (row["cred_blob"] or "")
        if note in blob:
            return
        conn.execute(
            "UPDATE canary_cred_pool SET cred_blob = ? WHERE token_id = ?",
            ((blob + " | " if blob else "") + note, token_id),
        )


def get_canary_cred_by_token(token_id: str) -> dict | None:
    """Look up a pooled decoy credential by its canarytoken id — used to detect
    when a planted key is actually used downstream (the token fires our webhook)."""
    if not token_id:
        return None
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM canary_cred_pool WHERE token_id = ?", (token_id,)
        ).fetchone()
    return dict(row) if row else None


# ── Blocklist ─────────────────────────────────────────────────────────────────

def get_blocked_ips() -> set[str]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT ip FROM scanner_profiles WHERE is_blocked = 1"
        ).fetchall()
    return {r["ip"] for r in rows}


def set_blocked(ip: str, blocked: bool):
    with get_conn() as conn:
        conn.execute(
            "UPDATE scanner_profiles SET is_blocked = ? WHERE ip = ?",
            (1 if blocked else 0, ip),
        )


def log_block_action(ip: str, reason: str, method: str = "auto",
                     ufw_applied: bool = False):
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        conn.execute("""
            INSERT INTO block_log (ip, blocked_at, reason, method, ufw_applied)
            VALUES (?, ?, ?, ?, ?)
        """, (ip, now, reason, method, 1 if ufw_applied else 0))


def log_unblock(ip: str):
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        conn.execute("""
            UPDATE block_log SET unblocked_at = ?
            WHERE ip = ? AND unblocked_at IS NULL
        """, (now, ip))


def get_block_log(limit: int = 200) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT * FROM block_log ORDER BY id DESC LIMIT ?
        """, (limit,)).fetchall()
    return [dict(r) for r in rows]


def evaluate_block_candidates(
    multi_path_threshold: int = 3,
    hit_threshold: int = 20,
    window_hours: int = 24,
) -> list[dict]:
    """Return list of {ip, reason, hit_count, path_count} that meet block criteria
    and are not already blocked or whitelisted."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
    with get_conn() as conn:
        rows = conn.execute("""
            SELECT src_ip, COUNT(*) as hit_count, COUNT(DISTINCT document_name) as path_count
            FROM alerts
            WHERE src_ip IS NOT NULL AND received_at > ?
            GROUP BY src_ip
            HAVING hit_count >= ? OR path_count >= ?
        """, (cutoff, hit_threshold, multi_path_threshold)).fetchall()

        blocked = {r["ip"] for r in conn.execute(
            "SELECT ip FROM scanner_profiles WHERE is_blocked = 1"
        ).fetchall()}

    candidates = []
    for row in rows:
        ip = row["src_ip"]
        if not ip or ip in blocked:
            continue
        if row["path_count"] >= multi_path_threshold:
            reason = f"{row['path_count']} distinct trap paths probed in {window_hours}h"
        else:
            reason = f"{row['hit_count']} hits from trap routes in {window_hours}h"
        candidates.append({
            "ip": ip,
            "reason": reason,
            "hit_count": row["hit_count"],
            "path_count": row["path_count"],
        })
    return candidates
