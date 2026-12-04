import logging
import os
from typing import Any

import httpx

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv():
        return False

load_dotenv()

RESEND_API_KEY = os.getenv("RESEND_API_KEY", "")
RESEND_FROM = os.getenv("RESEND_FROM", os.getenv("SMTP_FROM", "alerts@decoyops.io"))

POSTHOG_PROJECT_API_KEY = os.getenv("POSTHOG_PROJECT_API_KEY", "")
POSTHOG_HOST = os.getenv("POSTHOG_HOST", "https://us.i.posthog.com").rstrip("/")

SENTRY_DSN = os.getenv("SENTRY_DSN", "")
SENTRY_ENVIRONMENT = os.getenv("SENTRY_ENVIRONMENT", os.getenv("APP_ENV", "production"))
SENTRY_TRACES_SAMPLE_RATE = float(os.getenv("SENTRY_TRACES_SAMPLE_RATE", "0") or 0)


def init_sentry() -> None:
    if not SENTRY_DSN:
        return
    try:
        import sentry_sdk
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.logging import LoggingIntegration

        sentry_sdk.init(
            dsn=SENTRY_DSN,
            environment=SENTRY_ENVIRONMENT,
            traces_sample_rate=SENTRY_TRACES_SAMPLE_RATE,
            integrations=[
                FastApiIntegration(),
                LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
            ],
        )
    except ImportError:
        logging.warning("SENTRY_DSN is set but sentry-sdk is not installed")
    except Exception as exc:
        logging.warning("Sentry initialization failed: %s", exc)


def send_alert_email_via_resend(
    to: str,
    subject: str,
    body: str,
) -> bool:
    if not RESEND_API_KEY:
        return False
    try:
        with httpx.Client(timeout=8) as client:
            res = client.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {RESEND_API_KEY}",
                    "Content-Type": "application/json",
                },
                json={
                    "from": RESEND_FROM,
                    "to": [to],
                    "subject": subject,
                    "text": body,
                },
            )
            res.raise_for_status()
        return True
    except Exception as exc:
        logging.warning("Resend email notification failed: %s", exc)
        return False


async def capture_product_event(
    event: str,
    distinct_id: str,
    properties: dict[str, Any] | None = None,
) -> None:
    if not POSTHOG_PROJECT_API_KEY:
        return
    try:
        async with httpx.AsyncClient(timeout=4) as client:
            await client.post(
                f"{POSTHOG_HOST}/capture/",
                json={
                    "api_key": POSTHOG_PROJECT_API_KEY,
                    "event": event,
                    "distinct_id": distinct_id,
                    "properties": properties or {},
                },
            )
    except Exception as exc:
        logging.debug("PostHog capture failed for %s: %s", event, exc)


def integration_status() -> dict[str, Any]:
    return {
        "github": {"decision": "adopt_now", "configured": True},
        "resend": {"decision": "adopt_now", "configured": bool(RESEND_API_KEY)},
        "sentry": {"decision": "adopt_now", "configured": bool(SENTRY_DSN)},
        "posthog": {"decision": "adopt_now", "configured": bool(POSTHOG_PROJECT_API_KEY)},
        "stripe": {
            "decision": "pilot_ready",
            "configured": bool(os.getenv("STRIPE_PAYMENT_LINK") or os.getenv("STRIPE_SECRET_KEY")),
        },
        "supabase": {
            "decision": "migrate_when_multi_tenant",
            "configured": bool(os.getenv("SUPABASE_URL") and os.getenv("SUPABASE_SERVICE_ROLE_KEY")),
        },
        "clerk": {
            "decision": "migrate_when_multi_tenant",
            "configured": bool(os.getenv("CLERK_SECRET_KEY")),
        },
        "vercel": {"decision": "defer", "configured": bool(os.getenv("VERCEL_PROJECT_ID"))},
        "pinecone": {"decision": "defer", "configured": bool(os.getenv("PINECONE_API_KEY"))},
    }
