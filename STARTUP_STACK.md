# DecoyOps Startup Stack

DecoyOps should stay narrow: detect AI-agent interaction with believable bait, capture high-value telemetry, and make that evidence easy to understand. The stack below supports that without turning the MVP into a platform migration project too early.

## Adopt Now

### GitHub

Use GitHub as the source of truth for code, issues, releases, and deployment reviews. The immediate value is operational discipline: private repository, protected `main`, pull requests for production changes, and a simple CI check that runs Python compilation and smoke tests.

Recommended next steps:

- Create a private GitHub organization/repository for DecoyOps.
- Require PR review before merging to `main`.
- Add branch protection and secret scanning.
- Add a GitHub Actions workflow for lint/compile/smoke tests.

### Resend

Use Resend for transactional email: alert notifications, invite emails, password reset flow later, and pilot onboarding. SMTP remains as a fallback, but Resend is easier to operate and monitor.

Implemented:

- `RESEND_API_KEY` and `RESEND_FROM` environment support.
- Alert notifications try Resend first, then fall back to SMTP.

### Sentry

Use Sentry for backend exceptions and production visibility. This is especially useful for webhook ingestion, remote deployments, and unexpected token provider responses.

Implemented:

- Optional `SENTRY_DSN`, `SENTRY_ENVIRONMENT`, and `SENTRY_TRACES_SAMPLE_RATE`.
- FastAPI/logging integration initializes automatically when configured.

### PostHog

Use PostHog for product analytics, not attacker telemetry. Track product usage events such as tokens created and alerts received. Keep attacker IPs, raw prompts, and canary secrets out of product analytics.

Implemented:

- Optional `POSTHOG_PROJECT_API_KEY` and `POSTHOG_HOST`.
- Optional `POSTHOG_PUBLIC_KEY` for browser-side landing page analytics.
- Backend product events for `canarytoken_created` and `alert_received`.
- Public site config placeholders for browser-side analytics.

## Pilot Ready

### Stripe

Use Stripe when DecoyOps is ready to sell pilots. Start with Stripe Payment Links or Checkout for a fixed pilot package instead of building subscription billing immediately.

Recommended first offer:

- $500-$2,000/month founder-led pilot.
- Includes setup help, one protected environment, and weekly telemetry review.
- Convert to self-serve tiers only after the activation workflow is proven.

## Migrate Later

### Supabase

Supabase is a good future backend once DecoyOps becomes multi-tenant and needs managed Postgres, backups, row-level security, and easier reporting. The current SQLite deployment is fine for an owner-operated MVP, but it should not be the long-term customer-data store.

Migration trigger:

- More than one paying customer.
- Need organization/team isolation.
- Need customer-owned alert retention policies.
- Need easier analytics/reporting over larger event volume.

### Clerk

Clerk is useful when DecoyOps needs polished customer auth, organizations, invitations, MFA, SSO, and account lifecycle flows. Until then, the current auth is enough for internal/founder use.

Migration trigger:

- External customer logins.
- Multiple users per customer.
- Enterprise pilot requiring SSO or stronger auth controls.

## Defer

### Vercel

Vercel is excellent for frontend apps, but DecoyOps currently depends on a FastAPI service, webhook ingestion, tarpit behavior, and many bait routes. Cloudflare Pages already serves the static marketing site well, and the VPS is still the right place for the trap backend.

Revisit Vercel if:

- The public site becomes a Next.js product app.
- A separate customer portal is built apart from trap infrastructure.

### Pinecone

Do not add Pinecone yet. DecoyOps does not need vector search until it has enough alerts, captured prompts, and analyst notes to justify semantic clustering or retrieval.

Revisit Pinecone for:

- Semantic search across captured AI-agent traces.
- Similarity clustering for repeated agent playbooks.
- Analyst memory over long-running customer environments.

## Current Integration Surface

Use `/api/integrations/status` from an authenticated dashboard session to see which optional integrations are configured. The endpoint reports decisions and configuration state, but does not expose secret values.
