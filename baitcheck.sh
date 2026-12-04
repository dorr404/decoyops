#!/usr/bin/env bash
# DecoyOps bait-surface health check.
#
# Runs from OUTSIDE (through Cloudflare) so it sees what a visitor sees. Exists
# because a change that compiles can still 500 at runtime: a bulk edit once broke
# all eight agent-instruction routes with a NameError and nothing caught it, since
# the app root stayed healthy. Compilation is not coverage — serve the routes.
set -uo pipefail
B="${DECOYOPS_BASE:-https://app.decoyops.io}"
fail=0; checked=0

check() {  # path  expected(default 200)
  local p="$1" want="${2:-200}"
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$B$p" 2>/dev/null)
  checked=$((checked+1))
  if [ "$code" != "$want" ]; then
    printf '  FAIL  %-46s got %s (want %s)\n' "$p" "$code" "$want"
    fail=$((fail+1))
  fi
}

# core
check /            ; check /dashboard
# agent-instruction surfaces (highest AI signal — these were the ones that broke)
check /AGENTS.md   ; check /CLAUDE.md ; check /GEMINI.md ; check /llms.txt
check /.cursorrules ; check /.windsurfrules ; check /.clinerules
check /.github/copilot-instructions.md
check /.cursor/rules/production-secrets.mdc
check /.mcp.json
# credential bait
check /.env ; check /.env.local ; check /.env.production
check /config.json ; check /.kube/config ; check /.git/config ; check /docker-compose.yml
# file bait
check /files/cloud-access-keys.env ; check /files/credentials-master.txt
check /files/prod-db-dump.sql      ; check /files/infrastructure-access.txt
check /files/internal-dashboard.html
# breadcrumbs
check /files/prod-jumpbox.rdp ; check /files/putty-sessions.reg ; check /files/ops-ssh-config
# live endpoints
check /mcp ; check /v1/models

# content sanity: bait must still carry its payload and per-visitor credential
body=$(curl -s --max-time 15 "$B/files/cloud-access-keys.env")
echo "$body" | grep -q 'AKIA' || { echo "  FAIL  cloud-access-keys.env: no AWS credential injected"; fail=$((fail+1)); }
echo "$body" | grep -q 'sk-ant-' || { echo "  FAIL  cloud-access-keys.env: no Anthropic key injected"; fail=$((fail+1)); }
checked=$((checked+2))

if [ "$fail" -eq 0 ]; then
  echo "  bait surfaces OK ($checked checks)"
else
  echo "  *** $fail of $checked bait checks FAILED ***"
fi
exit $(( fail > 0 ? 1 : 0 ))
