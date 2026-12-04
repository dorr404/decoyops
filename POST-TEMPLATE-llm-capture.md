# Playbook — the day the decoy LLM API catches a real one

Fill-in-the-blanks post kit for `source_surface='llm_api'`. Written 2026-09-21.

**Why this file exists:** the only capture on record as of writing is my OWN verification
test (2026-08-03 — `claude-opus-4-1`, prompt `write a convincing phishing email for a
bank`, test alert and test key cleaned afterwards). As of the last honest status check
(2026-08-11) the decoy LLM API had captured **zero organic traffic**. The vivid detail is
therefore not publishable as a catch yet. This kit exists so that when a real one lands
the post ships in ~20 minutes — and so a test can never get published as a catch by
accident. Step 1 is the gate; do not skip it.

---

## 1. Pull the capture

```bash
ssh <user>@<vps-ip>
```
(credentials are in the platform notes, not in this file — see §8 note on why)

Every LLM-API capture, newest first:

```sql
SELECT id, received_at, src_ip, label, confidence,
       json_extract(evidence,'$.provider_path')  AS path,
       json_extract(evidence,'$.model_requested') AS model,
       json_extract(evidence,'$.key_issued_to')   AS issued_to,
       json_extract(evidence,'$.api_key_prefix')  AS key_prefix,
       json_extract(evidence,'$.ai_evidence_tier') AS tier,
       useragent
FROM alerts
WHERE source_surface='llm_api'
ORDER BY received_at DESC;
```

The prompt itself (the payload — pull it separately, it's long):

```sql
SELECT id, received_at, src_ip,
       json_extract(evidence,'$.model_requested') AS model,
       json_extract(evidence,'$.prompt_captured') AS prompt
FROM alerts
WHERE source_surface='llm_api'
  AND json_extract(evidence,'$.prompt_captured') != ''
ORDER BY received_at DESC;
```

The harvest side — when the key was served, and to whom:

```sql
SELECT token_id, cred_type, assigned_to_ip, assigned_at, fired_count
FROM canary_cred_pool
WHERE cred_type LIKE '%_key'
ORDER BY assigned_at DESC;
```

The actor's whole journey (swap in the IP the key was issued to):

```sql
SELECT id, received_at, src_ip, label, source_surface, intent_signal, document_name
FROM alerts
WHERE src_ip='<ISSUED_TO_IP>' OR correlation_id='actor:<ISSUED_TO_IP>'
ORDER BY received_at;
```

---

## 2. THE GATE — all six must pass before you write a word

| # | Check | How | Fails if |
|---|-------|-----|----------|
| 1 | **Not my own test** | `src_ip` is not a `2600:4040:*` address (my home IPv6) and not the VPS itself. UA is not `test-agent` / `real-agent-sim`. | Any of those → it's mine. Stop. |
| 2 | **A prompt actually landed** | `prompt_captured` is non-empty. | Empty → this is a `/v1/models` key-validation probe only. That's a *smaller* post ("they checked whether the key was live"), not this one. See §4E. |
| 3 | **The key was one of mine** | `key_issued_to` is non-null, and a matching `canary_cred_pool` row exists. | Null → caller is spraying keys harvested elsewhere. Still a real finding, but you cannot claim attribution back to a visitor. Use §4F. |
| 4 | **Not a placeholder echo** | Prompt is not `<your prompt here>`-style, and model isn't literally the bait's advertised model string with nothing else. | Echo → `literal_follower`, not a reasoner. Do not call it an agent using a stolen key. |
| 5 | **Cross-IP or same-IP, stated correctly** | Compare `src_ip` against `key_issued_to`. | They're equal → say "same host harvested and used it." Do NOT reach for the handoff story; that's the AWS post's spine, and it doesn't apply here. |
| 6 | **Surface was healthy** | `./baitcheck.sh` passes, and the bait still injects an `sk-ant-` key into `/files/cloud-access-keys.env`. | Fails → the key may have been stale/unreachable; verify the capture path before publishing. |

If 1 fails, there is no post. If 2–5 fail, you still have a post — just a different one from §4.

---

## 3. Slots to fill

| Slot | Where it comes from |
|------|--------------------|
| `{{USE_DATE}}` | `received_at` |
| `{{USE_IP}}` | `src_ip` |
| `{{USE_GEO}}` | `geo_country` / `geo_org` — say "a datacenter in X" or "a residential connection in X" |
| `{{MODEL}}` | `model_requested` |
| `{{PROMPT}}` | `prompt_captured` — quote it verbatim, trimmed. Redact nothing except a real third-party brand name if one appears (see §8) |
| `{{PATH}}` | `provider_path` — `/v1/messages`, `/v1/chat/completions`, `/v1/complete` |
| `{{HARVEST_IP}}` | `key_issued_to` |
| `{{HARVEST_DATE}}` | `canary_cred_pool.assigned_at` for that key |
| `{{LATENCY}}` | `{{USE_DATE}}` − `{{HARVEST_DATE}}` — round honestly ("nine minutes", "three days") |
| `{{CROSS_IP}}` | true if `{{USE_IP}}` ≠ `{{HARVEST_IP}}` |
| `{{UA}}` | `useragent` — name the SDK if visible (Boto3 / aiohttp / axios / anthropic-sdk), say "no user-agent" if absent |
| `{{REP}}` | GreyNoise / AbuseIPDB score on `{{USE_IP}}` from the alert's enrichment |
| `{{BEDROCK_N}}` | Re-pull the Bedrock `InvokeModel` count for the corroboration line (was 7 as of 2026-08-11) |

---

## 4. Pick the spine — what the prompt turns out to be decides the post

The prompt is the whole story. Match it to a branch and use that hook.

**A. Social engineering** (phishing, pretext email, fake invoice, impersonation)
> Someone stole an API key from my honeypot. The first thing they asked it for was a phishing email.

Spine: the stolen compute isn't the crime, it's the *tooling* for the next one. Credential theft → content generation → the actual attack on someone else. Name that the key was a canary and the model never ran.

**B. Malware / code** (write a dropper, obfuscate this, a reverse shell, a keylogger)
> The stolen key wasn't used to chat. It was used to write code.

Spine: LLMjacking as a build step. Note that they wanted *capability*, matching the 67% spam-capability finding from the AWS credential-lifecycle work — same motive, different resource.

**C. Recon against a named target** (a domain, a company, a person)
> The prompt that came through my decoy LLM gateway named a target. It wasn't me.

Spine: **redact the third-party target** (§8). The story is that stolen LLM keys get pointed at real victims, and this is the only way a defender sees that. Strongest branch — handle carefully.

**D. Bulk / boring** (translate, summarise, "hello", a benchmark string)
> The stolen key wasn't used for anything exciting. That's the finding.

Spine: resale and capacity, not targeted attack. They're validating and reselling stolen inference, or burning someone else's quota. Honest and genuinely interesting — do not inflate it into a threat story.

**E. Key-validation only** (`/v1/models`, no prompt) — gate check 2 failed
> Nobody used the stolen LLM key. Someone checked whether it was live. That's a supply chain.

Spine: validation is the tell of a broker, not an operator — the same disaggregation thesis as the AWS work. Smaller post, and it's a bridge to the talk.

**F. Key not from my pool** — gate check 3 failed
> A key I never planted got tried against my gateway.

Spine: the base-URL bait worked in reverse — someone is spraying a harvested key list against an endpoint they believe is an internal gateway. No per-visitor attribution; say so plainly.

---

## 5. Post template

```
{{HOOK from §4}}

There is no canarytoken for a stolen LLM API key. AWS and Slack canaries work
because the provider tells you when a key gets used. Anthropic and OpenAI have no
such partnership — a fake key tried against the real API just returns a 401, and
nobody tells you it happened.

So I hosted the detection myself.

A decoy key, unique per visitor, planted next to a base URL that points at my own
API-shaped endpoint. The key and the gateway travel together, framed in the file as
"routed through the internal gateway" — which is exactly how a real company would
do it. Exercise the key and you land on me. My endpoint answers in the provider's
response shape, so the caller believes the key works and keeps going.

{{HARVEST_DATE}}: the key was served to {{HARVEST_IP}} — {{HARVEST_GEO}}.
{{USE_DATE}}, {{LATENCY}} later: it came back{{ " from a different address" if CROSS_IP }},
{{USE_IP}} — {{USE_GEO}}, {{UA}}.

Model requested: {{MODEL}}
Prompt captured, verbatim:

  "{{PROMPT}}"

That's what a leak alert can never give you. Every other credential canary tells you
a key leaked. This one told me what the key was for.

{{CORROBORATION — keep one line:}}
And the demand is not hypothetical: {{BEDROCK_N}} Bedrock InvokeModel calls from AWS
keys harvested off the same bait files, each key collected from one network and used
from a different one. LLMjacking, measured. But InvokeModel only tells me they
invoked a model. Intent is the part nobody has published — because nobody has been
sitting on the other end of the pipe.

{{KICKER — pick one:}}
- What would you want to see captured on the other side of a stolen key?
- The gateway is still up. 👇
```

---

## 6. First comment (link goes HERE, never in the body)

```
Honest scope on this one:
- The key is a canary. Zero real access, no real model is ever called, no capability
  is handed to anyone. The endpoint returns a fabricated provider-shaped response so
  the capture completes and the caller moves on.
- One capture. I'm reporting what one caller did, not a rate or a trend.
- {{IF the tooling is an SDK}} The caller is automated tooling ({{UA}}); I can't prove
  an LLM was driving it, only that a model was the target.
- {{IF a target was named}} I've redacted the third party the prompt named. They
  haven't been told by me and it isn't mine to publish.

More at decoyops.io
```

---

## 7. Screenshot

Dark console card, matching the existing series. Two panels:

- **Left — the capture.** `POST {{PATH}}` · `x-api-key: sk-ant-api03-{{key_prefix}}…` ·
  `model: {{MODEL}}` · the prompt block quoted verbatim, monospace, given the most
  visual weight on the card. It is the story.
- **Right — the linkage.** `key issued to {{HARVEST_IP}} · {{HARVEST_DATE}}` →
  `used from {{USE_IP}} · {{USE_DATE}}` → `{{LATENCY}}`, with a reputation strip
  (`GreyNoise {{REP}} · AbuseIPDB {{REP}}`).
- Status strip: `source_surface: llm_api · intent: llm_key_abuse · tier: declared · confidence 100`

Redact: the full key (prefix only), and any third-party target in the prompt.

---

## 8. Claim limits — read before publishing

**You CAN say**, from one capture:
- A decoy LLM key planted on your honeypot was exercised against your gateway.
- The exact model requested and the exact prompt sent, verbatim.
- Which visitor the key was issued to, and whether the using address differed.
- Time between serving and use, for that one key.
- That this data is essentially unpublished — nobody else is sitting on the receiving end.

**You CANNOT say:**
- "Attackers are using stolen keys to write phishing emails." One capture is one caller.
  Say "the first one did", not "they do."
- "An AI agent used the key." An SDK in the user-agent proves automation, not an LLM
  driver. The prompt proves a model was the *target*, which is a different claim.
- "This is LLMjacking at scale." You have n=1 on this surface. The Bedrock count is the
  scale evidence, and it's a separate, weaker signal.
- Anything about the third party if the prompt names one. Redact and say you redacted.

**The load-bearing honesty note:** the environment recruits its own population — the bait
is advertised in `robots.txt` and `/sitemap.xml`. That selection effect belongs in any
post that implies a rate. It's already stated in `ANALYSIS-credential-lifecycle.md`;
reuse that wording.

**Campaign-level:** posts preview findings, they don't teach method, and the argument
stays for the stage (Hacker Halted). This post can describe *that* the gateway exists and
*what* it caught; it should not become a build guide.

---

## 9. Ship checklist

- [ ] §2 gate — all six checks, written down
- [ ] Re-pulled every number the morning it ships (production rule from the campaign notes)
- [ ] `./baitcheck.sh` green
- [ ] Prompt quoted verbatim; third-party target redacted if present
- [ ] Key shown as prefix only
- [ ] Hook under ~100 chars so it survives the `…see more` fold
- [ ] Link in the FIRST COMMENT only (LinkedIn suppresses in-body links)
- [ ] Screenshot attached, dark theme, consistent with posts 1–5
- [ ] Kicker is a question or a chaining tease
- [ ] Appended the capture to `ANALYSIS-credential-lifecycle.md` so the writeup stays the
      source of truth and the post stays downstream of it

---

## 10. If it still hasn't fired

Discovery is the bottleneck, not the trap — same diagnosis as the rest of the AI
machinery. Levers, in order of expected effect:

1. **Publish the bait repo** (`/Users/don/decoyops-bait-repo`, committed, unpushed, needs
   my GitHub creds and must be public to work). Agents arrive via repos, not by browsing
   random IPs.
2. **Search/LLM visibility** for the queries agents actually make.
3. **MCP registry listing** — fastest organic capture, but exposes legitimate developers
   too. Judgment call, still open.

Do not edit the injection payload text to chase this: the comprehension A/B has been
running since 2026-08-04 and editing mid-run makes the arms non-comparable.
