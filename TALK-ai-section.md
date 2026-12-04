# Honeypot Boo Boo — new AI section

**10 minutes · 9 slides · slots in after LimaCharlie, before the Liam NeeSIEM closer.**

---

## Why it goes there

The deck currently ends:

> **LimaCharlie** — "build a detailed detection timeline… you need only look here to
> understand just how screwed our adversary is."
> → **Liam NeeSIEM** — *"BUT I WILL FIND YOU USING THIS DETAILED FORENSIC TRAIL YOU LEFT BEHIND."*

That closer assumes **one adversary, leaving one trail, from one address.** That
assumption is the thing the new research breaks — so the section doesn't bolt on, it
*earns the closer back*. You complicate the joke, then resolve it.

The section title is the hook:

> ## "I will find you" assumes there's a you.

Cutting the iPhone/spyware section (the WireGuard token slide) frees roughly the right
amount of time. If you want to keep WireGuard as a token type, it survives as one line
on the earlier token-tour slides — it doesn't need its own segment.

**Callback advantage:** you already show an AWS key token earlier ("the proverbial keys
to the kingdom… drop these on every company machine"). This section is literally *"I
took that slide seriously and did it four hundred times."* No new setup required.

---

## The section

### Slide 1 · The turn — 45 sec
**Title:** "I will find you" assumes there's a you.

Everything so far in this talk assumes the same thing every SOC playbook assumes: one
adversary, one machine, one address you can eventually point at.

> *"I wanted to test that. So I took the AWS token I showed you earlier and did something
> slightly different with it."*

---

### Slide 2 · The experiment — 60 sec
**Title:** One key per visitor

Not one decoy key dropped on every machine. **A different key for every visitor.**

Anyone who touched the bait got their own. So when a key surfaced anywhere in the world,
I knew exactly which visitor had been handed it.

> *"Both ends of the theft, joined by a secret only one machine was ever given."*

**Visual:** two columns — "the way we usually do it" (one shared token) vs "what I did"
(unique per visitor).

---

### Slide 3 · The break — 90 sec ★ core slide
**Title:** 408 keys came back

| | |
|---|---|
| Credential uses | **408** |
| Used from a **different machine** than took it | **396 of 406** |
| Harvesting addresses | **32** |
| Using addresses | **353** |

**≈11× fan-out.** Collection is centralised. Exploitation is distributed.

> *"The machine that steals the credential is almost never the machine that spends it.
> So when your automation blocks the source IP, it is blocking a machine that already
> handed the goods off."*

---

### Slide 4 · It breaks the enrichment too — 90 sec ★ strongest slide
**Title:** Would any of this have stopped it?

Put your own GreyNoise + runZero slide back on screen for one beat, then:

| Control | Would have flagged |
|---|---|
| GreyNoise "malicious" | **3.2%** |
| AbuseIPDB ≥ 80 | **5.1%** |
| Either feed | **8.3%** |
| Had *any* prior history with me | **6.8%** |

An accumulation rule — three paths, or twenty hits in a day — catches **approximately
none**. These hosts average about one event each. The counter never reaches the
threshold because the actor never comes back.

> *"Earlier in this talk I showed you how to enrich a source IP automatically. I still
> think you should. I just measured what it would have caught, and it is under nine
> percent — because reputation describes the past, and the machine that used the
> credential has no past with you."*

**The counterweight, same slide:** 79 networks, but the **top five carry 38%**. The
address is disposable; the infrastructure is not. Use ASN as a risk multiplier feeding
step-up — not as a deny rule, since some of those are consumer ISPs.

---

### Slide 5 · What they actually wanted — 75 sec
**Title:** They weren't after your data

Of 346 recorded API calls:

- **67% were spam-capability probes** — `GetSendQuota`, `GetSMSAttributes`,
  `VerifyEmailIdentity`
- **7 were `InvokeModel`** — Bedrock

> *"Two thirds of them were asking one question: can this account send email and SMS at
> volume. A stolen cloud credential is, to most of the people using it, a mail relay.*
>
> *And seven of them tried to run models. Somebody is stealing cloud keys specifically
> to do inference on someone else's bill."*

That's the honest on-ramp to AI — not a claim about the attacker, a claim about the
**target**.

---

### Slide 6 · The honest part — 75 sec ★ credibility slide
**Title:** What I can prove, and what I can't

Across all 408 uses the clients were **Boto3, aws-cli, aiohttp, axios. Zero browsers.**

That proves automation end to end. **It does not prove a model is driving it** — Boto3
predates all of this by a decade.

My own evidence ratio, published:

| Tier | Count |
|---|---|
| declared (framework identified itself) | **150** |
| inferred (scripted transport only) | **1,110** |

> *"Roughly one in nine. If somebody quotes you a big AI-attack number and won't show you
> their ratio, they're quoting the wrong number. I know, because an earlier version of my
> own platform did exactly that until I audited it."*

**This slide is what buys you the rest of the section.** Do not cut it for time.

---

### Slide 7 · The traps that caught nothing — 75 sec
**Title:** Four things I built that have never fired

| Trap | Organic result |
|---|---|
| Prompt-injection elicitation — 22 surfaces, 3 techniques | 5 URL follows, **0 identifications** |
| Decoy MCP server | 21 hits, **0 identified tool calls** |
| Decoy LLM API | **0** |
| Cross-surface correlation | **0** |

Every one works. Each was verified end to end. None has been triggered by a real visitor.

> *"That asymmetry is the finding. Traps that need the attacker to read something, reason
> about it and comply have caught nothing in months. Traps that need no cooperation at
> all — a credential that phones home when it's used — produce data every single day.*
>
> *So if you're building detection for AI-driven attacks: don't build anything that
> depends on the adversary cooperating. Its false-negative rate is set by them, not you."*

---

### Slide 8 · So what do you do — 90 sec
**Title:** Key your response to the artifact, not the actor

1. **Plant unique canaries per location** — CI/CD env files, repo `.env`, backups,
   jump-box credential files. Unique per location, so the fire tells you *which surface
   leaked*.
2. **Treat a fire as an identity event, not a network event.** Revoke the real
   credentials sitting next to the canary. Audit that identity. Hunt backwards from where
   the canary lived — not from the address that used it.
3. **Carry a join key across data sources.** The harvest and the use land in different
   logs, days apart, with no shared address. Without an identifier that survives the gap
   they're two shrugs in two queues. With one, they're an incident.
4. **Rate-limit on something other than the source address.** Justification is one
   number: roughly one use per address.

> *"Everything I would have reached for keys on something the attacker owns — the
> address, the user agent, the fingerprint. All rotatable. The canary is mine. They can't
> rotate it away without throwing away the thing they came for."*

---

### Slide 9 · Hand back to the closer — 30 sec
**Title:** The trail isn't gone. It just isn't where you're looking.

> *"So — 'I will find you using this detailed forensic trail you left behind.'*
>
> *Still true. But the trail isn't the IP address any more. It's the thing I planted and
> they carried with them.*
>
> *Which, conveniently, is the entire point of this talk."*

→ **straight into the Liam NeeSIEM slide, unchanged.**

---

## Timing

| Slide | Min |
|---|---|
| 1 · The turn | 0:45 |
| 2 · The experiment | 1:00 |
| 3 · The break ★ | 1:30 |
| 4 · Enrichment ★ | 1:30 |
| 5 · What they wanted | 1:15 |
| 6 · Honest part ★ | 1:15 |
| 7 · Caught nothing | 1:15 |
| 8 · What to do | 1:30 |
| 9 · Hand back | 0:30 |
| **Total** | **10:30** |

Runs slightly long on purpose. If you need to cut, **slide 5 goes first** (keep one line
about Bedrock and fold it into slide 3). **Never cut slide 6.**

---

## Q&A you should expect

**"Boto3 is a script. Scripts predate LLMs."**
Correct, and it's on slide 6 before they ask. The claim is that labour is disaggregated —
which breaks IP-keyed response regardless of what's driving it. The AI claim is separate
and scoped to the declared tier.

**"Couldn't 396 of 406 just be one operator's proxy pool?"**
Sharpest question available and you cannot fully exclude it. Answer: the two ends differ
in kind — datacenter with a 100 abuse score on the harvest side, clean residential on the
use side, different clients. Then take the escape hatch, because it's legitimate:
*"proxy rotation and a handoff look identical from where I'm standing, and it doesn't
matter — either way the address you'd have blocked isn't the one that used the key."*

**"Is your honeypot representative?"**
No, and the bias runs against me: it advertises bait via robots.txt and a sitemap, so it
*recruits* credential-scraping traffic and then reports on credential-scraping traffic.
Generalise the phenomenon, never the rate. Then invite replication — it costs one
canarytoken.

**"Why is your AI number so low?"**
Because I graded it. That's the answer, and it lands well.

---

## Production notes

- **Everything is on the site**, so the last slide can carry `decoyops.io/research` and
  you don't have to read numbers off a slide. Three write-ups back this section:
  `/research` (the lifecycle), `/who-is-knocking` (the network baseline),
  `/ai-evidence` (the honest accounting).
- **Re-pull the figures the week you present.** The pattern holds; the counts move.
- **Never show a self-test as organic.** Several mechanisms were verified with your own
  traffic. If a screenshot came from a controlled test, the slide says so.
- The IoT-botnet material from `/who-is-knocking` (`Zte521`, `vizxv`, `zlxx.`) is a good
  one-line aside if you want a laugh — *"most of what knocks isn't after your files, it's
  looking for a router"* — but it's a different talk and shouldn't take a slide here.
