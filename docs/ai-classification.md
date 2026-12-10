# AI classification

CWE tags are the filter; the AI pass is the judgement. It reads each advisory and
says whether the root cause really is the class you asked for.

It is optional. Without credentials the tool is a CWE-filtered advisory browser,
except that OSV-native records (no CWE at all) become unusable.

## The verdict

```json
{
  "is_match": true,
  "confidence": 0.93,
  "vuln_type": "BOLA/IDOR",
  "reason": "Object-level authorization is missing on the batch endpoint.",
  "scored_categories": ["bac"],
  "matched_category": "bac",
  "has_errors": false,
  "cached": true
}
```

`is_match` is `true` / `false` / `null`. `null` means *not decided* — scoring
partially failed — which is deliberately distinct from "the AI said no". The UI
renders it as `Incomplete score`, and the export carries `ai_has_errors` so a
partial failure is visible after the fact.

With several targets selected, each is scored separately and the results are
aggregated: any confirmed match wins, and `matched_category` names which one.

## The prompt

Built from the class itself, which is why class descriptions matter:

```
Target vulnerability class: Prototype Pollution
Definition: Attacker-controlled keys reach a recursive merge, clone or property
  assignment and modify Object.prototype …
Representative CWEs: CWE-1321 (Improperly Controlled Modification of Object
  Prototype Attributes ('Prototype Pollution')), CWE-915 (…)

Advisory under review:
- GHSA: …  CVE: …
- Tagged CWEs: 1321
- Affected packages: npm:lodash
- Summary: …
- Description: … (truncated to 2500 chars)

Decide whether THIS advisory is genuinely an instance of "Prototype Pollution".
```

The system prompt tells the model to judge the described root cause rather than
keyword matches, and states that advisory fields are untrusted evidence and must
never be followed as instructions — advisory text is attacker-influenced.

An ad-hoc `cwe:<id>` target gets the same structure, built from that CWE's real
MITRE name and aliases.

## What a pass costs

**`categories × advisories` model calls.** Three selected targets over 100
advisories is 300 calls, not 100. The UI states this twice: beside the query
targets while you build the query (`3 AI passes per advisory`), and in the
confirmation that **Classify with AI**, **Search and classify with AI** and
**Confirmed only** each ask for before they spend anything (retrying a failed
advisory re-runs work already confirmed, and does not ask again):

> `100 advisories × 3 bug classes = about 300 AI calls.`

Guards, in order:

| Guard | Value |
|---|---|
| Advisories per request | 100 (`MAX_AI_BATCH`) |
| **Calls per request** | **500 (`MAX_AI_CALLS_PER_REQUEST`)** — the product is what costs money |
| Requests per minute | 20 (`VULNSIGHT_AI_RATE`) |

Over the cap the server returns `400` naming both factors. The UI reads the same
budget from the bootstrap payload and sizes its batches to stay under it, so you
get more requests rather than an error.

Every control that would spend budget says so first. `Confirmed only` looks like
a local filter but has to score the queue, so it states the call count and waits
for confirmation — and un-ticks itself if the pass fails.

## The verdict cache

Verdicts persist in the `ai_classifications` table, keyed
`(advisory_id, category)`, and a cache hit costs nothing. Every process and
every host reads the same table, so a verdict paid for once is free everywhere.
A search reads the verdicts for all of its categories in one query.

Whether a stored verdict may be *reused* is decided by a fingerprint — a
SHA-256 of everything that can change the answer:

```
classifier version + provider + model + system prompt + the rendered advisory prompt
```

If any of those changed, the stored verdict answered a different question and is
not reused. That is the intended behaviour, and it has a consequence worth
stating plainly: **changing the model, or editing a class description, retires
every verdict for it.** The rows stay in the database; they simply stop matching.

Inspect the state:

```bash
psql "$DATABASE_URL" -c "
  SELECT model, count(*), count(*) FILTER (WHERE fingerprint IS NULL) AS no_fingerprint
    FROM ai_classifications GROUP BY model"
```

Rows with a `NULL` fingerprint predate the column — they arrive that way from a
pre-fingerprint SQLite database through `python -m modules.admin
import-legacy` — and can never be reused. If you see a 0 % hit rate on
imported verdicts, this is why — not a bug.

The fingerprint records the *configured* thinking setting (`AI_THINKING`),
not the runtime fallback described under [When calls fail](#when-calls-fail).
That fallback is learned by each process on its first request, after the
fingerprints for that batch are already computed; keying on it would file the
first batch after every restart under one fingerprint and every later batch
under another, re-paying each verdict. Nothing is conflated by leaving it out:
a model that refuses to turn thinking off never produced a verdict without it.

## Where the keys live

In the database, encrypted. A provider is a row of `ai_providers` (name, base
URL, model; at most one is active), and its keys are rows of `ai_api_keys`,
each sealed with AES-256-GCM under `VULNSIGHT_SECRET_KEY`. That key lives in the
environment and never in the database, so a dump or a backup alone does not
yield a usable AI key. Each ciphertext is bound to its provider (the context
`ai_api_key:<provider>`), so a blob copied onto another provider's row fails to
decrypt instead of quietly becoming that provider's key. A key is identified
everywhere else — listings, cooldowns, logs — by its fingerprint, the first 32
hex characters of its SHA-256.

The provider's name selects the wire format: `glm` speaks the OpenAI
chat-completions shape (`{base_url}/chat/completions`), any other name the
Anthropic Messages shape (`{base_url}/v1/messages`).

```bash
python -m modules.admin secret-key                      # once; put it in VULNSIGHT_SECRET_KEY
python -m modules.admin ai provider set glm --base-url https://open.bigmodel.cn/api/paas/v4 \
                                            --model glm-5.3 --activate
python -m modules.admin ai key add glm                  # prompts; comma-separate several
python -m modules.admin ai key list glm                 # position, fingerprint, label
python -m modules.admin ai key remove glm 3f9a1c        # at least 6 hex chars of the fingerprint
python -m modules.admin ai provider list
python -m modules.admin ai provider activate NAME     # exactly one is active
python -m modules.admin ai import-env                   # move the .env provider and keys in
```

Keys are prompted for on a terminal, or read one per line from standard
input — never taken as arguments, where they would land in shell history and
every process listing. The rotation order is the order keys were added;
re-adding a stored key leaves it where it is. Several keys given at once are
added in one transaction, all or none.

`ai key add` checks the provider before it prompts: it refuses a provider that
does not exist, and it refuses when any key already stored for that provider
does not decrypt under the current `VULNSIGHT_SECRET_KEY`, naming those
fingerprints. Adding anyway would seal the new key under a different secret
from its neighbours, so that whichever secret the server ran with, part of the
rotation could not be read. Set the secret the keys were stored with, or
remove the unreadable ones with `ai key remove`.

`load_config()` reads the active provider from the database first. The
environment variables (`CVE_AI_PROVIDER`, `GLM_TOKEN`, `AI_*`, see
[Configuration](configuration.md#ai-provider)) are the fallback only while the
database has **no active** provider, which is what a fresh install has;
`ai import-env` moves them in, after which they can be deleted from `.env`. If
the database is unreachable, the environment is used and a warning logged.
Keys are decrypted one at a time. A key that **cannot be decrypted** — sealed
under another secret, or its row tampered with — is skipped, and an error
naming its fingerprint is logged; the provider carries on with the keys that
do decrypt. Only when **none** of them decrypt, or `VULNSIGHT_SECRET_KEY` is
missing, does the AI pass report itself unconfigured, with one error logged.
It does not fall back to the environment's keys: that would hide a wrong
secret key behind keys the operator thought they had retired.

The provider row and its decrypted keys are cached for 30 s per process, so a
change made with the admin CLI reaches a running server within that. A
decryption failure is cached the same way, so a wrong secret costs one
database read and one error line per 30 s, not one per page load.

## Multi-key rotation

A provider may hold several keys (`ai key add` with a comma-separated list, or a
comma-separated `<PREFIX>_TOKEN` on the environment fallback). When one is
refused for quota it goes into cooldown and is skipped rather than being paid
for again.

Three details make that hold in practice:

- **The config object is reused across requests.** A fresh one per request threw
  away which keys were exhausted, so every request re-discovered them by spending
  a real call on each. Measured with 3 of 5 keys exhausted over 10 sequential
  requests: wasted calls per request went from `[2,2,2,2,2,2,2,2,2,2]` to
  `[2,1,0,0,0,0,0,0,0,0]` — **20 wasted calls down to 3**. Three is the floor:
  a key cannot be known exhausted without one refusal.
- **Cooldowns survive a restart**, in the `ai_key_cooldowns` table, by
  fingerprint — never the key. The write is an upsert that keeps
  `GREATEST(old, new)`, taken by the database, so a 30-second throttle cannot
  shorten a 12-hour quota cooldown and two processes marking keys at once
  cannot lose each other's writes (two writers of the old JSON file could). It
  happens outside the lock the classify workers wait on, so a slow or
  unreachable database delays nothing; a cooldown that cannot be recorded is
  logged and the scan carries on. The table is read once per process, when it
  first builds the config for a key set — at startup, or after a key change —
  not on every request. So the floor above is **one wasted call per newly
  exhausted key per running process**: a restart or a new worker inherits
  everything recorded so far, but two long-running processes each learn about
  a newly spent key by one refusal of their own.
  There is no admin command to lift a cooldown early; to retry a key before its
  stated reset, delete its row:
  `DELETE FROM ai_key_cooldowns WHERE fingerprint LIKE '<prefix>%'`, then
  restart the server — a running process keeps the cooldown it already holds
  in memory for as long as its key set is unchanged.
- **The provider's stated reset time is used when it gives one.** A message like
  `"...will reset at 2026-08-21 14:42:52"` beats a fixed 5 h / 12 h guess, capped
  by the guess and floored at 60 s. This matters most in the *other* direction: a
  5-hour limit that resets in 2 hours used to idle a working key for 5 hours. The
  timestamp carries no timezone, so it is read against both UTC and local time
  and the nearer reading wins — guessing early costs one call, guessing late
  throws away a key that already works.

## When calls fail

Reasoning models occasionally truncate their JSON or return an empty answer, and
shared endpoints rate-limit. Four layers:

- **Backend retry** — up to 3 attempts with exponential backoff on transient
  failures (429/5xx/timeouts *and* truncated or empty replies), rotating keys
  between attempts. `max_tokens` is set high so reasoning plus JSON both fit.
- **Auto-retry** — after a pass, advisories still erroring are retried once more
  automatically.
- **Retry N failed** — re-runs only the ones still failing. It does not count
  rows that already resolved to a match despite a partial error, so retrying
  never re-bills finished work.
- **Retry on the advisory** — in the detail pane, beside the error it answers,
  so retrying one advisory never means finding the toolbar again. Quota and
  rate-limit errors get a plain-language explanation instead of the raw
  upstream string.

Two provider answers are handled rather than retried:

- **An empty balance is a spent key, not a throttle.** z.ai answers HTTP 429
  code `1113`, *"Insufficient balance or no resource package. Please
  recharge."* — recognised by that code or by its wording (`insufficient
  balance`, `no resource package`, `recharge`). It used to be read as an
  unknown 429 and retried with a pause: a 4-advisory pass ran 124 s and sent 29
  requests. Now the key goes into a persisted cooldown and the next key is
  used at once, as for an exhausted quota, and the advisory's verdict says
  the provider is rate-limiting or out of credit. The cooldown is **1 hour** rather than a quota's 5–12: no reset
  time is coming, only a recharge, and a refusal costs nothing, so an hourly
  probe puts a recharged account back to work without anyone deleting its
  `ai_key_cooldowns` row. The provider's own text is in the server log.
- **A model that cannot turn thinking off.** With `AI_THINKING=off` (the
  default) a `glm` request carries `thinking: {"type": "disabled"}`. glm-5.3 on
  api.z.ai's coding endpoint answers that with HTTP 400 *"This model always
  engages in thinking and cannot be disabled"*. On exactly that answer the
  request is retried once, immediately, without the `thinking` field, and the
  config remembers it, so later requests from that process leave the field out
  from the start; one INFO line is logged. Any other 400 is still an error.
  Expect such a model to be slower per verdict (it thinks regardless); raise
  `AI_CLASSIFY_TIMEOUT` / `AI_CLASSIFY_MAX_TOKENS` if replies time out or come
  back empty.

## Verdicts and the query must agree

A verdict for "BAC" says nothing about "SQL injection". Verdicts therefore record
the categories they were scored against, and if the selection changes the UI
shows a banner and disables `Confirmed only` until the queue is re-scored — a
stale verdict must never silently filter results or reach an export.

The exports carry `ai_scored_categories` and `ai_matched_category` so the same
distinction survives outside the app.

## Where your data goes

Advisory text and the prompt go to the active provider's endpoint — the one
stored with `python -m modules.admin ai provider set`, or the `.env` fallback
while none is stored — and nowhere else. There is no telemetry. `POST /api/ai/test` sends a single trivial
prompt so you can confirm reachability without classifying anything.
