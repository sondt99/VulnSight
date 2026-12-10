# Scripting and CI

Driving VulnSight from a cron job or a pipeline, without the UI.

[HTTP API](api.md) is the reference for every endpoint. This page is the
narrower thing: what a script has to get right, and what will bite it.

---

## The short version

```bash
# Once, on the server: mint a token for this script. It is printed once.
python -m modules.admin token create "nightly cron"

TOKEN=$(cat /etc/vulnsight/token)      # or however you inject secrets
BASE=http://127.0.0.1:5000/api/v1

# Fast query (GHSA only) — answers in seconds, run it synchronously.
curl -sS -X POST "$BASE/search" \
  -H 'Content-Type: application/json' \
  -H "X-VulnSight-Token: $TOKEN" \
  -d '{"categories":["bac"],"ecosystem":"maven","published":">=2026-01-01"}'
```

Everything the UI does is here; it is a client of this API and uses nothing
private. `curl` is not a second-class caller — the same-origin check has a
deliberate escape hatch for requests with no `Origin` header, so a script passes
it without pretending to be a browser.

## Authentication

Every endpoint except `/api/v1/meta` needs credentials — `GET`s included, so
`/cwes`, `/osv/status`, `/openapi.json` and job polls too. A script sends a
token as `X-VulnSight-Token` or `Authorization: Bearer`.

**Give each script its own token:**

```bash
python -m modules.admin token create "nightly cron"   # prints the token once
python -m modules.admin token list                    # label, created, last_used_at, revoked
python -m modules.admin token revoke 3                # by the id `list` shows
```

Only the token's SHA-256 is stored (`api_tokens`), so it cannot be read back —
store it when it is printed. One token per script means `last_used_at` tells
you which script is still running, and a leaked token is revoked without
touching the others. A revoked token keeps working for up to 30 s on a server
process that checked it recently — the life of the per-process credential
cache — and is refused everywhere after that. Where the server runs in a
container, run the command through it — [Operations](operations.md) has the
exact invocation.

`VULNSIGHT_API_TOKEN` is the alternative: one static value in the server's
environment, compared in constant time. It needs no database row, but it is
shared by everything that holds it and is only revoked by changing it and
restarting.

A missing or wrong token is `401 {"error": "Authentication required."}`. A
script does not sign in at `/login` — that form is for browsers.

## Choose sync or async by whether NVD is in the query

This is the single decision that determines whether your script works.

| Sources | Typical wall clock | Use |
|---|---|---|
| `ghsa` | seconds | `POST /api/v1/search` |
| `osv`, `osv-native` | seconds; minutes the first time an ecosystem is ingested | `POST /api/v1/search` |
| anything including `nvd` | **minutes to hours** | `POST /api/v1/jobs` |

NVD without an API key requires ~6.5 s between requests, and the client issues
one request per CWE — before any HTTP time. With `include_extended` left at its
default (measured): the median class resolves to 4 CWEs, the widest — `bac` —
to 15, and selecting all 29 gives 139.

| Selection | CWEs | Sleep alone, no API key |
|---|---|---|
| median class | 4 | ~26 s |
| `bac` | 15 | ~1.6 min |
| all 29 classes | 139 | **~15 min** |

Setting `NVD_API_KEY` cuts the gap to 0.7 s — roughly 9× better, and still
minutes for a wide sweep. Note this is *only* the mandated sleeping; each CWE
also costs one or more real requests on top.

There is no server-side deadline. A synchronous request that outlives your
client's timeout keeps running to completion on the server; you just never see
the answer.

### The polling loop

```bash
JOB=$(curl -sS -X POST "$BASE/jobs" \
  -H 'Content-Type: application/json' -H "X-VulnSight-Token: $TOKEN" \
  -d '{"categories":["bac"],"sources":["ghsa","nvd"],"ecosystem":"maven"}' \
  | jq -r .job_id)

while :; do
  BODY=$(curl -sS -H "X-VulnSight-Token: $TOKEN" "$BASE/jobs/$JOB")
  case "$(jq -r .status <<<"$BODY")" in
    done)   jq .result <<<"$BODY" > results.json; break ;;
    failed) jq -r .error <<<"$BODY" >&2; exit 1 ;;
    *)      sleep 5 ;;
  esac
done
```

Poll every few seconds, not every few milliseconds — polling is cheap but it is
still a request. `result` is byte-identical to a synchronous response, so the
rest of your script does not care which path produced it.

In Python, without any dependency beyond the standard library:

```python
import json, time, urllib.request

BASE, TOKEN = "http://127.0.0.1:5000/api/v1", "…"

def call(path, body=None):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "X-VulnSight-Token": TOKEN},
        method="POST" if body is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)

job = call("/jobs", {"categories": ["bac"], "sources": ["ghsa", "nvd"]})
while True:
    state = call(f"/jobs/{job['job_id']}")
    if state["status"] == "done":
        results = state["result"]["results"]
        break
    if state["status"] == "failed":
        raise SystemExit(state["error"])
    time.sleep(5)
```

## Reading the response honestly

Three things a script gets wrong if it only looks at `count`.

**An all-sources failure is a 502, a partial one is a 200.** If every
selected source fails you get HTTP 502 and the reasons in the error message.
If *some* fail you get HTTP 200 with whatever the rest returned, the reasons
in `warnings`, and the names in `stats.failed_sources` — so "nothing
matched" and "two of three sources are down" are no longer the same
response. Check both:

```bash
jq -e '.stats.failed_sources | length == 0' results.json || echo "degraded run" >&2
```

(Before, GHSA and NVD answered 502 when they were the only source while OSV
answered 200 for the same failure, so a script could rely on neither.)

**`count` does not tell you whether more exist.** Use `stats`:

```jsonc
"stats": {
  "fetched_per_source": {"ghsa": 25, "nvd": 4},
  "fetched_total": 29,   // rows that arrived
  "after_merge": 26,     // 3 were the same advisory from two sources
  "after_filter": 24,    // 2 failed a local filter
  "returned": 24,        // == count
  "truncated": false
}
```

**`truncated` is about the local pipeline, not the source.** Each source
truncates to `max_results` on its own *before* the merge — GHSA does it
server-side — so a single-source query reports `false` even when thousands more
exist upstream. There is no cursor. To widen a sweep, raise `max_results`
(ceiling 500) or split the query by ecosystem, severity or date window:

```bash
for month in 01 02 03 04 05 06; do
  curl -sS -X POST "$BASE/search" -H 'Content-Type: application/json' \
    -H "X-VulnSight-Token: $TOKEN" \
    -d "{\"categories\":[\"bac\"],\"published\":\"2026-$month-01..2026-$month-28\"}"
done
```

Date bounds are UTC, including for records from sources that send no timezone.

## Rate limits

Default 30 `POST /search` (and `/jobs` — they share one bucket) and 20 AI calls
per 60 s, per client address. Over it you get `429` with `Retry-After`. The
window is kept in the database, so it is one limit across every server process
and host, not one per worker; only while the database is unreachable does each
process fall back to counting on its own.

Rate limiting runs *after* authentication, so a script sending a bad token
cannot exhaust the operator's budget — but it also means your own retries count.
Respect `Retry-After` rather than looping.

Behind a reverse proxy every client shares the proxy's address unless you set
`VULNSIGHT_TRUST_PROXY=1`, which makes the limiter read `X-Forwarded-For`
counting from the **right**: `VULNSIGHT_TRUSTED_HOPS` (default 1) entries in,
which is the address your own proxy observed. The leftmost entry is whatever
the client sent, so only turn this on behind a proxy you control — see
[Configuration](configuration.md#rate-limiting) for why the right-hand count
is the only safe one.

## Spending money on purpose

`POST /api/v1/ai/classify` costs `len(categories) × len(advisory_ids)` model
calls, capped at 500 per request and 100 advisories per batch. Advisories must
already be in the cache, so run a search first.

For a scheduled job, decide the budget in the script rather than discovering it:

```python
ids = [r["advisory_id"] for r in results][:100]      # one batch
verdicts = call("/ai/classify", {"categories": ["bac"], "advisory_ids": ids})
confirmed = [a for a, v in verdicts["verdicts"].items() if v.get("is_match")]
```

Verdicts are cached against a fingerprint of the exact prompt, so re-running the
same query the next day costs nothing. Changing the model, the class definition,
or the set of sources changes the fingerprint and re-spends — see
[AI classification](ai-classification.md).

`force: true` bypasses the cache. There is no second guard on it; do not put it
in a cron job.

## Error handling

Every `/api/` failure is JSON, including ones no handler produced:

| Status | Meaning |
|---|---|
| `400` | Bad query. The message names the field. |
| `401` | Missing or wrong token. |
| `404` | No such job, or no such endpoint. |
| `405` | Wrong method for that path. |
| `413` | Body over `MAX_REQUEST_BYTES`. |
| `415` | Missing `Content-Type: application/json`. |
| `429` | Rate limited; honour `Retry-After`. |
| `502` | The only requested source failed. |
| `503` | The database is unreachable ("Database unavailable. Try again shortly."). Back off and retry. |
| `500` | Unexpected. The reason is in the server log, not the response. Also, for now, what a `POST /jobs` gets when the job queue is full — see [API](api.md#limits-worth-knowing-before-you-build-on-this). |

Messages are operator-facing by construction — exception strings, stack traces
and provider responses stay in the log. That is deliberate, and it means your
script should log the status and the message but not try to parse detail out of
it.

## A cron recipe

```bash
#!/usr/bin/env bash
set -euo pipefail
BASE=http://127.0.0.1:5000/api/v1
TOKEN=$(cat /etc/vulnsight/token)
OUT=/var/lib/vulnsight/$(date -u +%F).json

JOB=$(curl -sSf -X POST "$BASE/jobs" \
  -H 'Content-Type: application/json' -H "X-VulnSight-Token: $TOKEN" \
  -d '{"categories":["bac","sqli"],"sources":["ghsa","nvd"],
       "ecosystem":"maven","published":">='"$(date -u -d '7 days ago' +%F)"'",
       "max_results":500}' | jq -r .job_id)

for _ in $(seq 1 720); do          # 720 x 5 s = one hour
  BODY=$(curl -sSf -H "X-VulnSight-Token: $TOKEN" "$BASE/jobs/$JOB")
  STATUS=$(jq -r .status <<<"$BODY")
  [[ $STATUS == running || $STATUS == queued ]] || break
  sleep 5
done

[[ $STATUS == done ]] || { jq -r '.error // "timed out"' <<<"$BODY" >&2; exit 1; }
jq .result <<<"$BODY" > "$OUT"
jq -e '.warnings | length == 0' "$OUT" >/dev/null \
  || echo "vulnsight: degraded run, see $OUT" >&2
jq -r '.results[] | [.advisory_id, .severity, .summary] | @tsv' "$OUT"
```

Advisories, AI verdicts and job rows all live in PostgreSQL, so they survive a
restart or a redeploy as long as the database does — keep the database across
runs (and back it up, see [Operations](operations.md#backups)) and a scheduled
run that classifies the same advisories again pays nothing for them.

If the sweep includes OSV, refresh the index from cron ahead of it, so the
first search after a stale day does not download and re-ingest the export on
the request path:

```bash
15 3 * * *  cd /opt/vulnsight && .venv/bin/python -m modules.admin osv refresh
```

With no ecosystem named it refreshes every ecosystem already ingested. See
[Operations](operations.md#keeping-the-osv-index-fresh).

## Generating a client

```bash
curl -sS -H "X-VulnSight-Token: $TOKEN" "$BASE/openapi.json" > vulnsight.json
openapi-generator generate -i vulnsight.json -g python -o ./client
```

The document is verified against real responses in CI (`tests/test_openapi.py`),
so a generated client matches what the server sends rather than what the docs
once claimed. `GET /api/docs` renders the same document as a reference page.

## Limits to design around

- **No cancellation.** A running job finishes or the process exits. Do not
  submit a job you might not want.
- **Jobs are pinned to the process that accepted them.** Job rows are in the
  database, so polling works from any worker or host, but the work only runs
  where it was submitted. On a platform that freezes a process once its
  response is sent (serverless functions), a job stops with it.
- **A job whose process is gone is failed**, with a message telling you to
  resubmit, rather than left `running` forever. The owner refreshes a
  heartbeat every 20 s; a job with no beat for 90 s is failed by whichever
  process notices — at startup, or on your next poll — and that works across
  hosts. Treat `failed` with `error_status` 503 as "resubmit".
- **The queue is shared.** `VULNSIGHT_MAX_QUEUED_JOBS` (default 50) counts
  queued and running jobs across every process; a cron that submits in a loop
  should wait for its jobs rather than pile them up.
- **Finished jobs are pruned** after `VULNSIGHT_JOB_RETENTION` (default 24 h).
- **One job at a time by default** (`VULNSIGHT_JOB_WORKERS`). The sources are
  rate limited per account, not per request, so concurrency spends the same
  GitHub and NVD budget faster without finishing anything sooner.
- **CWE tagging is imperfect**, which is what the AI pass is for. A sweep that
  filters on umbrella CWEs alone will contain unrelated bugs — see
  [Bug classes](bug-classes.md) and [Data sources](data-sources.md).
