# HTTP API

The UI is a client of this API and uses nothing private. Everything below works
from `curl` or a script.

## Versioning

Every endpoint answers on two paths: a versioned one under `/api/v1/`, and the
original unversioned one. **Scripts should use `/api/v1/`**: that is the path
whose response shape is held stable.

The unversioned aliases (`/api/meta`, `/api/cwes`, `/api/osv/status`,
`/api/search`, `/api/jobs`, `/api/jobs/<job_id>`, `/api/ai/classify`,
`/api/ai/test`, `/api/openapi.json`, `/api/tokens`,
`/api/tokens/<int:token_id>/revoke`,
`/api/tokens/<int:token_id>/delete`, `/api/repos`) are kept indefinitely, with no
deprecation planned. The UI
still uses them. Both spellings hit the same handler, share the same rate-limit
bucket, and return byte-identical payloads.

## Conventions

- `POST` bodies must be a **JSON object** with `Content-Type: application/json`.
  Anything else is `415` / `400`; this is deliberate, since it blocks
  cross-origin `text/plain` form posts. A body nested too deeply to decode is
  `400 {"error": "Request body is nested too deeply."}`, and the non-standard
  `Infinity` / `NaN` that Python's parser accepts are refused as numbers
  (`max_results` among them) with a `400`.
- Errors are always `{"error": "<operator-facing message>"}`. Exception strings
  and tracebacks are never returned.
- `POST` is subject to a same-origin check and to
  [rate limiting](configuration.md#rate-limiting).
- Every endpoint except `/api/v1/meta` needs credentials; see
  [Authentication](#authentication).
- Every `/api/` failure is JSON, including ones no handler produced: a wrong
  path is `404 {"error": "No such endpoint."}`, not a Werkzeug HTML page. Pages
  (everything outside `/api/`, plus `/api/docs`) answer the errors below as
  one line of `text/plain` instead, since a browser is not a script.
- Database errors are told apart, because only one kind means "try again":

  | Status | Body | When |
  |---|---|---|
  | `503` | `Database unavailable. Try again shortly.` | the database cannot answer now: unreachable, connection pool exhausted, statement or lock timeout, deadlock |
  | `400` | `Invalid input.` | the database refused a value the caller sent, e.g. a NUL byte in a text field |
  | `500` | `Internal error. See server logs.` | anything else: a bug, logged with its traceback |

  Every database error used to be a `503`, so one NUL byte from an anonymous
  client produced an "outage" and an `ERROR` log line, and a real bug looked
  transient.
- Every response is `Cache-Control: no-store` unless the endpoint sets its own
  caching (`/api/v1/cwes` and `/api/v1/openapi.json` send a `private` ETag
  policy; static files are `no-cache`), so no HTTP cache keeps a signed-in
  page. Chrome still restores even a `no-store` page from its back/forward
  cache without a request, so the pages check for themselves when restored:
  the app shell asks the server (`GET /api/cwes` with `If-None-Match: *`, an
  empty `304` when signed in) and goes to sign-in on a `401`, and `/api/docs`
  reloads.

## Authentication

Signing in is mandatory. Every route needs either a signed-in browser session
or a bearer token, `GET` routes included: `/api/v1/cwes`, `/api/v1/osv/status`,
`/api/v1/openapi.json`, `/api/docs` and job polls all answer only to
credentials. Four things are public, and only four:

| Public | Why |
|---|---|
| `GET /api/v1/meta` (and `/api/meta`) | container healthchecks poll it, and they hold no credentials |
| `/login` | the way in |
| `POST /logout` | the way out, which must work for a session that has already expired; it is still same-origin-checked, and without a valid session it only clears the cookie |
| `/static/…` | the stylesheet and icon the sign-in page itself needs; none of the static files is secret |

Anything else (including an endpoint added later, and a path that does not
exist) is guarded until someone lists it as public in `app.py`.

**A browser** signs in at [`/login`](#post-login) and sends the
`vulnsight_session` cookie from then on.

**A script** sends a token as `X-VulnSight-Token: <token>` or
`Authorization: Bearer <token>`. Two kinds are accepted:

- **A per-script token**. Sign in and use **API tokens** in the top bar, or
  run `python -m modules.admin token create "nightly cron"`. Either way it is
  printed once: only its SHA-256 is stored (`api_tokens`), so it cannot be
  read back. It lasts 90 days by default (`--days N`, up to 365, or
  `--forever`), and both the page and `token list` show each token's label,
  state and last use. `token revoke ID`, or the button, ends it.
- **`VULNSIGHT_API_TOKEN`**, one static value set in the environment and
  compared in constant time. Simpler, but shared by everything that uses it
  and only revoked by changing it and restarting.

A refused request to `/api/` gets `401 {"error": "Authentication required."}`;
a refused page (`/api/docs` included, since a person opens it in a browser)
is redirected to `/login?next=<the page>`. Credential lookups
are cached for 30 s per process, so a revoked token or a signed-out session can
keep working on *other* processes for up to that long.

## Machine-readable description

`GET /api/v1/openapi.json` (alias `/api/openapi.json`) serves an OpenAPI 3.1
document covering every endpoint, request schema and response schema. Load it
into Swagger Editor, Postman, Insomnia, or a client generator:

```bash
curl -s -H "X-VulnSight-Token: $TOKEN" localhost:5000/api/v1/openapi.json > vulnsight.json
openapi-generator generate -i vulnsight.json -g python -o ./client
```

The document declares the token scheme, and `/api/v1/meta` as the one path
without it.

It is served with an ETag, so `If-None-Match` gets a `304`.

`GET /api/docs` renders that document as a browsable reference page.

The document is written by hand and verified by machine, which is the only way
it stays true: `tests/test_openapi.py` fails the build if a route exists with no
description, if a description exists for no route, if the methods disagree, and,
most usefully, if a **real response from the app** does not validate against the
schema the document claims for it. A description a generator believes but the
server does not honour is worse than no description at all.

Deliberately **not** Swagger UI. Vendoring it means ~1.4 MB of minified
third-party JavaScript inside a tool whose stated constraint is that an operator
can read it end to end before pointing it at their credentials, plus relaxing
`style-src` to `'unsafe-inline'` for the styles it injects at runtime. For eight
endpoints, neither trade is worth it, and the spec itself is the interoperable
artefact, so nothing is lost.

---

## `GET /`

The application shell, served only to a signed-in browser; anything else is
redirected to `/login?next=/`. Server data is injected into `window.BOOT`:
popular packages, the curated classes (key, code, group, label, description,
core, extended, terms), OSV-supported ecosystems, whether AI is configured, the
AI call budget, and `HISTORY_SCOPE`, the per-account namespace the recent-search
list is stored under (16 hex characters of SHA-256 over the account's id and
email, so it does not name the account). The signed-in email is rendered into
the topbar's **Sign out** control, not into `BOOT`.

## `GET /login`

The sign-in form. A browser that already holds a valid session is redirected
straight to `next` instead.

## `POST /login`

An HTML form post (`application/x-www-form-urlencoded`), not JSON, because a
browser submits it:

| Field | |
|---|---|
| `email` | the account's email, case-insensitive |
| `password` | |
| `next` | where to go afterwards. Only a local path is honoured (`//evil.example`, an absolute URL, a backslash or a control character becomes `/`), so the parameter cannot be used as an open redirect. `/logout`, however it is spelled, also becomes `/`: it answers `POST` only, so landing there was a `405` |

On success: `302` to `next`, with the session cookie (Flask also sends the
matching `Expires`):

```
Set-Cookie: vulnsight_session=<random>; Max-Age=604800; HttpOnly; Path=/; SameSite=Lax
```

`Max-Age` is `VULNSIGHT_SESSION_TTL` (default 7 days). `Secure` is added when
the request arrived over TLS, when `VULNSIGHT_SECURE_COOKIES` is set, or when
`VULNSIGHT_TRUST_PROXY` is set and the proxy says `X-Forwarded-Proto: https`.
Only the SHA-256 of the cookie value is stored (`user_sessions`), so reading
the table does not let anyone impersonate a session.

On failure the form is re-rendered with one message for an unknown email, a
disabled account and a wrong password alike: `401`, "Incorrect email or
password.", and all three cost the same scrypt evaluation, so neither the
message nor the response time says which emails have accounts. An email with
whitespace, an invisible character or a second `@` in it is one of those
failures, before any database lookup.

Only **failed** attempts are rate limited. After `VULNSIGHT_LOGIN_RATE`
failures (default 10) from one client address within five minutes, every
attempt from it (the right password included) is `429` with
`Retry-After: 300`, answered before any password is checked, until the window
moves on. Successful sign-ins are not counted, so a team behind one proxy
address is not locked out by signing in. The limit is per address, not per
account, on purpose: a per-account limit would let anyone lock a colleague out
by failing ten times with their email. The trade-off is that people sharing an
address share one failure budget; see
[rate limiting](configuration.md#rate-limiting).

Accounts are created with `python -m modules.admin user add EMAIL`; there is no
sign-up page. The form post is subject to the same-origin check like every
other `POST`.

## `POST /logout`

Deletes the session row and the cookie, then redirects to `/login`. A `POST`
from a form, not a link, so it is a state change the same-origin check can
see: a cross-site page cannot sign you out.

`/logout` is public, so a `POST` whose session has already expired, or that
carries no session at all, still clears the cookie and lands on `/login`
rather than being sent to sign in first. It is a `POST` only; `GET /logout`
is a `405`.

## `GET /api/v1/meta`

Reference data for the curated taxonomy.

```json
{
  "categories": {
    "bac": {"code": "BAC", "label": "…", "description": "…",
            "core": ["284", "285", "…"], "extended": ["269", "…"]}
  },
  "ecosystems": ["maven", "go", "npm", "…"],
  "severities": ["low", "medium", "high", "critical"],
  "gh_ok": true,
  "ai_configured": true
}
```

## `GET /api/v1/cwes`

The full MITRE catalog, column-oriented to keep it small (~66 KB).

```json
{
  "version": "4.20",
  "columns": ["id", "label", "aliases", "level"],
  "rows": [["639", "Authorization Bypass Through User-Controlled Key",
            "Insecure Direct Object Reference|IDOR|…", "Base"]]
}
```

Sent with a version `ETag` and `Cache-Control: private, max-age=86400`; a
conditional request with `If-None-Match` returns `304`. `aliases` is
pipe-separated and may be empty. Deprecated CWEs are excluded.

## `GET /api/v1/osv/status`

Which OSV ecosystems are ingested into the database, and how stale.

```json
{
  "supported": ["maven", "go", "npm", "…"],
  "cached": [{"ecosystem": "maven", "size_mb": 10.1, "age_hours": 3.6, "records": 5412}]
}
```

`size_mb` is the size of the export that was downloaded, not of the index;
`records` is how many records the ingest kept. An ecosystem is absent until
its first OSV search or `python -m modules.admin osv refresh`. The same table
is printed by `python -m modules.admin osv status`.

---

## `POST /api/v1/search`

```jsonc
{
  "categories": ["bac", "cwe:1321"],   // required: classes and/or cwe:<id>
  "include_extended": true,            // default true
  "ecosystem": "maven",                // "any" or a supported ecosystem
  "affects": "org.apache.tomcat:tomcat", // exact package match
  "severity": "high",                  // any|low|medium|high|critical
  "published": ">=2026-01-01",         // or "" for any time
  "type": "reviewed",                  // reviewed|unreviewed|malware
  "sort": "published",                 // published|updated|cve_id|epss_percentage|epss_percentile
  "direction": "desc",                 // asc|desc
  "max_results": 100,                  // clamped to 1..500
  "sources": ["ghsa", "osv-native"],   // ghsa|nvd|osv|osv-native
  "refresh_osv": false,
  "include_source_records": false      // per-source snapshots; ~35% more payload
}
```

Response:

```jsonc
{
  "count": 25,
  "query": {
    "categories": ["cwe:1321", "bac"],   // canonicalised and de-duplicated
    "cwes": ["1321", "284", "…"],        // what was actually filtered on
    "ecosystem": "maven", "severity": "any", "affects": null,
    "published": ">=2026-01-01", "type": "reviewed",
    "sort": "published", "direction": "desc", "include_extended": true,
    "max_results": 100, "sources": ["ghsa"],
    "per_source": {"ghsa": 25}           // counted BEFORE merge/filter/truncate
  },
  "stats": {
    "fetched_per_source": {"ghsa": 25},  // same numbers as query.per_source
    "fetched_total": 25,                 // rows that arrived from all sources
    "after_merge": 22,                   // 3 were the same advisory twice
    "after_filter": 20,                  // 2 failed a local filter
    "returned": 20,                      // == count == len(results)
    "truncated": false                   // true when max_results cut the list
  },
  "warnings": ["…"],
  "results": [ /* normalized advisories */ ]
}
```

Each result carries `advisory_id`, `ghsa_id`, `cve_id`, `aliases`, `sources`,
`severity` and `severity_by_source`, `cvss_score`,
`cvss_vector` and `cvss_by_source`, `cwes`, `cwe_labels`, `packages`, `ecosystems`, `published_at`,
`updated_at`, `withdrawn_at`, `kev`, `epss_percentage`, `epss_percentile`,
`html_url`, `summary`, `description`, and `ai` when a fresh cached verdict exists
for **every** requested category.

`source_records` (each contributing source's untouched snapshot) is returned
only when the request sets `include_source_records`. It is about 35% of the
response by size (measured over 500 cached rows: 2.91 MB against 1.89 MB) and
is useful for auditing how a row was merged, not for displaying it.

`cvss_score` is `null` when the advisory's only vector is CVSS v4.0; v4 is not
scored here, and the reason is in
[Data sources](data-sources.md). `severity` is still populated for those, from
the publisher's own qualitative rating.

`per_source` counts are pre-merge, so they will not sum to `count`. That gap
used to be unexplainable from the response: a smaller `count` could mean rows
were de-duplicated, filtered, or cut by `max_results`, and a script had no way
to tell which. `stats` names each stage, so a client can distinguish "these were
the same advisory reported by two sources" (`after_merge < fetched_total`) from
"a local filter rejected them" (`after_filter < after_merge`).

**`truncated` means the *local* pipeline dropped rows to honour `max_results`.
It does not mean the upstream source has no more.** Each source truncates to
`max_results` on its own before the merge (GHSA does it server-side), so a
single-source search almost always reports `truncated: false` even when the
source holds thousands more. It becomes informative when several sources
contribute together. There is no cursor: to widen a search, raise `max_results`
(ceiling 500) or narrow the query by ecosystem, severity or date.

Errors: `Select at least one bug class or CWE.` ·
`Unsupported categories: cwe:99999999` · `Unsupported ecosystem: …` ·
`Invalid published filter: …` · `GHSA fetch failed.` (502, only when it was the
sole source).

## `POST /api/v1/jobs`

Runs the same search off the request thread. Takes **exactly** the body
`/api/v1/search` takes, so moving a slow query across is a URL change and
nothing else.

Use it when the query includes NVD. NVD without an API key costs ~6.5 s per CWE
in rate-limit sleeps, and a class with extended CWEs enabled resolves to well
over a hundred: minutes of wall clock, past the default timeout of most HTTP
clients. The query is not slow so much as un-completable over one connection.

```
202 Accepted
Location: /api/v1/jobs/9f3c1ab2e4d5c6b7a8f90123
```
```json
{"job_id": "9f3c1ab2e4d5c6b7a8f90123", "kind": "search",
 "status": "queued", "poll": "/api/v1/jobs/9f3c1ab2e4d5c6b7a8f90123"}
```

The query is validated before the job is created, so a malformed request is a
`400` you get now rather than a job that fails a minute later. Submitting spends
the **same** rate-limit bucket as `/api/v1/search`: queueing a search costs the
same upstream budget as running one.

## `GET /api/v1/jobs/<job_id>`

```jsonc
{
  "job_id": "9f3c1ab2e4d5c6b7a8f90123",
  "kind": "search",
  "status": "queued",        // queued | running | done | failed
  "created_at": 1756000000.0,
  "started_at": 1756000001.2,
  "finished_at": 1756000118.9,
  "result": { /* identical to a POST /api/v1/search response */ },
  "error": "GHSA fetch failed.",  // present only when status is "failed"
  "error_status": 502             // the HTTP status this failure maps to
}
```

`result` appears only on `done`, `error` and `error_status` only on `failed`;
there are no partial results to poll for. `error_status` is what the
synchronous endpoint would have returned, so a polling client can tell "your
query is wrong, do not retry" (4xx) from "upstream is unwell, back off"
(5xx) without parsing the message. The payload under `result` is byte-identical to what the
synchronous endpoint returns, so a client never parses two shapes.

Job rows live in the database, so any process on any host can answer a poll.
Like every other route it needs credentials: a job result is the output of
your own query, and a 96-bit id should not be the only thing protecting it.

Unknown or malformed ids return `404 {"error": "No such job."}`.

### Limits worth knowing before you build on this

- **No cancellation.** Python cannot interrupt a thread parked in `time.sleep`,
  and the fetch loop has no cancellation points. A running job runs to
  completion or until the process exits.
- **Execution is pinned to the process that accepted the job.** The worker pool
  is in-process. Job rows are shared, so polling works from any worker or
  host, but the work only runs where it was submitted and is never handed to
  another process. On a platform that freezes a process once its response is
  sent (serverless functions), the job stops with it, and is reported failed,
  not left hanging, by the heartbeat rule below.
- **A job whose process is gone is failed, not left `running`.** Liveness is a
  heartbeat, not a PID, because a PID says nothing about a job another
  container accepted: the owning process refreshes `heartbeat_at` on its
  unfinished jobs every 20 s, and a job with no beat for 90 s is marked
  `failed` with `The server running this job stopped while it was in flight;
  resubmit it.` (`error_status` 503) by whichever process notices first, at
  startup, or when someone polls it. A job still queued when that happens is
  never run afterwards, even if its process comes back: the caller has already
  been told to resubmit. A job unfinished three hours after it was created is
  failed regardless, as a backstop.
- **Queue depth is global.** `VULNSIGHT_MAX_QUEUED_JOBS` (default 50) counts
  queued and running jobs across every process sharing the database, and past
  it a submission is refused rather than queued:
  `503 {"error": "N searches are already queued or running. Wait for them to
  finish before submitting another."}`. Treat it as "back off and retry later".
- **One worker by default** (`VULNSIGHT_JOB_WORKERS`). The sources are rate
  limited per account, not per request, so running searches concurrently spends
  the same GitHub and NVD budget faster without finishing any job sooner.
- **Finished jobs are pruned** after `VULNSIGHT_JOB_RETENTION` seconds
  (default 24 h). Unfinished jobs are never pruned.

## `POST /api/v1/ai/classify`

```jsonc
{
  "categories": ["bac", "cwe:1321"],   // classes and/or cwe:<id>
  "advisory_ids": ["GHSA-…", "…"],     // max 100; must be in the advisory cache
  "force": false                        // ignore cached verdicts
}
```

```jsonc
{
  "categories": ["bac", "cwe:1321"],
  "verdicts":    { "GHSA-…": { /* aggregated verdict */ } },
  "by_category": { "bac": {"GHSA-…": {…}}, "cwe:1321": {…} },
  "missing":     ["GHSA-notcached"]
}
```

Advisories must already be in the `advisories` table, so run a search first.
Unknown ids come back in `missing` rather than failing the request.

**Cost:** `len(categories) × len(advisory_ids)` model calls, capped at **500**
per request. Over it you get `400` naming both factors. See
[AI classification](ai-classification.md#what-a-pass-costs).

Errors: ``AI not configured: no provider with keys (see `python -m modules.admin ai`).`` ·
`No advisories to classify.` ·
`Too many advisory IDs; maximum is 100.` ·
`Advisory identifiers may not exceed 128 characters.` ·
`Request would issue N AI calls …`

For the first, store a provider and a key with
`python -m modules.admin ai provider set …` and `ai key add`; see
[AI classification](ai-classification.md#where-the-keys-live).

## `POST /api/v1/ai/test`

Empty body. Sends one trivial prompt to confirm the endpoint is reachable
without classifying anything. With no provider configured it answers:

```json
{"ok": false, "error": "AI not configured: no provider with keys (see `python -m modules.admin ai`)"}
```

```json
{"ok": true, "model": "glm-4", "reply": "…"}
```

## `POST /api/v1/repos`

Repositories ranked by how often a bug class comes back in them. A search
says which advisories match; this says which project to look at.

```json
{"categories": ["bac"], "ecosystem": "maven", "years": 3, "limit": 50,
 "kinds": ["library"], "refresh": false}
```

`categories` takes the vocabulary a search takes, so what the board counts
is what a search of the same class returns. `years` is 1 to 20 (default 3),
`limit` 1 to 200 (default 50).

```jsonc
{
  "query": {"categories": ["bac"], "ecosystem": "maven", "years": 3},
  "repos": [{
    "repo": "github.com/go-gitea/gitea",
    "url": "https://github.com/go-gitea/gitea",
    "advisories": 68,          // what the rank is on
    "confirmed": 34, "scored": 36,   // of the ones the AI was run on
    "worst_severity": "critical",
    "last_published": "2026-10-02",
    "kind": "application",           // library | application | plugin | unknown
    "kind_reason": "its description says \"platform\"",
    "top_cwes": ["863", "284", "200"],
    "advisory_ids": ["GHSA-…"]       // the advisories behind the row
  }],
  "total_repos": 1099,        // after `kinds`, before `limit` cut them
  "total_repos_unfiltered": 1099,
  "advisories": 5000,         // how many were counted
  "truncated": true,          // the walk hit its ceiling
  "built_at": 1800000000.0, "age_hours": 3.0, "cached": true,
  "warnings": []
}
```

**Ranked by the count inside the window**, because that is the evidence the
mistake is habitual rather than one bad week. Ties break on the most recent
advisory. Severity is reported and not ranked on: one critical in an
abandoned project is not a better target than five highs in one still
shipping.

**`scored` is how many the model was run on**, and `confirmed` how many of
those it placed in one of the classes asked about. `0` and `0` means it has
not been run, not that it disagreed.

**`kind` is how the code reaches you**, which is the distinction that
decides what a finding means: a `library` arrives as a dependency, so a bug
in it is in everything that depends on it; an `application` is deployed, so
the bug is in that deployment; a `plugin` extends another product. A
framework, an SDK and a client are all `library`, because all three arrive
the same way.

It is read from what the project says about itself: the package coordinate
its ecosystem made it use, then its topics, then its description, then its
name. `kind_reason` quotes the evidence, so a label can be disagreed with
on its evidence rather than taken on faith, and a project that says nothing
is `unknown` rather than assigned a default. Measured against the 26
repositories of a real SSRF board: 21 right, 0 wrong, 5 unknown.

`kinds` serves only those kinds, filtered before `limit`, so asking for 10
libraries gives ten libraries. It does not build a second board:
`total_repos` is what survived the filter and `total_repos_unfiltered` what
there was.

**`truncated` means the walk hit its ceiling** of 5,000 advisories, so the
board ranks the most recent ones rather than all of them. It is a weaker
claim than an untruncated board and reads the same, which is why it is
reported.

GHSA only. It is the source that states which repository an advisory is
about and whose CWE tags are curated rather than inferred; a board built
from OSV's untagged records would rank repositories by how often the
keyword matcher fired.

**It is deliberately stale.** Building one walks GHSA for minutes, so the
result is kept for a week and re-served; `age_hours` says how old it is.
`"refresh": true` walks again, and only that spends from the
[search rate limit](configuration.md#rate-limiting). A refresh that cannot
reach GitHub serves the board you already had, with a warning, rather than
losing it.

Errors: the same `400`s a search gives for the categories and ecosystem,
plus `The window is 1 to 20 years.` and `The row count is 1 to 200.`;
`502 GHSA fetch failed.` when nothing is kept and GitHub cannot be reached.

## `GET /api/v1/tokens`

Every API token, without its secret. Answers a **signed-in browser session
only**: a bearer token gets `403`, here and on the two below. A token is the
credential most likely to leak (it is pasted into scripts and CI), and if it
could mint more, revoking the one that leaked would not end the access it
bought.

```jsonc
{
  "tokens": [{
    "id": 3, "label": "nightly scan", "state": "live",   // live | expired | revoked
    "created_at": "2026-12-11T02:40:00+00:00", "created_by": "you@example.com",
    "last_used_at": null, "expires_at": "2027-03-11T02:40:00+00:00"
  }],
  "default_days": 90,
  "max_days": 365
}
```

`state` is decided by the server's clock, the one validation uses, so a page
never has to compare dates in the browser's. `created_by` is null for a
token made from the command line; `expires_at` is null for one that lasts
until revoked.

## `POST /api/v1/tokens`

```json
{"label": "nightly scan", "days": 90}
```

`label` is required (up to 100 characters). `days` defaults to 90, may be 1
to 365, or `null` for until revoked. Answers `201`:

```jsonc
{
  "token": "…",            // the only time the secret is ever sent
  "shown_once": true,
  "snippets": {            // a search that runs when pasted, with the token
    "curl": "curl -s -X POST https://…/api/v1/search \\ …",   // and this host
    "python": "import json, urllib.request\n…"
  }
}
```

The snippets are composed by the server, which knows the host the caller
reached it on, and because no browser source may contain the name of the
auth header. Behind a TLS-terminating proxy they say `https`.

## `POST /api/v1/tokens/<int:token_id>/delete`

```json
{"password": "your own"}
```

Removes the token **and its record**: who made it, what used it, when it
stopped. Revoking keeps all of that; this throws it away and cannot be
undone, which is why it asks for the signed-in account's password again. A
live token is deleted too, and stops working at once.

`200 {"deleted": 3}`, `403` for a wrong password, `404` when there is no
such token. A wrong password spends from the same budget a failed sign-in
does, because it is the same guess at the same password, and past it the
answer is `429` with `Retry-After`; a successful delete spends nothing, so
clearing out a list of old tokens cannot lock you out of signing in.

## `POST /api/v1/tokens/<int:token_id>/revoke`

Ends the token: `200 {"revoked": 3}`, or `404` when there is no active token
with that id. Each process caches a token lookup for 30 seconds, so a script
already running may be answered for that long.

---

## Using the modules directly

The search pipeline does not need Flask, but it does need the database: OSV
reads its index from it, and results and verdicts are written to it. Importing
`modules.config` loads `.env`, so a `DATABASE_URL` there is picked up; the
schema must exist, which any server start or `python -m modules.admin migrate`
takes care of. One trap: `modules/db.py` ignores `DATABASE_URL` whenever
`unittest` or `pytest` has been imported; that is what keeps the test suite
off a production database, so a script run under a test runner has no
database unless it calls `db.use_database(dsn)` itself.

```python
from modules import config, search_service
config.load_dotenv()

query = search_service.parse_search_query({
    "categories": ["bac", "cwe:1321"],
    "ecosystem": "go",
    "max_results": 50,
})
outcome = search_service.run_search(query)
print(len(outcome.results), outcome.warnings, outcome.per_source)
```

Or a single source:

```python
from modules import ghsa_client as g
from modules.cwe_categories import resolve_cwes

params = g.SearchParams(ecosystem="go", cwes=resolve_cwes(["bac"]), max_results=50)
advisories = [g.normalize(a) for a in g.fetch_advisories(params)]

resolve_cwes(["cwe:1321"])      # -> ['1321']
```

The AI pass likewise. `classify_batch` is the whole of what
`POST /api/v1/ai/classify` does (cache lookup, scoring, persistence and
aggregation), so a script can score a queue without a Flask test client:

```python
from modules import ai_classifier, config
config.load_dotenv()

cfg = ai_classifier.load_config()
result = ai_classifier.classify_batch(
    cfg,
    [r["advisory_id"] for r in outcome.results],
    ["bac"],
)
for advisory_id, verdict in result["verdicts"].items():
    if verdict.get("is_match"):
        print(advisory_id, verdict["vuln_type"], verdict["reason"])
```

The advisories must already be in the `advisories` table, so run a search first;
unknown ids come back under `missing` rather than failing. It spends real money on the
same terms as the endpoint.
