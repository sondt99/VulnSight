# Architecture

Flask, PostgreSQL, and no frontend build step. `requirements.txt` is five
packages, each there for a reason the standard library cannot cover:

| Package | Why |
|---|---|
| Flask (+ click) | the web layer |
| `psycopg[binary]` | the PostgreSQL driver. Every piece of state lives in the database, so this is not optional |
| `psycopg-pool` | keeps connections open between requests. Against a hosted database a fresh TLS connection costs several hundred milliseconds — more than the query |
| `cryptography` | AES-256-GCM for the AI provider keys stored in the database. The standard library has no authenticated cipher |

Everything else — HTTP clients, JSON, zip, zlib, scrypt, threading — is
stdlib. That is a deliberate constraint: this is a tool an operator should be
able to read end to end before pointing it at their credentials.

## Module map

```
app.py                     854   Flask routes, sign-in, request guards, response headers
modules/
  config.py                 64   minimal .env loader; the AI cost limits
  db.py                    621   connection pool, timeouts, circuit breaker, migrations
  schema.py                347   the schema, as an append-only list of migrations
  crypto.py                235   AES-256-GCM for stored keys, scrypt passwords, token hashes
  accounts.py              295   users, browser sessions, API tokens
  ai_store.py              369   AI providers, their encrypted keys, key cooldowns
  admin.py                 595   operator CLI: migrate, users, AI keys, tokens, OSV, legacy import
  search_service.py       1107   the pipeline: parse -> fetch -> merge -> sort -> enrich
  query_filters.py         167   one filter vocabulary, applied after the merge
  records.py                69   per-record normalize guard shared by the clients
  http_retry.py            181   one retry/backoff policy for all four upstreams
  cwe_categories.py        775   bug classes, labels, cwe:<id> ad-hoc classes, keywords
  cwe_catalog.py          2206   GENERATED -- full MITRE names/aliases (tools/)
  ghsa_client.py           373   `gh api /advisories`, cursor pagination, normalize()
  nvd_client.py            501   NVD API v2, 120-day windowing, rate-limit sleeps
  osv_client.py            939   bulk export ingested into osv_records; CWE + keyword queries
  epss_client.py           159   FIRST EPSS scores, batched
  cvss.py                  124   CVSS v3.0/3.1 base score from vector (spec rounding)
  cache.py                 434   advisories, AI verdicts and job rows in PostgreSQL
  jobs.py                  459   submit/poll queue for slow searches; in-flight heartbeat
  ai_classifier.py        1352   provider client, prompt, verdict cache, key rotation
  openapi.py               666   the OpenAPI description of /api/v1
  security.py              357   CSRF origin check, bearer-token parsing, shared rate limiter
templates/index.html       416   page shell -- HTML and Jinja only
templates/login.html        47   the sign-in form
static/app.js             1943   all UI logic; server data arrives via window.BOOT
static/style.css          2186   design tokens + components, light and dark
tools/
  checks/                        the revert checks, one module per area
  audit_tests.py           425   finds tests that can no longer fail
  design_audit.py          830   measures contrast/targets/focus in a real browser
  generate_cwe_catalog.py  352   regenerates modules/cwe_catalog.py from MITRE XML
  sync_check_counts.py     207   rewrites the revert-check figures and their index
  sync_cwe_catalog_doc.py  147   rewrites the CWE catalog figures in three docs
  revert_checks.py         293   reverts each fix, asserts the suite goes red
  sync_bug_classes_doc.py   95   rewrites the class tables in bug-classes.md
  sync_module_map.py       144   rewrites the line counts in this very table
  sync_testing_doc.py      148   rewrites the per-file test counts in testing.md
```

Every module is importable without Flask. `search_service.run_search()` is the
whole product, callable from a script — see [API](api.md#using-the-modules-directly).
A script that touches state needs `DATABASE_URL`, exactly as the server does.

## Request lifecycle

`create_app()` loads `.env`, applies any pending migration, and fails the
jobs whose owning process has stopped heartbeating — all before the first
request. A missing `DATABASE_URL` stops it there, with the reason.

Then four guards run before every request, in registration order, which
Flask makes load-bearing:

1. **CSP nonce** — a fresh nonce per response for the inline scripts. First,
   so a response that a later guard short-circuits still carries a valid
   `script-src` rather than `'nonce-'`.
2. **CSRF** — `POST` / `PUT` / `PATCH` / `DELETE` must look same-origin
   (`Origin`, else `Referer`, plus `Sec-Fetch-Site`; `VULNSIGHT_PUBLIC_HOST`
   for proxies). The sign-in and sign-out forms go through it like every
   API call.
3. **Auth** — signing in is mandatory. A request passes with a session cookie
   that maps to an unexpired session of an active user, or with a bearer
   token (`X-VulnSight-Token` or `Authorization: Bearer`) that matches
   `VULNSIGHT_API_TOKEN` in constant time or a live row of `api_tokens`.
   Only three endpoints are public: static files, `/login`, and
   `/api/v1/meta`, which container healthchecks poll. Everything else —
   including an endpoint added later and an unknown path — is guarded until
   someone lists it as public. A refused `/api/` call gets `401` JSON; a
   refused page is redirected to `/login?next=<the page>`. If the database
   cannot answer the question, the answer is `503`, never a pass.
4. **Rate limit** — after auth on purpose: the other order let an
   unauthenticated caller spend the operator's bucket and lock them out with
   `429` while every one of its own requests was a `401`. `POST` only;
   `/search` and `/jobs` share one bucket, `/ai/classify` and `/ai/test`
   another, matched on the endpoint so the `/api/v1/` aliases cannot escape
   it. The counters are shared by every process through the database.

Sign-in has its own limiter, inside the `/login` view: the endpoint is public,
so the auth guard never stands in front of it, and what it meters is password
guesses per client address over five minutes, not upstream budget.

Any route that reaches the database answers an outage with `503` ("try
again"), not a `500` that reads as a bug.

Responses carry `Content-Security-Policy` (`default-src 'self'`, nonce'd
scripts, no inline styles, `object-src 'none'`, `frame-ancestors 'none'`,
`form-action 'self'`), `X-Content-Type-Options`, `X-Frame-Options: DENY`,
`Referrer-Policy: same-origin` and a restrictive `Permissions-Policy`.

`same-origin`, not `no-referrer`, and the difference is not cosmetic. Under
`no-referrer` a browser sends `Origin: null` on an HTML form `POST` (the Fetch
spec's "append a request Origin header" step), so the CSRF guard refused the
sign-in form and nobody could sign in. `same-origin` still sends nothing to
any other site.

The CSP has a practical consequence for anyone extending the UI: an injected
`<style>` tag is silently dropped, and inline `style="…"` attributes do not
apply. All styling must go through `static/style.css`.

## The search pipeline

`modules/search_service.py`, in order:

1. **Parse and validate** (`parse_search_query`). Bounded string lists, canonical
   `cwe:<id>` folding, ecosystem/severity/type/date validation. A category is
   either a curated class or a CWE that MITRE actually defines.
2. **Resolve CWEs** — union of each target's `core` (+ `extended`), de-duplicated,
   order preserved.
3. **Fetch, sequentially per source** — GHSA → OSV → NVD → OSV-native. Sources
   run one after another; wall-clock is the sum. Each truncates to `max_results`
   internally, so up to `4 × max_results` records reach the merge.
4. **Merge** (`merge_advisories`) — union-find over the full identifier set
   (`advisory_id`, `cve_id`, `ghsa_id`, `osv_id`, `aliases`). GHSA wins as the
   base record; every source's snapshot is kept under `source_records`, severity
   and CVSS are kept per source, and the highest of each is promoted.
   `published_at` is the *base advisory's* own date — promoting the earliest
   across sources backdated a 2026 advisory to its 2021 CVE.
5. **Re-filter** — `published` / `affects` / `severity` are enforced again, so a
   fuzzier server-side filter cannot leak rows through. The test runs against
   *each source's* record, not the merged one: the merge promotes the highest
   severity, so filtering the merged value would drop a `high` GHSA advisory the
   moment NVD called the same CVE `critical`. Adding a source never subtracts
   results.
6. **Sort, truncate, enrich** — in that order for non-EPSS sorts, which keeps
   EPSS to one batched request instead of one per 100 pre-truncation records.
   Sorting *by* EPSS necessarily enriches before sorting.
7. **Persist and label** — upsert into `advisories`, attach CWE labels, and
   attach a cached AI verdict **only if every requested category has a fresh
   one**. A partial cache hit is never presented as a finished decision. The
   write and the verdict read are best-effort: a database that refuses either
   costs the copy or the cached verdict, not a search that has already spent
   minutes of rate-limited upstream budget.

## Frontend

No framework, no build. `templates/index.html` is a static shell; server data
arrives once in `window.BOOT`; `static/app.js` owns all behaviour. The page is
only ever served to a signed-in browser, so an API call that comes back `401`
means the session ended under the page, and `app.js` sends the browser back
through `/login` with the current view as `next`. Signing out is a form that
`POST`s to `/logout` — a state change the CSRF guard can see, not a link.

State lives in four places, each with one owner:

| State | Owner |
|---|---|
| Selected classes | the checkboxes themselves |
| Selected CWEs | a `Set` of bare ids, rendered as chips |
| Result set + verdicts | `LAST` / `AI`, plus `AI_CATS` recording *which selection* the verdicts answer |
| Recent searches | `localStorage`, keyed by a query signature |

`AI_CATS` is the interesting one: it is what lets the UI notice that verdicts on
screen no longer answer the current query and refuse to filter with them.

## Storage

Everything lives in the PostgreSQL database named by `DATABASE_URL` (14 or
newer). Nothing is written to local disk, so any number of processes on any
number of hosts — gunicorn workers, containers, a laptop running the admin CLI
— share one consistent view. One table per kind of record, never a generic
key/value table, so the schema alone says what the application keeps:

| Table | Holds |
|---|---|
| `advisories` | every normalized advisory a search returned. `/api/v1/ai/classify` reads records back from here by id, so this is the AI pass's input, not a convenience copy |
| `ai_classifications` | one verdict per (advisory, bug class), with the fingerprint that decides whether it may be reused |
| `jobs` | queued searches: request, result or error, owner, `heartbeat_at` |
| `osv_ingests` | one row per ingested OSV ecosystem: when, how many records, the keyword-list fingerprint, the zlib preset dictionary |
| `osv_records` | one compressed OSV record per row, with its CWEs, native flag and keyword tags pulled out for filtering |
| `ai_providers` | endpoint and model per AI provider; at most one active |
| `ai_api_keys` | the provider's keys, AES-256-GCM encrypted, in rotation order |
| `ai_key_cooldowns` | keys known to be spent, by fingerprint, until when |
| `users` | email and scrypt password hash |
| `user_sessions` | one row per signed-in browser; only the SHA-256 of the cookie |
| `api_tokens` | bearer tokens for scripts; only the SHA-256, plus label and last use |
| `rate_limit_hits` | the shared sliding window. `UNLOGGED`: a crash forgives at most one window, and it is written on every limited request |
| `schema_migrations` | which migrations ran, with the checksum of the SQL that ran |

Two type choices that look arbitrary and are not:

- **Blobs are `json`, not `jsonb`.** `jsonb` reorders object keys, and the AI
  verdict fingerprint and several exports are built from records read back out
  of these columns. `json` returns exactly the text that was stored.
- **Timestamps the application computes with are `double precision` epoch
  seconds** (`fetched_at`, job times, cooldowns, rate-limit hits): they flow
  into API responses and into the code's own timing logic as floats.
  Bookkeeping columns nothing computes with (`created_at` on accounts and
  keys) are `timestamptz`.

### Migrations

`modules/schema.py` is an append-only list. `db.migrate()` runs each pending
migration in its own transaction under a transaction-scoped advisory lock, so
two instances booting together cannot both apply version *N*. Postgres DDL is
transactional, so a migration lands completely or not at all — there is no
half-applied schema to repair by hand. The SHA-256 of each migration's SQL is
recorded when it runs, and a database that ran a different body for a shipped
version refuses to start: editing a shipped migration silently forks the schema
between databases that ran the old text and those that run the new one. Change
the schema by appending.

`create_app()` migrates on boot; `./run.sh` runs `python -m modules.admin
migrate` first so a failure is visible before the server starts.

The SQLite version this replaced had four migrations and a lesson worth
keeping: its v3 renamed the id column but not the copy of the id inside the
stored JSON, so records read back had no id and the AI batch keyed every result
by `""`. `python -m modules.admin import-legacy` reads every one of those old
schema versions and restores the id into the JSON as it copies — see
[Operations](operations.md#upgrading-from-the-sqlite-version).

## Designed for a remote database

From a developer laptop a round trip to a hosted Postgres is tens of
milliseconds, and that, not query execution, is what a request pays for. The
data layer is shaped around counting round trips:

- **Pooled connections** (`modules/db.py`). One pool per process, recreated
  after a fork. A fresh TLS connection costs several hundred milliseconds;
  a pooled one costs nothing.
- **Probe only when idle.** A connection is checked with `SELECT 1` before
  use only if it has sat unused for 30 s (`IDLE_PROBE_SECONDS`), long enough
  for a server or middlebox to have dropped it, or if a zero-timeout poll of
  its socket shows the server has hung up on it (a restart, an idle timeout,
  `pg_terminate_backend`) — a syscall, not a round trip. Probing on every
  checkout would double the cost of every query.
- **Autocommit for single statements.** A transaction costs a `BEGIN` and a
  `COMMIT` round trip around the statement — measured at 126 ms against 45 ms
  for the same `SELECT 1` on a hosted database. Every lookup on the request
  path goes through `db.autocommit()`; `db.connection()` is for statements
  that must land together.
- **One statement per rate-limit decision.** Lock, prune, count and insert
  run inside the `rate_limit_hit()` function (migration 2, rewritten in
  migration 3 so that a call deletes only its own key's expired rows and
  prunes other keys' with `SKIP LOCKED` — pruning the whole scope under a
  per-key lock deadlocked under load). Done client-side it was five round
  trips, ~190 ms, on every search and classify request.
- **Unchanged advisories are not rewritten.** The upsert skips a row whose
  stored record is identical, so a search that returns 500 known advisories
  leaves no dead tuples behind; `fetched_at` is when the content last changed.
- **Batched reads and writes.** Advisories are read by id as one array
  parameter (`= ANY(%s)`), cached verdicts for every category in one query,
  and upserts are pipelined with `executemany` — one round trip per batch,
  not per record.
- **Short in-process caches** for the reads made on every request: the
  session or token lookup and the active AI provider are cached for 30 s
  per process. The cost is stated in [Known limits](#known-limits).
- **OSV pages are one statement each**, returning the dictionary digest
  with the rows in the same snapshot. Measured: median 1 ms locally, ~40 ms
  from Vietnam to a Neon database in Singapore.

Hosted providers' pooled endpoints (Neon's `-pooler` host, Supabase's port
6543) run PgBouncer in transaction mode, and everything above stays inside
what that mode supports: no server-side prepared statements
(`prepare_threshold=None`), only transaction-scoped advisory locks
(`pg_advisory_xact_lock`), and no session state carried from one transaction
to the next. See [Operations](operations.md#hosted-postgresql).

## When the database fails

A database that is down, frozen or stuck on a lock must cost a request a few
seconds, not a server thread for as long as the outage lasts — eight threads
waiting on nothing also stall the routes that never touch the database.
`modules/db.py` bounds every wait:

| Wait | Bound | Where |
|---|---|---|
| a statement | 30 s (`statement_timeout`) | server default, migration 3 |
| a lock | 10 s (`lock_timeout`) | server default, migration 3 |
| a free pooled connection | 5 s, then `PoolTimeout` | `POOL_TIMEOUT_SECONDS` |
| a new connection | 5 s | `CONNECT_TIMEOUT_SECONDS` |
| unacknowledged data on the wire | 20 s (`tcp_user_timeout`) | `TCP_USER_TIMEOUT_MS` |
| any one reply from the server | 45 s, then `db.NoReply` | `REPLY_TIMEOUT_SECONDS` |

The timeouts are server defaults (`ALTER DATABASE … SET`, or `ALTER ROLE …
IN DATABASE` for a role that does not own its database) rather than a `SET`
per session, because through PgBouncer's transaction pooling a session `SET`
lands on whichever backend ran it. The OSV ingest and migrations lift them for
their own transaction (`db.long_transaction()`, `SET LOCAL`). The reply
deadline covers what the server cannot: a frozen server — a paused container,
a backend stuck on a hung disk — never enforces its own timeout, and its
kernel keeps acknowledging packets, so no TCP timeout fires either.

- **Circuit breaker.** After a checkout fails to get a connection at all
  (`PoolTimeout`) or the server stops answering (`NoReply`), checkouts fail at
  once with `db.CircuitOpen` for 4 s; then one checkout is let through as a
  trial while the rest keep failing fast. The rate limiter sees the failure
  immediately and counts in-process instead of waiting again. Measured with
  the database stopped and 8 threads each making a request every 200 ms for
  30 s: 18 requests completed before, each after the 15 s pool timeout; 936
  after, median under a millisecond, the longest 5 s.
- **Recovery is prompt.** The pool retries a failed connection with
  exponential backoff; it now gives up after 10 s
  (`RECONNECT_TIMEOUT_SECONDS`) instead of psycopg_pool's five minutes, and
  the next checkout starts a fresh attempt at once. After a 40 s outage the
  first request succeeded 3 s after the database was back, against 27 s with
  the library default.
- **Dead siblings are cleared.** A connection that dies under its statement
  opens nothing — after a quick restart the server is already back — but
  every idle connection is checked in the background before it is handed
  out. With the hung-up check above, a database restart no longer costs
  each process one failed request per pooled connection.
- **Jobs heartbeat only what is running.** The process refreshes
  `heartbeat_at` on its in-flight jobs alone, and retries recording a job's
  end for ~30 s. A job whose end could not be recorded leaves the in-flight
  set, stops being heartbeated, and is failed by the next poll once its
  heartbeat is 90 s old — by its own process too.

## Known limits

Written down rather than discovered later:

- **Sources are fetched sequentially.** Wall-clock is the sum, and NVD without an
  API key dominates it (~6.5 s per CWE).
- **Truncation is per source, before the merge.** So sorting by a field the
  sources do not support server-side (EPSS, CVE ID) ranks the page you fetched,
  not the corpus; and "oldest first" is honoured by GHSA but ignored by OSV/NVD.
- **A job runs in the process that accepted it.** Job rows are shared, so any
  process can answer a poll, and a job nothing heartbeats any more is
  reported failed by whichever process notices — but the work itself is not
  handed over. See [API → jobs](api.md#limits-worth-knowing-before-you-build-on-this).
- **Sign-out, revocation and account changes take up to 30 s to reach other
  processes.** The session/token lookup is cached per process; the process
  that served the change forgets at once, the others when their entry expires.
  The same holds for an AI provider or key changed with the admin CLI.
- **The first search of an OSV ecosystem ingests it on the request path** —
  for npm, a ~220 MB download and a quarter of a million rows. Run
  `python -m modules.admin osv refresh` ahead of time to keep that off a
  user's request.
- **While the database is unreachable, rate limits count per process.** Failing
  open would leave paid AI calls unmetered during an outage; failing closed
  would turn a database blip into an outage of every limited endpoint.
- **AI-confirmed rows are pinned to the top** of the client-side ordering,
  regardless of the chosen sort. Convenient during triage, but it means the
  visible order is not purely the sort you selected.
- **The bug-class taxonomy is a judgement call.** Umbrella CWEs in `core` buy
  recall at the cost of precision; that trade is what the AI pass compensates
  for. See [Bug classes](bug-classes.md#reading-the-tables-honestly).
- **`static/app.js` has no module system.** It is covered by the
  browser suite rather than unit tests, because its behaviour only exists in a
  document.
