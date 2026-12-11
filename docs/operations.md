# Operations

## Exposure

Every page and API call requires a signed-in session or a bearer token. Three
endpoints answer without one: the sign-in page, static files, and
`/api/v1/meta` (with its `/api/meta` alias), which container healthchecks
poll. Everything else (including a route added later, and an unknown path)
redirects a browser to `/login` and answers a script `401`.

That changes what publishing the port means: it exposes a sign-in page, not
the operator's credentials. The defaults still stay conservative, because the
process holds live ones (the GitHub token, AI keys, NVD key) and spends them for
anyone who signs in: `python app.py` binds `127.0.0.1` unless `HOST` says
otherwise, and compose publishes on loopback only.

Before you widen it:

- **Put TLS in front.** Passwords and session cookies cross the connection;
  over plain HTTP anyone on the path reads them. Terminate TLS at a reverse
  proxy and set `VULNSIGHT_TRUST_PROXY=1` (and `VULNSIGHT_TRUSTED_HOPS` if
  there is more than one proxy) so the rate limiters key on the real client
  and the session cookie is marked `Secure` from `X-Forwarded-Proto`. If the
  proxy does not send that header, set `VULNSIGHT_SECURE_COOKIES=1`.
- **Set `VULNSIGHT_PUBLIC_HOST`** to the name browsers use. The CSRF check
  accepts loopback and the server's literal IP on its own; any other name is
  refused as cross-origin, the sign-in form included. On Vercel the
  deployment's own domains are accepted without it (see [Vercel](#vercel)).
- **There are no roles.** Every account can search and spend AI budget.
  Accounts, AI keys and API tokens are managed only from the command line,
  by someone who can reach the database.
- **`/api/v1/meta` is public by design.** It returns the curated taxonomy, the
  ecosystem and severity lists, and two booleans: whether a GitHub token is
  configured and whether AI is configured.
- `--debug` is refused off loopback: Werkzeug's debugger is remote code
  execution.

The bind guards that used to sit here (`VULNSIGHT_BIND`, `VULNSIGHT_EXPOSE`,
the refusal to start on a non-loopback interface, and the API token generated
into the data directory) are gone. They existed because the API had no
accounts; with mandatory sign-in there is nothing left for them to protect.

Read [SECURITY.md](../SECURITY.md) before publishing the port.

## Where state lives

All of it is in PostgreSQL, one table per kind of record
([schema](architecture.md#storage)). Nothing persistent is on local disk, so
the app container can be replaced at will.

| Tables | What | Lifetime |
|---|---|---|
| `advisories` | every normalized advisory a search returned; the AI pass reads its input from here | forever; refreshed on each search that returns the row |
| `ai_classifications` | one AI verdict per (advisory, bug class) | forever; a changed model or prompt retires a row by fingerprint rather than deleting it. **These cost money to rebuild** |
| `jobs` | queued and finished background searches | finished ones pruned after `VULNSIGHT_JOB_RETENTION` (24 h) |
| `osv_ingests`, `osv_records` | the OSV index, one row per record | refreshed when older than 24 h |
| `ai_providers`, `ai_api_keys` | AI endpoint, model and keys, the keys encrypted under `VULNSIGHT_SECRET_KEY` | until removed with `python -m modules.admin ai` |
| `ai_key_cooldowns` | which keys are spent, by SHA-256 prefix, until when | expired rows are ignored |
| `users`, `user_sessions`, `api_tokens` | accounts, signed-in browsers, script tokens (sessions and tokens stored as SHA-256) | sessions deleted after expiry (housekeeping runs on sign-in); revoked tokens kept, marked revoked |
| `rate_limit_hits` | the shared sliding window, `UNLOGGED` | pruned on every check |
| `schema_migrations` | which migrations ran, with checksums | forever |

The OSV index dominates the size. Measured: npm's 232,611 records take ~40 MB
of compressed payload, and Go, Maven and npm together come to 123 MB including
indexes. Everything else is small beside it.

Useful queries (`psql "$DATABASE_URL"`, or `docker compose exec db psql -U vulnsight`):

```sql
SELECT count(*) FROM advisories;
SELECT model, count(*), count(*) FILTER (WHERE fingerprint IS NULL) AS no_fingerprint
  FROM ai_classifications GROUP BY model;
SELECT relname, pg_size_pretty(pg_total_relation_size(oid))
  FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace
 ORDER BY pg_total_relation_size(oid) DESC;
```

`python -m modules.admin osv status` lists each ingested ecosystem with its
record count, export size and age.

Safe to empty at any time: `jobs` (finished rows), `rate_limit_hits`, and the
OSV index (`DELETE FROM osv_ingests WHERE ecosystem = 'npm'` cascades to its
records; the next search that needs it re-ingests). Emptying `advisories`
leaves the verdicts in place but stops the AI pass classifying a row until a
search brings it back, because the pass reads its input from that table.

## Backups

**The database is the whole state, and `VULNSIGHT_SECRET_KEY` is the one
thing that must not be in it.** Back up both, separately.

```bash
# The OSV index is skipped: it is the bulk of the size and is rebuilt from
# OSV's export. osv_ingests is skipped with it -- restoring the ingest rows
# without their records would mark an empty index fresh for 24 hours.
pg_dump --format=custom \
  --exclude-table-data=osv_ingests --exclude-table-data=osv_records \
  --exclude-table-data=rate_limit_hits \
  "$DATABASE_URL" > vulnsight-$(date -u +%F).dump

# Compose's own database:
docker compose exec -T db pg_dump -U vulnsight --format=custom \
  --exclude-table-data=osv_ingests --exclude-table-data=osv_records \
  --exclude-table-data=rate_limit_hits vulnsight > vulnsight-$(date -u +%F).dump

# Restore into an empty database, then start the app; it migrates forward.
pg_restore --no-owner --dbname "$DATABASE_URL" vulnsight-2026-12-10.dump
```

Use a `pg_dump` at least as new as the server: compose runs PostgreSQL 18, so
the `db` container's own copy is the safe one.

The secret key: a dump without it restores everything except the AI keys, which
then fail to decrypt (the AI pass reports itself unconfigured) and have to be
added again. A dump *with* it is a dump that leaks the keys, which is why it
is kept out of the database in the first place. Store it where you store other
credentials, not next to the dumps.

Hosted providers keep their own history (Neon: point-in-time restore and
branches); a dump of your own is still the copy that survives losing the
account.

## Hosted PostgreSQL

VulnSight works against any Postgres 14+, and is built to work well against a
remote one (Neon, Supabase, RDS); see [Architecture → Designed for a remote
database](architecture.md#designed-for-a-remote-database).

**Use the pooled endpoint.** On Neon that is the host with `-pooler` in its
name; on Supabase, port 6543. Each VulnSight process holds up to
`VULNSIGHT_DB_POOL_SIZE` connections (default 10), and hosted plans cap direct
connections low; the provider's PgBouncer multiplexes them. Keep `sslmode=require`
in the URL.

Those poolers run PgBouncer in **transaction mode**, where consecutive
transactions on one client connection may land on different server
connections. The code stays inside what that allows, and anything added to it
has to as well:

- **No server-side prepared statements.** The pool sets psycopg's
  `prepare_threshold=None`; a named statement prepared on one backend does not
  exist on the next.
- **Only transaction-scoped advisory locks.** Migrations, an OSV ingest and the
  rate-limit check each take `pg_advisory_xact_lock`, released by their own
  COMMIT. A session-level lock would outlive the transaction on a backend the
  client no longer owns.
- **No session state between transactions.** No `SET`, no temporary table that
  outlives its transaction (the ingest's staging table is `ON COMMIT DROP`).
  The statement and lock timeouts are server defaults for that reason, and
  the OSV ingest and migrations lift them with `SET LOCAL`, which ends with
  the transaction.

**Repository boards.** Migration 5 adds `repo_rankings`, one row per
question asked. It is derived data: nothing references it, and dropping the
table costs one rebuild per question. A row is rebuilt on request after a
week.

**Token expiry.** Migration 4 gives `api_tokens` an `expires_at`. Tokens made before it keep a null expiry, meaning until revoked, as they always did; new ones last 90 days unless told otherwise.

**Timeouts.** Migration 3 sets `statement_timeout = 30s` and `lock_timeout =
10s` as defaults for the database (`ALTER DATABASE`), or, when VulnSight's role
does not own the database, for that role in it (`ALTER ROLE … IN DATABASE`).
They apply to sessions opened afterwards, so pooled connections pick them up as
they are recycled (within 30 minutes) or at the next restart. They also apply
to your own `psql` sessions as that role: run `SET statement_timeout = 0`
before a long manual query. `pg_dump` and `pg_restore` lift them by
themselves. How the app bounds every other wait, and fails fast during an
outage, is in [Architecture → When the database
fails](architecture.md#when-the-database-fails).

Latency is the other thing to plan for: every round trip costs the network
distance to the database. Measured from Vietnam to Neon's Singapore region, an
OSV query is ~40 ms against ~1 ms locally. Put the app in, or near, the
database's region. Neon also suspends an idle compute by default, so the first
request after a quiet spell waits for it to start; the pool replaces a
connection the server dropped while it slept.

`DATABASE_URL` is a credential. In Docker, pass it as a secret file
(`DATABASE_URL_FILE`; see [Configuration → Secrets from
files](configuration.md#secrets-from-files-docker)) rather than in the
environment.

## Vercel

VulnSight runs on Vercel as one Python function. Two files make that work:

- `wsgi.py` holds the module-level `app` Vercel's runtime looks for. Vercel
  reads app.py, index.py, server.py, main.py, wsgi.py and asgi.py in that
  order and serves the first that binds `app` at the top level. app.py binds
  none on purpose: building the app connects to the database and applies
  migrations, and the tests import app.py, so the search reaches wsgi.py.
- `vercel.json` runs the function in `sin1` (Singapore), beside a Neon
  database in `ap-southeast-1`, gives it up to 300 seconds, and leaves the
  tests, docs, tools and frontend sources out of the bundle. **Set `regions`
  to the Vercel region nearest your database:** every page makes several
  round trips to it, and one between Washington (Vercel's default, `iad1`)
  and Singapore takes about a quarter of a second.

Set these in the project's Environment Variables, then redeploy:

| Variable | Value |
|---|---|
| `DATABASE_URL` | the database's **pooled** connection string (on Neon, the `-pooler` host) |
| `VULNSIGHT_SECRET_KEY` | the key the AI keys in the database were stored under |
| `VULNSIGHT_TRUST_PROXY` | `1`. Vercel replaces `X-Forwarded-For` with the visitor's address; without this every visitor shares one rate-limit bucket, and ten mistyped passwords lock everyone out for five minutes |
| `VULNSIGHT_SECURE_COOKIES` | `1`. Vercel serves only HTTPS |
| `VULNSIGHT_PUBLIC_HOST` | only for a domain of your own. The deployment's own `.vercel.app` names are accepted without it: the app reads them from `VERCEL_PROJECT_PRODUCTION_URL`, `VERCEL_BRANCH_URL` and `VERCEL_URL`, which Vercel sets while **Automatically expose System Environment Variables** is on (the default). With neither, the sign-in form is refused as cross-origin |

The first request after a deploy applies any pending migration, as every
start does.

What does not work there:

- **OSV's daily re-ingest inside a search.** A search that finds an
  ecosystem's index more than a day old downloads it again in the request,
  and for npm or PyPI that can outlast the 300 seconds. Refresh the index from
  a machine instead, as below.
- **Background jobs** (`/api/v1/jobs`). A job runs in a thread after its
  response, and a serverless function is not kept running for it.

## Keeping the OSV index fresh

An ecosystem is ingested the first time a search needs it, and re-ingested by a
search once it is older than 24 hours, when the keyword list in the code has
changed, or when the user ticks *Re-download the OSV export for the next
search* under **More filters** (it unticks itself after that one search). Each
of those puts a download (npm's export is ~220 MB) and an ingest on that
search's request path.

To keep them off it, refresh from cron more often than the 24-hour check:

```cron
# Every 12 hours. No arguments refreshes every ecosystem already ingested.
0 */12 * * *  cd /srv/vulnsight && .venv/bin/python -m modules.admin osv refresh
# Docker:
0 */12 * * *  cd /srv/vulnsight && docker compose exec -T vulnsight python -m modules.admin osv refresh
```

- `osv refresh npm go` names ecosystems, which also ingests one for the first
  time.
- A refresh always downloads, and then writes only the rows whose content
  changed: OSV changes a few hundred records a day, and rewriting all 230k of
  npm's would leave as many dead rows for vacuum to reclaim.
- `--rebuild` also builds a fresh compression dictionary, which rewrites every
  row. The dictionary is otherwise kept across refreshes, so there is rarely a
  reason to.
- Refreshes of one ecosystem are serialised across every process by an
  advisory lock, and each lands in one transaction: a search running meanwhile
  reads the previous rows, never half of each.
- A refresh that fails leaves the existing index serving, and a search that
  triggers one falls back to it, unless the keyword list has changed since it
  was built, in which case the CWE-less path refuses rather than answering from
  tags computed for a different list. Run `osv refresh` after deploying a change
  to the bug-class keywords.

## AI quota

With several keys, an exhausted key is put in cooldown and skipped rather than
retried. Cooldowns are rows in `ai_key_cooldowns`: key fingerprints, never the
keys. They survive restarts and are shared: a process loads every recorded
cooldown for its keys when it first builds its AI configuration. A process
already running learns of a newly spent key from its own first refusal, so
expect **one** wasted call per newly-exhausted key per running process. After
that it costs nothing until its stated reset. Details and the measurements:
[AI classification → multi-key rotation](ai-classification.md#multi-key-rotation).

To see the state, watch the log when a process starts using AI (restored
cooldowns are logged as `API key #N still cooling down for Ns`), or query it:

```sql
SELECT fingerprint, to_timestamp(cooldown_until) AS until
  FROM ai_key_cooldowns WHERE cooldown_until > extract(epoch FROM now());
```

A key refused with 401/403 is parked for 24 hours. Once you have fixed it,
clear the cooldown by hand (`python -m modules.admin ai key list PROVIDER`
shows the fingerprints) and restart, since a running process keeps its own
copy:

```sql
DELETE FROM ai_key_cooldowns WHERE fingerprint LIKE '3f9a1c%';
```

## Cost control

| Lever | Where |
|---|---|
| `max_results` | **Max results** under More filters (25–500 in the UI, 1–500 in the API); caps how many advisories a pass can touch |
| Number of selected targets | multiplies the pass: `N targets = N calls per advisory` |
| `MAX_AI_CALLS_PER_REQUEST` (500) | server-side hard cap per request |
| `VULNSIGHT_AI_RATE` (20/min) | request-rate cap, shared by every process |
| `NVD_API_KEY` | not money, but ~10× wall-clock on NVD queries |

Every UI action that starts an AI pass (**Classify with AI**, **Confirmed
only**, **Search and classify with AI**) asks first, with the number: *100
advisories × 2 bug classes = about 200 AI calls.* Verdicts already stored for
the question are reused and cost nothing; retrying the rows that failed
re-sends only those. If you want a dry run, search without the AI pass; that
is always free.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Refuses to start: `DATABASE_URL is not set` | no database configured | set it in `.env` or the environment; see [Configuration → Database](configuration.md#database) |
| `503 Database unavailable. Try again shortly.` | the database is unreachable, frozen or stuck on a lock, or every pooled connection stayed busy for 5 s; for 4 s after such a failure requests fail at once rather than each waiting again | check `DATABASE_URL`, the network, and whether a hosted compute is suspended or out of connections |
| Refuses to start: `migration N (...) was applied with a different body` | a shipped migration in `modules/schema.py` was edited | restore its original text and append a new migration instead |
| Sign-in answers `{"error": "Cross-origin request blocked."}` | the browser's host name is not loopback, the server's IP, or in `VULNSIGHT_PUBLIC_HOST` | add the name to `VULNSIGHT_PUBLIC_HOST` |
| Sign-in succeeds and lands back on the sign-in page | the cookie is `Secure` (`VULNSIGHT_SECURE_COOKIES=1`) but the page is plain HTTP, so the browser drops it | serve over TLS, or unset it |
| `Too many sign-in attempts` | `VULNSIGHT_LOGIN_RATE` per 5 minutes from your address | wait; behind a proxy, check `VULNSIGHT_TRUST_PROXY`; without it every user shares the proxy's bucket |
| No account, or a forgotten password | accounts are created only from the command line | `python -m modules.admin user add EMAIL` / `user passwd EMAIL` |
| A disabled user or revoked token still works for a moment | each process caches a session or token lookup for 30 s | expected; it stops within 30 s everywhere |
| The top bar shows **GitHub no token** | no `GH_TOKEN`, and no signed-in `gh` | `gh auth login`, or set `GH_TOKEN`; searches work meanwhile, at 60 requests an hour |
| The top bar shows **AI not configured** | no active provider with a key, base URL and model | see [Configuration → AI provider](configuration.md#ai-provider) |
| **AI not configured**, and the log says `AI keys in the database cannot be decrypted` | `VULNSIGHT_SECRET_KEY` is missing or is not the key the AI keys were stored under | restore the right key; failing that, re-add the keys under the new one |
| Admin commands in Docker say `DATABASE_URL is not set` | the secrets come from `*_FILE`, and `docker compose exec` bypasses the entrypoint that reads them | `docker compose exec vulnsight /entrypoint.sh python -m modules.admin ...` |
| `GHSA fetch failed.` | network, a rate limit, or a token GitHub refused | the log line says which; `curl -i https://api.github.com/advisories?per_page=1` shows the same error by hand |
| Search returns far fewer than `max_results` | per-source truncation then exact re-filtering, most visible with NVD + `affects` | widen `max_results`, or drop the package filter |
| NVD takes minutes | ~6.5 s per CWE without a key | set `NVD_API_KEY`, or select fewer CWEs |
| First OSV search for an ecosystem is slow | downloading and ingesting the export (220 MB for npm) | wait once, or ingest ahead of time with `osv refresh <ecosystem>`; see [above](#keeping-the-osv-index-fresh) |
| `429 Too many requests` | VulnSight's own rate limiter, not the upstream | raise `VULNSIGHT_SEARCH_RATE` / `VULNSIGHT_AI_RATE`, or wait |
| `AI quota exhausted` | all keys in cooldown | add keys, or wait for the stated reset |
| AI verdicts never come from cache | the fingerprint changed (model, prompt or class description), or old rows have a `NULL` fingerprint | expected; see [the verdict cache](ai-classification.md#the-verdict-cache) |
| Verdicts look wrong after changing the query | they were scored for the previous selection | the banner is telling you exactly that; re-run the pass |
| Advisories with `No CWE tag` and no verdicts | OSV-native records need the AI pass | run *Classify with AI*, or deselect that source |
| A cached advisory cannot be classified | it is not in the `advisories` table | run a search first; `missing` in the response lists them |

## Upgrading

1. `git pull`
2. `./run.sh`: re-installs dependencies if they changed and applies migrations
   before starting. In Docker: `docker compose up --build -d`.
3. Migrations also run whenever the app starts. Each one runs in its own
   transaction under an advisory lock, so several instances booting at once
   cannot both apply it, and a migration that fails rolls back completely.
   PostgreSQL DDL is transactional, so there is no half-applied schema to repair.
4. If MITRE published a new CWE release, refresh the catalog:
   `python tools/generate_cwe_catalog.py && python -m unittest discover -s tests`

Nothing in the upgrade path deletes data.

## Upgrading from the SQLite version

Versions before the move to PostgreSQL kept their state in local files:
`advisories.db` (advisories and AI verdicts), `osv_cache/` (the OSV zips),
`.ai_key_cooldown.json` and `.vulnsight_api_token`, in the project root, or in
the `vulnsight-data` Docker volume at `/data`. The importer copies what is
worth keeping; the rest is regenerated.

**Without Docker:**

```bash
# 1. Stop the old server, so advisories.db is not being written.
git pull
# 2. In .env: set DATABASE_URL (and VULNSIGHT_SECRET_KEY if the AI keys move
#    into the database), and delete VULNSIGHT_DATA_DIR, VULNSIGHT_BIND and
#    VULNSIGHT_EXPOSE -- nothing reads them any more.
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m modules.admin migrate
.venv/bin/python -m modules.admin import-legacy \
    --sqlite advisories.db --cooldown .ai_key_cooldown.json
.venv/bin/python -m modules.admin ai import-env       # optional: AI keys from .env
.venv/bin/python -m modules.admin user add you@example.com
./run.sh
```

If `VULNSIGHT_DATA_DIR` pointed elsewhere, pass the files from there.

**With Docker**, the old files are in the volume, which the new compose file no
longer mounts. Start the new stack, then run the importer in a one-off
container with the old volume attached (`docker volume ls` shows its name;
`vulnsight_vulnsight-data` by default):

```bash
docker compose up --build -d
docker compose run --rm -v vulnsight_vulnsight-data:/legacy vulnsight \
  python -m modules.admin import-legacy \
    --sqlite /legacy/advisories.db --cooldown /legacy/.ai_key_cooldown.json
docker compose exec vulnsight python -m modules.admin ai import-env   # optional
docker compose exec vulnsight python -m modules.admin user add you@example.com
```

What the importer does:

- It opens the SQLite file read-only, and handles every schema the old versions
  shipped: rows keyed by `ghsa_id` (v1/v2), and rows from before v4 whose JSON
  has no `advisory_id`.
- **It never downgrades.** A row already in PostgreSQL is replaced only by a
  newer copy (`fetched_at` for advisories, `created_at` for verdicts), and a
  cooldown only ever lengthens. Running it twice, or after the new version has
  been live for a while, loses nothing.
- It reports what it read, what it skipped as unreadable, and what the database
  holds afterwards. On the maintainer's Neon database it moved 1,051 advisories
  and 393 AI verdicts, verified against the source for identical content and
  key order (894 of the 1,051 records differ from the SQLite text only in JSON
  whitespace).

What it does not import, on purpose:

- **`osv_cache/`.** The zips are re-downloaded and ingested on first use, or
  ahead of time with `python -m modules.admin osv refresh maven go npm`.
- **`.vulnsight_api_token`.** Scripts that read it need a token of their own:
  `python -m modules.admin token create "nightly cron"`, or set the old value as
  `VULNSIGHT_API_TOKEN` to keep them working unchanged.

Once the numbers look right, the old files can be deleted; they stay
git-ignored until you do. The old volume is not removed by anything:
`docker volume rm vulnsight_vulnsight-data` when you are done with it.
