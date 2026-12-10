# Configuration

Everything is read from the environment. `modules/config.py` loads `.env` from
the project root at import with `os.environ.setdefault`, so **a real
environment variable always wins over `.env`**, handy for overriding a single
value on one run without editing the file.

`.env` is git-ignored. `.env.example` is the template; it ships with no
credentials in it.

Two settings are required: `DATABASE_URL` always, and `VULNSIGHT_SECRET_KEY`
as soon as an AI key is stored in the database. Everything else has a default.

## Database

Every piece of state (advisories, AI verdicts, jobs, the OSV index, AI
provider keys, accounts, sessions, rate-limit hits) lives in PostgreSQL.
Nothing is written to local disk, so any number of processes on any number of
hosts share one view. The tables are listed in
[Architecture → Storage](architecture.md#storage).

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | none **(required)** | A PostgreSQL connection string, e.g. `postgresql://vulnsight:vulnsight@127.0.0.1:5432/vulnsight`. Any Postgres 14+. Compose defaults it to its own `db` service. For a hosted database use the **pooled** connection string; see [Operations → Hosted PostgreSQL](operations.md#hosted-postgresql). Unset, `python app.py`, gunicorn, `run.sh` and the container entrypoint all refuse to start |
| `VULNSIGHT_DB_POOL_SIZE` | `10` | Maximum connections per process, clamped to 2–50. Each process (gunicorn worker, container, instance) has its own pool, so the server sees up to *processes × this*, so keep that under your provider's connection limit |

Migrations run on every start (`create_app()` applies any that are missing)
and can be run on their own with `python -m modules.admin migrate`. They are
append-only and checksummed; see [Architecture → Storage](architecture.md#storage).

The pool's other settings are fixed in `modules/db.py` because each one is a
latency decision rather than a preference: a 10 s connect timeout, 15 s to
wait for a free connection, idle connections closed after 5 minutes and every
connection replaced after 30, and a liveness probe only on a connection that
sat idle for more than 30 s. Why each of those: [Architecture → Designed for a
remote database](architecture.md#designed-for-a-remote-database).

**Under a test runner `DATABASE_URL` is ignored.** `.env` usually holds the
production connection string and is loaded at import, before any test can
intervene; the suite uses a throwaway database of its own instead
([Testing](testing.md#the-database-the-suite-runs-against)).

## Secret key

| Variable | Default | Meaning |
|---|---|---|
| `VULNSIGHT_SECRET_KEY` | none | 32 random bytes, URL-safe base64. Encrypts the AI provider keys stored in the database (AES-256-GCM). Generate one with `python -m modules.admin secret-key` |

It lives in the environment and **never in the database**, so a dump or a
backup of the database alone does not yield a usable AI key. The flip side:
**back it up separately.** Without it the stored keys cannot be decrypted, and
the AI pass reports itself unconfigured (with an error in the log) rather than
quietly falling back to whatever keys are in `.env`.

It is only needed once a key is stored: `ai key add` and `ai import-env`
refuse to run without it. A deployment that keeps its AI keys in `.env` does
not need one.

There is no re-encryption command. To change the key: set the new one, then
for each provider `ai key remove` and `ai key add` every key again. Remove
first: adding a key whose fingerprint is already stored is a no-op, so the old
ciphertext would stay.

## Accounts and sign-in

Signing in is mandatory: every page and API call needs a session or a bearer
token, except the sign-in page, sign-out, static files and `/api/v1/meta`
(which container healthchecks poll). There is no sign-up page; accounts are created
from the command line:

```bash
python -m modules.admin user add alice@example.com     # prompts for the password
python -m modules.admin user passwd alice@example.com  # also signs out their sessions
python -m modules.admin user disable alice@example.com # also signs out their sessions
python -m modules.admin user list
```

Passwords are at least 8 characters and stored as scrypt hashes. An email is
trimmed and lower-cased; one containing whitespace, an invisible character or
more than one `@` is refused.

| Variable | Default | Meaning |
|---|---|---|
| `VULNSIGHT_SESSION_TTL` | `604800` s (7 days) | How long a sign-in lasts. Sets both the cookie's `Max-Age` and the session row's expiry. Floors at 300 s |
| `VULNSIGHT_LOGIN_RATE` | `10` | **Failed** sign-in attempts per client address per **5 minutes**. Successful sign-ins are not counted. Once spent, every attempt from that address is `429` (`Retry-After: 300`) without its password being checked. Off when `VULNSIGHT_RATE_LIMIT` is off |
| `VULNSIGHT_SCRYPT_CONCURRENCY` | `2` | scrypt evaluations allowed at once per process, each 128 MiB. Sign-in attempts past it queue for a slot instead of allocating, so a burst of sign-ins costs at most this × 128 MiB. Floors at 1 |
| `VULNSIGHT_SECURE_COOKIES` | `0` | Mark the session cookie `Secure` even when the app cannot see TLS itself |

The session cookie is `vulnsight_session`: `HttpOnly`, `SameSite=Lax`, and
`Secure` whenever the request reached the app over HTTPS, or carried
`X-Forwarded-Proto: https` with `VULNSIGHT_TRUST_PROXY` set. Behind a proxy
that terminates TLS and sends neither, set `VULNSIGHT_SECURE_COOKIES=1`.

Signing out takes effect at once in the process that served it and within
**30 seconds** everywhere else. Disabling a user or changing a password is done
from the command line (a separate process), so it reaches running servers
within those 30 seconds. Each process caches a session lookup for that long,
because every request checks one and a database round trip each time is paid
on the hot path.

## Script access

Scripts send a bearer token as `X-VulnSight-Token: <token>` or
`Authorization: Bearer <token>`. Two kinds are accepted:

- **Database tokens**: `python -m modules.admin token create "nightly cron"`
  prints one, once; only its SHA-256 is stored. One per script, so each can be
  revoked on its own (`token revoke ID`) and `token list` shows when each was
  last used. This is the recommended form.
- **One static token** from the environment:

| Variable | Default | Meaning |
|---|---|---|
| `VULNSIGHT_API_TOKEN` | none | Accepted alongside the database tokens, compared in constant time. Cannot be revoked short of a restart, and every script shares it |

A revoked database token stops working within 30 seconds in every process
(the same lookup cache as sessions). Details: [Scripting and
CI](automation.md#authentication).

## AI provider

**The database is authoritative.** Providers and their keys are managed with
`python -m modules.admin ai ...` and stored encrypted; see
[AI classification → Where the keys live](ai-classification.md#where-the-keys-live):

```bash
python -m modules.admin ai provider set glm \
    --base-url https://open.bigmodel.cn/api/paas/v4 --model glm-5.3 --activate
python -m modules.admin ai key add glm        # prompts; comma-separate several keys
```

The provider's **name** picks the wire format: `glm` speaks the OpenAI
chat-completions shape (`{base_url}/chat/completions`, bearer auth); every
other name speaks the Anthropic Messages API (`{base_url}/v1/messages`,
`x-api-key`).

The variables below are the fallback. They are read only while the database
has **no active provider**, and by `python -m modules.admin ai import-env`,
which copies the provider `CVE_AI_PROVIDER` names (base URL, model and every
key) into the database and activates it. After that they can be deleted from
`.env`.

| Variable | Default | Meaning |
|---|---|---|
| `CVE_AI_PROVIDER` | `anthropic` | Which provider the environment describes: `anthropic` (Messages shape) or `glm` (chat-completions shape) |
| `<PREFIX>_TOKEN` / `AI_TOKEN` | none | API key. **Comma-separated for [multi-key rotation](ai-classification.md#multi-key-rotation)** |
| `<PREFIX>_BASE_URL` / `AI_BASE_URL` | `glm` → BigModel v4; otherwise none | Endpoint root |
| `<PREFIX>_MODEL` / `AI_MODEL` | none | Model id |

`<PREFIX>` is `ANTHROPIC` or `GLM`; each provider reads its own prefixed
variable and falls back to the generic `AI_*` name, so both can live in one
`.env`. Without a key, a model and a base URL (from either source), the AI
pass reports itself unconfigured and the top bar shows **AI not configured**.

The active provider is read from the database at most once every 30 seconds
per process, so a change made with the admin commands reaches a running
server within that window, with no restart.

### AI tuning

| Variable | Default | Meaning |
|---|---|---|
| `AI_THINKING` | `false` | Enable the provider's reasoning mode. Slower; also raises the default timeout and token budget |
| `AI_CLASSIFY_TIMEOUT` | `45` s (`180` if thinking) | Per-call HTTP timeout |
| `AI_CLASSIFY_MAX_TOKENS` | `512` (`4096` if thinking) | Response budget; must fit reasoning **plus** the JSON verdict |
| `AI_CLASSIFY_WORKERS` | one per key, 2–8 | Concurrency of the classify batch; an explicit value is clamped to 1–16 |

The first three are read at import, so they need a restart to change;
`AI_CLASSIFY_WORKERS` is read on every batch.

## Data sources

| Variable | Default | Meaning |
|---|---|---|
| `GH_TOKEN` / `GITHUB_TOKEN` | none | The token GHSA requests carry. Optional: without one GitHub allows an address 60 requests an hour, with one 5,000. Falls back to `gh auth token` when the CLI is signed in, which a container cannot do |
| `NVD_API_KEY` | none | Without it NVD sleeps ~6.5 s between requests instead of ~0.7 s. [Free key](https://nvd.nist.gov/developers/request-an-api-key) |

## Server

| Variable | Default | Meaning |
|---|---|---|
| `HOST` | `127.0.0.1` | Bind address, **for `python app.py` only**. Gunicorn ignores it and binds from `--bind`; the image binds `0.0.0.0` inside the container and compose publishes the port on loopback |
| `PORT` | `5000` | |
| `VULNSIGHT_PUBLIC_HOST` | none | Extra hostnames to accept as same-origin for the CSRF check, comma-separated. Needed for any name browsers use other than loopback or the server's literal IP (a reverse proxy, a LAN hostname), or every sign-in and search is refused as cross-origin. On Vercel (`VERCEL=1`) the deployment's own domains, from `VERCEL_PROJECT_PRODUCTION_URL`, `VERCEL_BRANCH_URL` and `VERCEL_URL`, are accepted without it |
| `MAX_REQUEST_BYTES` | `1048576` | Request body cap; floors at 1 KiB |

`--debug` is refused off loopback: Werkzeug's debugger is remote code execution.

### Secrets from files (Docker)

The container entrypoint reads a secret from a file when `<NAME>_FILE` is set,
for each of `DATABASE_URL`, `VULNSIGHT_SECRET_KEY`, `VULNSIGHT_API_TOKEN`,
`GH_TOKEN`, `GITHUB_TOKEN`, `NVD_API_KEY`, `AI_TOKEN`, `GLM_TOKEN`,
`ANTHROPIC_TOKEN` and `OPENAI_TOKEN`. A value in the environment shows up in
`docker inspect`, `/proc/1/environ` and `docker compose config`; a Docker
secret is a 0400 file in a tmpfs. The entrypoint refuses to start if a named
file cannot be read. `docker-compose.yml` has a commented `secrets:` example.

Only processes started through the entrypoint see those values.
`docker compose exec vulnsight python -m modules.admin ...` bypasses it, so a
`DATABASE_URL` or `VULNSIGHT_SECRET_KEY` supplied as a file is missing there;
run the admin command through the entrypoint instead:
`docker compose exec vulnsight /entrypoint.sh python -m modules.admin ...`,
which resolves the files and then `exec`s the command.

## Rate limiting

Applies to `POST` only, per client address. The window is **shared by every
process** through the database (`rate_limit_hits`, one statement per check), so
running more gunicorn workers or containers does not multiply the limit. If the
database is unreachable each process falls back to counting in memory rather
than either failing open or refusing every request.

| Variable | Default | Meaning |
|---|---|---|
| `VULNSIGHT_RATE_LIMIT` | `on` | `0`/`off`/`false`/`no` disables limiting entirely, sign-in included |
| `VULNSIGHT_RATE_WINDOW` | `60` s | Window length for the search and AI buckets |
| `VULNSIGHT_SEARCH_RATE` | `30` | `/api/search` **and** `/api/jobs` calls per window; they share one bucket, since queueing a search costs the same upstream budget as running one |
| `VULNSIGHT_AI_RATE` | `20` | `/api/ai/classify` and `/api/ai/test` calls per window |
| `VULNSIGHT_TRUST_PROXY` | unset | Read the client address from `X-Forwarded-For`, counting from the **right**, and honour `X-Forwarded-Proto` for the cookie's `Secure` flag. Only set this behind a proxy you control. Left unset, everyone behind a proxy shares its address |
| `VULNSIGHT_TRUSTED_HOPS` | `1` | How many proxies append to `X-Forwarded-For` before the request reaches this process. Only read when `VULNSIGHT_TRUST_PROXY` is set |

Sign-in has its own limiter, `VULNSIGHT_LOGIN_RATE` above, over a fixed
five-minute window, and it counts **failures only**: the budget is checked
before the password is (a spent budget is `429` with no scrypt evaluation,
even for the right password), and an attempt is recorded only once it has
failed. Counting every attempt locked a team behind one proxy out after ten
successful sign-ins.

It is keyed per client address, not per account. A per-account limit would let
anyone lock a colleague out by failing ten times with their email; the price
of the address key is that everyone sharing an address shares one failure
budget, so ten typos behind one proxy lock that proxy out for five minutes.
Behind a proxy you control, set `VULNSIGHT_TRUST_PROXY` so the key is each
client's own address. Because the check and the record are two steps,
attempts already being served when the budget runs out still finish, so a
burst can overshoot by at most the number of requests the server handles at
once (threads × processes).

A throttled request gets `429` with `Retry-After`. The limiter runs *after*
authentication, so a request rejected for a missing session or a bad token
spends nothing, so an unauthenticated caller cannot exhaust the operator's
budget.

**Why the entry is counted from the right.** A proxy does not overwrite
`X-Forwarded-For`, it appends to it: nginx's own
`$proxy_add_x_forwarded_for` is "whatever the client sent, plus the peer
address I saw". The leftmost entry is therefore still the attacker's string
even behind a proxy you fully control. Reading it meant anyone could send
`X-Forwarded-For: 10.0.0.<n>` and get a fresh rate-limit bucket on every
request, past the limiter that is the only thing metering the operator's
paid AI calls and GitHub quota; and it ran the other way too, since sending
a colleague's address spent *their* bucket. Set `VULNSIGHT_TRUSTED_HOPS` to
the number of proxies in front of this process; with the default of 1, the
last entry is the address your single proxy observed. If the chain is
shorter than that, the peer address is used instead, because a short chain
means the client supplied all of it.

## Background jobs

`POST /api/v1/jobs` runs a search off the request thread. See
[Scripting and CI](automation.md#choose-sync-or-async-by-whether-nvd-is-in-the-query).

| Variable | Default | Meaning |
|---|---|---|
| `VULNSIGHT_JOB_WORKERS` | `1` | Jobs run concurrently **per process**, clamped to 1–8. One by default because the sources are rate limited per *account*, not per request, so concurrency spends the same GitHub and NVD budget faster without finishing anything sooner |
| `VULNSIGHT_MAX_QUEUED_JOBS` | `50` | How many searches may be queued or running (across **every** process sharing the database) before a submission is refused. Past this depth a poll URL would not resolve for hours. The refusal is meant to be a `503`, but `app.py` does not catch it yet, so a client currently gets `500` ([open findings](open-findings.md)) |
| `VULNSIGHT_JOB_RETENTION` | `86400` s | How long a finished job's row is kept. Unfinished jobs are never pruned |

## Fixed limits (code, not environment)

These are deliberate ceilings rather than knobs, because raising them changes
cost, security or correctness rather than convenience:

| Constant | Value | Where | Why |
|---|---|---|---|
| `MAX_AI_CALLS_PER_REQUEST` | `500` | `modules/config.py` | One classify request costs `categories × advisories` model calls. Capping the *product* is the only cap that reflects the real bill |
| `MAX_AI_BATCH` | `100` | `modules/config.py` | Advisories per classify request |
| `MAX_CATEGORY_INPUTS` | `100` | `modules/search_service.py` | Query targets per search |
| `MAX_CWE_ID_DIGITS` | `7` | `modules/cwe_categories.py` | Bounds the `cwe:<id>` form |
| `max_results` | `1`–`500` | `modules/search_service.py` | Clamped from the request |
| `MIN_PASSWORD_LENGTH` | `8` | `modules/accounts.py` | The floor; scrypt makes each guess expensive, length makes there be many |
| `SCRYPT_N` | `2**17` | `modules/crypto.py` | OWASP's floor for scrypt: 128 MiB and a measurable fraction of a second per guess. Stored in each hash, so it can be raised without invalidating old ones; a sign-in rehashes |
| `HEARTBEAT_SECONDS` / `ORPHAN_AFTER_SECONDS` | `20` / `90` | `modules/cache.py` | A job whose owner has not beaten for 90 s is failed by whichever process notices; several missed beats, so a busy process is not declared dead |
| `DEFAULT_MAX_AGE` | `24 h` | `modules/osv_client.py` | How old an ecosystem's OSV index may get before a search refreshes it |

The UI reads `MAX_AI_CALLS_PER_REQUEST` out of the bootstrap payload and sizes
its batches from it, so it never trips the server cap.

## What is kept where

Nothing persistent is written to local disk. The one local file is transient:
an OSV refresh streams the ecosystem's export (up to ~220 MB for npm, capped at
512 MB) to a temporary file in the system temp directory and deletes it as soon
as it has been ingested. In the container that is `/tmp` in the container
layer, so leave room for it.

The files the SQLite version wrote (`advisories.db` (with `-wal` / `-shm`),
`osv_cache/`, `.ai_key_cooldown.json`, `.vulnsight_api_token`) are still
git-ignored, because existing checkouts hold them and
`python -m modules.admin import-legacy` reads them. Nothing writes them any
more; see [Operations → Upgrading from the SQLite
version](operations.md#upgrading-from-the-sqlite-version).
