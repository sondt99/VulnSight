# Getting started

## Requirements

| | |
|---|---|
| Python | 3.11+ (`typing.LiteralString`; psycopg 3.3 itself needs 3.10) |
| PostgreSQL | 14+: the one `docker compose` starts, one you run, or a hosted one (Neon, Supabase). **Required**: every piece of state lives there |
| `GH_TOKEN` | optional; without it GitHub answers 60 requests an hour instead of 5,000. A signed-in [`gh` CLI](https://cli.github.com/) supplies one by itself |
| AI credentials | optional; only the AI pass (**Classify with AI**, **Search and classify with AI**) needs them |
| `NVD_API_KEY` | optional; without it NVD costs ~7 s per CWE instead of ~0.7 s |

`requirements.txt` is Flask and click, psycopg 3 with its connection pool, and
`cryptography` for the AI keys stored in the database: exact pins, so a
rebuild is reproducible. Everything else is standard library.

Node is **not** a requirement. The browser code ships already built in
`static/`, and both the image and `run.sh` serve it as committed; only someone
changing the interface needs Node; see
[Changing the interface](#changing-the-interface).

## Run it in Docker

The shortest path: compose starts PostgreSQL as well as the app.

```bash
cp .env.example .env                                  # optional: NVD key, AI settings
docker compose up --build -d
docker compose exec vulnsight python -m modules.admin user add you@example.com
# open http://127.0.0.1:5000 and sign in
```

What to know:

- Compose runs a `db` service (`postgres:18-alpine`), keeps its data in the
  `vulnsight-pg` volume, and starts the app only once the database reports
  healthy. `DATABASE_URL` defaults to that service: **leave it unset in
  `.env`** for this setup. Compose reads `.env` for interpolation too, so a
  `DATABASE_URL` pointing at `127.0.0.1` would point the container at itself.
- The app applies schema migrations every time it starts.
- Compose publishes on **loopback only**, at `127.0.0.1:${PORT:-5000}`; set
  `PORT` in `.env` to move the host port.
- The container **cannot** reuse a host `gh auth login`, because that token
  lives in the OS keyring. GHSA still answers without one, at 60 requests an
  hour per address; for the full 5,000 put `GH_TOKEN` in `.env`, or pass it:
  `GH_TOKEN=$(gh auth token) docker compose up --build -d`.
- The container holds no state. Rebuilding or replacing it loses nothing; the
  `vulnsight-pg` volume (or your hosted database) is what to back up; see
  [Operations → Backups](operations.md#backups).

## Use a hosted database

Set `DATABASE_URL` to the provider's **pooled** connection string, in `.env` or
the shell:

```shell
# Neon: the host with -pooler in it, not the direct one
DATABASE_URL=postgresql://USER:PASSWORD@ep-example-123456-pooler.ap-southeast-1.aws.neon.tech/vulnsight?sslmode=require
```

Compose interpolates it over its default, so `docker compose up` uses the
hosted database (the `db` service still starts, and simply idles). `run.sh`
reads it the same way.

Pick a region close to where the app runs. A search or a page load costs a few
round trips, and each one is the network distance to the database: measured,
an OSV query takes ~1 ms against a local server and ~40 ms from Vietnam to
Neon's Singapore region. Why the pooled endpoint, and what it constrains:
[Operations → Hosted PostgreSQL](operations.md#hosted-postgresql).

## Run it without Docker

```bash
cp .env.example .env      # set DATABASE_URL, then YOUR own AI token if any; never commit it
./run.sh                  # creates .venv, installs dependencies, migrates, launches
.venv/bin/python -m modules.admin user add you@example.com
# open http://127.0.0.1:5000 and sign in
```

`run.sh` refuses to start without `DATABASE_URL` (in the environment or
`.env`, where it reads the same lines the app does: `export DATABASE_URL=...`
and a quoted value count, an empty `DATABASE_URL=""` does not), sets `.env` to mode 0600 and refuses a group- or world-readable one,
applies migrations with `python -m modules.admin migrate`, and only then starts
the server. It is idempotent; re-run it after pulling.

No PostgreSQL at hand? One container is enough, and matches the commented
`DATABASE_URL` in `.env.example`:

```bash
docker run -d --name vulnsight-pg -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=vulnsight -e POSTGRES_PASSWORD=vulnsight -e POSTGRES_DB=vulnsight \
  -v vulnsight-pg:/var/lib/postgresql postgres:18-alpine
```

To run without `run.sh`:

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m modules.admin migrate
.venv/bin/python app.py            # honours HOST / PORT
```

## Create the first account

Signing in is mandatory, so a fresh deployment is a locked door until an
account exists. There is no sign-up page, on purpose: the process spends the
operator's GitHub, NVD and AI credentials, and whoever can reach the port should
not be able to mint themselves access to them.

```bash
python -m modules.admin user add you@example.com    # prompts twice for the password
# Docker:
docker compose exec vulnsight python -m modules.admin user add you@example.com
```

Passwords are at least 8 characters. Secrets are never taken as command-line
arguments, where they would land in shell history and the process list: on a
terminal they are prompted for, and when piped the command reads one line
from standard input. The rest of the account commands (`passwd`, `disable`,
`list`) are in [Configuration → Accounts and
sign-in](configuration.md#accounts-and-sign-in).

Scripts and cron jobs do not sign in; they use a bearer token from
`python -m modules.admin token create "<what uses it>"`; see
[Scripting and CI](automation.md#authentication). `token revoke` takes the
numeric ID from `token list`, in ASCII digits.

A mistake in an admin command is a one-line message and a non-zero exit, not a
traceback: a bad name or label, an unknown provider or ecosystem, a migration
whose shipped body changed. A database that cannot be reached (wrong host,
wrong password, server down) reads `could not reach the database: <cause>`,
with libpq's own reason (never the password) rather than a pool timeout.

## AI provider (optional)

The AI pass speaks either the Anthropic Messages shape or the OpenAI
chat-completions shape. Providers and keys are stored in the database,
encrypted under a key that stays in your environment:

```bash
python -m modules.admin secret-key       # once; put the output in .env as VULNSIGHT_SECRET_KEY

# GLM / BigModel (OpenAI chat-completions shape)
python -m modules.admin ai provider set glm \
    --base-url https://open.bigmodel.cn/api/paas/v4 --model glm-5.3 --activate
python -m modules.admin ai key add glm   # prompts; comma-separated keys are rotated

# or any Anthropic Messages-compatible endpoint
python -m modules.admin ai provider set anthropic \
    --base-url https://your-endpoint.example.com --model model-xyz --activate
python -m modules.admin ai key add anthropic
```

A provider name is lowercase letters, digits and `_`, starting with a letter,
and neither `--base-url` nor `--model` may be blank. `ai key add` checks the
provider before it prompts: it stops if the provider does not exist, or if a
key already stored for it does not decrypt under the current
`VULNSIGHT_SECRET_KEY` (it names the fingerprints; fix the secret or `ai key
remove` them). Input with no key in it exits non-zero with `no keys given`.

**Back up `VULNSIGHT_SECRET_KEY`** somewhere other than the database. Without it
the stored keys cannot be decrypted; that separation is the point, since a
database dump alone then leaks no usable key.

In Docker, add `VULNSIGHT_SECRET_KEY` to `.env`, run `docker compose up -d` so
the container is recreated with it, and prefix the admin commands with
`docker compose exec vulnsight`. Compose also passes `VULNSIGHT_SECRET_KEY`,
`VULNSIGHT_SECRET_KEY_FILE` and `DATABASE_URL_FILE` through from the shell; a
`*_FILE` that is set wins over the plain variable. Only the entrypoint reads
the `*_FILE` forms, so with those run admin commands through it:
`docker compose exec vulnsight /entrypoint.sh python -m modules.admin ...`.

Keeping the provider in `.env` instead still works: `CVE_AI_PROVIDER`,
`GLM_TOKEN`, `ANTHROPIC_TOKEN` and friends are read while the database has no
active provider, and `python -m modules.admin ai import-env` moves them into
the database when you are ready. Multiple keys enable [key
rotation](ai-classification.md#multi-key-rotation). Full list:
[Configuration → AI provider](configuration.md#ai-provider).

## Upgrading from the SQLite version

Earlier versions kept their state in `advisories.db`, `osv_cache/` and two dot
files. `python -m modules.admin import-legacy` copies the advisories, the AI
verdicts and the key cooldowns into PostgreSQL; the exact sequence is in
[Operations → Upgrading from the SQLite
version](operations.md#upgrading-from-the-sqlite-version).

The import never writes to `advisories.db`. It opens it read-only; if that
fails (a WAL-mode file in a read-only directory cannot create its `-shm`), it
falls back to `immutable=1` and warns that rows still in the `-wal` are not
read (copy the file and its `-wal` somewhere writable to include them). A row
with an unusable value is skipped and counted, not fatal; advisories and
verdicts land in one transaction. A cooldown is imported only if it is a real
number of epoch seconds in the next year: `true`, `1e400` or a past time are
skipped and counted.

## Your first search

1. Open the app and sign in. **Broken Access Control** and **maven** are
   preselected; the query bar lists the class under **Searching for**.
2. Type `idor` into the finder in the top bar (`/` jumps there). You get the
   BAC class and `CWE-639` (*Authorization Bypass Through User-Controlled
   Key*) with its aliases.
3. Press `Enter` to add whichever you want, or just leave the preselection.
4. Click **Search** (free), or `Ctrl + Enter` (`⌘ + Enter` on a Mac), the same
   thing.
5. Click **Classify with AI** if you configured credentials. It asks first,
   with the number: *100 advisories × 1 bug class = about 100 AI calls.*
6. Tick **Confirmed only** to keep the AI-confirmed matches, then **Export**.

**Search and classify with AI** does steps 4–6 in one go and picks the sources
for you. It still asks before it spends anything.

Next: [Using the UI](usage.md) for the details, or
[Data sources](data-sources.md) to understand what each source adds.

## Changing the interface

Operators can skip this: nothing in it runs on a host that serves VulnSight.

The browser code is TypeScript in `frontend/src/` and Tailwind CSS in
`frontend/styles/`. `npm run build` compiles them into `static/app.js`,
`static/style.css` and `static/fonts/` (the fonts are self-hosted, because the
CSP is `default-src 'self'`), and those built files are committed, so the
Python service never needs Node. With Node 22, 22.18 or later, which runs the
TypeScript tests without a flag:

```bash
npm ci                 # once: exactly what package-lock.json pins
npm run build          # after every change under frontend/; commit static/ with it
npm run build:check    # fails if static/ is not what the sources build to
npm run check          # typecheck, eslint, stylelint, the node tests, then build:check
```

The server only ever serves `static/`, so an edit under `frontend/` without a
rebuild changes nothing on screen, and `build:check` is what catches a commit
that forgot one. Why the output is committed and what the CSP means for the
code: [Architecture](architecture.md). The frontend tests:
[Testing](testing.md).
