# Security policy

VulnSight is a **research UI** for querying GHSA, NVD, and OSV by bug class,
for one operator or a small team. It is not a multi-tenant SaaS. Every user
signs in. The process holds the operator's AI keys, GitHub token and optional
NVD key, and spends them on `/api/search` and `/api/ai/*` for anyone who is
signed in or holds an API token. All state lives in PostgreSQL.

The default deployment is loopback-only (`http://127.0.0.1:5000`). Publishing
it further is supported behind TLS, with the settings in
[Operator requirements](#operator-requirements).

## Supported versions

There are no numbered releases. Security fixes land on `main` and apply to the
latest commit only. Older snapshots are unsupported — including the SQLite
versions before accounts existed, whose only protection off loopback was a
shared token.

## Reporting a vulnerability

**Do not open a public GitHub issue** for an exploitable finding (auth bypass,
CSRF that spends keys, secret leakage, RCE, SSRF, and similar).

1. Use [GitHub private vulnerability reporting](https://github.com/vinsoc-cyber/VulnSight/security/advisories/new)
   on this repository.
2. If that form is unavailable, email the maintainer at the address on
   [sondt99's GitHub profile](https://github.com/sondt99). Put `VulnSight`
   in the subject.

Include:

- affected commit SHA (or `main` as of a date)
- impact (who can exploit it, and what they gain)
- reproduction steps or a proof of concept
- whether you have already disclosed it elsewhere

You should get an acknowledgement within **7 days**, and a decision
(fix / won't-fix / not a vulnerability) within **30 days**. Please give at
least **90 days** after a fix is on `main` before public write-ups, unless we
agree otherwise.

Public issues are fine for hardening ideas, docs gaps, and non-exploitable
bugs.

## Threat model

### Trust boundaries

1. **The network.** Every request is untrusted until it carries a valid
   session cookie or bearer token. Four endpoints answer without one: the
   sign-in page, sign-out (a same-origin-checked `POST` that, without a valid
   session, only clears the cookie), static files, and `/api/v1/meta`
   (taxonomy plus two booleans, for healthchecks). Everything else, including
   routes added later and unknown paths, is refused — the allowlist is four
   names, not a path prefix. Mutating requests also pass a same-origin check, and searches, AI
   calls and sign-in attempts are rate limited.
2. **The database is the trust boundary for state.** Whoever can *write* to it
   controls the deployment: they can insert an account with a password hash
   they chose, mint an API token, or change the active AI provider's base URL
   so the app sends the decrypted keys to a server of theirs. That is by
   design — the admin commands are exactly such writes — and it is why the
   role in `DATABASE_URL` must be treated as an administrator credential.
   Whoever can only *read* it (a leaked dump or backup) gets advisory data, AI
   verdicts, account emails, scrypt password hashes, SHA-256 hashes of session
   and API tokens (useless: the tokens are 256-bit random), and AI keys
   encrypted under a key that is not in the database.
3. **The process environment.** `VULNSIGHT_SECRET_KEY`, `DATABASE_URL`,
   `GH_TOKEN`, `NVD_API_KEY` and any `.env` AI keys. Reading the environment of
   the running process yields all of them; it is the one place they are
   allowed to meet.
4. **Upstream content.** Advisory text, OSV exports and AI responses are
   untrusted data. Advisory text is fenced in the prompt and the model is told
   never to follow it; OSV archives are size- and inflation-capped.

### Accounts and sessions

- Passwords are hashed with scrypt (N=2^17, r=8, p=1 — 128 MiB per guess),
  NFKC-normalized, with the parameters stored in the hash so the cost can be
  raised later; a sign-in rehashes an old one.
- An unknown or disabled email costs the same scrypt evaluation as a wrong
  password, and both get one message, so the form does not enumerate accounts.
- At most `VULNSIGHT_SCRYPT_CONCURRENCY` (default 2) scrypt evaluations run at
  once per process; further sign-in attempts queue for a slot rather than each
  allocating 128 MiB, which is what took a worker to 1.1 GB under eight
  concurrent attempts. The decoy evaluation for an unknown account queues in
  the same line, so waiting time does not separate real accounts from absent
  ones.
- **Failed** sign-in attempts are limited per client address
  (`VULNSIGHT_LOGIN_RATE`, default 10 per 5 minutes); successful ones are not
  counted, so a team behind one proxy is not locked out by signing in. A spent
  budget is answered `429` (`Retry-After`) before any password is checked, so
  the right password cannot be confirmed past the limit. The key is the
  address rather than the account on purpose — a per-account limit would let
  anyone lock a colleague out — at the cost that users sharing an address share
  one failure budget.
- A session is a 256-bit random cookie, `vulnsight_session`: `HttpOnly`,
  `SameSite=Lax`, `Secure` on TLS. Only its SHA-256 is stored. It expires after
  `VULNSIGHT_SESSION_TTL` (7 days); signing out deletes it; changing a password
  or disabling an account deletes all of that user's sessions.
- Each process caches a session or token lookup for 30 seconds, so a sign-out,
  disable or revocation reaches every other process within that window.
- The post-sign-in redirect only accepts a same-origin path, and never
  `/logout`.
- Every response is `Cache-Control: no-store` unless its endpoint sets its own
  (`private` for the two ETag'd API documents, `no-cache` for static files),
  so no HTTP cache keeps a signed-in page. Because Chrome restores even
  `no-store` pages from its back/forward cache without asking the server, a
  restored page is hidden until it has re-checked the session, and goes to
  sign-in if the session has ended — so Back after signing out does not show
  the signed-in page again.

What accounts do **not** have: roles (every account can search and spend AI
budget), self-service sign-up or password reset (both are command-line only),
multi-factor authentication, or per-account lockout. Guessing spread across many
addresses is bounded only by scrypt's cost and the password's strength.

### Secrets at rest

- **AI provider keys** are encrypted with AES-256-GCM under
  `VULNSIGHT_SECRET_KEY`, with a random nonce per value and the row's provider
  as associated data, so a ciphertext copied onto another provider's row fails
  to decrypt instead of becoming its key. The secret key is never stored in the
  database; a dump alone yields no usable key. A key's fingerprint (a SHA-256
  prefix) is what is shown, logged and used for cooldowns.
- **API tokens** are 256-bit random, shown once at creation, stored as SHA-256,
  and revocable one by one. `VULNSIGHT_API_TOKEN`, the optional static
  alternative, is compared in constant time.
- **Secrets are never command-line arguments** to the admin tool, where they
  would reach shell history and every process listing; they are prompted for
  or read from standard input.

### In and out of scope

| In scope | Out of scope |
| --- | --- |
| Reaching any non-public endpoint without a valid session or token; forging, fixing or replaying a session | Anything that first requires write access to the database or read access to the process environment — those are the trust boundary, documented as such |
| CSRF that uses a signed-in browser to search, classify, or sign in or out | A signed-in user spending the operator's AI or GitHub budget: that is what an account is for, and the cost caps bound the rate |
| Account enumeration through the sign-in form (messages or timing); an open redirect through `next` | Online guessing of a weak password within the documented rate limit |
| Recovering AI keys from a database dump without `VULNSIGHT_SECRET_KEY` | Prompt injection that only skews AI *verdicts* (advisory text is untrusted evidence by design) |
| Secret leakage in HTTP responses, HTML, logs shipped to clients, committed files, or plaintext in the database | Findings that require `--debug`, a world-readable `.env` the operator created, or a compromised `gh` login |
| XSS, HTML injection, or CSV formula injection in the UI / export | Vulnerabilities in GHSA / NVD / OSV / the configured AI provider / the hosted database provider |
| SQL injection, path traversal, zip-slip, SSRF, command injection in this codebase | Dependency CVEs with no reachable path in VulnSight (report them upstream too) |

## Operator requirements

Follow these if you load real credentials:

- Keep `.env` out of git (it is git-ignored). Never commit `DATABASE_URL`,
  `VULNSIGHT_SECRET_KEY`, `GLM_TOKEN`, `AI_TOKEN`, `ANTHROPIC_TOKEN`,
  `GH_TOKEN`, `NVD_API_KEY`, or `VULNSIGHT_API_TOKEN`. `./run.sh` sets `.env`
  to mode `0600` and refuses to start with a group- or world-readable one.
- **Back up `VULNSIGHT_SECRET_KEY` separately from database backups.** Stored
  together, a stolen backup is a stolen set of AI keys; lost, the stored keys
  must be re-added.
- **Treat the database role as an administrator credential** (boundary 2
  above) and database dumps as sensitive: they hold account emails, password
  hashes and your verdicts.
- In Docker, pass secrets as files (`DATABASE_URL_FILE`,
  `VULNSIGHT_SECRET_KEY_FILE`, `GH_TOKEN_FILE`, ...) rather than environment
  variables, which show up in `docker inspect` and `docker compose config`.
- Compose publishes **`127.0.0.1:5000` only**. Before publishing beyond
  loopback: terminate TLS in front of the app (passwords and session cookies
  cross that connection), set `VULNSIGHT_PUBLIC_HOST` to the name browsers use,
  set `VULNSIGHT_TRUST_PROXY` only behind a proxy you control, and give every
  account a strong password.
- Disable accounts that should no longer have access
  (`python -m modules.admin user disable EMAIL`) and revoke tokens no longer in
  use (`token revoke ID`); `token list` shows when each was last used.
- Do not run `python app.py --debug` anywhere but loopback; it refuses to.

Relevant knobs ([Configuration](docs/configuration.md) has them all):

| Variable | Role |
| --- | --- |
| `VULNSIGHT_SECRET_KEY` | Encrypts the AI keys stored in the database; never stored there |
| `VULNSIGHT_SESSION_TTL` | Session lifetime (default 7 days) |
| `VULNSIGHT_LOGIN_RATE` | Failed sign-in attempts per address per 5 minutes (default 10) |
| `VULNSIGHT_SCRYPT_CONCURRENCY` | scrypt evaluations at once per process, 128 MiB each (default 2) |
| `VULNSIGHT_SECURE_COOKIES` | Force `Secure` on the session cookie behind a TLS proxy that does not say so |
| `VULNSIGHT_API_TOKEN` | Optional static bearer token, alongside the revocable ones in the database |
| `VULNSIGHT_PUBLIC_HOST` | Extra CSRF Origin hosts (comma-separated DNS names) |
| `VULNSIGHT_TRUST_PROXY` | Read the client address and scheme from proxy headers |
| `VULNSIGHT_SEARCH_RATE` / `VULNSIGHT_AI_RATE` | Per-address limits, shared by every process (default 30 / 20 per 60s) |

## What the app already enforces

- Authentication on every route except four, decided by endpoint name, so a
  route added without thought is guarded rather than public.
- JSON `Content-Type` on mutating APIs (rejects simple form CSRF against them).
- Origin/Referer parsed with `urlsplit` (not a prefix match); `Sec-Fetch-Site:
  cross-site` is blocked. The sign-in and sign-out forms are POSTs through the
  same gate. `Referrer-Policy: same-origin` rather than `no-referrer`, because
  under `no-referrer` browsers send `Origin: null` on a form POST and the gate
  refused the sign-in form; `same-origin` still sends nothing to other sites.
- Generic client errors for AI provider HTTP bodies, `gh` stderr and database
  failures; raw detail stays in server logs. A database error is a `503` only
  when the database cannot answer now (unreachable, pool exhausted, timeout,
  deadlock); a value it refuses, such as a NUL byte, is `400 Invalid input.`
  and logged without a traceback, so an anonymous request cannot fake an
  outage or page the operator; anything else is a `500` logged with its
  traceback.
- CSP (`default-src 'self'`, `script-src 'self'` + per-response nonce,
  `style-src 'self'` with no inline styles, `form-action 'self'`),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, a restrictive
  `Permissions-Policy`. The page's script, stylesheet and fonts are all served
  from `static/` — the fonts are self-hosted for exactly this reason — so it
  loads nothing from another origin.
- CSV export prefixes formula-like cells with `'`.
- The test suite ignores `DATABASE_URL` and runs against a throwaway database,
  so a test run cannot truncate the database `.env` points at.
- In the image, the application source is not writable by the account the app
  runs as, and nothing else needs to be: there is no state directory.

## Secrets and data

| Item | Handling |
| --- | --- |
| `.env` | Git-ignored, mode 0600 under `run.sh`. Placeholders only in `.env.example`. |
| PostgreSQL | Public advisory data, AI verdicts, accounts (emails, scrypt hashes), SHA-256 hashes of sessions and API tokens, AES-256-GCM-encrypted AI keys, cooldown fingerprints. Not a plaintext secrets store, but sensitive: see boundary 2. |
| `VULNSIGHT_SECRET_KEY` | Environment (or a Docker secret) only. Never in the database, never logged. |
| Session cookie | `HttpOnly`, so page scripts cannot read it; the UI holds no token of its own. |
| Pre-PostgreSQL files | `advisories.db`, `osv_cache/`, `.ai_key_cooldown.json` and `.vulnsight_api_token` stay git-ignored. The last holds a live token if scripts still use it; delete it once they have their own (see [Operations](docs/operations.md#upgrading-from-the-sqlite-version)). |

## Safe harbor

Good-faith research against your own checkout, or an instance you control, is
welcome. Do not use findings to access other people's keys, GitHub accounts,
or AI quotas.
