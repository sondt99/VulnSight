# VulnSight

**Search vulnerability advisories by *bug class*, not by keyword.**

Advisory titles are inconsistent. A real Broken Access Control bug is often
written up without the words "BOLA", "BFLA" or "IDOR" appearing anywhere, so
keyword search misses it silently: the worst failure mode for a triage tool,
because the result looks like an answer.

Every reviewed advisory *is* tagged with one or more **CWE** IDs. VulnSight
filters on the CWE set that characterises a bug class, merges GHSA + NVD +
OSV.dev through their alias graph, and can then run an **LLM pass** that reads
each advisory and states whether the root cause really is the class you asked
for.

```
you ask:  "Broken Access Control, Maven, last year"
          → 15 CWEs → GHSA + NVD + OSV → merged & de-duplicated
          → optional AI pass: is_match / confidence / vuln_type / reason
          → CSV / JSON
```

---

## Quick start

All state lives in PostgreSQL, and signing in is mandatory. Docker Compose
brings up both the app and a database:

```bash
cp .env.example .env                                   # optional: GitHub and NVD keys, AI settings
docker compose up --build -d
docker compose exec vulnsight python -m modules.admin user add you@example.com
# open http://127.0.0.1:5000 and sign in
```

Without Docker, point `DATABASE_URL` in `.env` at any PostgreSQL 14+ (a hosted
one such as Neon works: use its pooled connection string), then:

```bash
./run.sh                  # creates a venv, installs dependencies, migrates, launches
.venv/bin/python -m modules.admin user add you@example.com
```

Needs Python 3.11+. Not Node: the browser
code ships built in `static/`, and only changing the interface takes Node 22:
`npm ci && npm run build`, then commit `static/`
([details](docs/getting-started.md#changing-the-interface)). Coming from the
SQLite version? `python -m modules.admin import-legacy` moves your advisories
and AI verdicts across:
[the steps](docs/operations.md#upgrading-from-the-sqlite-version).
[Docker, hosted databases and AI keys →](docs/getting-started.md)

## What you get

- **The whole CWE catalog is searchable.** Type a code (`639`), MITRE's official
  name ("prototype pollution"), or a community alias (`IDOR`, `BOLA`, `SSRF`,
  `XXE`) and pick from all **956 weaknesses of CWE 5.0**. The catalog is
  searched in the browser, well under a millisecond per keystroke, no round
  trip.
- **29 curated bug classes** in 7 groups, each with a high-precision *core* CWE
  set, a wider *extended* set, and the terms people actually type (`toctou`,
  `__proto__`, `md5`, `webshell`). Any single CWE also works as an ad-hoc class
  via `cwe:<id>`, filtered on *and* AI-scored.
- **Four sources, one queue.** GHSA (server-side CWE filter), NVD (CVSS/CPE/KEV),
  the OSV bulk export, and **OSV source-native records that carry no CWE at all**
  and are only reachable through the AI path.
- **An AI pass you can audit.** Each verdict carries the categories it was scored
  against; change the query and the UI marks the old verdicts stale instead of
  letting them filter your results.
- **Costs are stated before they are spent.** The AI pass is metered
  (`categories × advisories`), capped server-side, and every control that would
  spend budget asks first, with the number of calls.
- **Exports that stand on their own**: CSV/JSON including which class matched
  and whether scoring partially failed.

## Documentation

| | |
|---|---|
| [Getting started](docs/getting-started.md) | Requirements, Docker, a hosted database, the first account, first search |
| [Configuration](docs/configuration.md) | Every environment variable, with defaults |
| [Using the UI](docs/usage.md) | The full walkthrough, control by control |
| [Bug classes](docs/bug-classes.md) | All 29 classes, and how to add one correctly |
| [CWE catalog](docs/cwe-catalog.md) | Where the 956 CWEs come from, `cwe:<id>`, regeneration |
| [Data sources](docs/data-sources.md) | GHSA / NVD / OSV / OSV-native, and honest coverage limits |
| [AI classification](docs/ai-classification.md) | Prompt, verdict cache, key rotation, cost controls |
| [Using the API](docs/api-guide.md) | Five things people do from a script, each a command to paste |
| [Command line](docs/cli.md) | `search` and `repos` from a terminal, with no server and no token |
| [HTTP API](docs/api.md) | Every endpoint, request and response shape |
| [Scripting and CI](docs/automation.md) | Driving it from cron or a pipeline, and what will bite you |
| [Architecture](docs/architecture.md) | Module map, the request and search pipelines, storage, and the latency design |
| [Testing](docs/testing.md) | the suite, the frontend linters, and how to verify a change |
| [Design](docs/design.md) | the plan this interface is built to, and the measurements that check it |
| [Operations](docs/operations.md) | Exposure, backups, hosted PostgreSQL, the OSV refresh, upgrading, troubleshooting |
| [Review dispositions](docs/review-dispositions.md) | Every finding from the code review, and what happened to it |
| [Open findings](docs/open-findings.md) | Defects found and reproduced by the review that are **not** fixed yet |
| [SECURITY.md](SECURITY.md) | Threat model and how to report a vulnerability |

## Tests

```bash
.venv/bin/python -m unittest discover -s tests
```

The 1335 offline tests need no network and no credentials, only a PostgreSQL
the harness can reach: it starts a throwaway Docker container, or uses the
server named by `VULNSIGHT_TEST_DATABASE_URL`, and never the database in
`.env`. The 161 browser tests in `tests/test_ui_e2e.py` skip themselves unless
Playwright and a browser are installed; see [Testing](docs/testing.md).

## Status and limits

This is a research tool for one operator or a small team. Every page and API
call requires a signed-in account or an API token; compose publishes on
loopback by default, and going further needs TLS in front; read
[SECURITY.md](SECURITY.md) before exposing it.

Known limits are documented rather than hidden: CWE tagging is imperfect
(umbrella CWEs like `CWE-284` sweep in unrelated bugs, which is what the AI pass
is for), OSV's CWE-tagged records largely mirror GHSA, and sort order interacts
with per-source truncation. See
[Data sources](docs/data-sources.md#honest-coverage-notes) and
[Architecture](docs/architecture.md#known-limits).
