# VulnSight documentation

Start at the top if you are new; each page is self-contained otherwise.

## Running it

- **[Getting started](getting-started.md)**: requirements, Docker Compose,
  `run.sh`, a hosted PostgreSQL, the first account, your first search, and
  rebuilding the interface after changing it.
- **[Configuration](configuration.md)**: every environment variable the tool
  reads, with its default and what happens when you leave it unset.
- **[Operations](operations.md)**: exposing the port safely, what is stored
  where, backups and the secret key, hosted PostgreSQL, keeping the OSV index
  fresh, upgrading from the SQLite version, and a troubleshooting table.

## Using it

- **[Using the UI](usage.md)**: the finder, the query bar and More filters,
  the bug-class register and recent searches, the result list beside the
  advisory detail, the AI pass and what it asks before spending, exports, and
  the keyboard shortcuts.
- **[Bug classes](bug-classes.md)**: the 29 shipped classes, what each one
  means, and the invariants a new class has to satisfy.
- **[CWE catalog](cwe-catalog.md)**: the full MITRE catalog, how search ranking
  works, `cwe:<id>` ad-hoc classes, and how to regenerate the table.
- **[Data sources](data-sources.md)**: what GHSA, NVD, OSV and OSV-native each
  contribute, their cost, and where coverage genuinely overlaps.
- **[AI classification](ai-classification.md)**: the prompt, the verdict cache
  and why it invalidates, multi-key rotation, and the cost caps.

## Working on it

- **[Architecture](architecture.md)**: module map, the request and search
  pipelines end to end, the PostgreSQL schema, how it is built for a remote
  database, and the known limits of the current design.
- **[Using the API](api-guide.md)**: the five things people do from a script,
  each one a command to paste: a token, a search, a repository ranking, the
  AI pass, and a queued query.
- **[Command line](cli.md)**: `search` and `repos` from a terminal, against the
  same engine the web UI runs on, with no server to start and no token to mint.
- **[HTTP API](api.md)**: every endpoint with request/response shapes, useful
  for scripting the tool without the UI.
- **[Scripting and CI](automation.md)**: driving it from cron or a pipeline:
  auth, when a query needs the job API, reading the counts honestly, and a
  working recipe.
- **[Testing](testing.md)**: the offline suite, the optional browser suite, and
  how to verify a change properly.
- **[Design](design.md)**: the subject, the palette, the type scale, the
  layout, and the measurements that check them.
- **[Review dispositions](review-dispositions.md)**: every finding from the
  code review and what happened to it, including the ones deliberately left
  alone and why.
- **[Open findings](open-findings.md)**: the part of the review that is
  *not* done: defects found, reproduced, and not yet fixed. Read it before
  concluding anything from the dispositions table, which only covers
  findings that were acted on.

## Conventions used in these docs

- Numbers are measured, not estimated. Where a figure came from a specific run
  (page weight, search latency, wasted API calls) the measurement is stated so
  you can re-run it.
- Limits and failure modes are written down next to the feature they affect,
  not collected in a footnote. If something is approximate or unverified, it
  says so.
