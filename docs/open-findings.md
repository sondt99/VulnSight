# Open findings

What the whole-tree review found and has **not** fixed.

[review-dispositions.md](review-dispositions.md) is the author's account of
work already done, which is the weakest kind of evidence a document can
offer. This page is the opposite: the part of the review that is still
outstanding, written down so that "the review is finished" cannot quietly
come to mean "the review stopped".

Every entry was reproduced against the real code — by running the module, by
measuring the repo's own cached data, or by reading a value back out of the
process — not inferred from reading. Where confidence is below certain, the
entry says so.

**This page shrinks.** Everything it listed about the deployment surface,
the published API contract, the tools that could report success without
measuring, and the default sort has been fixed and locked by a revert
check. So has the rest of what it used to carry: `revert_checks.py` now
re-checks each anchor against the patched text instead of the original, so
a second edit to one file cannot silently no-op; the design audit opens
five surfaces it had never opened; `cache.py` split migrations with
`sqlite3.complete_statement` (that code is gone now — see below);
`fetch_nvd` stops between CWEs when shutdown is requested; `audit_tests.py`'s "must not raise" escape reads the
docstring and the name rather than the whole function body; and MITRE's
Groupings are in the catalog.

One entry was removed as **wrong rather than fixed.** It claimed the export
popover was skipped because a closed `<details>` gives its children
zero-size rects. Measured, its three format buttons and its label are in
the ordinary results states whether the popover is open or shut — the
popover is positioned, not `display: none`. A state added for it measured
223 text nodes and 74 targets, identical to `12-results-light` element for
element, so it was removed again: a state that measures nothing new is
worse than no state, because the count implies coverage.

Two entries were **resolved by removal** when every piece of state moved
into PostgreSQL. Both were about the SQLite migration chain in `cache.py`,
which no longer exists:

- *`"no such column"` treated as a benign migration error.* The tolerated-
  error list existed so a re-run `RENAME COLUMN` could heal itself, and it
  could not tell "already ran" from "is wrong". Migrations are now an
  append-only list in `modules/schema.py`, applied by `db.migrate()`: nothing
  is tolerated, a failure raises, and a migration is recorded only when it
  succeeded.
- *Migration stamping transactional while the DDL was not.* sqlite3 ran DDL
  in autocommit, so a failure in migration *N* rolled back the stamps of
  migrations whose DDL had already committed. PostgreSQL DDL is
  transactional: each migration and the row that records it commit together
  or not at all, under an advisory lock so two instances booting together
  apply it once, and the recorded checksum refuses a shipped migration whose
  text was later edited.

What remains is below.

## How the review was produced

Five reviews ran in parallel over the whole tree, one per area, each with a
file list and no shared context:

| Area | Files |
|---|---|
| HTTP layer | `app.py`, `security.py`, `openapi.py`, `jobs.py`, `http_retry.py`, `config.py` |
| Search pipeline | `search_service.py`, `cache.py`, `query_filters.py`, `records.py`, `cvss.py` |
| Source clients | `osv_client.py`, `nvd_client.py`, `ghsa_client.py`, `epss_client.py` |
| AI and taxonomy | `ai_classifier.py`, `cwe_categories.py`, `generate_cwe_catalog.py` |
| Tooling and deployment | `tools/*.py`, `Dockerfile`, `docker-compose.yml`, `docker-entrypoint.sh`, `run.sh` |

`modules/cwe_catalog.py` is generated data and was not reviewed as code. The
frontend was reviewed directly as part of the design pass, including the
results surface, which `tools/design_audit.py` had never opened — see
[design](design.md).

Two areas independently reported the same NVD `affects` defect, which is the
one finding that had two witnesses.

## Still open

### A long OSV download or ingest cannot be interrupted

`shutdown()` raises a process-wide stop signal, and `fetch_nvd` polls it
between CWEs — which is what the earlier version of this entry asked for,
and it works. `osv_client` does not. `_download()` streams an ecosystem's
full archive — ~10 MB for maven or go, ~220 MB for npm — into a temporary
file in a `while True` with no cancellation check, and the ingest that
follows has none either: building the compression dictionary, compressing
every record and `COPY`ing them into `osv_records` — about 232k rows for
npm — runs as one transaction to its end. `docker stop` during a first-use
npm search therefore still waits out the stop timeout and turns SIGTERM into
SIGKILL.

Bounded by the download and the ingest rather than unbounded, and nothing is
left half-done: the ingest transaction rolls back, so the previous index
stays as it was, and the job's owner stops heartbeating, so the job is
failed by whichever process next starts or polls it. A slow-shutdown
problem rather than a correctness one. The fix is the same shape as the NVD
one: check `jobs.shutting_down()` between download chunks and between
ingest batches, and abandon the transaction when it is set.

### Smaller gaps

- There is no admin command to lift a key cooldown. A key fixed after a
  401/403 stays parked for 24 hours unless its row is deleted from
  `ai_key_cooldowns` by hand, and a running process keeps its own copy until
  it restarts ([Operations → AI quota](operations.md#ai-quota)).
- Two processes that both find an ecosystem missing or stale both download
  its export (about 220 MB each for npm). Only the database write is
  serialised: the advisory-lock re-check turns the second ingest into a
  no-op, but not the second download.
- A request already holding a connection when the server freezes (not
  down — frozen, so nothing on the socket ever fails) keeps its thread for
  up to the 45 s reply deadline. The deadline cannot go below the 30 s
  statement timeout without cutting off legitimate statements.
- The sign-in limit checks the budget, then records a failure in a second
  statement, so a burst can overshoot by as many attempts as the server
  handles at once (eight threads per worker in the shipped image).

### Found by the end-to-end QA pass, left for the frontend redesign

The browser QA of the PostgreSQL branch found these in the existing
interface. They predate the branch, and the frontend is being rebuilt next
(see [design](design.md)), so they are recorded here to be closed by that
work rather than patched into code about to be replaced:

- "Run intelligent scan" starts an AI pass of up to 100–500 paid calls with
  no estimate and no confirmation; the "Confirmed only" box asks first for
  the same kind of spend.
- "Force-refresh OSV cache" stays ticked after a search, so every later
  search re-downloads the export; the collapsed Sources heading does not
  show that it is on.
- A failed AI pass is recorded in history as "0 confirmed", which reads as
  "nothing vulnerable".
- The "cached" counter only updates on reload; the CWE finder's clear button
  wraps and stays visible after a pick; the phone filter drawer is 97 %
  opaque; "⌘ ↵" is shown on Linux and Windows; the signed-in account appears
  only in the Sign out tooltip; removing a chip with the keyboard drops focus
  to the page.
- Re-signing in after a session ends restores the page but not the query
  that was on screen.

Two search-semantics findings from the same pass are open on their own
merits, not as UI work:

- OSV-native keyword matching is substring matching, so the SQL-injection
  keyword "sqli" matches "sqlite": on npm, all 100 native SQLi results were
  malicious-package reports. The behaviour is the same as before the move to
  PostgreSQL (the tags reproduce `k in text` exactly); fixing it means word
  boundaries for short keywords, which changes results and needs its own
  measurement.
- The Type filter (reviewed / unreviewed / malware) is ignored for OSV and
  OSV-native rows without a warning, unlike NVD's "not indexed by ecosystem"
  notice.

## Recorded decisions, not defects

These were found, judged, and deliberately left. They are here so that
"nobody noticed" is not a possible reading.

**`osv-native` is a fetch mode, not a record provenance.** `normalize_osv`
hard-codes `"source": "osv"` and `fetch_osv_native` only adds
`native=True`, so a row's `sources` says `["osv"]` while `per_source` names
`osv-native` separately. The entry stays in `_SOURCE_PRIORITY` because the
alternative is a silent fall to the default rank the day a record *is*
stamped that way — which is the defect
`test_every_valid_source_has_an_explicit_base_priority` exists for.

**`cache.get_advisory` had no production caller.** It was kept as the
single-row reader the tests used. It went with the SQLite storage: the
PostgreSQL `cache.py` has only the batched `get_advisories()`, which reads
every id in one statement, so there is no single-row path left to wire new
code onto.

**The class filter narrows the rail and not the map.** Typing "idor" leaves
the rail showing "1 of 29" beside a map still showing twenty-nine. The map
is the overview and collapsing it to a single tile while typing would
destroy that, so the behaviour stands rather than being changed on a
preference.
