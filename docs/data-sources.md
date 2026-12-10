# Data sources

Four sources, merged into one queue and de-duplicated across the full
CVE ↔ GHSA ↔ OSV alias graph. A record found in more than one source is tagged
`GHSA+NVD` and keeps each source's own metadata under `source_records`.

| Source | CWE filter | Cost | What it uniquely adds |
|---|---|---|---|
| **GHSA** | server-side | 1 request per 100 results, CWE-count independent | the primary browse engine; any ecosystem |
| **NVD** | server-side | **1 request per CWE**, ~6.5 s apart without an API key | CVSS v3/v4 vectors, CPE, KEV flags |
| **OSV** | in the database | one bulk zip per ecosystem per day, ingested into PostgreSQL; then indexed queries | breadth; needs a specific ecosystem |
| **OSV native** | none (there is no CWE) | same ingest, keyword tags computed at ingest | **records with no CWE at all**, only reachable via the AI pass |

## GHSA

Read from `https://api.github.com/advisories` over HTTPS. The request carries
`GH_TOKEN` or `GITHUB_TOKEN` when one is set, and otherwise whatever a
signed-in `gh` prints, so a workstation that ran `gh auth login` needs no
setup. The endpoint is public, so the token needs no permission and is only
about the rate limit: 60 requests an hour for an unauthenticated address,
5,000 with a token. The CWE set is
sent as one comma-separated `cwes` parameter, so selecting 1 CWE or 41 costs the
same. Pagination follows the `Link` cursor at `per_page=100` and stops as soon as
`max_results` is reached (hard page cap of 50).

Only `published` and `updated` are supported as server-side sort fields; asking
for EPSS or CVE-ID order sorts the page you fetched, not the corpus.

## NVD

The only source whose cost scales with your CWE selection, because the NVD API
accepts one `cweId` per request. Without `NVD_API_KEY` the client sleeps ~6.5 s
between requests; with a key, ~0.7 s.

| CWEs selected | No API key | With API key |
|---|---|---|
| 1 | ~7 s | ~1 s |
| 18 (all curated classes, core only) | **~4 min** | ~25 s |
| 41 (all classes, extended) | **~9 min** | ~1 min |

The UI computes this for your actual selection and shows it under the NVD
checkbox, so the cost is visible before you commit to it. [Get a free key.](https://nvd.nist.gov/developers/request-an-api-key)

Long publish windows are split into API-compatible 120-day slices and merged
back. Each CWE is fetched with the full result budget and truncation happens
after the merge, so NVD can fetch considerably more than `max_results` before
trimming.

## OSV

OSV's REST API is package-centric: it has no CWE filter and no "everything in
an ecosystem" listing, so the tool takes OSV's per-ecosystem bulk export,
`{ecosystem}/all.zip`, and indexes it in PostgreSQL itself. Sizes are **not**
uniform:

| Ecosystem | Export size |
|---|---|
| maven | ~10 MB |
| go | ~11 MB |
| **npm** | **~220 MB** |

### Ingest

1. **Download**: streamed in 1 MB chunks into a temporary file, never into
   memory, and refused past 512 MB so a broken or hostile upstream cannot fill
   the disk. Each zip member is inflated with a 64 MB cap, which bounds a
   decompression bomb. A response that is not a valid zip is rejected before
   anything is written, so a bad download never replaces an index that works.
2. **Normalize**: each record into the same shape as a GHSA advisory, with
   the columns a search filters on pulled out beside it: the record's CWE ids,
   whether it is *native* (no GHSA id and no CWE, reachable only through the
   AI path), and which bug-class keywords its text contains.
3. **Write**: into `osv_records`, in **one transaction** under a
   per-ecosystem advisory lock. Nothing is visible to a search until the
   refresh commits, and two processes refreshing at once do the work once:
   the loser re-checks freshness under the lock and finds it done.

Three decisions shape that write:

- **A diff, not a replace.** Each row carries a hash of its content; a refresh
  writes only the rows whose hash changed and deletes the ones OSV dropped.
  OSV changes a few hundred records a day, and deleting and re-inserting all of
  npm's rows on each refresh left as many dead tuples behind: the table grew
  by its own size per refresh until vacuum caught up, which on a hosted
  database is storage you pay for.
- **One compression dictionary per ecosystem.** Each record's JSON is
  raw-deflate compressed against a 32 KiB zlib preset dictionary sampled from
  the export, and the dictionary is kept across refreshes (a new one would
  change every payload's bytes and force a full rewrite). A single ~1 KB record
  has almost nothing to compress against on its own: measured on npm, 232,611
  records take ~40 MB of payload this way against ~166 MB compressed one by
  one. Go, Maven and npm together come to 123 MB including indexes.
  `python -m modules.admin osv refresh npm --rebuild` builds a fresh dictionary
  and rewrites every row.
- **Keyword tags are computed at ingest.** The native path used to test every
  CWE-less record's text against the selected classes' keywords on every
  search: npm alone has ~194k of them, measured at up to 2.7 s per query
  against a hosted database. Each record is now tagged once with every keyword
  any valid class could ask for, and a search is an indexed array overlap.

### Query

Matching rows are read newest-first in pages of 500, by keyset pagination on
`(published, osv_id)`, decompressed, and passed through the shared
`published` / `affects` / `severity` filters; decoding stops as soon as
`max_results` rows have passed. Each page is one statement (one round trip)
that also returns the digest of the dictionary its rows were compressed with,
read in the same snapshot, so a dictionary rebuild that commits mid-query is
detected and the page re-read rather than decoded with the wrong dictionary.
Measured: median 1 ms against a local database, ~40 ms from Vietnam to a Neon
database in Singapore.

Before the switch, the database-backed path was checked against the in-memory
implementation it replaced on 330 query cases: 0 mismatches.

### Freshness

An ecosystem is re-ingested when its index is older than 24 h, when the code's
keyword list has changed since it was built (each ingest records a fingerprint
of that list, so tags from an old list are never mistaken for current ones),
or when a refresh is forced: **Re-download the OSV export for the next
search** under the UI's More filters, or
`python -m modules.admin osv refresh` from cron (see
[Operations](operations.md#keeping-the-osv-index-fresh)).

If a refresh fails, the existing index is used and the age is logged (a stale
index beats no index) unless its keyword tags came from a different keyword
list, which would answer the native path with wrong rows rather than old ones,
or the refresh was forced, in which case the failure is reported.

The **first** search of an ecosystem has no index to fall back on, so it
downloads and ingests on the request path: for npm, a ~220 MB download and a
quarter of a million rows before the first result. Refresh it ahead of time
with the admin command to keep that off a user's request.

Selecting both `OSV` and `OSV native` ingests the export **once**, even with
a forced re-download.

## OSV native

Source-native records (`GO-…`, `RUSTSEC-…`, `PYSEC-…`) that carry **no CWE
tag** and are therefore invisible to every CWE filter, including this tool's
primary mechanism.

They are narrowed by the keyword prefilter of your selected bug classes (see
[Bug classes](bug-classes.md)) and then handed to the AI pass, which is the only
thing that can classify them. Cards show a `No CWE tag` badge.

Without the AI pass this source is close to useless, and the search says so with
a warning.

## Honest coverage notes

**OSV largely mirrors GHSA for package ecosystems.** For maven / Go / npm / pip /
crates, OSV's CWE-tagged records are mostly the same `GHSA-…` records. A scan
found **0 extra CWE-tagged records** beyond GHSA for those ecosystems, and Maven
is ~100 % GHSA. So `GHSA` alone and `GHSA+OSV` usually return nearly the same
set, at very different cost.

**The genuine win is OSV native.** Roughly 230 Go, 11.7k PyPI and 347 Rust
records carry no CWE and surface only through the AI path; a live test found 5
real XSS issues in Go native records that CWE filtering shows zero of.

**OSV's other populations are out of scope.** Debian, Ubuntu, Alpine, kernel and
Android records are outside these package ecosystems and are mostly not
application-level access-control or injection bugs.

## Filters applied to every source

`published`, `affects` (package) and `severity` are re-checked on the normalized
records after the merge, so a source with a fuzzier server-side filter cannot
sneak rows past them. Two consequences worth knowing:

- **`affects` is an exact match**, e.g. `org.apache.tomcat:tomcat`. NVD's
  server-side equivalent is a fuzzy keyword search, so the exact post-filter can
  prune a lot of what NVD returned: a `max_results=100` query may legitimately
  end with a handful of rows.
- Truncation happens per source **before** the merge, so the boundary of what you
  see is decided per source, not globally.

## Enrichment

**EPSS** (exploit-prediction scores) are fetched from FIRST for every CVE in the
result set, batched 100 at a time. When sorting by a non-EPSS field the result
set is truncated first, which cuts the number of EPSS requests by up to 4× on a
four-source query. Sorting *by* EPSS necessarily enriches everything first.

An advisory with no EPSS data renders nothing, never a `0.00%`, which would be a
fabricated measurement.

**CVSS.** OSV vectors are parsed locally (`modules/cvss.py`, spec-exact v3.0/v3.1
`Roundup`) rather than trusted from whichever source supplied them. GHSA and NVD
supply a number already, and that number is used as-is.

**CVSS v4.0 vectors are not scored.** Scoring v4 requires the ~270-entry
MacroVector table from the specification. The approximation that used to stand
in for it ignored `PR`, `UI` and `AT` and took the maximum over all six CIA
sub-metrics, so subsequent-system impact counted the same as vulnerable-system
impact.

How wrong it was, measured rather than argued. Every v4-only record in the
Go and Maven exports on disk at the time carried the publisher's own
qualitative severity, which gives 1,104 cases to check the approximation
against:

| Approximation vs. publisher | Records |
|---|---|
| agreed | 442 (40%) |
| **overstated** | **650 (59%)** |
| understated | 12 (1%) |

The overstatements were not marginal: 351 records went `high` → `critical` and
122 went `medium` → `critical`. In a tool that decides which vulnerabilities a
person looks at, that is the expensive direction to be wrong in: `critical`
gets triaged, `unknown` gets checked. So it was removed rather than tuned.

Nothing is lost by that. Measured over the same Go and Maven exports (15,686
records):

| Record shape | Count | What it gets |
|---|---|---|
| v3 only | 8,875 | the exact v3 score |
| v4 **and** v3 | 922 | the exact v3 score; v4 used to win here, wrongly |
| v4 only | 1,104 | no score; severity from `database_specific.severity`, which **all 1,104** carry |
| no CVSS | 4,969 | no score |

A v4-only advisory exposes its vector as `cvss_vector` so you can score it
yourself, and `cvss_score` is `null` rather than a number nothing computed
honestly.
