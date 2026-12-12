# Testing

```bash
.venv/bin/python -m unittest discover -s tests        # 1508 tests: 1347 offline + 161 browser
.venv/bin/python -m unittest discover -s tests -v     # with names
.venv/bin/python tests/test_app.py                    # a single file
```

The offline suite needs **no network, no credentials and no browser**, but it
does need a PostgreSQL server the harness can reach, because every piece of
state the app keeps lives in one; see
[the database the suite runs against](#the-database-the-suite-runs-against).
GHSA, NVD, OSV and the AI provider are all mocked.

## What is covered

| File | Tests | Covers |
|---|---|---|
| `test_search_service.py` | 107 | query parsing, merge/dedupe, sort, filters, per-source degradation |
| `test_repos.py` | 12 | which repository an advisory is about: forge URLs, pages that are not repositories, one project spelled two ways |
| `test_ranking.py` | 19 | the order a board is read in: count, then recency; severity reported and not ranked on; the window |
| `test_repo_board.py` | 39 | a board is built, kept, re-served and refreshed, and says how old it is |
| `test_cli.py` | 28 | the terminal commands: what they print, what reaches the service, and that a bad day ends in a sentence |
| `test_repo_kind.py` | 18 | what a repository is, read from its own words: the two readings that look obvious and are wrong |
| `test_ai_classifier.py` | 134 | prompt fence, verdict aggregation, key rotation, cooldowns kept in the database, the stored provider winning over the environment, cost cap |
| `test_app.py` | 142 | routes, guards, `/api/v1` aliases, job endpoints, JSON errors; every element `frontend/src` looks up is on the page once, the pages carry nothing the CSP refuses and every asset they name is served; sign-in, the session cookie, bearer tokens, the auth check on every route, `503` when the database drops mid-request |
| `test_cwe_categories.py` | 47 | taxonomy invariants, `cwe:<id>`, picker catalog, keyword precision |
| `test_security.py` | 42 | CSRF origin check, token parsing and comparison, the shared rate limiter and its in-process fallback, proxy trust, the debug guard |
| `test_nvd_client.py` | 48 | date windowing, normalisation, rate-limit and 403 handling |
| `test_http_retry.py` | 32 | the one retry policy: backoff, `Retry-After`, deadlines, what retries |
| `test_osv_client.py` | 54 | normalisation, download cap, ingest as a diff, the compression dictionary, keyword tags, paged newest-first queries, the stale-index fallback, a read across an ingest |
| `test_ui_e2e.py` | 161 | the real UI in a browser; *optional*, see below |
| `test_cache.py` | 21 | advisories and AI verdicts in PostgreSQL: upserts, batched reads, fingerprinted verdicts across categories |
| `test_doc_sync_tools.py` | 34 | the module-map, bug-class and testing-doc generators: rewrite, `--check`, alignment, failure paths |
| `test_jobs.py` | 51 | job lifecycle, orphan reconciliation by heartbeat across processes, error redaction, pruning, queue depth |
| `test_ghsa_client.py` | 45 | where the token comes from, the request, retries, cursor pagination, `Link` parsing |
| `test_generate_cwe_catalog.py` | 24 | generated Python compiles, and XML attributes cannot inject code |
| `test_docs.py` | 23 | doc/code agreement: quoted numbers, routes, env vars, links, counts, the design doc's tokens against `frontend/styles/app.css` |
| `test_deployment.py` | 54 | Dockerfile, compose, entrypoint and run.sh: compose's own `db` service, refusing to start without `DATABASE_URL`, `*_FILE` secrets, the user it drops to, exact pins, head parity |
| `test_cleanup_stays_clean.py` | 72 | the fixes no revert can reach: dead code gone, extractions callable, caches consulted |
| `test_records.py` | 18 | the shared per-record guard: one bad advisory costs one advisory |
| `test_cvss.py` | 12 | v3.0/3.1 base scores against spec vectors |
| `test_epss_client.py` | 23 | batching, malformed responses |
| `test_openapi.py` | 26 | spec/route agreement, and real responses against the schemas |
| `test_config.py` | 9 | `.env` parsing and its quirks, loaded before any module derives a constant from it |
| `test_query_filters.py` | 9 | shared published/affects/severity predicates |
| `test_frontend_js.py` | 39 | the frontend toolchain (tsc over the sources and over the unit tests, eslint, stylelint, build drift), skipped only without Node; and the design rules no linter states, read from `app.css`, the templates and `frontend/src` |
| `test_frontend_unit.py` | 1 | the node unit tests, alone, so a red run means a behaviour changed and never that an edit failed a linter; skipped only without Node |
| `test_db.py` | 32 | the test runner never reaches the `.env` database, transactions, migrations: idempotent, checksummed, refused when edited, applied once by two instances booting together |
| `test_crypto.py` | 23 | AES-256-GCM bound to its row, `VULNSIGHT_SECRET_KEY` validation, scrypt hashing and rehash, token hashing |
| `test_accounts.py` | 39 | users, sign-in that costs the same for an unknown account, sessions, API tokens |
| `test_ai_store.py` | 27 | providers, encrypted keys in rotation order, the read cache, cooldowns that are never shortened |
| `test_admin.py` | 43 | every `modules.admin` command, and `import-legacy` from each shipped SQLite schema and the cooldown file |

## The database the suite runs against

Every piece of state the app keeps lives in PostgreSQL, so most of the suite
needs a real server. `tests/pgtest.py` provides one:

- **`VULNSIGHT_TEST_DATABASE_URL`**, when set, names a server (any database
  on it) whose role may `CREATE DATABASE`. Use it in CI, or to point at a
  server you already run.
- **Otherwise a Docker container**, `vulnsight-test-postgres`
  (`postgres:18-alpine`, published on `127.0.0.1:55432`), is started on first
  use and left running, so the next run does not pay for it again.

Each test process creates its own database, `vulnsight_test_<pid>_<random>`,
migrates it once and drops it at exit, so concurrent runs (the nested suites
`tools/revert_checks.py` and `test_cleanup_stays_clean.py` start) never share
state. Between tests every table is truncated and every in-process cache that
mirrors one is cleared.

**The suite cannot reach the database in `.env`.** `config.load_dotenv()` runs
at import, so a developer's `.env` (which usually holds the production
connection string) is in `os.environ` before any test can intervene.
`modules/db.py` therefore ignores `DATABASE_URL` whenever `unittest` or
`pytest` is loaded, and uses only what the harness names. Without that guard
a test run would truncate production tables; `test_db.py` asserts it.

**There is no silent skip.** A database test that cannot reach a server fails,
with the two options above in the message. A test that skips itself when its
dependency is missing is a test that can no longer fail, and a suite that
reports green because nothing ran is worse than one that reports red.

## Frontend unit tests (node)

```bash
npm ci          # once: Node 22 or newer
npm test        # node --test "tests/frontend/*.test.ts"
```

Every module in `frontend/src` except the controller (`main.ts`) and the
type declarations has a `tests/frontend/<module>.test.ts`. The pure ones,
`finder.ts`, `history.ts`, `queue.ts`, `text.ts`, and the string builders in
`render.ts`, import nothing from the DOM, so their tests import them straight
from `frontend/src` and run under Node's own test runner, which strips the
types itself: no bundler, no test framework, no copy of the code under test.
`dom.test.ts` is the exception: `dom.ts` uses TypeScript syntax Node's type
stripping refuses, so that test compiles it with esbuild first and drives the
session-expiry and fetch paths against fakes. `fixtures.ts` holds the shared
data (classes shaped like `app.py`'s `BOOT`, a slice of the CWE catalog,
advisories, an in-memory `Storage`) and is not a test file.
`tests/frontend/tsconfig.json` type-checks the tests against the sources they
import, so a changed signature fails there rather than passing a test with
the wrong arguments.

`test_frontend_unit.py` runs the same suite inside the Python one, and
`test_frontend_js.py` the rest of `npm run check` and that type-check of the
tests; both skip only where Node or `node_modules` is missing, as on the
service image. They are two modules so that a red unit-test run means a
behaviour changed: `tools/revert_checks.py` routes the reverts of the pure
modules there, and holds every frontend revert to the type-check and the
linters first, so none is scored caught by a linter.

They earn their keep: their predecessors caught a null timestamp rendering
as *"20685d ago"*, and `text.test.ts` still pins that case.

## Browser tests (optional)

`tests/test_ui_e2e.py` drives the real UI. It is the only part of the suite with
a third-party dependency and it **skips itself** unless both pieces are present:

```bash
pip install -r requirements-dev.txt
playwright install chromium          # or rely on a system Chrome
.venv/bin/python -m unittest discover -s tests    # the 161 e2e tests join in
```

Hiding the import makes every class in that module report itself skipped,
and every other test still runs.

The browser tests need the same PostgreSQL as the rest of the suite, and for
the same reason: the page is only served to a signed-in browser. Each class
serves the real app in-process against pgtest's throwaway database, creates
an account there, and signs in through the real `/login` form before its
first test, so the sign-in path is exercised on every run, not only by the
group written for it. The developer's `.env` is pinned out (no API token, no
`Secure` cookie, no rate limit), and scrypt runs at a test cost rather than
the production 128 MiB per hash. No test can spend AI budget: the browser's
`/api/ai/classify` is answered by a route inside the page, and on the server
the provider call itself is replaced by a recorder that refuses: every test
ends by asserting it was never reached.

It exists because the frontend decides what the user *believes*: which
advisories are hidden, which verdict belongs to which advisory, and when real
budget is spent, and none of that is reachable from a Python unit test. Each
test corresponds to a defect that actually shipped:

| Group | Asserts |
|---|---|
| `TestTheFinder` | alias → CWE with its full official name, exact-id ranking, a match highlighted before any key, `Enter` (and `Ctrl`+`Enter`) adds without searching, `Esc` keeps the text, the list closes on `Tab`, a picked entry says `added`, the "no matches" row is not an option |
| `TestKeyboardShortcuts` | `/` focuses the finder without typing a slash, but is a character in any other field and leaves a select alone; `Ctrl`+`Enter` runs the free search and spends nothing; `J`/`K` do nothing while typing |
| `TestToastsShareOneLiveRegion` | every toast lands in one named live region, so two at once do not compete |
| `TestTheRepositoryBoard` | the board can be asked for before any search, each row links to the repository, it says what it counted and how old it is, the window and Refresh change what is asked for, Back returns to where it was opened from, and a board it cannot build says why |
| `TestApiTokensFromThePage` | a token minted from the top bar works from a separate client with no session, the command shown carries it and this host, the list never repeats the secret and reopening forgets it, revoking from the list ends it |
| `TestTheRegister` | every class is on the opening screen with its CWE count; the register, the chips and the sheet's checkboxes never disagree; a second click removes, focus stays on the entry, it works from the keyboard, and a search replaces it with results |
| `TestChips` | removing a chip keeps keyboard focus on the chips and drops it from the query; classes and CWEs are sent as one list |
| `TestTheTaxonomyIsOnScreenOnce` | a class name is painted once at rest; the sheet's copy is painted only when asked for, one line per class |
| `TestTheClassFilter` | the filter hides rows **on screen**, a selected class is never hidden, community terms match, family headings track their rows, no match says so |
| `TestTheFiltersSheet` | the sheet is modal (focus in, `Tab` trapped, the page behind inert, focus back to the opener on Done, `×`, `Esc` or the scrim) and it is opaque and fits a phone |
| `TestTheFiltersButtonStatesItsSettings` | More filters names every non-default setting, "no source" included; replaying a saved search rewrites it; the OSV re-download is named and lasts one search |
| `TestSearch` | no class or no source is refused with a toast and no request; the query on screen is the query sent; rows and the detail render what the record holds, references made safe; missing EPSS is not a measured `0.00%`; a refused search keeps the previous results and a failed one says why in place |
| `TestMovingThroughResults` | `J`/`K`, the arrows, `Home` and `End` move the selection and the detail follows; `Enter` moves focus into the detail; a re-sort keeps the selected advisory |
| `TestTheDetailSheetOnAPhone` | below 72rem the detail is a sheet that opens on a row, closes on **Back to results** or `Esc` back to that row, and leaves nothing behind it focusable |
| `TestEverySpendAsksFirst` | Classify states `advisories × classes = calls` first; cancel (or `Esc`) spends nothing; the dialog opens with Cancel focused, so a stray `Enter` is never the expensive answer; **Confirmed only** asks first, reverts on cancel, and asks nothing when every row is already classified |
| `TestAFailedPass` | a failed pass restores the raw queue and is not remembered as "0 confirmed"; a completed pass with no matches is |
| `TestVerdictsFollowTheQuery` | changing the classes flags verdicts stale and blocks the filter; the Classify button counts what the new question needs; a partial re-score keeps the banner; the summary reports the visible count; a retry from the detail keeps focus there |
| `TestSearchAndClassify` | it asks before classifying and ends on confirmed matches; cancel shows the results unclassified and spends nothing; its sources are for that run only |
| `TestSearchAndClassifyWithoutAI` | with no provider it still searches, and says why it stopped |
| `TestExport` | CSV carries every row shown, JSON the full records with verdicts, the matches CSV only those; a formula in a title is neutralised; nothing is offered before there is something to export |
| `TestRecentSearches` | listed on the opening screen, no duplicates, keyed by signature, replay reapplies the stored query, one or all can be forgotten, another account on the same browser sees none of them, the old shared list is dropped |
| `TestSignIn` | signing in returns to the page that asked and shows the account; signing out closes the page, and Back does not bring it back (while Back when still signed in keeps it as it was); a session that ends under the page restores the query after sign-in |
| `TestTheCommandBarArrivesWithTheData` | Classify, Confirmed only and Export are not painted before a search, arrive with the results, and stay disabled on an empty one |
| `TestThemeAndWidths` | the theme toggle cycles light → dark → system, a stored theme applies before first paint, and no width scrolls sideways in either theme |
| `TestTopbarLayoutHolds` | nothing in the top bar overlaps at any width, the wordmark is never clipped where it is shown and is announced in full, and the finder stays wide enough to read, asserted on geometry, because every property was right while the old wordmark ran underneath a badge |
| `TestAccessibility` | exactly one `<h1>`, labelled containers expose their label, the results are a listbox with one selected option, the skip link reaches them, the spend dialog is a labelled modal |
| `TestNothingLeaksToTheWindow` | the bundle defines nothing on `window`; `BOOT` is the only thing the server sets there |
| `TestThePageKeepsItsPolicy` | a CSP violation is a console error every test fails on (proven by provoking one, and a whole session raises none |

### Assert on what is rendered

These tests check `getComputedStyle(el).display`, not `el.hidden`. That is not
style preference. In an earlier layout a `.cat { display: grid }` rule beat
the UA stylesheet's `[hidden] { display: none }`, so the class filter set
`hidden` on every row and **changed nothing on screen**, while a
property-based assertion stayed green. One declaration in
`frontend/styles/app.css` does that work, `[hidden] { display: none
!important; }`, because the UA stylesheet's own version loses to any rule
with a class selector, and the components the page hides and shows set a
display of their own (the bug-class rows in the filter sheet are flex). Delete
it and the class filter goes back to hiding rows nobody can see disappear;
`tests/test_frontend_js.py` guards the rule in milliseconds.

Also useful: each test declares expected console noise via
`self.tolerated_errors`; anything else fails the test, so a stray JS exception
cannot hide inside a passing run.

## Verifying a change

```bash
.venv/bin/python -m unittest discover -s tests   # everything
ruff check .                                     # lint (config in ruff.toml)
pyright                                          # types (config in pyrightconfig.json)
npm run check                                    # the frontend: see below
```

**Lint.** `ruff.toml` selects the bug-finding rules (pyflakes, bugbear, bandit,
naive-datetime, dead code) rather than ruff's default four, and every ignore in
it states why. The tree is clean under it, so a new finding is a real one.

One caution learned here: a narrowed `--select` makes `RUF100` lie. Under a
restricted rule set it reported a live `# noqa: E402` as unused, because the
rule it suppressed was not enabled in that run. Removing the `noqa` broke the
default `ruff check` immediately. Trust `ruff check .`, not a narrowed run.

**Types.** `pyrightconfig.json` runs pyright in standard mode over `app.py`,
`modules/`, `tools/` and `tests/`. Strict mode would mean annotating every
JSON-shaped dict that crosses an API boundary for little gain. Where a test
deliberately passes a type the signature forbids (that *is* the test), the
call site uses an explicit `cast(Any, ...)` with a comment, never a blanket
`# type: ignore`.

**Coverage.** `.coveragerc` measures `app.py`, `modules/` and `tools/` with
branch coverage:

```bash
.venv/bin/python -m coverage run -m unittest discover -s tests
.venv/bin/python -m coverage report
```

Pass coverage the *module* name `app`, not the path `app.py`; a path there is
accepted silently, measures nothing, and in this repo it also perturbed nine
unrelated tests into failing. `.coveragerc` has it right; the warning is for
anyone running coverage by hand.

## The frontend

The browser code is TypeScript in `frontend/src` and Tailwind in
`frontend/styles`, built into the committed `static/app.js`, `static/style.css`
and `static/fonts/` ([why it is committed](architecture.md#frontend)). Its
checkers are dev-only (`package.json` devDependencies; nothing here is served
and the image has no Node):

```bash
npm ci                 # once
npm run check          # all five below, in this order
npm run typecheck      # tsc over frontend/src
npm run lint           # eslint
npm run lint:css       # stylelint
npm test               # the node unit tests
npm run build:check    # static/ is what a fresh build of frontend/ produces
```

**tsc** (`tsconfig.json`) is the only thing that enforces the types: esbuild
strips them without looking. `strict` plus `noUncheckedIndexedAccess` makes
every index and record lookup `T | undefined` until proven otherwise, and
`types.ts` writes down the `window.BOOT` and API shapes the code relies on:
the JSDoc version of that contract immediately showed two shapes the code
assumed that were not the shapes the server sends.

**eslint** (`eslint.config.mjs`) runs typescript-eslint's recommended set over
`frontend/src` and `tests/frontend`, plus bug-finding rules (unreachable
code, shadowed bindings, `==` vs `===`, `eval`) and no formatting opinion.
`static/app.js` is generated, so it is not linted; its source is. Its first run, back when the
code was one hand-written file, found ~79 functions and every piece of state
living as true globals; the bundle is one IIFE and declares nothing on
`window`.

**stylelint** (`.stylelintrc.json`) runs the standard config over
`frontend/styles/*.css` and `static/apidocs.css`, without its formatting
opinions and with Tailwind's at-rules (`@theme`, `@source`, `@utility`)
allowed. What is left is substantive: it once found `button` styled in
two blocks 700 lines apart.

**build:check** rebuilds into a temporary directory and fails, naming the
files, when any committed file in `static/` differs. It is the guard on the
cost of committing build output: a change to `frontend/` that was never built,
or an edit made to `static/` directly, cannot pass it.

### Measuring the design instead of looking at it

```bash
python tools/design_audit.py --out /tmp/shots
```

Starts the app, drives a real browser across twenty viewport/theme states,
and measures text contrast against the painted background, tap-target sizes,
keyboard focus visibility, horizontal overflow and console errors. It exits
non-zero when something fails, and writes screenshots and `report.json`.
The app it starts runs on the same throwaway PostgreSQL as the suite, never
the database in `.env`, and the audit signs in with an account it creates
there, so the signed-in states are measured as a user sees them
([Design](design.md) says what each state is for).

A screenshot proves a page rendered; it does not prove the page is any good,
and a reviewer eyeballing one gets contrast wrong almost every time. Three
cautions are baked into that script because each produced a false finding
before it was understood:

- `el.focus()` does not put Chrome into `:focus-visible` for a button, so
  probing focus that way reports a correctly-styled page as having no focus
  rings at all. Only pressing Tab is honest.
- a focus ring usually lives on a wrapper via `:focus-within`, so checking
  only `document.activeElement` reports every composed control as bare.
- `getComputedStyle` returns `rgb()` in 0-255 **and** `color(srgb r g b)`,
  which is what `color-mix()` resolves to, in 0-1. Reading the second as
  the first reported 16:1 text as 1.17:1 and produced a page of
  contrast "failures" that did not exist.

Real findings it produced on the previous layout: the wordmark painted
underneath the status pills below ~420px (and the logo did the same at
320px), `Retry failed` kept its full amber while disabled, and `/favicon.ico`
404'd on every first load because no icon was declared. The top-bar geometry
is still asserted at every width by `TestTopbarLayoutHolds`, and the icon by
`tests/test_app.py`, which requests every asset the pages name.

## Proving a fix is actually locked

A green suite says nothing about *which* fixes it defends. This suite was green
before the fixes in [review dispositions](review-dispositions.md) too: it did
not test the broken behaviour.

```bash
.venv/bin/python tools/revert_checks.py            # all checks
.venv/bin/python tools/revert_checks.py cooldown   # one, by label
```

For each of 310 named bugs it re-introduces the bug in the working tree, runs the
test module that should notice, and requires the suite to go **red**, then
restores the file. A revert that leaves the suite green means that fix is not
covered, whatever any summary claims. A revert whose module runs out of
time is reported `TIMED OUT` and counted apart from both: the suite
neither passed nor failed, so nothing about that guard was measured, and
reading "not green" as "caught" is how an unmeasured guard used to reach a
perfect score. Each run of 12 December had one, in the browser module. The
limit is `SUITE_TIMEOUT`, which is generous because the browser suite takes about 240s alone and the battery runs four at a time. One run is enough, however many
checks were added: the recorded figure carries its own denominator and the
date it was measured, so an older record reads as what it is rather than as
a claim about today, and the gate that the record still covers every check
that exists lives in `tests/test_records.py`, where nothing is routed. It
used to take two runs of about 55 minutes each, because `test_docs`
asserted that gate as well, which left it red at baseline for the whole of
the first run, which scored the one check routed to it as unmeasured, which
is precisely what the gate then refused to record. One figure still has
to be current before the run and not after it: the counts the generators
in `tools/` derive from the code, which `tests/test_docs.py` asserts. A
tree that has drifted makes that module red at baseline, so a whole run
asks every generator first and refuses to start until they agree, naming
the ones to run. That refusal costs milliseconds and saved an hour the
first time it was missing, when 310 checks came back as 309 measured and
one `BASELINE RED`. `--stale-docs-ok` runs anyway. It runs in a disposable copy of the tree, so your checkout is never
modified. That is not a nicety: the first version edited tracked files in
place and restored them afterwards, which is correct in isolation and wrong
the moment anything else reads the repo. During one long run a
`docker compose up --build` picked up a deliberately-broken `app.js` and a
compose file that was mid-revert and publishing on every interface, and
baked both into an image. `--in-place` restores the old behaviour and says
loudly that it is doing so; `tests/test_cleanup_stays_clean.py` hashes three
source files around a destructive run and fails if any of them moved.

The browser runs a build, so a revert of `frontend/` or `templates/` is held
to two more rules. It must pass what `npm run check` asks of the sources
besides behaviour: the type-check of the sources and of the unit tests,
ESLint, Stylelint, so it is caught by a test of what the code does and never
by a linter; and `static/` is rebuilt from it before the module runs, so the
browser suite measures the reverted code rather than the bundle built before
it. A revert that fails either is reported `UNCLEAN REVERT` and counts as not
caught. Each copy of the tree links the real `node_modules` for this. Add
`--jobs=8` to run eight checks at a time, each in a private copy.

It earns its keep. Its first run found three uncovered fixes. Two were real
gaps: GHSA record degradation was never driven through `run_search`, and the
`Link`-header test had reimplemented the parser instead of calling it, so it
stayed green while the shipped parser was broken. The third was the harness's
own limitation: the cooldown fix takes a `max()` in two places, so reverting
either alone leaves the behaviour correct. It reverts whole fixes now, not
single edits.

If you fix a bug: write the failing assertion first, then fix it, then add a
`CHECKS` entry so the next person cannot quietly unfix it.
