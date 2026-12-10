# Testing

```bash
.venv/bin/python -m unittest discover -s tests        # 1191 tests: 1126 offline + 65 browser
.venv/bin/python -m unittest discover -s tests -v     # with names
.venv/bin/python tests/test_app.py                    # a single file
```

The offline suite needs **no network, no credentials and no browser** — but it
does need a PostgreSQL server the harness can reach, because every piece of
state the app keeps lives in one; see
[the database the suite runs against](#the-database-the-suite-runs-against).
GHSA, NVD, OSV and the AI provider are all mocked.

## What is covered

| File | Tests | Covers |
|---|---|---|
| `test_search_service.py` | 104 | query parsing, merge/dedupe, sort, filters, per-source degradation |
| `test_ai_classifier.py` | 134 | prompt fence, verdict aggregation, key rotation, cooldowns kept in the database, the stored provider winning over the environment, cost cap |
| `test_app.py` | 111 | routes, guards, `/api/v1` aliases, job endpoints, JSON errors, DOM contract; sign-in, the session cookie, bearer tokens, the auth check on every route, `503` when the database drops mid-request |
| `test_cwe_categories.py` | 47 | taxonomy invariants, `cwe:<id>`, picker catalog, keyword precision |
| `test_security.py` | 40 | CSRF origin check, token parsing and comparison, the shared rate limiter and its in-process fallback, proxy trust, the debug guard |
| `test_nvd_client.py` | 48 | date windowing, normalisation, rate-limit and 403 handling |
| `test_http_retry.py` | 32 | the one retry policy: backoff, `Retry-After`, deadlines, what retries |
| `test_osv_client.py` | 54 | normalisation, download cap, ingest as a diff, the compression dictionary, keyword tags, paged newest-first queries, the stale-index fallback, a read across an ingest |
| `test_ui_e2e.py` | 65 | the real UI in a browser — *optional*, see below |
| `test_cache.py` | 21 | advisories and AI verdicts in PostgreSQL: upserts, batched reads, fingerprinted verdicts across categories |
| `test_doc_sync_tools.py` | 34 | the module-map, bug-class and testing-doc generators: rewrite, `--check`, alignment, failure paths |
| `test_jobs.py` | 51 | job lifecycle, orphan reconciliation by heartbeat across processes, error redaction, pruning, queue depth |
| `test_ghsa_client.py` | 32 | `gh` invocation, cursor pagination, `Link` parsing |
| `test_generate_cwe_catalog.py` | 24 | generated Python compiles, and XML attributes cannot inject code |
| `test_docs.py` | 21 | doc/code agreement: quoted numbers, routes, env vars, links, counts |
| `test_deployment.py` | 48 | Dockerfile, compose, entrypoint and run.sh: compose's own `db` service, refusing to start without `DATABASE_URL`, `*_FILE` secrets, the user it drops to, exact pins, head parity |
| `test_cleanup_stays_clean.py` | 50 | the fixes no revert can reach: dead code gone, extractions callable, caches consulted |
| `test_records.py` | 16 | the shared per-record guard: one bad advisory costs one advisory |
| `test_cvss.py` | 12 | v3.0/3.1 base scores against spec vectors |
| `test_epss_client.py` | 23 | batching, malformed responses |
| `test_openapi.py` | 22 | spec/route agreement, and real responses against the schemas |
| `test_config.py` | 9 | `.env` parsing and its quirks, loaded before any module derives a constant from it |
| `test_query_filters.py` | 9 | shared published/affects/severity predicates |
| `test_frontend_js.py` | 33 | runs every `tests/*.js` under node |
| `test_db.py` | 32 | the test runner never reaches the `.env` database, transactions, migrations: idempotent, checksummed, refused when edited, applied once by two instances booting together |
| `test_crypto.py` | 23 | AES-256-GCM bound to its row, `VULNSIGHT_SECRET_KEY` validation, scrypt hashing and rehash, token hashing |
| `test_accounts.py` | 26 | users, sign-in that costs the same for an unknown account, sessions, API tokens |
| `test_ai_store.py` | 27 | providers, encrypted keys in rotation order, the read cache, cooldowns that are never shortened |
| `test_admin.py` | 43 | every `modules.admin` command, and `import-legacy` from each shipped SQLite schema and the cooldown file |

## The database the suite runs against

Every piece of state the app keeps lives in PostgreSQL, so most of the suite
needs a real server. `tests/pgtest.py` provides one:

- **`VULNSIGHT_TEST_DATABASE_URL`**, when set, names a server — any database
  on it — whose role may `CREATE DATABASE`. Use it in CI, or to point at a
  server you already run.
- **Otherwise a Docker container**, `vulnsight-test-postgres`
  (`postgres:18-alpine`, published on `127.0.0.1:55432`), is started on first
  use and left running, so the next run does not pay for it again.

Each test process creates its own database, `vulnsight_test_<pid>_<random>`,
migrates it once and drops it at exit, so concurrent runs — the nested suites
`tools/revert_checks.py` and `test_cleanup_stays_clean.py` start — never share
state. Between tests every table is truncated and every in-process cache that
mirrors one is cleared.

**The suite cannot reach the database in `.env`.** `config.load_dotenv()` runs
at import, so a developer's `.env` — which usually holds the production
connection string — is in `os.environ` before any test can intervene.
`modules/db.py` therefore ignores `DATABASE_URL` whenever `unittest` or
`pytest` is loaded, and uses only what the harness names. Without that guard
a test run would truncate production tables; `test_db.py` asserts it.

**There is no silent skip.** A database test that cannot reach a server fails,
with the two options above in the message. A test that skips itself when its
dependency is missing is a test that can no longer fail, and a suite that
reports green because nothing ran is worse than one that reports red.

## Frontend helper tests (node)

Pure helpers are lifted straight out of `static/app.js` and executed, so the
tested source is always the shipped source:

- `test_frontend_security.js` — CSV escaping, including formula-injection
  neutralisation.
- `test_frontend_finder.js` — CWE-finder ranking, history sanitisation,
  `stateSignature` dedupe, `relativeTime`, `publishedWindow`.

`test_frontend_js.py` discovers and runs them inside the Python suite, and skips
if `node` is unavailable. They earn their keep: the finder tests caught a null
timestamp rendering as *"20685d ago"*.

## Browser tests (optional)

`tests/test_ui_e2e.py` drives the real UI. It is the only part of the suite with
a third-party dependency and it **skips itself** unless both pieces are present:

```bash
pip install -r requirements-dev.txt
playwright install chromium          # or rely on a system Chrome
.venv/bin/python -m unittest discover -s tests    # the 65 e2e tests join in
```

Hiding the import makes every class in that module report itself skipped,
and every other test still runs.

The browser tests need the same PostgreSQL as the rest of the suite, and for
the same reason: the page is only served to a signed-in browser. Each class
serves the real app in-process against pgtest's throwaway database, creates
an account there, and signs in through the real `/login` form before its
first test — so the sign-in path is exercised on every run, not only by the
group written for it. The developer's `.env` is pinned out (no API token, no
`Secure` cookie, no rate limit), and scrypt runs at a test cost rather than
the production 128 MiB per hash.

It exists because `static/app.js` decides what the user *believes* — which
advisories are hidden, which verdict belongs to which advisory, and when real
budget is spent — and none of that is reachable from a Python unit test. Each
test corresponds to a defect that actually shipped:

| Group | Asserts |
|---|---|
| `TestCweFinder` | alias → CWE with its full official name, exact-id ranking, `Enter` adds without searching, popup closes on `Tab` |
| `TestClassFilter` | the filter hides rows **on screen**, a selected class is never hidden, community terms match, group headings track their contents |
| `TestAiSpendRequiresConsent` | `⌘↵` runs the free search, `Confirmed only` asks first and reverts on cancel, a failed pass restores the raw queue |
| `TestVerdictsFollowTheQuery` | changing the class flags verdicts stale and blocks the filter; the summary reports the visible count |
| `TestFailureStates` | a source-less search keeps the previous view; missing EPSS is not rendered as `0.00%` |
| `TestRecentSearches` | no duplicate entries, signature-keyed rows, restore reapplies filters |
| `TestAccessibility` | exactly one `<h1>`, labelled containers expose their label, the mobile panel takes and traps focus |
| `TestFocusSurvivesARerender` | a per-card retry keeps focus and scroll position instead of dropping to `<body>` |
| `TestSignIn` | signing in returns to the page that asked, signing out closes the page again, and a session that ends under an open page sends it back through sign-in rather than failing in place |
| `TestTopbarLayoutHolds` | the wordmark never paints under the status pills, is never cut off where it is shown, and is still announced in full where it is clipped; a disabled action loses its warning colour — asserted on geometry, because every property was right while the text ran underneath a badge |
| `TestNothingLeaksToTheWindow` | `app.js` defines nothing on `window`; it is one strict-mode IIFE, and its top-level names are the first things that would appear if the wrapper went |
| `TestTheComboboxSaysWhatEnterWillDo` | a match is highlighted before any key is pressed, and the "no matches" row is not announced as an option |
| `TestToastsShareOneLiveRegion` | every toast lands in one named live region, so two at once do not compete |
| `TestTheOpeningScreenIsTheTaxonomy` | every class is offered, the map and the rail cannot disagree, and picking one keeps focus on the tile |
| `TestTheTaxonomyIsOnScreenOnce` | a class name is painted once per place it means something, the rail's copy stays folded until it is asked for, opening it still drives the query, and a row's labels start on one line while its counts end on another |
| `TestTheFilterDrawerIsOpaque` | the phone slide-over actually paints a background, and the desktop rail still does not — the drawer rule set position and a shadow but no fill, so the page read straight through the controls |
| `TestTheCommandBarArrivesWithTheData` | the four result controls are absent until a search has run, arrive with it, and a query refused for having no source leaves the page browsing |
| `TestAFoldedSectionStillStatesItsValue` | a shut section names its current setting, a ticked source updates it, and replaying a saved search rewrites it — `applyState()` writes `.value` directly and fires no change event |

### Assert on what is rendered

These tests check `getComputedStyle(el).display`, not `el.hidden`. That is not
style preference. A `.cat { display: grid }` rule beat the UA stylesheet's
`[hidden] { display: none }`, so the class filter set `hidden` on every row and
**changed nothing on screen** — while a property-based assertion stayed green.
One declaration does that work -- `[hidden] { display: none !important; }` --
because the UA stylesheet's own version loses to any rule with a class
selector, and several components set display (`.combo-list` is flex, `.cat`
is grid). Delete it and the CWE popup stays painted with `hidden=true` on it,
over the controls beneath it, and the class filter goes back to hiding rows
nobody can see disappear. `tests/test_frontend_js.py` guards the rule in
milliseconds and a revert check proves the guard bites.

Also useful: each test declares expected console noise via
`self.tolerated_errors`; anything else fails the test, so a stray JS exception
cannot hide inside a passing run.

## Verifying a change

```bash
.venv/bin/python -m unittest discover -s tests   # everything
ruff check .                                     # lint (config in ruff.toml)
pyright                                          # types (config in pyrightconfig.json)
node tests/test_frontend_security.js             # JS helpers, lifted from app.js
node tests/test_frontend_finder.js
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
deliberately passes a type the signature forbids — that *is* the test — the
call site uses an explicit `cast(Any, ...)` with a comment, never a blanket
`# type: ignore`.

**Coverage.** `.coveragerc` measures `app.py`, `modules/` and `tools/` with
branch coverage:

```bash
.venv/bin/python -m coverage run -m unittest discover -s tests
.venv/bin/python -m coverage report
```

Pass coverage the *module* name `app`, not the path `app.py` — a path there is
accepted silently, measures nothing, and in this repo it also perturbed nine
unrelated tests into failing. `.coveragerc` has it right; the warning is for
anyone running coverage by hand.

## The frontend

`static/app.js` and `static/style.css` are served exactly as written -- no
bundler, no build step -- so for a long time nothing checked them beyond
`node --check`, which only parses. There are four checkers now, all dev-only
(`package.json` devDependencies; nothing here is served):

```bash
npm install          # once
npm run check        # eslint + stylelint + tsc + the node helper tests
```

**eslint** (`eslint.config.mjs`) selects bug-finding rules -- undeclared
names, unreachable code, shadowed bindings, `==` vs `===`, `eval` -- and not
a formatting opinion. Its first run found that `app.js` had no wrapper at
all: ~79 functions and every piece of state were true globals, indented four
spaces as a leftover from when the code lived inside a `<script>` tag in the
template. `let AI = {}` shares a name with the browser's own `AI` global.
The file is one IIFE in strict mode now, and
`TestNothingLeaksToTheWindow` asserts nothing reaches `window`.

**tsc** (`jsconfig.json`, `checkJs`) type-checks the JSDoc. It is not a
compile step: `noEmit` is on. Writing down the `window.BOOT` contract
immediately showed that two of the shapes the code assumed were not the
shapes the server sends.

**stylelint** (`.stylelintrc.json`) runs the standard config minus its
formatting opinions -- the compact one-line rules in `style.css` are
deliberate. What is left is substantive: it found `button` styled in two
blocks 700 lines apart.

### Measuring the design instead of looking at it

```bash
python tools/design_audit.py --out /tmp/shots
```

Starts the app, drives a real browser across nineteen viewport/theme states,
and measures text contrast against the painted background, tap-target sizes,
keyboard focus visibility, horizontal overflow and console errors. It exits
non-zero when something fails, and writes screenshots and `report.json`.
The app it starts runs on the same throwaway PostgreSQL as the suite, never
the database in `.env`, and the audit signs in with an account it creates
there, so the signed-in states are measured as a user sees them
([details](design.md#what-is-measured-and-where)).

A screenshot proves a page rendered; it does not prove the page is any good,
and a reviewer eyeballing one gets contrast wrong almost every time. Three
cautions are baked into that script because each produced a false finding
before it was understood:

- `el.focus()` does not put Chrome into `:focus-visible` for a button, so
  probing focus that way reports a correctly-styled page as having no focus
  rings at all. Only pressing Tab is honest.
- a focus ring usually lives on a wrapper via `:focus-within`, so checking
  only `document.activeElement` reports every composed control as bare.
- `getComputedStyle` returns `rgb()` in 0-255 **and** `color(srgb r g b)` --
  which is what `color-mix()` resolves to -- in 0-1. Reading the second as
  the first reported 16:1 text as 1.17:1 and produced a page of
  contrast "failures" that did not exist.

Real findings it did produce: the wordmark painted underneath the status
pills below ~420px (and the logo did the same at 320px), `Retry failed` kept
its full amber while disabled, and `/favicon.ico` 404'd on every first load
because no icon was declared. All three are now covered by
`TestTopbarLayoutHolds` and the revert checks.

## Proving a fix is actually locked

A green suite says nothing about *which* fixes it defends. This suite was green
before the fixes in [review dispositions](review-dispositions.md) too — it did
not test the broken behaviour.

```bash
.venv/bin/python tools/revert_checks.py            # all checks
.venv/bin/python tools/revert_checks.py cooldown   # one, by label
```

For each of 257 named bugs it re-introduces the bug in the working tree, runs the
test module that should notice, and requires the suite to go **red**, then
restores the file. A revert that leaves the suite green means that fix is not
covered, whatever any summary claims. It runs in a disposable copy of the tree, so your checkout is never
modified. That is not a nicety: the first version edited tracked files in
place and restored them afterwards, which is correct in isolation and wrong
the moment anything else reads the repo. During one long run a
`docker compose up --build` picked up a deliberately-broken `app.js` and a
compose file that was mid-revert and publishing on every interface, and
baked both into an image. `--in-place` restores the old behaviour and says
loudly that it is doing so; `tests/test_cleanup_stays_clean.py` hashes three
source files around a destructive run and fails if any of them moved.

It earns its keep. Its first run found three uncovered fixes. Two were real
gaps: GHSA record degradation was never driven through `run_search`, and the
`Link`-header test had reimplemented the parser instead of calling it, so it
stayed green while the shipped parser was broken. The third was the harness's
own limitation — the cooldown fix takes a `max()` in two places, so reverting
either alone leaves the behaviour correct. It reverts whole fixes now, not
single edits.

If you fix a bug: write the failing assertion first, then fix it, then add a
`CHECKS` entry so the next person cannot quietly unfix it.
