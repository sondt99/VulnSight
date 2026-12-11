# Using the UI

One page, in three bands:

- **The top bar** holds the finder (one field that searches every bug class
  and CWE), the GitHub and AI status, the theme toggle and your account.
- **The query bar** under it says what you are searching for, holds the
  filters a search usually needs (ecosystem, severity, package), and the two
  search buttons. Everything else is behind **More filters**.
- **The workspace** below has two states. Before a search it is the bug-class
  register, with your recent searches above it. After a search it is the
  result list, with the selected advisory's full detail beside it.

Nothing is fetched until you press **Search** or **Search and classify with
AI**, and nothing spends AI budget without asking first, with the number.

The page sits behind a sign-in form (accounts are created by the operator with
`python -m modules.admin user add`; there is no sign-up). **Sign out** is at the
right end of the top bar, beside your email address; it works even after the
session has expired. Once signed out, the browser's Back button does not bring
the page back: a page the browser restores from memory checks the session
first and goes to the sign-in form if it has ended. While you are still signed
in, Back restores the page exactly as you left it. If the session ends while
the page is open, the next action sends you through the sign-in form and back
to the page, and the query that was on screen is put back, ready to run again
(it is not re-run for you).

## 1 · The top bar

| Control | What it does |
|---|---|
| **VulnSight** | The wordmark is a link home: it loads the page afresh, back to the register with the default selection. Recent searches survive it |
| Finder | Find a bug class or CWE (section 2). `/` jumps to it from anywhere outside a text field |
| **GitHub** token set / no token | Whether GHSA requests carry a token. Without one they still work, at GitHub's 60 requests an hour for an unauthenticated address |
| **Repositories** | The bug classes you have selected, ranked by the repositories they keep coming back in: how many advisories each has, how many of those the AI confirmed, the worst severity, when the class last came back and the CWEs behind it. Open a row to read those advisories. Each row says what the repository is (library, application or plugin, with the evidence on its title), and **Kind** serves one of them. The window is 1, 3, 5 or 10 years. The board is built from a walk of GHSA and kept for a week, so it says how old it is; **Refresh** builds today's, which takes a couple of minutes |
| **AI** ready / not configured | Whether an AI provider is configured, not whether it answers. Click it to send one test request: it reads `testing…`, then `reachable` or `test failed`, with a toast carrying the model's reply or the error, and goes back to its configured state after about four seconds |
| Theme | Cycles light → dark → follow the system. Following the system is the default, and the choice is kept in this browser |
| **API tokens** | Create a token for a script: name what will use it and how long it lasts, then copy it, once, with a ready curl command and Python program. The same dialog lists every token, when it was last used and when it expires, revokes one, and deletes one. Revoking ends a token and keeps its record; **Delete** removes the record too, cannot be undone, and asks for your password. Shown from 1024 px, where the top bar has room for it |
| Your email · **Sign out** | Who is signed in, and the way out |

The GitHub and AI status appear from 768 px wide up, and your email from
1280 px; below that the email is not shown, though the Sign out button still
names it to a screen reader.

## 2 · Find a bug class or CWE

The finder in the top bar matches **both** the 29 curated bug classes and all
**956 weaknesses of CWE 5.0**, by:

| You type | It matches |
|---|---|
| `639`, `CWE-639`, `13` | CWE **code**, exact then prefix |
| `authorization bypass`, `prototype pollution` | MITRE's **official name** |
| `IDOR`, `BOLA`, `BFLA`, `SSRF`, `XXE`, `SSTI`, `SQLi` | **community aliases** |

Click the field or press `/`, and before you type it says what it covers and
offers a few examples; click one to search it. Matches come in two groups,
**Bug classes** and **CWEs**, the group holding the best match first, with the
letters that matched in bold; the count is at the foot of the list.

`↑`/`↓` moves, `Enter` adds, `Esc` closes the list (a second `Esc` leaves the
field), `Tab` leaves and closes it. Picking a **class** selects it; picking a
**CWE** adds it on its own. Both appear under **Searching for** in the query
bar. A match you have already added says `added`, and a CWE that a curated
class already covers is marked `in BAC` (or whichever class), so adding it on
its own is a choice rather than an accident.

Ranking puts an exact CWE id first, then id prefixes, then exact/prefix name or
alias matches, then "contains every word". A curated class outranks a lone CWE on
an equal textual match, because the class carries a real definition for the AI
and a wider CWE set, so typing "prototype pollution" offers the **PROTO** class
above `CWE-1321`, with the CWE right below it. Details:
[CWE catalog](cwe-catalog.md#ranking).

The whole catalog is fetched once from `/api/cwes` and searched in the browser,
so there is no debounce and no round trip per keystroke: ranking the whole
catalog and every class takes a median of about **0.2 ms** per keystroke
([how that was measured](cwe-catalog.md#how-it-reaches-the-browser)). If the
catalog fails to load, the curated
classes are still searchable and the list says why nothing else matches.

## 3 · The query bar

**Searching for** lists everything selected, as removable chips: a class by
its name, a CWE by its code and MITRE name. `×` removes one, and the keyboard
stays where it was: on the next chip, or back in the finder. The line beside
the label states what the search covers and what an AI pass over it will cost,
for example:

> `Searching for (20 CWEs, 2 AI passes per advisory)`

The CWE count is the union of every selected class's set (its *core* CWEs,
plus the *extended* ones unless you turned them off) and the CWEs you added
yourself. The passes figure appears once two or more targets are selected, and
it is literal: each target is scored separately per advisory, so three targets
over 100 advisories is 300 model calls. See
[AI classification → cost](ai-classification.md#what-a-pass-costs).

Then the filters a search usually needs:

- **Ecosystem**: `maven` (Java) by default, `go` (Golang), `npm`, `pip` and
  the rest, or **Any**.
- **Severity**: an exact match, not a floor: **High** leaves out advisories
  every source calls critical.
- **Package**: a short list of popular packages for the chosen ecosystem,
  matched by exact name. Changing the ecosystem rebuilds the list. Any other
  package goes through the API's `affects` field
  ([HTTP API](api.md#post-apiv1search)).
- **More filters**: opens the rest (next section). Whatever it holds that is
  not the default is written on the button itself: `More filters (GHSA + NVD,
  last 30 days, 200 results)`, so nothing a search will do is hidden behind it.

And the two ways to run it:

- **Search**: free. Fetch, merge, de-duplicate, show; no AI call. It carries its
  shortcut, `Ctrl ↵` (`⌘ ↵` on a Mac), and the shortcut runs exactly this
  button.
- **Search and classify with AI**: searches, then classifies the results and
  keeps the confirmed matches. It **costs AI budget**, and asks first with the
  number; see [Search and classify](#search-and-classify-with-ai).

## 4 · More filters

A sheet from the right. The rest of the page is dimmed and out of reach while it
is open; `Esc`, `×`, **Done** or a click outside closes it, and the keyboard goes
back to where it was. `Ctrl` + `Enter` inside it closes it and runs the search.

**Sources.** Tick any combination:

| Source | What it adds |
|---|---|
| **GHSA** (the default) | The GitHub Advisory Database, filtered by CWE at the source |
| **NVD** | NIST's records, with CVSS, CPE and KEV |
| **OSV** | The ecosystem's bulk export, filtered here by CWE |
| **OSV records without a CWE** | The export's untagged records, matched by keyword; only the AI pass can tell which are real matches |

The line under NVD states its cost, because NVD is the one source whose cost
scales with how many CWEs you picked: `About 20 CWEs × 7 s ≈ 140 s without an
NVD API key`. What each source actually adds: [Data sources](data-sources.md).

**Re-download the OSV export for the next search** fetches the bulk export
again (~10 MB for maven or go, **~220 MB for npm**) and re-ingests it into
the database before the search runs. It is for one search: it turns itself off
when that search finishes, a recent search replayed from the list never turns
it on, and while it is on the More filters button says `OSV re-download`.
Without it the index refreshes itself once it is a day old. Selecting both OSV
sources downloads the export once, not twice.

**Result options:**

- **Published**: any time, the last 7, 30 or 90 days, 6 months, 1 or 2 years,
  or since 2020.
- **Max results**: 25, 50, 100 (the default), 200 or 500.
- **Sort by**: **Risk** (the default here: exploited first, then severity,
  then EPSS, then CVSS), Published, Updated, CVE ID, EPSS score or EPSS
  percentile. The API's own default is `published`; a person opening this page
  is triaging, a script calling the API has already chosen.
- **Order**: its words follow the sort field: *most urgent first* for Risk,
  *newest first* for Published, *most likely exploited first* for EPSS score.
- **Advisory type**: reviewed (the default), unreviewed or malware.

Two honest caveats about sort, both consequences of merging truncated sources:

- Each source stops at **Max results** *before* the merge. GHSA can order by
  published, updated or CVE ID itself, but not by Risk or EPSS: for those, its
  candidates are the newest *N* by publication, ranked here; so an older
  advisory that ranks higher may be missing. When GHSA returned a full *N*
  rows, a warning above the results says exactly that; with fewer, GHSA
  returned everything there was and there is nothing to warn about.
- OSV and NVD always return newest first, whatever the sort and order. Any
  other order (Risk, CVE ID, *oldest first*) ranks the newest rows they
  returned, so a mixed-source query in ascending order is a mixture.

**Bug classes.** The same 29 classes in 7 groups as the register, as a
checkbox list under its group headings, for changing the selection once
results have replaced the register. The **filter box** narrows the list by
label, description, group name **or** community term; so `toctou`,
`__proto__`, `md5`, `dll hijack` and `webshell` all find their class. A class
you have already selected is **never hidden by the filter**: it is part of
your query, so it stays visible. Each row carries its full description as a
tooltip; [Bug classes](bug-classes.md) has all 29 at a readable width.

**Include extended CWEs**: on gives higher recall with more noise, off keeps
only the high-precision *core* set. It only affects curated classes; a CWE you
added yourself is always used exactly as-is.

## 5 · The bug-class register

Before the first search, the workspace is the register: every class under its
family, with the size of its CWE set, flowing in columns. A click selects or
deselects a class; it never starts a search, so a stray click spends nothing.
Broken Access Control is selected when the page opens.

After a search the workspace shows results. The selection can still change
(through the finder, the chips or the list in **More filters**) and the
wordmark loads the page afresh when you want the register back.

## 6 · Recent searches

Every successful search is kept, and the list sits on the opening screen above
the register: what it searched for (targets, ecosystem, any severity, package
or date window), the number of results, how many the AI confirmed once a pass
has run, the settings that tell two similar entries apart (sources, max
results, sort, type), and how long ago. Click a row to restore every filter and
run it again; `×` forgets one; **Forget all** empties the list.

- Kept in `localStorage` (the last 12, de-duplicated). It never leaves the
  browser.
- One list per account: it is stored under a key derived from the signed-in
  account (`vulnsight_history:<16 hex>`, a hash that does not name the
  account), so a colleague signing in on the same browser does not see your
  searches. The single shared list earlier builds kept is deleted on load
  rather than handed to whichever account opens the page first.
- Rows are keyed by a signature of the query, so two tabs cannot delete or
  restore each other's wrong row, and a change made in one tab shows in the
  other.
- A restored query is re-validated before it is sent (a CWE the catalog does
  not define is dropped, with a toast naming it), and the OSV re-download is
  deliberately **not** replayed: a click should not trigger a 220 MB download.
- The confirmed count is written only when the AI pass finished with no row
  failing, so a failed pass is never remembered as "0 confirmed".

## 7 · Search

**Search** needs at least one target and one source; without either it says so
and leaves the page as it was. While it runs, the list says what is taking the
time: NVD's rate limit costs seconds per CWE, and the first OSV search of an
ecosystem downloads its export.

The summary line above the results tracks what is actually on screen:

> **100 advisories**, most urgent first

or **50 of 100** shown, once something hides rows, followed by the facts
that change how to read it:

| Fact | Meaning |
|---|---|
| `capped at 100; raise Max results to see more` | the result filled Max results, so there may be more. "0 hits for CWE-639" and "truncated before CWE-639" mean very different things during triage |
| `GHSA 100, NVD 12` | rows each source returned, before duplicates were merged |
| `CWE 284, 285, …` | the CWEs that were searched |
| `7 already classified` | stored verdicts for this exact question came with the results, at no cost |
| `40 not classified, so hidden rather than cleared` | with **Confirmed only** on, rows with no verdict yet are hidden, not counted as non-matches |

Below it, **warnings** list what the search could not honour: a source that
failed while the others answered, the GHSA ranking caveat above, NVD ignoring
the ecosystem or the advisory type, NVD CWE queries that failed, EPSS scores
that could not be fetched.

### Search and classify with AI

One button for the whole loop. It chooses the sources for this run only:
GHSA, plus OSV's untagged records when the ecosystem has an OSV export, and
leaves your own source choice as it was; when the two differ, a toast says
which sources the run used. After the search it asks to confirm the AI pass,
with the number of calls, then classifies and turns on **Confirmed only**.
Cancel, and you keep the unclassified results; with no AI provider configured
you get them too, with a toast saying why.

## 8 · The results list and the detail

The list on the left, the selected advisory on the right. The first row is
selected when results arrive; a click selects another, and `J`/`K` or the
arrow keys move through the list. AI-confirmed rows are pinned to the top,
most confident first, and the chosen order applies below them, convenient
during triage, but the visible order is then not purely the sort you picked.

Each row:

| Element | Meaning |
|---|---|
| Coloured bar and `critical`/`high`/… | Severity, the highest any source gave |
| Title | The advisory's summary |
| `7.5 CVSS` | The CVSS base score, when there is one |
| `GHSA-…` | The GHSA id, else the advisory's own id |
| `log4j-core → 2.17.1 +2` | The first affected package, the version that fixes it, and how many more packages are affected |
| Date | Published |
| `Confirmed 92%`, `Not a match 80%`, `AI scored in part`, `AI error` | The verdict for the current question, once classified |
| `Exploited` | In CISA's Known Exploited Vulnerabilities catalog |
| `Withdrawn` | A retired advisory; the row is dimmed |
| `No CWE tag` | An OSV record with no CWE; only the AI pass can classify it |

The detail:

| Part | What it shows |
|---|---|
| Header | Severity and the same flags in full (`Exploited in the wild (CISA KEV)`, `Withdrawn 2024-09-20`), the title, the advisory id (a link to the advisory), the CVE (a link to NVD), and the published and updated dates |
| Verdict | `Not classified yet`, `Confirmed match`, `Not a match`, `Scored in part` or `AI error`, with the type of bug the model named, its confidence as a figure and a bar, and its reason. A verdict read from the database says no AI call was made. An error or a partial score has its own **Retry** |
| Weakness | Every CWE on the record, with its MITRE name |
| Affected packages | Each package with its vulnerable version range and the first fixed version (`none yet` when there is none) |
| Scores | CVSS with its vector; EPSS in words (`12.34% chance of exploitation in 30 days, higher than 97% of CVEs`) or `no data`, never a measured `0.00%`; the severity each source gave; which sources carried it, and NVD's status |
| Description | The advisory's full text |
| References | Up to 25, each a link only if it is http or https |

The confidence bar is coloured by verdict, not by brand: only a confirmed match
is green, so a 97 %-confident **non**-match draws a long neutral bar, not a
long green one.

From 1152 px wide the detail sits beside the list and stays in view while the
list scrolls. On a narrower screen, choosing a row (a tap, or `Enter`) opens
the detail as a sheet over the list; **Back to results** or `Esc` returns to
the row you came from.

## 9 · Classify with AI

Sends each advisory to the model, which returns
`is_match / confidence / vuln_type / reason` per selected target. Verdicts are
stored in the database, so re-running the same query is free, for every
signed-in user and every server process, not only the one that paid. The
button names how many rows still need a verdict (`Classify 100 with AI`).

**Do not skip this for BAC.** Umbrella CWEs like `CWE-284` also tag SSRF, ReDoS,
crypto bugs and header issues. A live pass over the 272 newest BAC-tagged
advisories dropped 25 that were not access control at all.

**Every action that starts a pass asks first**: **Classify with AI**,
**Confirmed only** and **Search and classify with AI** alike:

> 100 advisories × 2 bug classes = about 200 AI calls.

Verdicts already stored for the question are reused and cost nothing; when every
row already has one, nothing is asked because nothing is spent. Retrying the
rows that failed re-sends only those, without asking again.

Three more things protect you:

- **Stale verdicts are flagged, not used.** Change the selection after
  classifying and a banner says which question the verdicts on screen answer;
  `Confirmed only` is turned off and disabled until you classify again. A
  verdict for "BAC" says nothing about "SQL injection", and it must not filter
  your results as if it did. An export made meanwhile warns you, and the file
  records which question each verdict answered.
- **Confirmed only asks first.** It looks like a local filter but has to score
  the list, so it states the call count and waits for confirmation, and
  un-ticks itself if you cancel or the pass fails, rather than leaving you with
  an empty list.
- **Failures are not reported as zero.** Rows still failing after the pass's
  own automatic retry are counted in the toast and on a **Retry N failed**
  button, and each failed row's detail has its own **Retry** beside a
  plain-language reason; a quota or rate-limit error is named as such.

Details: [AI classification](ai-classification.md).

## 10 · Export

**Export** offers CSV (every row shown), JSON (the full advisory records, each
with its verdict) and a CSV of confirmed matches (only the rows the AI
confirmed). It exports exactly what is visible, in the order shown. CSV is
Excel-friendly (UTF-8 BOM, RFC 4180 quoting, formula-injection neutralised) and
includes:

`ai_match`, `ai_confidence`, `ai_vuln_type`, `ai_reason`,
`ai_scored_categories`, `ai_matched_category`, `ai_has_errors`

The last three exist so a CSV can be told apart from one scored against a
different bug class, and so a partial failure is visible after the fact. The
`kev` column is `yes` or `no` only when the source said so, and blank when it
carries no KEV data.

## Keyboard

| Key | Action |
|---|---|
| `/` | Jump to the finder |
| `↑` `↓` | Move within the finder's matches |
| `Enter` | In the finder: add the highlighted match (it never starts a search) |
| `Esc` | Close the finder's list, then leave the field |
| `Tab` | Leave the finder and dismiss its list |
| `Ctrl` + `Enter` (`⌘` + `Enter` on a Mac) | Run the free **Search**, from anywhere on the page; never the paid one |
| `J` `K` | Next / previous result |
| `↑` `↓` `Home` `End` | Move through the result list when it has focus |
| `Enter` | On a result: open its detail |
| `Esc` | Close **More filters**, or the detail sheet on a narrow screen |
