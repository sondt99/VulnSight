# Design

The design of the interface as rebuilt in the "Field register" pass: what it
is for, the decisions it rests on and what each one fixed, and the
measurements that check it. Written so the next person can disagree with a
decision on its merits rather than guess at the intent.

Numbers quoted here come from `python tools/design_audit.py`, which drives a
real browser across twenty states and fails on what it measures. The token
tables are read back out of `frontend/styles/app.css` by `tests/test_docs.py`,
so this page cannot quote a colour or a size the stylesheet has moved on from.
The behaviour described is held by `tests/test_ui_e2e.py`; see
[testing](testing.md) for both, and [architecture](architecture.md) for where
the files live.

## The subject

VulnSight is a **triage console**, not a dashboard and not a search engine.

An application-security or red-team engineer arrives with one question —
*"which of these thousands of advisories are actually this bug class?"* — and
narrows a corpus of tens of thousands of records down to the handful worth
reading. Then they spend **real, metered money** (AI classification calls)
confirming the shortlist.

- **Audience.** AppSec and offensive-security engineers. Technically expert,
  impatient, usually with a terminal open beside the browser. They know what
  CWE-639 means; they do not need it explained.
- **Primary job.** Decide what to look at next — and never be surprised by
  what a click cost.
- **What failure looks like.** A confident-looking list that quietly omitted
  a source, or an AI pass that spent the budget without saying so.

Everything below follows from that. The interface is a reading surface for
dense, coded data, where the two things that must never be ambiguous are
**severity** and **what an action will spend**.

## A field register

The page is built as a register: a ledger of entries, each one a thing to be
read and judged. Three rules make it one.

1. **Entries are set in a serif.** Advisory titles, bug-class names and the
   headings over them are Source Serif 4. The tool around them — labels,
   controls, counts, metadata — is Schibsted Grotesk. A reader tells content
   from chrome by face alone, without colour or weight doing the work.
2. **Ids are mono, and nothing else is.** GHSA, CVE and CWE ids, CVSS vectors
   and version ranges are JetBrains Mono, because they are copied and compared
   character by character. A label, a count or a heading never is.
3. **Structure is monochrome.** Rules, surfaces and text are greys around one
   ink. The one filled control on a surface is ink on ground. The only hues on
   screen mean something: severity, and the AI saying "confirmed" (or that it
   failed).

## Colour

One set of tokens, written for light and for dark. Every colour the page uses
is one of these; Tailwind's own palette is cleared (`--color-*: initial`), so a
utility class can only name a token defined here. Only `frontend/src` and
`templates` are scanned for class names (`source(none)` on the import): left
to its automatic detection, Tailwind read this page too, and the word
"transition" in it put a utility into the build.

| Token | Light | Dark | Job |
|---|---|---|---|
| `--vs-ground` | `#f3f5f7` | `#12161b` | the page, the top bar, the sheets |
| `--vs-panel` | `#ffffff` | `#181d24` | surfaces you work on: the query bar, fields, chips, the finder's list, the dialog, toasts, a picked register entry |
| `--vs-raised` | `#f8f9fb` | `#1d232b` | a result row under the pointer |
| `--vs-select` | `#e7ebf0` | `#252c35` | the selected row, the highlighted finder option, a quiet button under the pointer |
| `--vs-ink` | `#1c222a` | `#e6eaef` | text, the one filled control, the focus ring, a picked entry's spine |
| `--vs-muted` | `#56616d` | `#9aa5b1` | secondary text: field labels, row metadata, counts |
| `--vs-faint` | `#5f6a76` | `#8795a3` | the quietest text: placeholders, finder notes, "+1" more packages |
| `--vs-rule` | `#d5dbe2` | `#2a323c` | hairlines between rows and sections |
| `--vs-rule-strong` | `#b5bec8` | `#3b4552` | control borders, link underlines |
| `--vs-on-ink` | `#f6f8fa` | `#12161b` | text on the ink-filled control |
| `--vs-sev-critical` | `#c8102e` | `#ff6b80` | severity fill |
| `--vs-sev-high` | `#d2600f` | `#ff9a55` | severity fill |
| `--vs-sev-medium` | `#c99a06` | `#e8bc4f` | severity fill; the marker beside a search warning |
| `--vs-sev-low` | `#4a79a8` | `#86aedc` | severity fill |
| `--vs-sev-unknown` | `#9aa4af` | `#6f7a86` | severity fill when the source gave none |
| `--vs-match` | `#1a6b4a` | `#55c795` | "AI confirmed this match"; a reachable source |
| `--vs-bad` | `#b4232f` | `#ff7b86` | an AI error, a warning fact, an unreachable source |
| `--vs-scrim` | `rgb(20 24 30 / 0.38)` | `rgb(0 0 0 / 0.55)` | behind the filters sheet and the spend dialog |

**Severity owns the hue.** Four hues are spoken for by the thing the reader is
triaging on, so nothing structural is coloured: no accent, no tinted panels.
A severity value is a *fill* — the 3px bar down a result row, the square
before the word — and always sits beside the word itself, so colour is never
the only carrier of the fact. The dark values are lifted, not inverted: a
fill has to read against a near-black ground.

**`--vs-match` and `--vs-bad` carry two things each:** the AI verdict, and
whether GitHub and the AI provider are reachable. A reachable source is a
filled dot and an unreachable one a ring, so the state is a shape as well as a
hue — red and green are the commonest pair to confuse.

**Every text colour clears 4.5:1 on every surface it can sit on**, the
selected row included. The worst case for each:

| Text | Light, worst surface | Dark, worst surface |
|---|---|---|
| ink | 13.37:1 on select | 11.66:1 on select |
| muted | 5.27:1 on select | 5.63:1 on select |
| faint | 4.60:1 on select | 4.60:1 on select |
| match | 5.40:1 on select | 6.70:1 on select |
| bad | 5.44:1 on select | 5.66:1 on select |
| on-ink | 15.04:1 on ink | 15.03:1 on ink |

That rule is why `--vs-faint` is only a step quieter than `--vs-muted`. It was
`#7a8591` / `#6f7a86`: 3.44:1 on the light ground and 3.14:1 on a selected row,
on the finder's notes, the history separators and every placeholder. The
selected row is the darkest surface in the light theme and leaves no room
below muted; a faint grey that cannot be read there is not a third step, it
is a defect with a name.

**Two themes, three blocks.** `:root` holds light. The same values for dark
are written twice — under `@media (prefers-color-scheme: dark)` for a page
following the system, and under `:root[data-theme="dark"]` for an explicit
choice — and `tests/test_docs.py` fails if the two drift apart. The theme
toggle cycles light → dark → following the system, and says which in its
label. A stored choice is applied by an inline script in `<head>` before the
first paint, and `<meta name="theme-color">` follows `--vs-ground`.

## Type

| Face | Set in | Why |
|---|---|---|
| Source Serif 4 | advisory titles, bug-class names, the detail title, page, sheet and dialog headings | the entries: text written by strangers, read as sentences |
| Schibsted Grotesk | everything else: body, labels, controls, metadata, counts | the tool, quiet beside the entries |
| JetBrains Mono | GHSA, CVE and CWE ids, CVSS vectors, version ranges, commands | codes copied and compared character by character |

**Why a serif for entries.** The things being triaged are advisory titles:
prose, inconsistent, often two lines long. A text serif with an optical-size
axis reads them as sentences at 17px, and setting them in a different face
from the interface makes each row's subject the first thing the eye lands on
without bold, colour or size doing it. Bug classes are the same kind of thing
— names in a classification — so the register shares the face.

**Why mono only for ids.** Monospace as texture on small labels is the
commonest tell of a generated page, and "security tool, terminal heritage" is
a strong pull towards it. Mono here means *this is a code*: the summary's
"CWE 639, 862 and 12 more" keeps the words outside the mono span. The rebuild
also broke the rule a second way, invisibly in the source: Schibsted
Grotesk's tabular figures are slab-footed, and its tabular comma and full stop
are a figure wide, so `font-variant-numeric: tabular-nums` made a CVSS "9.8"
read as a code and set "GHSA critical, NVD critical" as "GHSA critical ,
NVD critical". The stylesheet uses proportional figures throughout; nothing
on the page is a column of digits that needs aligning.

**Self-hosted.** The CSP is `default-src 'self'`, so a font CDN is blocked
outright — correct for a tool that holds an operator's GitHub and AI
credentials. The faces are variable fonts, Latin and Latin Extended subsets,
copied into `static/fonts/` by `npm run build`. The grotesk and the serif are
preloaded (about 170 KB, both on the first screen); mono loads when an id
first appears, and the Latin Extended files only when a character needs them.

### The scale

Six steps. Tailwind's default scale is cleared (`--text-*: initial`), so a
size outside this table cannot be written.

| Token | Size | Line height | Job |
|---|---|---|---|
| `--text-meta` | 12px | 17.6px | metadata, counts, field labels — the floor; nothing a reader must read is smaller |
| `--text-body` | 14px | 21.6px | body, controls, the detail's prose |
| `--text-title` | 17px | 23.2px | an entry: a row title, a register name — serif |
| `--text-heading` | 20px | 25.6px | the wordmark, sheet and dialog headings — serif |
| `--text-detail` | 26px | 32.8px | the selected advisory's title — serif |
| `--text-display` | 36px | 41.6px | the opening line on the register, once — serif |

The ratios are 1.17, 1.21, 1.18, 1.30 and 1.38: they widen as they climb, so a
step up reads as a change of rank rather than of size. The two largest steps
each have one user, and neither is on screen with the other — the display line
leaves with the register when a search runs. Counting only what is painted,
the opening screen sets 89 elements at 14px, 53 at 12px, 29 at 17px, one at
20px and one at 36px; the results view at 1440px sets 123 at 14px, 90 at 12px,
12 at 17px, one at 20px and one at 26px.

### Corners, shadow, and the split

| Token | Value | Job |
|---|---|---|
| `--radius-xs` | 4px | flags, keyboard hints, the focus ring |
| `--radius-sm` | 6px | buttons, fields, the verdict block, toasts |
| `--radius-md` | 10px | the finder's list, the dialog, the export menu |
| `--radius-full` | 9999px | chips, status dots |
| `--breakpoint-split` | 72rem (1152px) | list and detail side by side from here up |

One shadow, `--shadow-pop`, and only on what floats above the page: the
finder's list, the export menu, the filters sheet, the dialog and the toasts.
Nothing in the page's own flow has elevation; a register of equal entries has
no hierarchy for a shadow to imply.

## Layout

```
 72rem and wider
 ┌────────────────────────────────────────────────────────────────────────────┐
 │ VulnSight        [⌕ Find a bug class or CWE          /]    ● GitHub ● AI ◐ Sign out │ top bar
 ├────────────────────────────────────────────────────────────────────────────┤
 │ Searching for (17 CWEs)       Ecosystem  Severity  Package                  │ query bar
 │ [Broken Access Control ×]     [maven ▾]  [Any ▾]   [Any ▾]  [More filters]  │
 │                                                    [Search Ctrl ↵] [… with AI]│
 ├───────────────────────────────┬────────────────────────────────────────────┤
 │ 6 advisories, most urgent first│ ■ Critical  Exploited in the wild          │
 │ [Classify 6 with AI] ☐ Confirmed│ Improper access control allows an …       │ detail: held
 │ ▌Improper access control …  9.8│ GHSA-…   CVE-2026-1000   Published …      │ in view while
 │ ■ Critical GHSA-… lodash → 4.17│ ┃ Confirmed match              94%        │ the list
 │ ▌Prototype pollution in …   8.1│ Weakness · Packages · Scores               │ scrolls
 │ ■ High GHSA-… …                │ Description · References                   │
 └───────────────────────────────┴────────────────────────────────────────────┘
```

**The top bar** is sticky and has three columns: the wordmark, the finder,
and the status line with the theme toggle and the account. The wordmark stands
alone; the subtitle beside it crowded the finder and said what the opening
screen's heading says. The finder is centred in the space between the other
two and no wider than 40rem: left-aligned at 36rem it hugged the wordmark and
left a band of nothing before the status line. Below 640px it takes a row of
its own — squeezed between the wordmark and Sign out it was 56px wide on a
320px phone, one letter of the query. Between 768px and 1023px the status line
draws only "● GitHub ● AI": the state words are still read out, the dot's shape
carries the state, and the width goes to the finder, which was 128px at 768.
The signed-in address waits until 1280px for the same reason.

**The finder** is the command field: `/` focuses it from anywhere that is not
a text field, and it searches the 29 bug classes and every CWE in MITRE's
catalog by number, name or community alias. Picking an entry adds a chip; it
never runs a search. Its panel is as wide as the field, so the two read as one
control, and it has two states:

- **Empty, with focus:** what the finder covers, and four examples — IDOR,
  SQL injection, 639, deserialization — each of which searches itself when
  clicked. An empty field that opened nothing taught nothing.
- **With text:** the matches in two groups, bug classes and CWEs, the group
  holding the best match first, so Enter still adds the best match and a CWE
  number still leads with its CWE. What matched is set in bold — weight, not
  colour, which belongs to severity. Code, name and note share three columns
  on every row, so the matches read as one register, and a CWE name wraps
  instead of being cut: "Improper Neutralization of Special Elements used in an
  SQL C…" was the best match for "sql" and the one row nobody could read. On a
  panel narrower than 30rem the code and note share the first line and the
  name takes the full width. A foot names the keys and counts the matches.

The field's focus is a 2px ink frame flush with its border. The page's ring,
drawn 2px outside, read as a second box around the field. The `/` hint goes
once the field has focus or text, and on touch screens, which have no `/`.

**The query bar** is one line on a desktop: the selection as chips (with the
number of CWEs it expands to and, for more than one target, the AI passes it
will cost per advisory), ecosystem, severity, package, and More filters.
Then Search — the one filled control, with its shortcut printed on it — and
Search and classify with AI. The settings a search rarely needs — sources,
the OSV re-download, date window, result count, sort and order, advisory
type, the bug-class checkboxes and extended CWEs — are in the More filters
sheet, and the button names every one that is not at its default, so folding
them away never hides a setting that changes the result.

**The register** is the opening screen: a display line, recent searches
(when there are any), then every bug class under its family, flowing in two
columns from 768px and three from 1536px. An entry is a name and a CWE count
pushed to the two edges; a picked one has an ink spine and a panel fill. Each
is a toggle (`aria-pressed`), and focus stays on the entry clicked. The
register, the chips and the sheet's checkboxes are three views of one
selection, and the browser suite fails if they ever disagree.

**Results** replace the register when a search starts — after validation,
so a refused query leaves the page browsing. On the left, the summary
(count, order, per-source rows, CWEs, warnings), the actions that need a
result — Classify, Retry, Confirmed only, Export — and the list. A row is
the severity bar, the serif title clamped to two lines, CVSS at the right,
and one meta line: severity word, id, the first package with its fixed
version, date, the AI's mark, and a flag only when something exceptional
applies (Exploited, Withdrawn, No CWE tag). The first row is selected; J/K,
the arrow keys, Home and End move the selection and the detail follows; Enter
moves focus into the detail. The list is a `listbox` with one tab stop.

**The detail** is the advisory in full, which the old page never showed:
severity and flags, the title at `--text-detail`, ids and dates, the AI
verdict (state, confidence as a bar and a number, the model's reason), the
weakness with CWE names, affected packages with vulnerable ranges and fixed
versions, CVSS with its vector, EPSS in words ("97.00% chance of exploitation
in 30 days, higher than 99% of CVEs"), severity per source, the description
and up to 25 references — of which only http(s) ones lead anywhere. From
72rem it sits beside the list, sticky under the top bar; below that it is a
full-screen sheet opened by a row, closed by Back to results or Escape, and
what it covers is inert.

```
 below 640px
 ┌──────────────────────────┐
 │ VulnSight      ◐ Sign out │
 │ [⌕ Find a bug class …   ] │  the finder's own row
 ├──────────────────────────┤
 │ Searching for (17 CWEs)   │
 │ [Broken Access Control ×] │
 │ [maven ▾] [Any ▾]         │
 │ [Any package ▾] [More …]  │
 │ [Search] [… with AI]      │
 ├──────────────────────────┤
 │ the register, or the list;│
 │ a row opens the detail as │
 │ a full-screen sheet       │
 └──────────────────────────┘
```

**Sheets and the dialog.** The filters sheet comes in from the right
(26rem, the full width on a phone) over a scrim. It is modal in fact as well
as in name: the page behind is inert, focus moves to its close button, Tab is
held inside it, and Done, ×, the scrim and Escape all close it and return
focus to More filters. The spend dialog is a native `<dialog>` opened with
`showModal()`, so the browser holds focus in it and Escape is a cancel.
Toasts stack in one named live region at the bottom right; errors are
`role="alert"` and stay eight seconds, the rest five.

**Breakpoints**, in one place:

| Width | What changes |
|---|---|
| below 640px | the finder takes its own row in the top bar |
| 640px | the finder joins the top bar's row; the `/` and Ctrl ↵ hints appear |
| 768px | the GitHub and AI status appear, as dots; the register flows in two columns |
| 1024px | the status words appear |
| 1280px | the signed-in address appears beside Sign out |
| 1152px (`split`) | list and detail side by side; the result actions and the detail stick under the top bar |
| 1280px | the wordmark's subtitle appears |
| 1536px | the register flows in three columns |

## Motion

Almost none, on purpose. A triage console is read, and anything that moves
delays the reading. Buttons and register entries change colour over 120ms; the
spinner turns once every 700ms while a request runs; sheets, the dialog and
the detail appear without sliding or fading. Under
`prefers-reduced-motion: reduce` every transition and animation is cut to
0.01ms, which leaves the spinner as a static ring.

## Decisions, and what they fixed

| Decision | What it fixed |
|---|---|
| **Cost before click.** Every AI pass asks first in the spend dialog: "N advisories × C bug classes = about N×C AI calls", with Cancel focused and the call count on the confirm button | "Search and classify with AI" spent up to 500 calls on one click, and "Confirmed only" classified without asking |
| "Search and classify with AI" searches, asks, classifies, then shows only confirmed matches; its source choice is for that run only | the old one-click scan, and a scan that rewrote the user's own sources |
| The detail shows the whole advisory, description included | the description was never on screen; reading what you were triaging meant leaving the page |
| More filters names every non-default setting on its own button | folded controls hid state: a query could run against OSV's ~220 MB npm export with nothing on screen saying so |
| "Re-download the OSV export" turns itself off after one search | it stayed on and re-downloaded on every search after |
| A failed AI pass is not recorded in recent searches | it was saved as "0 confirmed", which reads as "nothing here is vulnerable" |
| Staleness is per verdict, with a banner that names the class the verdicts answer | a one-row retry cleared the banner for verdicts still scored against the previous class, and re-enabled "Confirmed only" over them |
| Recent searches are kept per account; the old shared list is dropped | whoever signed in next on a browser saw the previous account's searches |
| The query on screen when a session ends is parked and restored after sign-in | a revoked or expired session lost the query |
| A page restored by Back is hidden until the server confirms the session | Back after signing out redrew results and the account's email from the back/forward cache |
| Removing a chip moves focus to the next chip, or the finder | focus fell to `<body>` and a keyboard user started again from the top |
| The CSV `kev` column is blank when a source has no KEV data | "no" claimed a fact the source never stated |
| The shortcut hint says Ctrl on Linux and Windows, ⌘ on a Mac | it showed one symbol everywhere |
| The AI test result reverts after a few seconds | "reachable" stayed, reading as the configured state |

## Corrections from measuring the rebuild

The rebuild was measured before this page was written — by the audit, by the
browser suite, and by looking at the audit's screenshots — and each of these
was a defect on screen, not a preference:

- **The finder on a phone and a tablet:** 56px wide at 320px, 128px at 768px,
  with a list too narrow to read a CWE name. Fixed by the row of its own and
  the status dots above, and by CWE names that wrap rather than truncate.
- **The detail sheet left the list focusable under it.** Tab walked into rows
  nobody could see. What a sheet covers is now inert.
- **Rebuilding the detail dropped focus.** A Retry pressed in the detail, or
  a classify pass landing while focus was on a reference, left the keyboard
  on `<body>`. Focus now stays on the pane.
- **`--vs-faint` failed AA** (3.14:1 to 3.87:1 where it was drawn): see
  Colour.
- **Targets under 24px:** the chip's remove button (22px), the "Confirmed
  only" label (22px tall), and the id, CVE and reference links in the detail
  (16–22px tall). The links take vertical padding with an equal negative
  margin, so the hit area reaches 24px and the layout does not move.
- **The finder had no focus ring** — the input is borderless and drew none,
  leaving a 1px border shift as the only sign. Its frame now draws a 2px ink
  border: the page's offset ring, tried first, read as a box around a box.
- **Tabular figures** read as code and spaced punctuation apart: see Type.
- **"CWE-639" broke after the hyphen** in the Weakness list on a phone. An id
  is one word; the browser suite now checks every id in the detail.

## What is measured, and where

`python tools/design_audit.py --out shots/` signs in through the real form and
measures twenty states:

| State | Viewport | Theme | Text nodes | Targets | Focus stops |
|---|---|---|---:|---:|---:|
| Register | 1440×900 | light | 69 | 42 | 40 |
| Register | 1440×900 | dark | 69 | 42 | 40 |
| Register on a phone | 390×844 | dark | 63 | 41 | 40 |
| Register, narrowest | 320×844 | light | 63 | 41 | 40 |
| Register on a tablet | 768×1024 | light | 66 | 42 | 40 |
| Results | 1440×900 | light | 107 | 22 | 23 |
| Results | 1440×900 | dark | 107 | 22 | 23 |
| Results on a phone | 390×844 | dark | 62 | 17 | 18 |
| Results, narrowest | 320×844 | light | 62 | 17 | 18 |
| Finder open | 1440×900 | light | 107 | 43 | 40 |
| Finder open on a phone | 390×844 | dark | 101 | 42 | 39 |
| Filters sheet | 390×844 | dark | 116 | 84 | 40 |
| Detail sheet | 390×844 | dark | 101 | 22 | 6 |
| Spend dialog | 1440×900 | dark | 112 | 24 | 2 |
| Recent searches | 1440×900 | light | 83 | 47 | 38 |
| A toast | 1440×900 | dark | 71 | 42 | 40 |
| Export menu open | 1440×900 | light | 113 | 25 | 26 |
| Sign-in page | 390×844 | light | 8 | 3 | 3 |
| `/api/docs` | 1440×900 | dark | 55 | 10 | 10 |
| `/api/docs` | 390×844 | light | 55 | 10 | 12 |

The figure "twenty" is checked against `design_audit.STATES`. On the run
behind this page every check passed: 1,590 text nodes, the lowest at 4.60:1
(faint text on a selected row, and the finder's notes on its highlighted
option); 638 targets, the smallest 24×24 (a chip's remove button); 538 focus
stops, each with a visible ring; no horizontal overflow at any width; no
console errors. The longest line of prose is 81 characters (the description
and the AI's reason, at 1440px) against a defect threshold of 85. Two focus
counts are the point rather than a gap: the spend dialog has two stops and
the detail sheet six, because focus is held inside them.

What each state is checked for:

- **Contrast** below the WCAG AA threshold for the element's own size and
  weight, against the background actually painted — the stack of ancestors
  composited, translucent layers included — and with the text's own opacity
  applied. Disabled controls are exempt, as WCAG allows.
- **Targets** under 24px, measured on the real hit area: the wrapping
  `<label>` where there is one, not the 16px checkbox inside it.
- **Focus** with no visible indicator, found by pressing Tab forty times and
  checking the focused element and its ancestors.
- **Horizontal overflow**, a page with other than one `<h1>`, and any console
  or page error.
- **Line length** over 85 characters in a block of prose.

Each state that opens a surface is compared with the plain state of the same
shape; identical counts mean the opener did nothing and the state counted the
page twice, which is reported rather than passed. The server it starts runs
on a throwaway database from `tests/pgtest.py` with one account whose random
password exists nowhere else; against `--url` it signs in as
`VULNSIGHT_AUDIT_EMAIL` with the password in `VULNSIGHT_AUDIT_PASSWORD`.

Five cautions are encoded in that script, each learned from a false finding:

1. `el.focus()` does not put Chrome into `:focus-visible` for a button, so
   probing focus that way reports a correctly styled page as having no rings.
   Tab is the only honest way to ask.
2. A focus ring often lives on a wrapper — the finder's frame is one — so
   checking only `document.activeElement` reports composed controls as bare.
3. `getComputedStyle` answers in the notation a colour was written in:
   `rgb()` in 0–255, `color(srgb …)` in 0–1, and `oklab()` for Tailwind's
   opacity modifiers. Read by a regex, the second once turned 16:1 text into
   1.17:1, and the third reported the ink text on this rebuild's light top bar
   (`bg-ground/95`) as 1.22:1 — dozens of failures that were not there. The
   audit now paints each colour on a canvas and reads the pixel back.
4. A focus stop is identified by tag, id and text, and the filters sheet's
   class checkboxes have none of those; they counted as one stop until the
   identity took the input's name and value.
5. An element's own `display` does not say whether it is painted. Text in
   the closed sheet and the hidden results view was counted in the type
   scale, and a closed `<details>` keeps reporting its content's last box, so
   the Export menu's three formats were "measured" in every results state
   with the menu shut. Visibility is asked with `checkVisibility()`, and the
   open menu has a state of its own.

## Not changed, and why

- **Retry asks too.** It re-runs only rows whose pass failed and says how
  many ("Retry 1 failed"), but after the selected classes change it scores
  those rows against the new question, so it goes through the same spend
  dialog as every other AI call — the toolbar's Retry and the detail's.
- **The register is one click from the results and back.** "Bug classes" in
  the result bar opens it without reloading, and "Back to the N results"
  returns to the list as it was, selection included.

## Principles

1. **Colour is data.** Severity and the AI verdict own the hues; structure
   stays monochrome.
2. **Face carries rank.** Serif for entries, grotesk for the tool, mono for
   ids — and nothing else in mono.
3. **Cost before click.** Nothing that spends money runs before the reader
   has seen the number.
4. **Fold controls, never state.** A setting moved out of the way stays named
   where the reader looks.
5. **Legible everywhere, reachable everywhere.** Every text colour clears AA
   on every surface it can sit on; every target is at least 24px; every focus
   stop shows a ring.
6. **Measure, don't eyeball.** A screenshot proves the page rendered; the
   audit and the browser suite prove what it says.
