# CWE catalog

## What ships

`modules/cwe_catalog.py` is a **generated** table of MITRE's complete CWE
weakness list:

| | |
|---|---|
| Source | `https://cwe.mitre.org/data/xml/cwec_latest.xml.zip` |
| Version | CWE **5.0** (released 2026-10-28) |
| Weaknesses | **984** total; 68 deprecated |
| Groupings and Views | **493** named, never offered as targets |
| Offered in the picker | **956** (deprecated ones are hidden) |
| With community aliases | 126 |
| File size | ~110 KiB of Python |

Four tables:

- `NAMES` — every CWE id → official name, **including deprecated ones**, so a
  historical advisory tag still renders a label instead of a bare number.
- `ALIASES` — community terms, taken from MITRE's own `Alternate_Terms` plus a
  small curated table for terms MITRE never spells out. This is why `IDOR` and
  `BOLA` find `CWE-639`: MITRE lists both as alternate terms for it.
- `ABSTRACTION` — Pillar / Class / Base / Variant / Compound, shown in the picker
  so an umbrella CWE is obvious at a glance.
- `NON_WEAKNESS` — the Grouping and View ids, which have a name and nothing
  else. CWE 5.0 renamed `<Categories>` to `<Groupings>`; both spellings are
  read, because a 4.x XML on disk still has to regenerate.

Deprecated ids stay in `NAMES` but are excluded from the picker and from
`picker_catalog()`. They remain valid query targets, because advisories still
carry them.

## How it reaches the browser

`GET /api/cwes` serves the table once as compact column-oriented rows:

```json
{
  "version": "5.0",
  "columns": ["id", "label", "aliases", "level"],
  "rows": [["639", "Authorization Bypass Through User-Controlled Key",
            "Insecure Direct Object Reference|IDOR|Broken Object Level Authorization|BOLA|Horizontal Authorization",
            "Base"]]
}
```

~67 KB, served with a version `ETag` and `Cache-Control: private, max-age=86400`,
so a reload revalidates to `304`. The page itself stays ~46 KB because the
searchable text is **not** duplicated into the HTML.

The consequence that matters: search runs entirely in the browser. Measured at
a median of **0.2 ms per keystroke**, 0.3 ms at the 95th percentile,
across 956 rows plus 29 classes — `Catalog.search()` from
`frontend/src/finder.ts`, timed under Node 22 over every prefix of ten typical
queries — so there is no debounce and no request per keystroke.

## Ranking

Higher wins. Ties break toward the lower CWE id.

| Match | Score |
|---|---|
| Exact CWE id | 2000 |
| Id prefix | 1200 − id length |
| Exact name or alias | 900 |
| Name or alias starts with the query | 800 |
| Query at a word boundary | 700 |
| Every word present (multi-word query) | 600 |
| Substring anywhere | 500 |
| **+60** | the row is a curated bug class |
| **+30** | the CWE is already covered by a curated class |

The two bonuses encode a judgement: a curated class carries an AI-grade
definition and a wider CWE set, so it is usually the better query target. That is
why "prototype pollution" surfaces the **PROTO** class above `CWE-1321`, with the
CWE itself immediately below.

`cwe-639`, `CWE 639` and `639` are all treated as the id form.

## Ad-hoc single-CWE classes

Any CWE can act as its own bug class using the key `cwe:<id>`:

```jsonc
POST /api/search
{"categories": ["bac", "cwe:1321"], "ecosystem": "npm"}
```

This is not just a filter shortcut. A `cwe:<id>` target is a first-class class
everywhere downstream:

- **Search** — resolves to exactly that CWE.
- **AI pass** — gets a real prompt built from the CWE's official MITRE name and
  aliases, so the verdict means something. (An earlier design added extra CWEs to
  the query but gave the AI nothing to score them against.)
- **Verdict cache** — stored under the `cwe:<id>` key like any other class.
- **OSV-native prefilter** — keywords derived from the CWE's aliases and the
  parenthesised short form MITRE puts in many names.

Rules enforced server-side:

- Canonical form only: `cwe:639`. No leading zeros, at most 7 digits, positive.
- Case-insensitive on input but **folded to one key** — `CWE:639` and `cwe:639`
  become the same category, so a verdict is never computed or cached twice.
- The id must exist in the MITRE catalog. `cwe:9999999` is rejected with a clear
  400 rather than reaching the model as a class with no definition. Deprecated
  ids are accepted.

## Regenerating the table

When MITRE publishes a new release:

```bash
python tools/generate_cwe_catalog.py                 # downloads the latest
python tools/generate_cwe_catalog.py path/to.xml     # or use a local copy
python -m unittest discover -s tests -p test_cwe_categories.py   # the invariants
```

The generator is deterministic — the same input produces a byte-identical module.
It splits `Alternate_Terms` like `"Insecure Direct Object Reference / IDOR"` into
separate searchable terms, and drops an alias already contained in the name
because it adds nothing to search.

Views and Groupings are read too, into `NON_WEAKNESS`. They are named so an
advisory tagged with one renders a label instead of a bare `CWE-1340`, and they
have no abstraction level, which is what keeps them out of the picker —
`picker_catalog()` builds its rows from `ABSTRACTION`. A bucket is not a
weakness you can search for.

CWE 5.0 renamed `<Categories><Category>` to `<Groupings><Grouping>`, and the
generator asked for the old path. `findall` on a path that no longer exists
returns `[]`, which is indistinguishable from "this release has none" — so the
5.0 regeneration dropped all 431 Groupings, kept the 62 Views, wrote the module
and reported success. An advisory tagged `CWE-1035` rendered as a bare id in the
UI and in every CSV export. Both spellings are read now, and a catalog with 100
or more weaknesses and fewer than 100 buckets is refused with the element names
it actually found, so the next rename is an error rather than a silence.

`EXTRA_ALIASES` at the top of the generator is the curated part: terms the
community uses that MITRE does not list, such as `BFLA` for `CWE-862`. It fails
loudly if it references a CWE that does not exist.

After regenerating, the test suite will tell you if a curated bug class now
points at an id MITRE removed or deprecated.

A new catalog usually changes the OSV keyword index too: every `cwe:<id>` class
contributes keywords from its name and aliases, and the OSV index records a
fingerprint of that whole list. After deploying a regenerated catalog, each
ingested ecosystem is re-ingested on its next OSV search — run
`python -m modules.admin osv refresh` to do it ahead of time.
