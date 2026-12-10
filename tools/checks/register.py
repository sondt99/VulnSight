"""Checks for the rebuilt interface: the field register, list and detail.

The redesign moved the browser code into strict TypeScript (frontend/src)
and closed a set of QA findings on the way: AI spends that never asked, a
re-download that stayed on, a failed pass recorded as "0 confirmed", a CSV
that claimed facts it did not have, lookups fooled by "constructor", dead
links to "#", a register with no way back, a query lost at sign-in. Each
entry is one of them, with the edit that puts it back.

Every edit is type-correct and lint-clean -- tools/revert_checks.py refuses
one that is not, and rebuilds static/ from the rest -- so each is caught by
a test of behaviour: test_frontend_unit for the pure modules, the browser
suite for the page. See tools/checks/__init__.py for the shape of an entry.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    # --- every AI spend asks first, with the number -----------------------
    (
        "Classify with AI spends without asking first",
        [("frontend/src/main.ts",
          "  if (askFirst && pending > 0 && !(await confirmSpend(pending))) return false;",
          "  if (askFirst && pending < 0) return false;")],
        "test_ui_e2e",
    ),
    (
        "Confirmed only classifies without asking first",
        [("frontend/src/main.ts",
          "        if (!(await confirmSpend(pending))) {\n"
          "          box.checked = false;\n"
          "          return;\n"
          "        }\n",
          "")],
        "test_ui_e2e",
    ),
    (
        # It used to spend up to 500 calls on one click.
        "Search and classify with AI spends without asking first",
        [("frontend/src/main.ts",
          "    if (pending > 0 && !(await confirmSpend(pending))) {",
          "    if (pending < 0) {")],
        "test_ui_e2e",
    ),
    (
        "the toolbar Retry spends without asking first",
        [("frontend/src/main.ts",
          "  if (!(await confirmSpend(failed.length))) return;\n",
          "")],
        "test_ui_e2e",
    ),
    (
        "the Retry in the detail panel spends without asking first",
        [("frontend/src/main.ts",
          "    if (!(await confirmSpend(1))) return;\n",
          "")],
        "test_ui_e2e",
    ),

    # --- searches and history ---------------------------------------------
    (
        # About 220 MB for npm, on every search after the one it was for.
        "Re-download the OSV export stays on after the search it was for",
        [("frontend/src/main.ts",
          "    // A forced re-download is for one search, not every search after it.\n"
          "    if (input('refresh_osv').checked) {\n"
          "      input('refresh_osv').checked = false;\n"
          "      renderFiltersValue();\n"
          "    }\n",
          "")],
        "test_ui_e2e",
    ),
    (
        # "0 confirmed" in history reads as "nothing here is vulnerable".
        "a failed AI pass is recorded in history as 0 confirmed",
        [("frontend/src/main.ts",
          "  } finally {\n"
          "    setButtonBusy(button, null);\n"
          "    setBusy(false);\n"
          "    render();\n"
          "  }\n"
          "  return ok;\n",
          "  } finally {\n"
          "    setButtonBusy(button, null);\n"
          "    setBusy(false);\n"
          "    recordHistoryMatches(items.filter((a) => verdicts[a.advisory_id]?.is_match).length);\n"
          "    render();\n"
          "  }\n"
          "  return ok;\n")],
        "test_ui_e2e",
    ),
    (
        # Checking only that one category survived let a numeric `sort` or
        # a string `sources` through, and renderHistory() runs before the
        # rest of the page starts.
        "one malformed history entry stops the page starting",
        [("frontend/src/history.ts",
          "  const sources = q['sources'];\n",
          ""),
         ("frontend/src/history.ts",
          "  return Array.isArray(categories) && categories.every((c) => typeof c === 'string')\n"
          "    && sanitizeCategories(categories, classKeys).length > 0\n"
          "    && Array.isArray(sources) && sources.every((s) => typeof s === 'string')\n"
          "    && QUERY_STRINGS.every((k) => q[k] === undefined || typeof q[k] === 'string');",
          "  return sanitizeCategories(categories, classKeys).length > 0;"),
         ("frontend/src/history.ts",
          "const QUERY_STRINGS = ['ecosystem', 'severity', 'affects', 'published', 'sort', "
          "'direction', 'type'] as const;\n\n",
          "")],
        "test_frontend_unit",
    ),
    (
        # A query on screen when the session ends is parked before sign-in
        # and put back after it.
        "a query on screen when the session ends is lost at sign-in",
        [("frontend/src/main.ts",
          "    applyState(JSON.parse(raw) as SearchState);\n",
          "")],
        "test_ui_e2e",
    ),
    (
        "the register is a dead end: a search's results are only a reload away",
        [("frontend/src/main.ts",
          "  back.hidden = view !== 'browse' || !meta;\n",
          "  back.hidden = true;\n")],
        "test_ui_e2e",
    ),

    # --- the detail panel and its sheet ------------------------------------
    (
        # Both halves: disabling the focused Retry drops focus to <body>,
        # and so does rebuilding the pane around whatever had it.
        "focus falls to the page when the detail is rebuilt after a retry",
        [("frontend/src/main.ts",
          "    const pane = e.currentTarget as HTMLElement;\n",
          ""),
         ("frontend/src/main.ts",
          "    if (document.activeElement === retry) pane.focus({ preventScroll: true });\n",
          ""),
         ("frontend/src/main.ts",
          "  // The rewrite destroys whatever inside the pane had focus (a reference\n"
          "  // link, a Retry button); without this the keyboard drops to <body>.\n"
          "  const hadFocus = pane !== document.activeElement && pane.contains(document.activeElement);\n",
          ""),
         ("frontend/src/main.ts",
          "  if (hadFocus) pane.focus({ preventScroll: true });\n}",
          "}")],
        "test_ui_e2e",
    ),
    (
        "Tab reaches the rows under the phone detail sheet",
        [("frontend/src/main.ts",
          "  for (const selector of ['#topbar', '#querybar', '#results-view > section']) {\n"
          "    const el = $maybe(selector);\n"
          "    if (el) el.inert = sheet;\n"
          "  }\n",
          "")],
        "test_ui_e2e",
    ),
    (
        # Beside the wordmark and Sign out on a 320px phone it was 56px wide.
        "the finder is squeezed to one letter beside the wordmark on a phone",
        [("templates/index.html",
          "max-w-[100rem] grid-cols-[minmax(0,1fr)_auto] items-center",
          "max-w-[100rem] grid-cols-[auto_minmax(0,1fr)_auto] items-center"),
         ("templates/index.html",
          'class="finder col-span-2 row-start-2 sm:col-span-1 sm:col-start-2 sm:row-start-1" id="finder"',
          'class="finder col-start-2 row-start-1" id="finder"')],
        "test_ui_e2e",
    ),

    # --- the pure modules ----------------------------------------------------
    (
        # Blank when the source has no KEV data: "no" claims a fact.
        "the CSV says no KEV where the source has no KEV data",
        [("frontend/src/queue.ts",
          "    kev: a.kev === true ? 'yes' : a.kev === false ? 'no' : '',",
          "    kev: a.kev ? 'yes' : 'no',")],
        "test_frontend_unit",
    ),
    (
        # Upstream data names the severity, and `in` sees inherited names.
        "a severity named after an Object method passes as a severity",
        [("frontend/src/text.ts",
          "  return Object.hasOwn(SEVERITY_RANK, value) ? value : 'unknown';",
          "  return value in SEVERITY_RANK ? value : 'unknown';")],
        "test_frontend_unit",
    ),
    (
        "a severity named after an Object method ranks as a function",
        [("frontend/src/text.ts",
          "  return Object.hasOwn(SEVERITY_RANK, value) ? SEVERITY_RANK[value] ?? 0 : 0;",
          "  return SEVERITY_RANK[value] ?? 0;")],
        "test_frontend_unit",
    ),
    (
        "a Published choice named after an Object method breaks the date filter",
        [("frontend/src/text.ts",
          "  const days = Object.hasOwn(WINDOW_DAYS, value) ? WINDOW_DAYS[value] : undefined;",
          "  const days = WINDOW_DAYS[value];")],
        "test_frontend_unit",
    ),
    (
        "a sort field named after an Object method breaks the order words",
        [("frontend/src/queue.ts",
          "  const words = (Object.hasOwn(DIRECTION_WORDS, sort) ? DIRECTION_WORDS[sort] : undefined)\n"
          "    ?? DIRECTION_WORDS['published']!;",
          "  const words = DIRECTION_WORDS[sort] ?? DIRECTION_WORDS['published']!;")],
        "test_frontend_unit",
    ),
    (
        # It looked clickable and did nothing, which reads as a broken page.
        "a refused URL renders as a dead link to #",
        [("frontend/src/render.ts",
          "  return href === '#'\n"
          "    ? `<span${attr}>${esc(text)}</span>`\n"
          "    : `<a${attr} href=\"${href}\" target=\"_blank\" rel=\"noopener noreferrer\">"
          "${esc(text)}</a>`;",
          "  return `<a${attr} href=\"${href}\" target=\"_blank\" rel=\"noopener noreferrer\">"
          "${esc(text)}</a>`;")],
        "test_frontend_unit",
    ),
    (
        "a short CWE row makes \"undefined\" searchable",
        [("frontend/src/finder.ts",
          "      const [id = '', label = '', aliasText = '', level = ''] = "
          "(row as unknown[]).map((v) => String(v ?? ''));",
          "      const [id, label, aliasText, level] = "
          "(row as unknown[]).map((v) => String(v ?? ''));")],
        "test_frontend_unit",
    ),

    # --- the backend warning the default search raised ----------------------
    (
        # The warning on every default search taught people to skip
        # warnings, the real ones included.
        "the GHSA cannot-rank warning fires when nothing was cut",
        [("modules/search_service.py",
          "            if ghsa_sort != q.sort and len(raw) >= q.max_results:",
          "            if ghsa_sort != q.sort:")],
        "test_search_service",
    ),
]
