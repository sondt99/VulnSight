"""Checks for the redesign pass and the review that followed it.

Covers the defects an independent read of the rebuilt interface turned up
-- a block of rules swallowed by the media query above it, a badge wearing
a colour that means something else, labels shouted in capitals, a summary
that was one undifferentiated run of text -- plus the two measuring tools
that could report a clean pass over surfaces they had never opened, and
the stop signal that only half the system could withdraw.

See tools/checks/__init__.py for the shape of an entry.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    # --- rules that apply at some widths and not others ------------------
    (
        "the search warnings are swallowed by the media query above them",
        # Exactly the original bug: the rule ends up inside a media query,
        # so at every other width the warnings render unstyled.
        [("frontend/styles/app.css",
          "  .warning {\n    max-width: 68ch;",
          "  @media (width < 72rem) {\n  .warning {\n    max-width: 68ch;"),
         ("frontend/styles/app.css",
          "    line-height: var(--text-meta--line-height);\n  }\n\n  .notice {",
          "    line-height: var(--text-meta--line-height);\n  }\n  }\n\n  .notice {")],
        "test_frontend_js",
    ),

    # --- colour that means the wrong thing --------------------------------
    (
        "the KEV badge is painted in the HIGH severity colour",
        [("frontend/styles/app.css",
          "  .flag-kev {\n    color: var(--vs-ink);\n  }",
          "  .flag-kev {\n    color: var(--vs-sev-high);\n  }")],
        "test_frontend_js",
    ),

    # --- shouted labels ---------------------------------------------------
    (
        "the KEV badge shouts its label",
        [("frontend/src/render.ts",
          "Known Exploited Vulnerabilities catalog\">Exploited</span>",
          "Known Exploited Vulnerabilities catalog\">KEV / EXPLOITED</span>")],
        "test_frontend_unit",
    ),
    (
        "the withdrawn badge shouts its label",
        [("frontend/src/render.ts",
          '<span class="flag">Withdrawn ${date(a.withdrawn_at)}</span>',
          '<span class="flag">WITHDRAWN ${date(a.withdrawn_at)}</span>')],
        "test_frontend_unit",
    ),
    (
        "the no-CWE badge shouts its label",
        # Both copies, the row's and the detail's.
        [("frontend/src/render.ts", ">No CWE tag</span>", ">NO CWE · AI</span>")],
        "test_frontend_unit",
    ),

    # --- the summary ------------------------------------------------------
    (
        "the result summary goes back to one string joined by middle dots",
        [("frontend/src/main.ts",
          "    + (facts ? `<p class=\"summary-facts\">${facts}</p>` : '');",
          "    + (facts ? ` · ${facts}` : '');")],
        "test_frontend_js",
    ),

    # --- tools that could pass without measuring --------------------------
    (
        "the design audit never opens the surfaces that float above the page",
        [("tools/design_audit.py",
          '    ("12-filters-sheet", "", 390, 844, "dark", False, "drawer"),',
          '    # removed')],
        "test_frontend_js",
    ),
    (
        "the audit fixture stops at the advisory, so no verdict is measured",
        [("tools/design_audit.py",
          '        "ai": _sample_verdict(index),', "")],
        "test_frontend_js",
    ),

    # --- mono as texture on a label ---------------------------------------
    (
        "the taxonomy group headings go back to the monospace face",
        [("templates/index.html",
          '<p class="mt-3 mb-1 text-meta font-semibold text-muted first:mt-0" data-group=',
          '<p class="mt-3 mb-1 font-mono text-meta font-semibold text-muted first:mt-0" data-group=')],
        "test_frontend_js",
    ),
    (
        "the skip link goes back to the monospace face",
        [("frontend/styles/app.css",
          "  .skip-link {\n    position: absolute;",
          "  .skip-link {\n    font-family: var(--font-mono);\n    position: absolute;")],
        "test_frontend_js",
    ),

    # --- the API reference, held to the same rules ------------------------
    (
        "the API reference shouts its section headings again",
        [("static/apidocs.css",
          "section h3 { margin: 24px 0 8px; font-size: var(--text-sm); font-weight: 650;\n"
          "             color: var(--muted); }",
          "section h3 { margin: 24px 0 8px; font-size: var(--text-sm); "
          "text-transform: uppercase;\n             color: var(--muted); }")],
        "test_frontend_js",
    ),

    # --- line length ------------------------------------------------------
    (
        "the AI's reasoning runs the full width of the card",
        [("frontend/styles/app.css",
          "  .verdict-reason {\n    max-width: 68ch;\n",
          "  .verdict-reason {\n")],
        "test_frontend_js",
    ),
    (
        "nothing measures how long a line of prose is",
        [("tools/design_audit.py",
          'for row in data.get("prose", []) if row["chars"] > 85',
          'for row in data.get("prose", []) if row["chars"] > 100000')],
        "test_frontend_js",
    ),

    # --- the catalog's missing third of its entries -----------------------
    (
        "the generator asks for the element CWE 5.0 renamed",
        [("tools/generate_cwe_catalog.py",
          '    for path in ("c:Groupings/c:Grouping", "c:Categories/c:Category",\n'
          '                 "c:Views/c:View"):',
          '    for path in ("c:Categories/c:Category", "c:Views/c:View"):')],
        "test_generate_cwe_catalog",
    ),
    (
        "a catalog with no Groupings at all is written anyway",
        [("tools/generate_cwe_catalog.py",
          "    if len(weaknesses) >= 100 and found_non_weakness < 100:",
          "    if False:")],
        "test_generate_cwe_catalog",
    ),
    (
        "the shipped catalog goes back to Views only",
        [("modules/cwe_catalog.py", "'1035': ", "'99991035': ")],
        "test_generate_cwe_catalog",
    ),

    (
        "a state that measures the page twice is counted as coverage",
        [("tools/design_audit.py",
          "    base_by_shape = {state[1:6]: state[0] for state in states\n"
          "                     if len(state) == 6}",
          "    base_by_shape = {}")],
        "test_frontend_js",
    ),

    (
        "a revert that undoes one of three copies is scored as a full revert",
        [("tools/revert_checks.py",
          "        patched[path] = patched[path].replace(find, replace)",
          "        patched[path] = patched[path].replace(find, replace, 1)")],
        "test_cleanup_stays_clean",
    ),

    # --- the stop signal --------------------------------------------------
    (
        "a shutdown request can never be withdrawn by the inline search path",
        [("modules/jobs.py",
          "def resume() -> None:", "def _unused_resume() -> None:"),
         ("modules/jobs.py", "            resume()", "            pass")],
        "test_jobs",
    ),
]
