"""Checks for the pass that stopped the page saying everything twice.

The previous pass quietened the chrome and the complaint survived it: the
workspace was still busy to look at. Measuring the landing page said why.
All twenty-nine bug classes were painted twice -- once as the workspace
map, once as a rail list with a description under every label -- along with
fourteen family headings for seven families; 444 elements were painted, 200
of them carrying text and 188 of those at 13px or under; and 5542 of the
page's characters sat inside a 320px rail against 1415 in the workspace,
which has five times the width.

So the taxonomy is in one place, the rail list is the control that edits it
and ships shut, and a map entry says the two things an entry is for. The
entries below put each defect back -- the bug, not the absence of the fix --
and name the test module that has to notice.

See tools/checks/__init__.py for the shape of an entry.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    # --- one taxonomy, not two --------------------------------------------
    (
        "the sheet prints the whole taxonomy a second time, at rest",
        # The sheet's list is the control that edits the selection, and it
        # ships closed. Here it is on the page at rest, in the flow below
        # the register -- the old rail list, both copies painted at once.
        # (Unhidden but still fixed, it would cover the page instead, and
        # every test's clicks would wait out their timeouts.)
        [("templates/index.html",
          '<div class="sheet" id="filters" role="dialog" aria-modal="true" '
          'aria-labelledby="filters-heading" hidden>',
          '<div class="sheet" id="filters" role="dialog" aria-modal="true" '
          'aria-labelledby="filters-heading">'),
         ("frontend/styles/app.css",
          "  .sheet {\n    position: fixed;\n",
          "  .sheet {\n    position: static;\n")],
        "test_ui_e2e",
    ),
    (
        "the description block comes back under all twenty-nine labels",
        [("templates/index.html",
          "            <span>{{ c.label }}</span>\n          </label>",
          "            <span>{{ c.label }}</span>\n"
          "            <span class=\"block text-meta text-muted\">{{ c.description }}</span>\n"
          "          </label>")],
        "test_ui_e2e",
    ),
    (
        "a class loses its description without gaining a title",
        # The half-done version of the fix: the block goes and nothing
        # replaces it, so the description is reachable nowhere on the page.
        [("templates/index.html",
          ' data-group="{{ g.name }}" title="{{ c.description }}">',
          ' data-group="{{ g.name }}">')],
        "test_ui_e2e",
    ),
    (
        "the More filters button restates the bug classes its chips already show",
        [("frontend/src/main.ts",
          "  const parts: string[] = [];\n  const sources = selectedSources()",
          "  const parts: string[] = [`${selectedClassKeys().length} bug classes`];\n"
          "  const sources = selectedSources()")],
        "test_ui_e2e",
    ),

    # --- two facts per entry, not four ------------------------------------
    (
        "the mono code comes back to every register entry",
        [("frontend/src/render.ts",
          '        <span class="register-label">${esc(c.label)}</span>',
          '        <span class="register-code">${esc(c.code)}</span>'
          '<span class="register-label">${esc(c.label)}</span>')],
        "test_frontend_unit",
    ),
    (
        "the comparison bar comes back under every register entry",
        [("frontend/src/render.ts",
          "        <span class=\"register-count\">${n} CWE${n === 1 ? '' : 's'}</span></button>",
          "        <span class=\"register-count\">${n} CWE${n === 1 ? '' : 's'}</span>"
          "<span class=\"register-track\" aria-hidden=\"true\"><i></i></span></button>")],
        "test_frontend_unit",
    ),
    (
        "a .register-* rule outlives the markup it styled",
        # Dead CSS is invisible by construction: the rule paints nothing,
        # so nothing looks wrong, and the next reader takes the selector
        # for a part that exists.
        [("frontend/styles/app.css",
          "  .register-count {\n",
          "  .register-code {\n    display: none;\n  }\n\n  .register-count {\n")],
        "test_frontend_js",
    ),
]

# Deleted with the redesign: "the map entry hangs its label and its count
# from one edge". The register entry still pushes the two to opposite edges
# (justify-content: space-between), but no test measures where they sit any
# more, so a revert would be scored NOT CAUGHT for a reason that is a gap in
# the suite, not in the code.
