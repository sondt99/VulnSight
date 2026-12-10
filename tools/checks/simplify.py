"""Checks for the pass that took the chrome off the workspace.

The complaint behind this pass was that the page was hard to use and busy
to look at. Three things carried most of it: ~290px of masthead that never
changed and never left, four permanently-dead controls above the fold, and
a rail with seven sections open at once. The entries below put each defect
back -- not the absence of the fix, the bug itself -- and name the test
module that has to notice.

See tools/checks/__init__.py for the shape of an entry.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    # --- the two views ----------------------------------------------------
    (
        "the command bar is painted before anything has been searched for",
        # The page ships in the browse view, and the results view -- the
        # bar with it -- ships hidden; unhidden, four dead controls are
        # back above the fold.
        [("templates/index.html",
          ' id="results-view" hidden>',
          ' id="results-view">')],
        "test_ui_e2e",
    ),
    (
        "the view never switches, so the results arrive with no controls",
        [("frontend/src/main.ts",
          "  setView('results');\n  setBusy(true);\n",
          "  setBusy(true);\n")],
        "test_ui_e2e",
    ),
    (
        "a query refused for having no source switches the page to results",
        # Hoisted above the two validation bail-outs: the bar then arrives
        # for a search that never ran, and stays for the session.
        [("frontend/src/main.ts",
          "  if (!state.categories.length) {\n"
          "    toast('Pick a bug class or a CWE first', 'error');\n",
          "  setView('results');\n"
          "  if (!state.categories.length) {\n"
          "    toast('Pick a bug class or a CWE first', 'error');\n"),
         ("frontend/src/main.ts",
          "  setView('results');\n  setBusy(true);\n",
          "  setBusy(true);\n")],
        "test_ui_e2e",
    ),

    # --- the settings folded into the More filters sheet ------------------
    (
        "a folded section hides the setting along with the controls",
        # The button then states nothing about which sources a search will
        # use, which is the whole risk of folding them away.
        [("frontend/src/main.ts",
          "  $('#filters-value').textContent = parts.length ? `(${parts.join(', ')})` : '';",
          "  $('#filters-value').textContent = '';")],
        "test_ui_e2e",
    ),
    (
        "replaying a saved search leaves the headings on the query it replaced",
        # applyState() writes .value and .checked directly, which fires no
        # change event: renderSelection() is what rewrites the button.
        [("frontend/src/main.ts",
          "  updateNvdHint();\n  renderFiltersValue();\n  updateActionButtons();\n}",
          "  updateNvdHint();\n  updateActionButtons();\n}")],
        "test_ui_e2e",
    ),

    # --- a surface with no fill --------------------------------------------
    (
        "the phone filter drawer is transparent and the page reads through it",
        # The old slide-over set position, z-index and a shadow and never a
        # background, so the page read straight through the controls.
        [("frontend/styles/app.css",
          "    background: var(--vs-ground);\n    border-left: 1px solid var(--vs-rule);",
          "    border-left: 1px solid var(--vs-rule);")],
        "test_ui_e2e",
    ),

    # --- the scale that outlived its user ---------------------------------
    (
        "a type step is declared with nothing on the page using it",
        [("frontend/styles/app.css",
          "  --text-display: 2.25rem;\n  --text-display--line-height: 2.6rem;\n",
          "  --text-display: 2.25rem;\n  --text-display--line-height: 2.6rem;\n"
          "  --text-hero: 3rem;\n  --text-hero--line-height: 3.4rem;\n")],
        "test_frontend_js",
    ),
]

# Deleted with the redesign: "ticking a source leaves the folded heading
# describing the old query". The folded headings are gone; the More filters
# button that replaced them is rewritten when the sheet closes, so whether
# it also updates on each tick, behind the sheet, is not observable.

# Deliberately not a check here: "the audit measures a rail whose folded
# sections it never opened". There is no tests/test_design_audit.py -- the
# tool is the measuring instrument, not a thing the suite drives -- so no
# test module could go red and the battery would score it NOT CAUGHT. It is
# guarded in the tool instead: _open_overlay waits on a control *inside* a
# fold rather than on the heading, which is visible either way, so an
# expansion that stops working fails the audit at that state instead of
# quietly dropping every control in it from the counts.

