"""Revert checks for the CWE taxonomy and the browser code.

The taxonomy entries matter because a wrong class quietly changes what a
search returns -- nothing errors, the answer is just incomplete. The
frontend entries matter because the code in frontend/src decides what the
user believes, and almost none of it is reachable from a Python unit test.

The frontend is built: tools/revert_checks.py holds every revert of
frontend/ or templates/ to the type-check and the linters, then rebuilds
static/ from it before the module runs. A revert of a pure module routes to
test_frontend_unit (the node behaviour tests alone); one of the page's
behaviour routes to the browser suite; one of a stated design rule routes to
test_frontend_js, whose static half reads the sources.

See tools/checks/__init__.py for the shape of an entry.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    (
        "the global [hidden] rule is removed",
        [("frontend/styles/app.css",
          "  [hidden] {\n    display: none !important;\n  }\n\n  ::selection {",
          "  ::selection {")],
        "test_frontend_js",
    ),
    (
        "the opening screen stops offering the classes",
        [("frontend/src/main.ts",
          "  const map = $maybe('#class-map');\n",
          "  const map = $maybe('#no-such-register');\n")],
        "test_ui_e2e",
    ),
    (
        # Rendered once at start, as before, but no longer redrawn when the
        # selection changes: ticking a class in the sheet leaves the
        # register showing the old selection.
        "the register stops following a selection made elsewhere",
        [("frontend/src/main.ts",
          "function renderSelection(): void {\n  renderRegister();\n",
          "function renderSelection(): void {\n"),
         ("frontend/src/main.ts",
          "  wire();\n  renderSelection();\n",
          "  wire();\n  renderRegister();\n  renderSelection();\n")],
        "test_ui_e2e",
    ),
    (
        # The register is rebuilt on every change, which destroys the entry
        # that had focus.
        "picking a class drops keyboard focus out of the register",
        [("frontend/src/main.ts",
          "    $$<HTMLElement>('#class-map .register-entry').find((b) => b.dataset['class'] === key)?.focus();\n",
          "")],
        "test_ui_e2e",
    ),
    (
        "a hard-coded size hides inside clamp()",
        [("frontend/styles/app.css",
          "  .sev {\n    display: inline-flex;\n    align-items: center;\n    gap: 0.4rem;\n"
          "    font-size: var(--text-meta);",
          "  .sev {\n    display: inline-flex;\n    align-items: center;\n    gap: 0.4rem;\n"
          "    font-size: clamp(11px, 1vw, 13px);")],
        "test_frontend_js",
    ),
    (
        "the API page goes back to its own ad-hoc sizes",
        [("static/apidocs.css",
          "  font: var(--text-base)/1.6 ui-sans-serif",
          "  font: 15px/1.6 ui-sans-serif")],
        "test_frontend_js",
    ),
    # Deleted with the redesign: "the two stylesheets disagree about the
    # scale". The API reference is a standalone page now, held only to the
    # rules that name apidocs.css; no test compares its scale with app.css,
    # which is built by Tailwind from tokens of its own.
    # -- CWE taxonomy ------------------------------------------------------
    (
        "CWE-436 separated from its own child again",
        [("modules/cwe_categories.py",
          '        "extended": ["117", "436"],',
          '        "extended": ["117"],')],
        "test_cwe_categories",
    ),
    (
        "'acl' returns as a bare substring trap",
        [("modules/cwe_categories.py",
          '        "permission bypass", "acl bypass",',
          '        "permission bypass", "acl",')],
        "test_cwe_categories",
    ),
    (
        "junk short forms come back into the derived keywords",
        [("modules/cwe_categories.py",
          '_SUBSTRING_DECOYS = ("php", "soc", "alist", "css", "api", "url", "uri", "ssl",\n'
          '                     "resource", "source", "enforce", "forced", "coerce")',
          '_SUBSTRING_DECOYS = ()')],
        "test_cwe_categories",
    ),
    (
        # The first attempt at this revert wrote `frozenset(set()) or
        # frozenset({...})`, which is falsy on the left and so evaluated to
        # the real set: the check reported a false gap because the edit
        # changed nothing. Remove the terms outright.
        "real short search terms are rejected as noise",
        [("modules/cwe_categories.py",
          '    "xss", "csrf", "ssrf", "xxe", "idor", "bola", "bfla", "sqli",\n'
          '    "ssti", "lfi", "rfi", "xpath", "ldap", "dos", "prng", "toctou", "uaf",\n'
          '    "smtp", "crlf", "http", "json", "yaml", "xml", "jwt", "cors", "redos",\n',
          "")],
        "test_cwe_categories",
    ),

    # -- the stylesheet and the TypeScript ---------------------------------
    (
        "the type scale goes back to hard-coded sizes",
        [("frontend/styles/app.css",
          "    color: var(--vs-muted);\n    font-size: var(--text-meta);\n  }\n\n  /* Recent searches */",
          "    color: var(--vs-muted);\n    font-size: 12px;\n  }\n\n  /* Recent searches */")],
        "test_frontend_js",
    ),
    (
        # The detail title is the one place the `detail` step is used.
        "a declared type token stops being used",
        [("frontend/src/render.ts",
          'class="mt-2 max-w-[48ch] font-serif text-detail tracking-tight"',
          'class="mt-2 max-w-[48ch] font-serif text-heading tracking-tight"')],
        "test_frontend_js",
    ),
    (
        "two spellings of the same pill radius come back",
        [("frontend/styles/app.css",
          "    border: 1px solid var(--vs-rule-strong);\n"
          "    border-radius: var(--radius-full);\n"
          "    background: var(--vs-panel);\n  }\n\n  .chip-text",
          "    border: 1px solid var(--vs-rule-strong);\n"
          "    border-radius: 999px;\n"
          "    background: var(--vs-panel);\n  }\n\n  .chip-text")],
        "test_frontend_js",
    ),
    (
        # One escaper now (safeAttr was folded into it), and every renderer
        # passes it whatever the server sent: a null label, a numeric id.
        "esc stops coercing its argument",
        [("frontend/src/text.ts",
          "  return String(value ?? '').replace(/[&<>\"']/g, (c) => ENTITIES[c] ?? c);",
          "  return (value as string).replace(/[&<>\"']/g, (c) => ENTITIES[c] ?? c);")],
        "test_frontend_unit",
    ),
    (
        "Enter commits an option nothing highlighted",
        [("frontend/src/main.ts",
          "  if (comboMatches.length && comboActive < 0) comboActive = 0;\n",
          "")],
        "test_ui_e2e",
    ),
    (
        "an empty listbox row stops being presentational",
        [("frontend/src/render.ts",
          '  return `<li class="combo-empty" role="presentation">',
          '  return `<li class="combo-empty">')],
        "test_frontend_unit",
    ),
    (
        "toasts stop sharing one live region",
        [("frontend/src/dom.ts",
          "    region.setAttribute('role', 'region');\n"
          "    region.setAttribute('aria-label', 'Notifications');\n",
          "")],
        "test_ui_e2e",
    ),
    # --- the repository board ----------------------------------------------
    (
        # Eight facts handed to a six-column grid wrapped the CWEs under the
        # rank and put the button mid-row.
        "the board row hands the grid one cell per fact again",
        [("frontend/src/board.ts",
          "    `<span class=\"board-notes\">${notes.filter(Boolean).map((n) => `<span>${esc(n)}</span>`).join('')}</span>`,",
          "    ...notes.filter(Boolean).map((n) => `<span class=\"board-note\">${esc(n)}</span>`),")],
        "test_frontend_js",
    ),
    # --- API tokens dialog ------------------------------------------------
    (
        "a revoked token still offers Revoke",
        [("frontend/src/tokens.ts",
          "const live = token.state === 'live';",
          "const live = true;")],
        "test_frontend_unit",
    ),
    (
        # The forgetting itself, not its two call sites: deleting both
        # calls left the helper unused, and eslint refused the build before
        # any test ran, so the revert was never measured.
        "reopening the tokens dialog shows the last secret again",
        [("frontend/src/access.ts",
          "  const forgetSecret = (): void => {\n"
          "    minted.hidden = true;\n"
          "    for (const element of shown) element.textContent = '';\n"
          "  };",
          "  const forgetSecret = (): void => {};")],
        "test_ui_e2e",
    ),
]
