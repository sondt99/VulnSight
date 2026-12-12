"""Checks for the second hardening pass over docs/open-findings.md.

The first pass (tools/checks/hardening.py) closed the availability,
correctness and cost findings. This one covers what was left: the
deployment surface, the published API contract, the tools that could report
success without measuring, and the smaller verified defects.

See tools/checks/__init__.py for the shape of an entry.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    # --- deployment ------------------------------------------------------
    (
        "the image makes its own source writable by the runtime user",
        [("Dockerfile",
          "    && chown -R root:root /app \\\n"
          "    && chmod -R go-w /app",
          "    && chown -R vulnsight:vulnsight /app")],
        "test_deployment",
    ),
    (
        "dependencies go back to floating ranges",
        [("requirements.txt", "Flask==3.1.3", "Flask>=3.1.2,<4")],
        "test_deployment",
    ),
    (
        "run.sh swallows the failure of its one credential check",
        [("run.sh",
          "  if ! chmod 600 .env 2>/dev/null; then",
          "  chmod 600 .env 2>/dev/null || true\n  if false; then")],
        "test_deployment",
    ),
    (
        "the credential check moves back behind the slow work",
        # The whole guard has to move below the install, which is where it
        # was. Swapping two neighbouring lines leaves it in front and the
        # check correctly reports NOT CAUGHT.
        [("run.sh",
          "# Before anything slow. A readable credentials file is a reason to stop,",
          "# MOVED-BELOW-INSTALL\npip install -q -r requirements.txt\n"
          "# Before anything slow. A readable credentials file is a reason to stop,")],
        "test_deployment",
    ),

    # --- the published contract ------------------------------------------
    (
        "the OpenAPI document stops using its own components",
        [("modules/openapi.py",
          '    return {"$ref": f"#/components/schemas/{name}"} if name else schema',
          "    return schema")],
        "test_openapi",
    ),
    (
        "the spec claims /ai/test takes no body again",
        [("modules/openapi.py",
          '                    "requestBody": _json_body({"type": "object"}),',
          '                    "requestBody": _json_body({"type": "object"}, required=False),')],
        "test_openapi",
    ),
    (
        # Two edits, because one is not the defect. Replacing the import
        # with the literal 100 changes nothing while the constant is 100 --
        # the failure is that raising the constant then leaves the
        # published contract saying the old number, so the revert has to do
        # both halves to reproduce it.
        "the spec restates a limit instead of importing it",
        [("modules/openapi.py",
          '            "maxItems": MAX_CATEGORY_INPUTS,',
          '            "maxItems": 100,'),
         ("modules/search_service.py",
          "MAX_CATEGORY_INPUTS = 100",
          "MAX_CATEGORY_INPUTS = 150")],
        "test_openapi",
    ),
    (
        "a 415 from the shared body helper goes back undocumented",
        [("modules/openapi.py",
          '                        # Same `_json_object` helper as /search and /jobs,\n'
          '                        # which both list it.\n'
          '                        "415": _ERROR_RESPONSE,\n',
          "")],
        "test_openapi",
    ),

    # --- tooling that must not pass without measuring --------------------
    (
        "the test auditor stops detecting a self-fulfilling test",
        [("tools/audit_tests.py",
          "            and not _references_anything_outside(fn, imported, helpers, methods)):",
          "            and False):")],
        "test_cleanup_stays_clean",
    ),
    (
        "the test auditor stops detecting a recomputed expectation",
        [("tools/audit_tests.py",
          "        if _is_computed(node.args[0]) and _is_computed(node.args[1]):",
          "        if False:")],
        "test_cleanup_stays_clean",
    ),
    (
        # Six honest tests reported as asserting nothing is how a gate gets
        # switched off.
        "the test auditor reports a test that asserts through a helper as asserting nothing",
        [("tools/audit_tests.py",
          "    return bool(_assertions(helper, methods, seen | {name}))\n",
          "    return False\n")],
        "test_cleanup_stays_clean",
    ),
    (
        # The opposite failure: a custom assertion helper read as unittest's
        # flags an honest test, and a gate that cries wolf gets switched off.
        "the test auditor takes a custom assertion helper for unittest's",
        [("tools/audit_tests.py",
          "                helper = (methods or {}).get(node.attr)",
          "                helper = None")],
        "test_cleanup_stays_clean",
    ),
    (
        "the test auditor reports a clean sweep of nothing",
        # Both floors. Removing the file-count one alone still leaves the
        # method-count one, which returns 2 on an empty directory -- so a
        # single-edit revert reported NOT CAUGHT, correctly.
        [("tools/audit_tests.py",
          "    if len(files) < 5:",
          "    if False:"),
         ("tools/audit_tests.py",
          "    if counted < 50:",
          "    if False:")],
        "test_cleanup_stays_clean",
    ),
    (
        "write_atomic narrows every file it touches to 0600",
        [("tools/__init__.py",
          "        if path.exists():\n            shutil.copymode(path, tmp)",
          "        if False:\n            shutil.copymode(path, tmp)")],
        "test_cleanup_stays_clean",
    ),
    (
        "the module map reports accurate on a block it cannot parse",
        [("tools/sync_module_map.py",
          "    if content_lines and not parsed:",
          "    if False:")],
        "test_doc_sync_tools",
    ),
    (
        "a missing browser makes the design audit report success",
        [("tools/design_audit.py",
          '        print("SKIPPED: nothing was measured", file=sys.stderr)\n        return 77',
          "        return 0")],
        "test_doc_sync_tools",
    ),
    (
        "the design audit stops checking the page it asked for",
        [("tools/design_audit.py",
          "            if response is not None and response.status >= 400:",
          "            if False:")],
        "test_doc_sync_tools",
    ),

    # --- correctness ------------------------------------------------------
    (
        "an unsupported sort is silently coerced to the default",
        [("modules/search_service.py",
          "    if sort not in VALID_SORTS:\n        raise SearchError(\n"
          '            f"Unsupported sort: {sort}. One of: {\', \'.join(VALID_SORTS)}.", 400)',
          '    if sort not in VALID_SORTS:\n        sort = "published"')],
        "test_search_service",
    ),
    (
        "timestamps are compared as raw strings again",
        [("modules/search_service.py",
          '    merged["updated_at"] = _latest(updated)',
          '    merged["updated_at"] = max(updated) if updated else None')],
        "test_search_service",
    ),
    (
        "a total failure is measured against requested, not attempted, sources",
        [("modules/search_service.py",
          "    if (failed_sources and attempted_sources\n"
          "            and set(failed_sources) >= set(attempted_sources)):",
          "    if failed_sources and set(failed_sources) >= set(q.sources):")],
        "test_search_service",
    ),
    (
        "an empty verdict set is reported as a confident no",
        [("modules/ai_classifier.py",
          "    if not category_verdicts:",
          "    if False:")],
        "test_ai_classifier",
    ),
    (
        "the catalog generator accepts a truncated catalog",
        [("tools/generate_cwe_catalog.py",
          "    if len(names) < MIN_WEAKNESSES:",
          "    if False:")],
        "test_generate_cwe_catalog",
    ),
    (
        "the forbidden keyword trap comes back",
        [("modules/cwe_categories.py",
          '        "unauthenticated", "unauthorized", "unauthorised",',
          '        "unauthenticated", "unauthorized", "unauthorised", "forbidden",')],
        "test_cwe_categories",
    ),
    (
        "the overflows keyword trap comes back",
        [("modules/cwe_categories.py",
          '                    "integer overflows"],',
          '                    "overflows"],')],
        "test_cwe_categories",
    ),
    # --- the command line ---------------------------------------------------
    (
        # A board built without a cache was still built just now. Saying
        # otherwise lies about the one number a reader judges it by.
        "an unkept board reports the age of a board that was never kept",
        [("modules/repo_board.py",
          "    except db.DatabaseNotConfigured:\n        return time.time()",
          "    except db.DatabaseNotConfigured:\n        return 0.0")],
        "test_repo_board",
    ),
    (
        # The walk is the expensive part and needs no database, so losing
        # one must cost the cache rather than the answer.
        "losing the database takes the board down with it",
        [("modules/repo_board.py",
          "    try:\n        return _read_board(key)\n    except db.DatabaseNotConfigured:\n        return None",
          "    return _read_board(key)")],
        "test_repo_board",
    ),
    (
        # --json is the API's answer, not a second rendering of it; a demo
        # and a script that disagree about a number are worse than neither.
        "the json output stops being the payload itself",
        [("modules/cli.py",
          "        print(json.dumps(board, indent=2))",
          '        print(json.dumps(board["repos"], indent=2))')],
        "test_cli",
    ),
    (
        # A row the AI never scored must not read as one it scored and
        # confirmed nothing in.
        "a row nothing scored is printed as a zero",
        [("modules/cli.py",
          "             (f\"{r['confirmed']}/{r['scored']}\" if r[\"scored\"] else \"-\"),",
          "             f\"{r['confirmed']}/{r['scored']}\",")],
        "test_cli",
    ),
    (
        # An error is not an answer: a script that pipes stdout must not
        # receive half a table when the question was refused.
        "a refused question still prints to stdout",
        [("modules/cli.py",
          '        print(f"error: {e.public_message}", file=sys.stderr)\n        return 1',
          '        print(f"error: {e.public_message}")\n        return 1')],
        "test_cli",
    ),
    (
        # The board is kept a week, so the week after a fact is added every
        # question is answered from rows that never carried it.
        "a board kept before a fact existed is served as current",
        [("modules/repo_board.py",
          "    if not force and fresh and _carries_every_fact(kept[\"repos\"]):",
          "    if not force and fresh:")],
        "test_repo_board",
    ),
    (
        # Filtering rows that were never classified answers "none", which
        # reads as "there are none of those".
        "an old board answers a filter it was never asked",
        [("modules/repo_board.py",
          "            if kinds and not _carries_every_fact(kept[\"repos\"]):",
          "            if False:")],
        "test_repo_board",
    ),
    # --- what a repository is ----------------------------------------------
    (
        # "Build cross-platform web apps" describes a tool for building
        # applications, not an application.
        "a tool for building applications is read as one again",
        [("modules/repo_kind.py",
          "    builds_things = bool(_MAKES.match(description))",
          "    builds_things = False")],
        "test_repo_kind",
    ),
    (
        # The order is what the evidence is worth: a coordinate the
        # ecosystem enforced outranks prose written to sell the project.
        "prose outranks the package coordinate again",
        [("modules/repo_kind.py",
          "    for found in (_packages_say(packages or []),\n"
          "                  _topics_say(topics or []),\n"
          "                  _description_says(description or \"\"),\n"
          "                  _name_says(repo)):",
          "    for found in (_description_says(description or \"\"),\n"
          "                  _topics_say(topics or []),\n"
          "                  _packages_say(packages or []),\n"
          "                  _name_says(repo)):")],
        "test_repo_kind",
    ),
    (
        # Ten libraries has to mean ten libraries, not however many of the
        # top ten happened to be one.
        "the kind filter runs after the row limit again",
        [("modules/repo_board.py",
          '    shown = [r for r in rows if not kinds or r.get("kind") in kinds]',
          "    shown = rows"),
         ("modules/repo_board.py",
          '        "repos": shown[:limit],',
          '        "repos": [r for r in shown[:limit] if not kinds or r.get("kind") in kinds],')],
        "test_repo_board",
    ),
    (
        # A row nobody looked up and a row nothing could be decided about
        # look identical to a filter, and only one is a fact.
        "a row past the lookup limit is left with no kind at all",
        [("modules/repo_board.py",
          "        if index >= limit:\n"
          "            row.update({\"kind\": repo_kind.UNKNOWN,\n"
          "                        \"kind_reason\": \"too far down the board to have been looked up\"})\n"
          "            continue",
          "        if index >= limit:\n            continue")],
        "test_repo_board",
    ),
    # --- the repository board ----------------------------------------------
    (
        # github.com/advisories/GHSA-x is in nearly every record's
        # references; read as a repository it tops every board.
        "a forge page that is not a repository is ranked again",
        [("modules/repos.py",
          '    if owner in NOT_AN_OWNER or name in (".", ".."):',
          "    if False:")],
        "test_repos",
    ),
    (
        "a lookalike host passes for the forge again",
        [("modules/repos.py",
          '    host = HOSTS.get(match["host"].lower())',
          '    host = match["host"].lower()')],
        "test_repos",
    ),
    (
        # A reference can point at a fork, a write-up's own repository or
        # the reporter's proof of concept.
        "an inferred repository outranks the one the publisher stated",
        [("modules/repos.py",
          '    stated = parse_repo_url(advisory.get("source_repo"))\n    if stated:\n        return stated\n',
          "")],
        "test_repos",
    ),
    (
        "the board counts advisories from outside its own window",
        [("modules/ranking.py",
          "        if when is not None and when < cutoff:\n            continue\n",
          "")],
        "test_ranking",
    ),
    (
        # Between two projects with the same count, the live one is the
        # better target; without the tie-break the order is the dict's.
        "a tie on the board stops going to the most recent",
        [("modules/ranking.py",
          "        key=lambda r: (-r.advisories, _recency_key(r), -severity_rank(r.worst), r.repo),",
          "        key=lambda r: (-r.advisories, r.repo),")],
        "test_ranking",
    ),
    (
        # A refresh that cannot reach GitHub must still have the board the
        # operator already had.
        "a failed refresh loses the board it was refreshing",
        [("modules/repo_board.py",
          "    kept = read_board(key)",
          "    kept = None if force else read_board(key)")],
        "test_repo_board",
    ),
    # --- deleting a token --------------------------------------------------
    (
        # Deleting throws away the record of a credential. A borrowed
        # unlocked browser may revoke, which leaves the evidence; it must
        # not be able to erase it.
        "a token is deleted without the password",
        [("app.py",
          "        if not accounts.password_matches(person, password):",
          "        if False:")],
        "test_app",
    ),
    (
        # It takes a password, so it is a place to guess one.
        "guessing the password here costs nothing",
        [("app.py",
          "        if not accounts.password_matches(person, password):\n"
          "            if limiter is not None:\n"
          "                limiter.allow(key)",
          "        if not accounts.password_matches(person, password):\n"
          "            if False:\n"
          "                limiter.allow(key)")],
        "test_app",
    ),
    (
        # Each process caches a token lookup for 30 seconds, so a deleted
        # token would keep working for that long on every other worker.
        "a deleted token keeps working while the lookup cache holds it",
        [("modules/accounts.py",
          "        deleted = bool(cur.rowcount)\n    _forget_all()\n    return deleted",
          "        deleted = bool(cur.rowcount)\n    return deleted")],
        "test_accounts",
    ),
    (
        # The password is read fresh, so one changed in another browser
        # takes effect here at once.
        "the password check trusts a disabled account",
        [("modules/accounts.py",
          '    if row is None or not row["is_active"]:\n'
          '        crypto.burn_password_check(password or "")\n'
          "        return False",
          '    if row is None:\n'
          '        crypto.burn_password_check(password or "")\n'
          "        return False")],
        "test_accounts",
    ),
    # --- API tokens minted from the browser -------------------------------
    (
        # A token is the credential most likely to leak. If it could mint
        # more, revoking the one that leaked would not end the access.
        "a token can mint and revoke tokens",
        [("app.py",
          '        if g.get("user") is None:',
          "        if False:")],
        "test_app",
    ),
    (
        "an expired token is still accepted",
        [("modules/accounts.py",
          "                  AND (expires_at IS NULL OR expires_at > now())\n",
          "")],
        "test_accounts",
    ),
    (
        "a token minted without a lifetime lasts forever",
        [("modules/accounts.py",
          "                     days: int | None = DEFAULT_TOKEN_DAYS) -> str:",
          "                     days: int | None = None) -> str:")],
        "test_accounts",
    ),
    (
        "a token lifetime from a request is not bounded",
        [("modules/accounts.py",
          "    if not 1 <= days <= MAX_TOKEN_DAYS:",
          "    if False:")],
        "test_accounts",
    ),
    (
        # Behind a TLS-terminating proxy the request looks like http, and a
        # snippet that said so would put the token on the wire in the clear.
        "the token snippet says http behind a TLS proxy",
        [("app.py",
          '        if root.startswith("http://") and _secure_cookies():',
          "        if False:")],
        "test_app",
    ),
]
