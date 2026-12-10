"""Checks carried over from the first pass of the review.

Each entry is a bug that was really in this codebase, with the exact edit
that puts it back. See tools/revert_checks.py for how they are run and
tools/checks/__init__.py for the shape of an entry.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    (
        "the retry backoff clock is bound at import again",
        [("modules/http_retry.py",
          "    sleep: Callable[[float], None] | None = None,\n) -> T:",
          "    sleep: Callable[[float], None] = time.sleep,\n) -> T:"),
         ("modules/http_retry.py",
          "    if sleep is None:\n        sleep = time.sleep\n\n",
          "")],
        "test_http_retry",
    ),
    (
        "merge promotes the last severity, not the worst",
        [("modules/search_service.py",
          "        source: canonical_severity(max(\n"
          '            (record.get("severity") or "unknown" for record in group),\n'
          "            key=_severity_rank,\n"
          "        ))\n        for source, group in source_records.items()",
          '        record.get("source", "?"): canonical_severity(record.get("severity"))\n'
          "        for record in records")],
        "test_search_service",
    ),
    (
        "one bad record sinks the GHSA batch again",
        [("modules/search_service.py",
          "            g, skipped = records_mod.normalize_all(",
          "            g, skipped = (lambda rs, fn, **kw: ([fn(r) for r in rs], 0))(")],
        "test_search_service",
    ),
    (
        "prompt fence removed",
        [("modules/ai_classifier.py",
          "    while True:\n"
          '        stripped = _FENCE_MARKER_RE.sub("", text)\n'
          "        if stripped == text:\n"
          "            break\n"
          "        text = stripped",
          "    pass")],
        "test_ai_classifier",
    ),
    (
        "catalog generator stops validating Version",
        [("tools/generate_cwe_catalog.py",
          '    if not _SAFE_ATTRIBUTE.match(value or ""):',
          "    if False:")],
        "test_generate_cwe_catalog",
    ),
    (
        # Both halves at once. mark_skip_token persists the already-maxed
        # deadline AND the store's upsert takes GREATEST(); within one
        # process either alone keeps the behaviour correct, so a single-edit
        # revert of the same-instance case reports a false pass. (The store
        # half is also needed on its own, across processes -- see the
        # ai_store check in storage.py.)
        "cooldown overwrites instead of taking the max",
        [("modules/ai_classifier.py",
          "                        persist_for = max(persist_for or 0.0, deadline - now)",
          "                        persist_for = seconds"),
         ("modules/ai_store.py",
          "                 cooldown_until = GREATEST(ai_key_cooldowns.cooldown_until,\n"
          "                                           excluded.cooldown_until),",
          "                 cooldown_until = excluded.cooldown_until,")],
        "test_ai_classifier",
    ),
    (
        # Postgres DDL is transactional, so the stamp and the body share one
        # transaction and land together. Committing the stamp first is the
        # same bug the SQLite version had: a body that fails leaves its
        # version recorded, and the fixed migration never runs.
        "migrations stamped even when they fail",
        [("modules/db.py",
          "            # Module constants in modules/schema.py, never built from input.\n"
          "            conn.execute(cast(LiteralString, migration.sql))\n"
          "            conn.execute(\n"
          '                "INSERT INTO schema_migrations (version, name, checksum) "\n'
          '                "VALUES (%s, %s, %s)",\n'
          "                (migration.version, migration.name, checksum),\n"
          "            )\n",
          "            conn.execute(\n"
          '                "INSERT INTO schema_migrations (version, name, checksum) "\n'
          '                "VALUES (%s, %s, %s)",\n'
          "                (migration.version, migration.name, checksum),\n"
          "            )\n"
          "            conn.commit()\n"
          "            conn.execute(cast(LiteralString, migration.sql))\n")],
        "test_db",
    ),
    (
        # Liveness is a heartbeat now, not a PID, but the defect is the same:
        # any job this process is not running is failed whether or not its
        # owner is still beating, so a live peer's search is reported dead.
        "job reconciliation ignores the owner again",
        [("modules/cache.py",
          "                  AND (((owner <> %s OR job_id <> ALL(%s)) AND heartbeat_at < %s)",
          "                  AND (((owner <> %s OR job_id <> ALL(%s)) OR heartbeat_at < %s)")],
        "test_jobs",
    ),
    (
        "cve_id sorts as text",
        [("modules/search_service.py",
          '        if sort_field == "cve_id":',
          "        if False:")],
        "test_search_service",
    ),
    (
        "severity synonyms stop folding",
        [("modules/search_service.py",
          "    mapped = _SEVERITY_SYNONYMS.get(text)\n    if mapped:\n        return mapped",
          "    pass")],
        "test_search_service",
    ),
    (
        "NVD windows overlap again",
        [("modules/nvd_client.py",
          "        cursor_end = cursor_start - timedelta(days=1)",
          "        cursor_end = cursor_start - timedelta(milliseconds=1)")],
        "test_nvd_client",
    ),
    (
        "GHSA pagination breaks on the wrong Link header",
        [("modules/ghsa_client.py",
          "        m = _LINK_NEXT_RE.search(line)\n        if m:\n            next_url = m.group(1)\n            break",
          "        m = _LINK_NEXT_RE.search(line)\n        if m:\n            next_url = m.group(1)\n        break")],
        "test_ghsa_client",
    ),
    (
        "GHSA cursor trusted again",
        [("modules/ghsa_client.py",
          '    if parts.path != "/advisories":',
          "    if False:")],
        "test_ghsa_client",
    ),
    (
        # The guard was a prefix match for most of its life, which let
        # "/advisories/../user" through -- the API server resolves that to
        # /user and returns the operator's account.
        "GHSA cursor checked by prefix again",
        [("modules/ghsa_client.py",
          '    if parts.path != "/advisories":',
          '    if not parts.path.startswith("/advisories"):')],
        "test_ghsa_client",
    ),
    (
        # Eight concurrent cold searches each downloaded and ingested the
        # whole export. The per-ecosystem lock is what serialises them inside
        # one process; across processes the advisory lock and its re-check
        # do (the "waited on another one" check in storage.py).
        "OSV load lock removed",
        [("modules/osv_client.py",
          "    with _ingest_lock(ghsa_ecosystem):",
          "    if True:")],
        "test_osv_client",
    ),
    (
        "auth falls back to a path prefix",
        [("app.py",
          "        if request.endpoint in _PUBLIC_ENDPOINTS:\n            return None",
          '        if not request.path.startswith("/api/"):\n            return None')],
        "test_app",
    ),
    (
        "classify defaults a missing category to bac",
        [("app.py",
          "                if not isinstance(single, str) or not single.strip():",
          "                if False:")],
        "test_app",
    ),
    (
        "taxonomy regressions (CWE-913 back in bac)",
        [("modules/cwe_categories.py",
          '            "276",  # Incorrect Default Permissions',
          '            "913",')],
        "test_cwe_categories",
    ),
    (
        "bare 'bypass' keyword returns",
        [("modules/cwe_categories.py",
          '        "authorization bypass", "authorisation bypass", "access control bypass",',
          '        "bypass",')],
        "test_cwe_categories",
    ),
    (
        "verdict fingerprint drops base_url",
        [("modules/ai_classifier.py", '        "base_url": cfg.base_url,', "")],
        "test_ai_classifier",
    ),
    (
        "verdict shape stops being uniform",
        [("modules/ai_classifier.py",
          '    aggregate.setdefault("matched_category", None)',
          "    pass")],
        "test_ai_classifier",
    ),
    (
        "module map rewrite eats the newline before the closing fence",
        [("tools/sync_module_map.py",
          r'(\S.*?)[^\S\n]*$", re.M)',
          r'(\S.*?)\s*$", re.M)')],
        "test_doc_sync_tools",
    ),
    (
        "testing-doc counts stop being derived",
        [("tools/sync_testing_doc.py",
          "        if int(claimed) != actual[name]:",
          "        if False:")],
        "test_doc_sync_tools",
    ),
    (
        # The hand-written file had no wrapper, so ~79 functions and all of
        # its state were true globals. esbuild's IIFE is the wrapper now; an
        # ESM build has none and leaks every top-level name the same way.
        "app.js loses its scope wrapper",
        [("frontend/build.mjs", "    format: 'iife',\n", "    format: 'esm',\n")],
        "test_frontend_js",
    ),
    (
        "module-map drift test stops deriving",
        [("docs/architecture.md", "app.py                ", "app.py                1 ")],
        "test_docs",
    ),
]
