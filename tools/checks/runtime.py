"""Checks for the runtime surfaces: HTTP layer, jobs, security, classifier.

One entry per `fixed` row of docs/review-dispositions.md's "HTTP layer, jobs,
security" and "AI classifier" tables, minus the rows already defended from
tools/checks/core.py. Each edit puts the *original* bug back, not a mutation
of the fix; where a fix is guarded in two places both halves are in the same
entry, because reverting either one alone leaves the behaviour correct and the
harness would report a false pass.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

# The AI endpoints as the spec describes them, lifted verbatim from
# modules/openapi.py: deleting both is what the document looked like when
# the richest and most expensive endpoints in the API were undescribed.
_AI_PATHS = """            "/api/v1/ai/classify": {
                "post": {
                    "operationId": "classify",
                    "summary": "Run the LLM pass over cached advisories",
                    "description": (
                        "Costs `len(categories) × len(advisory_ids)` model "
                        "calls, capped at "
                        f"{MAX_AI_CALLS_PER_REQUEST} per request. Advisories must "
                        "already be in the cache (run a search first); unknown "
                        "ids come back under `missing` rather than failing."
                    ),
                    "security": [{_TOKEN_SCHEME: []}],
                    "requestBody": _json_body({
                        "type": "object",
                        "required": ["categories", "advisory_ids"],
                        "properties": {
                            "categories": {
                                "type": "array",
                                "maxItems": MAX_CATEGORY_INPUTS,
                                "items": {"type": "string", "maxLength": 64},
                            },
                            "category": {
                                "type": "string",
                                "description": ("Singular alias for a "
                                                "one-element `categories`."),
                            },
                            "advisory_ids": {
                                "type": "array", "maxItems": MAX_AI_BATCH,
                                "items": {"type": "string", "maxLength": 128},
                            },
                            "ghsa_ids": {
                                "type": "array", "maxItems": MAX_AI_BATCH,
                                "items": {"type": "string", "maxLength": 128},
                                "description": "Accepted alias for advisory_ids.",
                            },
                            "force": {
                                "type": "boolean", "default": False,
                                "description":
                                    "Ignore cached verdicts and re-spend.",
                            },
                        },
                    }),
                    "responses": {
                        "200": _json_response("Verdicts", _CLASSIFY_RESPONSE),
                        "400": _ERROR_RESPONSE,
                        "401": _ERROR_RESPONSE,
                        # Same `_json_object` helper as /search and /jobs,
                        # which both list it.
                        "415": _ERROR_RESPONSE,
                        "429": _ERROR_RESPONSE,
                    },
                }
            },
            "/api/v1/ai/test": {
                "post": {
                    "operationId": "pingAiProvider",
                    "summary": "One trivial prompt, to check the provider answers",
                    "security": [{_TOKEN_SCHEME: []}],
                    # Required, because the handler requires it. The spec
                    # said optional and `_json_object` returns 415 without a
                    # JSON content-type and 400 for a non-object body --
                    # neither of which was listed. A client generated from
                    # this document called pingAiProvider() with no
                    # arguments and got an undocumented 415, which is the
                    # one failure this file's header says it exists to
                    # prevent: "an invented schema is worse than none,
                    # because a client generator will believe it."
                    "requestBody": _json_body({"type": "object"}),
                    "responses": {
                        "200": _json_response("Provider reply", {"type": "object"}),
                        "400": _ERROR_RESPONSE,
                        "401": _ERROR_RESPONSE,
                        "415": _ERROR_RESPONSE,
                        "429": _ERROR_RESPONSE,
                    },
                }
            },
"""


CHECKS: list[tuple[str, list[Edit], str]] = [
    (
        "a partly failed score is reported as a confident no",
        [("modules/ai_classifier.py",
          '        aggregate["is_match"] = None\n'
          "        if not successes:",
          '        aggregate["is_match"] = False\n'
          "        if not successes:")],
        "test_ai_classifier",
    ),
    (
        "a key is retried instead of rotated",
        [("modules/ai_classifier.py",
          "    max_attempts = max(retries + 1, nkeys)",
          "    max_attempts = retries + 1")],
        "test_ai_classifier",
    ),
    (
        "the request body size cap is removed",
        [("app.py",
          '    app.config["MAX_CONTENT_LENGTH"] = max(1024, _max_request_bytes)',
          '    app.config["MAX_CONTENT_LENGTH"] = None')],
        "test_app",
    ),
    (
        "the AI rate limiter matches the path, so /api/v1 is unlimited",
        [("app.py",
          '        elif request.endpoint in ("api_ai_classify", "api_ai_test"):',
          '        elif request.path in ("/api/ai/classify", "/api/ai/test"):')],
        "test_app",
    ),
    (
        "the system prompt stops reaching the provider",
        [("modules/ai_classifier.py",
          '            "system": system,',
          '            "system": "",')],
        "test_ai_classifier",
    ),
    (
        "the default provider's reply shape stops being parsed",
        [("modules/ai_classifier.py",
          'c.get("type") == "text"',
          'c.get("type") == "nope"')],
        "test_ai_classifier",
    ),
    (
        "a revoked key stops being parked",
        [("modules/ai_classifier.py",
          "        return False, True, 24 * 3600",
          "        return False, False, 0")],
        "test_ai_classifier",
    ),
    (
        "a transient rate limit is persisted across restarts again",
        [("modules/ai_classifier.py",
          "            cfg.mark_skip_token(auth, skip_for, persist=not retryable)",
          "            cfg.mark_skip_token(auth, skip_for, persist=True)")],
        "test_ai_classifier",
    ),
    (
        "the auth allowlist goes back to being unreachable",
        [("app.py",
          "        if request.endpoint in _PUBLIC_ENDPOINTS:\n"
          "            return None\n"
          "        # No try/except here",
          '        if request.method not in ("POST", "PUT", "PATCH", "DELETE") \\\n'
          '                and request.endpoint != "api_jobs_get":\n'
          "            return None\n"
          "        if request.endpoint in _PUBLIC_ENDPOINTS:\n"
          "            return None\n"
          "        # No try/except here")],
        "test_app",
    ),
    (
        "the prune sentinel means 'at boot' instead of 'never'",
        [("modules/jobs.py",
          '_last_prune = float("-inf")',
          "_last_prune = 0.0")],
        "test_jobs",
    ),
    # -- jobs ---------------------------------------------------------------
    (
        "a job stays running when recording its terminal state raises",
        [("modules/jobs.py",
          "    try:\n"
          "        cache.finish_job(job_id, **outcome)\n"
          "    except Exception:\n"
          '        logger.exception("Could not record terminal state for job %s", job_id)',
          "    cache.finish_job(job_id, **outcome)")],
        "test_jobs",
    ),
    (
        "a job that cannot be marked running is abandoned in queued",
        [("modules/jobs.py",
          '        logger.exception("Could not mark job %s running", job_id)\n'
          '        _finish(job_id, error="Job could not be started. See server logs.",\n'
          "                error_status=503)\n"
          "        return",
          '        logger.exception("Could not mark job %s running", job_id)\n'
          "        return")],
        "test_jobs",
    ),
    (
        "finished jobs are pruned only at process start",
        [("modules/jobs.py",
          "    _prune()\n    job_id = new_job_id()",
          "    job_id = new_job_id()")],
        "test_jobs",
    ),
    (
        "error_status is persisted but never served to the poller",
        [("modules/jobs.py",
          '        if job.get("error_status"):\n'
          '            view["error_status"] = job["error_status"]',
          "        pass")],
        "test_jobs",
    ),
    (
        "every job poll parses the stored request body it then discards",
        [("modules/cache.py",
          '        "request": None,',
          '        "request": json.loads(row["request"]) if row["request"] else None,')],
        "test_jobs",
    ),
    # -- cache --------------------------------------------------------------
    (
        # It was one SQLite connection per id; against a remote database it
        # is one round trip per id, which is what the test counts. The ids
        # travel as one array parameter, so the statement has to move INSIDE
        # the loop for the revert to be the bug.
        "one database round trip per advisory id in a classify request",
        [("modules/cache.py",
          "    with db.autocommit() as conn:\n"
          "        rows = conn.execute(\n"
          '            "SELECT advisory_id, data FROM advisories WHERE advisory_id = ANY(%s)",\n'
          "            (ids,),\n"
          "        ).fetchall()\n",
          "    rows = []\n"
          "    for one_id in ids:\n"
          "        with db.autocommit() as conn:\n"
          "            rows += conn.execute(\n"
          '                "SELECT advisory_id, data FROM advisories WHERE advisory_id = ANY(%s)",\n'
          "                ([one_id],),\n"
          "            ).fetchall()\n")],
        "test_cache",
    ),
    (
        # Editing schema.py's v1 body breaks the recorded checksum of any
        # database that ran the shipped text -- which is fine here: the
        # sandboxed suite migrates a brand-new database per process.
        "an index on advisories(cve_id) that no query uses",
        [("modules/schema.py",
          "    data        json NOT NULL,\n"
          "    fetched_at  double precision NOT NULL\n"
          ");\n",
          "    data        json NOT NULL,\n"
          "    fetched_at  double precision NOT NULL\n"
          ");\n"
          "CREATE INDEX advisories_cve ON advisories (cve_id);\n")],
        "test_cache",
    ),
    # -- security -----------------------------------------------------------
    (
        "rate-limit eviction scans every key and drops the one being limited",
        [("modules/security.py",
          "            if bucket is None:\n"
          "                if len(self._hits) >= self.max_keys:\n"
          "                    # Least recently touched, in O(1).\n"
          "                    self._hits.popitem(last=False)\n"
          "                bucket = deque()\n"
          "                self._hits[key] = bucket\n"
          "            else:\n"
          "                self._hits.move_to_end(key)",
          "            if bucket is None:\n"
          "                if len(self._hits) >= self.max_keys:\n"
          "                    # O(n) over every key, under the lock.\n"
          "                    oldest = min(\n"
          "                        self._hits,\n"
          "                        key=lambda k: self._hits[k][-1] if self._hits[k] else 0.0,\n"
          "                    )\n"
          "                    del self._hits[oldest]\n"
          "                bucket = deque()\n"
          "                self._hits[key] = bucket")],
        "test_security",
    ),
    # -- configuration ------------------------------------------------------
    (
        "'export FOO=bar' in .env sets a variable named 'export FOO'",
        [("modules/config.py",
          '            if key.startswith("export "):\n'
          '                key = key[len("export "):].strip()',
          "            pass")],
        "test_config",
    ),
    # -- AI classifier ------------------------------------------------------
    (
        # Both halves at once: the dataclass field hides the credentials from
        # the generated repr and __repr__ replaces it with fingerprints, so
        # reverting either one alone still prints no key -- a false pass.
        "AIConfig's repr prints every API key",
        [("modules/ai_classifier.py",
          "    tokens: list[str] = field(repr=False)",
          "    tokens: list[str]"),
         ("modules/ai_classifier.py",
          "    def __repr__(self) -> str:\n"
          '        keys = ", ".join(self._token_fingerprint(tok)[:8] for tok in self.tokens)\n'
          '        return (f"AIConfig(provider={self.provider!r}, base_url={self.base_url!r}, "\n'
          '                f"model={self.model!r}, keys={len(self.tokens)}[{keys}])")\n\n',
          "")],
        "test_ai_classifier",
    ),
    (
        # Only `description` was capped; the other fields were pasted in whole,
        # so one advisory could inflate the prompt without bound. The limits
        # are left in place for description so the truncation marker still
        # works -- this reverts exactly which fields are bounded.
        "only the description is capped, so a prompt field can be unbounded",
        [("modules/ai_classifier.py",
          '_FIELD_LIMITS = {"summary": 400, "description": 2500, '
          '"packages": 600, "cwes": 300}',
          '_FIELD_LIMITS = {"summary": 10 ** 9, "description": 2500, '
          '"packages": 10 ** 9, "cwes": 10 ** 9}')],
        "test_ai_classifier",
    ),
    (
        "the health check spends a paid call on a key known to be cooling",
        [("modules/ai_classifier.py",
          "    waiting = cfg.seconds_until_any_live()\n"
          "    if cfg.tokens and not cfg.live_indices():\n"
          '        return {"ok": False, "keys": len(cfg.tokens),\n'
          '                "error": f"All API keys are cooling down; the first frees up "\n'
          '                         f"in about {int(waiting)}s."}',
          "    pass")],
        "test_ai_classifier",
    ),
    (
        "the raw provider error body is handed back to the caller",
        [("modules/ai_classifier.py",
          "        if e.code == 429 and exhausted and not retryable:\n"
          '            public = "AI quota exhausted. Try again later."\n'
          "        else:\n"
          '            public = f"AI provider returned HTTP {e.code}"',
          '        public = f"AI HTTP {e.code}: {detail}"')],
        "test_ai_classifier",
    ),
    (
        "one transient 429 ends the whole batch on a single-key setup",
        [("modules/ai_classifier.py",
          "            wait = cfg.seconds_until_any_live()\n"
          "            if (last is not None and last.retryable\n"
          "                    and attempt < max_attempts - 1\n"
          "                    and 0 < wait <= _MAX_RATE_PAUSE):\n"
          '                logger.info("All API keys cooling; waiting %.0fs", wait)\n'
          "                time.sleep(wait)\n"
          "                live = cfg.live_indices()",
          "            pass")],
        "test_ai_classifier",
    ),
    # -- HTTP layer ---------------------------------------------------------
    (
        # Both halves at once: dropping the decorator alone would stop the
        # nonce being generated at all (which every page test would notice for
        # the wrong reason). Registering it again after the guards is what
        # reproduces the real defect -- the hook still runs, just too late for
        # any response a guard short-circuits.
        "a guard-blocked response carries an empty CSP nonce",
        [("app.py",
          "    @app.before_request\n    def create_csp_nonce():",
          "    def create_csp_nonce():"),
         ("app.py",
          "    @app.after_request\n    def add_security_headers(response):",
          "    app.before_request(create_csp_nonce)\n\n"
          "    @app.after_request\n    def add_security_headers(response):")],
        "test_app",
    ),
    (
        "the rate limiter matches the path, so /api/v1 is unlimited",
        [("app.py",
          '        if request.endpoint in ("api_search", "api_jobs_create"):\n'
          '            limiter = app.config.get("SEARCH_LIMITER")\n'
          '        elif request.endpoint == "api_repos":',
          '        if request.path in ("/api/search", "/api/jobs"):\n'
          '            limiter = app.config.get("SEARCH_LIMITER")\n'
          '        elif request.path == "/api/repos":')],
        "test_app",
    ),
    (
        "the OpenAPI document is rebuilt for every unauthenticated request",
        [("app.py",
          "        etag = f'W/\"openapi-{openapi.API_VERSION}\"'\n"
          '        if _etag_matches(request.headers.get("If-None-Match"), etag):\n'
          '            return _not_modified(etag, "private, max-age=3600")\n'
          "        response = jsonify(openapi.build_spec())",
          "        response = jsonify(openapi.build_spec())\n"
          "        etag = f'W/\"openapi-{openapi.API_VERSION}\"'")],
        "test_openapi",
    ),
    (
        "the AI endpoints are missing from the OpenAPI document",
        [("modules/openapi.py", _AI_PATHS, "")],
        "test_openapi",
    ),
    (
        "an advisory can close its own evidence fence again",
        [("modules/ai_classifier.py",
          "    while True:\n"
          "        stripped = _FENCE_MARKER_RE.sub(\"\", text)\n"
          "        if stripped == text:\n"
          "            break\n"
          "        text = stripped",
          "    text = text.replace(_FENCE_OPEN, \"\").replace(_FENCE_CLOSE, \"\")")],
        "test_ai_classifier",
    ),
    (
        "a reply that never answers is a confident no again",
        [("modules/ai_classifier.py",
          "    answer = _coerce_bool(obj.get(\"is_match\"))\n"
          "    if answer is None:",
          "    answer = _coerce_bool(obj.get(\"is_match\")) or False\n"
          "    if False:")],
        "test_ai_classifier",
    ),
    (
        "a duplicated API key is kept and can never be cooled",
        [("modules/ai_classifier.py",
          "    tokens = list(dict.fromkeys(t.strip() for t in raw_tokens if t.strip()))",
          "    tokens = [t.strip() for t in raw_tokens if t.strip()]")],
        "test_ai_classifier",
    ),
    (
        "the rate-limit bucket trusts the leftmost X-Forwarded-For entry",
        [("modules/security.py",
          "        chain = [part.strip() for part in forwarded_for.split(\",\") if part.strip()]",
          "        chain = list(reversed([part.strip() for part in forwarded_for.split(\",\") if part.strip()]))")],
        "test_security",
    ),
    (
        "an advised Retry-After of zero cancels the backoff again",
        [("modules/http_retry.py",
          "            delay = backoff_delay(attempt, base_delay)\n"
          "            if advised is not None and advised > delay:\n"
          "                delay = advised",
          "            delay = advised if advised is not None else backoff_delay(attempt, base_delay)")],
        "test_http_retry",
    ),
    (
        "a bad later GHSA page discards the pages already fetched",
        [("modules/ghsa_client.py",
          "        if not isinstance(batch, list):\n"
          "            if not results:\n"
          "                raise GhsaError(\"unexpected GHSA response shape (expected a list)\")",
          "        if not isinstance(batch, list):\n"
          "            if True:\n"
          "                raise GhsaError(\"unexpected GHSA response shape (expected a list)\")")],
        "test_ghsa_client",
    ),
    (
        "the rce prefilter trap comes back",
        [("modules/cwe_categories.py",
          '    "xss", "csrf", "ssrf", "xxe", "idor", "bola", "bfla", "sqli",',
          '    "xss", "csrf", "ssrf", "xxe", "rce", "idor", "bola", "bfla", "sqli",')],
        "test_cwe_categories",
    ),
    (
        # A suite that ran out of time neither passed nor failed. Reading
        # "not green" as "the revert was caught" put an unmeasured guard
        # into a perfect score, in every run of 12 December.
        "a timed-out suite is reported as a caught revert again",
        [("tools/revert_checks.py",
          "    if outcome == TIMEOUT:\n"
          "        # Not \"caught\": the suite neither passed nor failed, so this guard\n"
          "        # was not measured and must not be counted as evidence of one.\n"
          "        return (label, \"TIMED OUT\", module)\n",
          "")],
        "test_cleanup_stays_clean",
    ),
    (
        # Without it in the record, the gate in test_records cannot refuse
        # a run that contains one.
        "a timeout stops being counted in the published record",
        [("tools/revert_checks.py",
          '        "timed_out": how_many("TIMED OUT"),\n',
          "")],
        "test_cleanup_stays_clean",
    ),
    (
        # A whole run against drifted docs measures one check less than it
        # reports: test_docs asserts those figures, so it is red before
        # anything is reverted. That is how one run cost an hour and came
        # back 308 of 309.
        "a whole run starts against documents that have drifted",
        [("tools/revert_checks.py",
          '    if not wanted and not results_are_partial \\\n'
          '            and "--stale-docs-ok" not in argv:',
          '    if "--stale-docs-ok" in argv:')],
        "test_cleanup_stays_clean",
    ),
    (
        "the revert harness stops checking a green baseline",
        [("tools/revert_checks.py",
          "        return {module: suite_is_green(module, tree) for module in modules}",
          "        return {module: True for module in modules}")],
        "test_cleanup_stays_clean",
    ),
    (
        "the sandbox copies the operator's .env into /tmp again",
        [("tools/revert_checks.py",
          '        ".env", ".vulnsight_api_token", ".ai_key_cooldown.json"}',
          "        }")],
        "test_cleanup_stays_clean",
    ),
    (
        # .env is left behind, but an exported DATABASE_URL is inherited --
        # and several checks break the guard that keeps a test runner off it.
        "the sandboxed suite inherits an exported production DATABASE_URL",
        [("tools/revert_checks.py",
          "    env = _suite_env()\n",
          "    env = dict(os.environ)\n")],
        "test_cleanup_stays_clean",
    ),
    (
        # Without node_modules in the sandbox the frontend toolchain tests
        # skipped themselves, and nothing could rebuild static/ from a
        # reverted source.
        "the sandbox has no node_modules, so no frontend revert is rebuilt",
        [("tools/revert_checks.py",
          "    modules = root / \"node_modules\"\n"
          "    if modules.is_dir():\n"
          "        (dest / \"node_modules\").symlink_to(modules.resolve(), target_is_directory=True)\n",
          "")],
        "test_cleanup_stays_clean",
    ),
    (
        "a frontend revert is measured against the bundle built before it",
        [("tools/revert_checks.py",
          "            if problem is None and not _rebuild(tree):\n",
          "            if problem is None and not tree:\n")],
        "test_cleanup_stays_clean",
    ),
    (
        "a revert that fails ESLint or the type-check is scored caught",
        [("tools/revert_checks.py",
          "            problem = _frontend_gate(tree)\n",
          "            problem = None\n")],
        "test_cleanup_stays_clean",
    ),
    (
        "the reverted bundle is left in the tree for the next check",
        [("tools/revert_checks.py",
          "        for path, data in built.items():\n"
          "            (tree / path).write_bytes(data)\n",
          "        for path, data in built.items():\n"
          "            pass\n")],
        "test_cleanup_stays_clean",
    ),
    (
        # Two tests in test_cleanup_stays_clean react to any revert at all;
        # untold, they went red under every check routed there and scored
        # each one caught whatever its real guard did.
        "a module run under a revert is not told which files it breaks",
        [("tools/revert_checks.py",
          "        env[REVERTED_FILES_ENV] = os.pathsep.join(reverted[1])\n",
          "")],
        "test_cleanup_stays_clean",
    ),
    (
        "one revert that hangs ends the whole battery",
        [("tools/revert_checks.py",
          "    except subprocess.TimeoutExpired:\n",
          "    except ZeroDivisionError:\n")],
        "test_cleanup_stays_clean",
    ),
    (
        "the caught figure goes back to being asserted, not measured",
        [("tools/sync_check_counts.py",
          "            measured = read_results()\n"
          "            if measured is None:",
          "            measured = {\"checked\": total, \"caught\": total}\n"
          "            if measured is None:")],
        "test_cleanup_stays_clean",
    ),
    (
        "the unreachable-source dot differs only by colour again",
        [("frontend/styles/app.css",
          "  .dot-bad {\n    border: 2px solid var(--vs-bad);\n  }",
          "  .dot-bad {\n    background: var(--vs-bad);\n  }")],
        "test_frontend_js",
    ),
]
