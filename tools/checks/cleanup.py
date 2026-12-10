"""Reverts for the fixes that no behavioural revert can reach.

Dead-code removals, extractions and caches leave behaviour identical by
construction, so there is no edit that makes an ordinary assertion fail.
What they produced is a property of the tree, and `tests/test_cleanup_stays_clean.py`
asserts those properties directly -- these entries prove those assertions
actually bite, which is the same job the other groups do for behaviour.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

# Deleted: "the job tests let the worker reach the real GitHub API". Its
# guard, test_the_job_tests_do_not_shell_out_to_gh, is a text assertion, and
# the revert (`del patcher`) never reached it: it was caught by the NameError
# it caused in test_app.py. A revert that really brought the bug back -- the
# patch scoped to the submit call -- would have the sandboxed suite call the
# real GitHub API with the operator's credentials, which no check may do.

CHECKS: list[tuple[str, list[Edit], str]] = [
    (
        # The real cache was advisories.db in the checkout; it is now the
        # database DATABASE_URL names, which in a developer's .env is
        # production. What keeps the suite out of it is db.database_url()
        # ignoring that variable under a test runner, and the suite-level
        # proof is test_cleanup_stays_clean running the search, app and
        # classifier suites against a sentinel DATABASE_URL.
        "search tests write their fixtures into the real cache",
        [("modules/db.py",
          "    if _under_test_runner():\n        return \"\"\n",
          "")],
        "test_cleanup_stays_clean",
    ),
    (
        "a generator truncates the file it rewrites",
        # The import goes with the call, so ruff (which this module runs)
        # has nothing to say and only the property test can catch it.
        [("tools/generate_cwe_catalog.py",
          "from tools import write_atomic\n",
          ""),
         ("tools/generate_cwe_catalog.py",
          "    write_atomic(OUT_PATH, text)",
          '    OUT_PATH.write_text(text, encoding="utf-8")')],
        "test_cleanup_stays_clean",
    ),
    (
        "the atomic write stops being atomic",
        [("tools/__init__.py",
          "        os.replace(tmp, path)",
          "        shutil.copyfile(tmp, path)\n        os.unlink(tmp)")],
        "test_cleanup_stays_clean",
    ),
    (
        # The gated categories, not the advisory one: `loop-only` is
        # reported and deliberately does not fail the build, so a revert
        # that only produces it proves nothing. A first attempt at these
        # two checks did exactly that and reported a false gap.
        "a test's only assertion hides behind an if",
        [("tests/test_ui_e2e.py",
          "        self.open()\n"
          "        self.assertEqual(self.page.get_attribute('#topbar a[href=\"/\"]', \"aria-label\"),\n"
          "                         \"VulnSight home\")\n",
          "        self.open()\n"
          "        label = self.page.get_attribute('#topbar a[href=\"/\"]', \"aria-label\")\n"
          "        if label:\n"
          "            self.assertEqual(label, \"VulnSight home\")\n")],
        "test_cleanup_stays_clean",
    ),
    (
        "a test compares a value with itself",
        [("tests/test_records.py",
          '        self.assertEqual(records.identify({"other": "x"}, "id"), "")',
          '        self.assertEqual("", "")')],
        "test_cleanup_stays_clean",
    ),
    (
        "compose publishes the port on every interface",
        [("docker-compose.yml",
          '      - "127.0.0.1:${PORT:-5000}:5000"',
          '      - "${PORT:-5000}:5000"')],
        "test_deployment",
    ),
    (
        "the container goes back to running as root",
        [("Dockerfile", "USER vulnsight", "USER root")],
        "test_deployment",
    ),
    (
        "the image installs something on top of the base again",
        [("Dockerfile",
          "# Nothing is installed on top of the base image.",
          "RUN apt-get update \\\n"
          "    && apt-get install -y --no-install-recommends curl\n"
          "\n"
          "# Nothing is installed on top of the base image.")],
        "test_deployment",
    ),
    (
        "the entrypoint forks instead of exec'ing",
        [("docker-entrypoint.sh", 'exec "$@"', '"$@"')],
        "test_deployment",
    ),
    (
        "an env var the code reads is documented nowhere",
        [("modules/config.py",
          "def load_dotenv(",
          'def _undocumented_knob():\n'
          '    return os.environ.get("VULNSIGHT_SECRET_KNOB", "")\n\n\n'
          "def load_dotenv(")],
        "test_deployment",
    ),
    (
        "a helper with no caller comes back",
        [("modules/nvd_client.py",
          "def _build_date_windows(",
          "def _build_date_params(start, end):\n"
          "    return {'pubStartDate': start, 'pubEndDate': end}\n\n\n"
          "def _build_date_windows(")],
        "test_cleanup_stays_clean",
    ),
    (
        "the second key-rotation implementation comes back",
        [("modules/ai_classifier.py",
          "    def seconds_until_any_live(self)",
          "    def rotate_token(self):\n"
          "        self._current_idx = (self._current_idx + 1) % len(self.tokens)\n"
          "        return self.tokens[self._current_idx]\n\n"
          "    def seconds_until_any_live(self)")],
        "test_cleanup_stays_clean",
    ),
    (
        "the published-window cache is removed",
        [("modules/query_filters.py",
          "import functools\n",
          ""),
         ("modules/query_filters.py",
          "@functools.lru_cache(maxsize=64)\ndef _published_bounds_cached",
          "def _published_bounds_cached")],
        "test_cleanup_stays_clean",
    ),
    (
        "gh is invoked by bare name again",
        # A bare `gh` is resolved against PATH at exec time, so whatever
        # came first on an operator's PATH would be asked for their
        # GitHub token.
        [("modules/ghsa_client.py",
          '        r = subprocess.run([exe, "auth", "token"], capture_output=True,',
          '        r = subprocess.run(["gh", "auth", "token"], capture_output=True,')],
        "test_cleanup_stays_clean",
    ),
    (
        "the picker goes back to asking the DOM per option",
        [("frontend/src/main.ts",
          "    const classKeys = new Set(selectedClassKeys());\n"
          "    let index = 0;\n",
          "    let index = 0;\n"),
         ("frontend/src/main.ts",
          "isPicked(entry, classKeys),",
          "isPicked(entry, new Set(selectedClassKeys())),")],
        "test_cleanup_stays_clean",
    ),
    (
        "a generator binds the name g again",
        [("app.py",
          "                existing = next(\n"
          "                    (grp for grp in groups if grp[\"name\"] == name), None)",
          "                existing = next(\n"
          "                    (g for g in groups if g[\"name\"] == name), None)")],
        "test_cleanup_stays_clean",
    ),
]
