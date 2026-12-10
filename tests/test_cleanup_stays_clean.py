"""Fixes that no revert check can defend, locked a different way.

A revert check needs an edit that puts a *defect* back. Some fixes have no
such edit: deleting dead code, extracting a function, or adding a cache all
leave behaviour identical by construction, so reverting them produces no
failing assertion anywhere.

`docs/review-dispositions.md` used to simply say those rows could not be
mechanically locked. That is true of *revert* checks and false of testing in
general: what each of those fixes produced is a **property** of the tree, and
a property can be asserted directly. Dead code is gone or it is not. A cache
is consulted or it is not. A helper is importable without Flask or it is not.

These are deliberately shallow, structural assertions. They are not a
substitute for behavioural tests -- the rest of the suite does that work --
they exist so that no row in the disposition table rests on nothing.
"""

import ast
import hashlib
import inspect
import os
import subprocess
import pathlib
import re
import secrets
import shutil
import sys
import tempfile
import threading
import textwrap
import unittest
from unittest import mock
from typing import Any, cast

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules import ai_classifier, ghsa_client, openapi, query_filters
from tools import write_atomic
from modules.config import MAX_AI_BATCH, MAX_AI_CALLS_PER_REQUEST

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _source(relative):
    with open(os.path.join(ROOT, relative), encoding="utf-8") as handle:
        return handle.read()


class TestDeadCodeStaysDeleted(unittest.TestCase):
    """Removals. Re-adding them changes no behaviour, so only the absence
    itself can be asserted -- which is exactly what was fixed."""

    def test_build_date_params_has_no_caller_and_no_body(self):
        """A helper with no caller, kept in step with the real date logic by
        hand. The two had already drifted when it was deleted."""
        self.assertNotIn("_build_date_params", _source("modules/nvd_client.py"))

    def test_results_per_page_is_not_assigned_and_then_overridden(self):
        """Every call site passed its own resultsPerPage, so the default
        assignment was read by nothing and said something untrue about the
        page size."""
        src = _source("modules/nvd_client.py")
        # Exactly one mention, not "at most one": the earlier form matched
        # nothing at all (the real line is a kwarg, `resultsPerPage=...`,
        # not an assignment statement) and so passed at zero -- the same
        # defect this test exists to catch, in the test itself.
        # Two mentions now, both in the request builder: the page itself,
        # and the one-row probe that replaced a full page which was fetched
        # and then discarded. What this test is really guarding is that
        # there is no *default assignment* read by nothing.
        self.assertEqual(
            src.count("resultsPerPage"), 2,
            "resultsPerPage should only appear where a request is built")
        self.assertNotRegex(
            src, r"^\s*resultsPerPage\s*[:=]",
            "a default resultsPerPage assignment is back, and every call "
            "site overrides it")

    def test_there_is_one_key_rotation_implementation(self):
        """Two existed: a `rotate_token` method and the cooling-aware picker
        in `AIConfig.token`. They disagreed about what "next key" meant."""
        src = _source("modules/ai_classifier.py")
        self.assertNotIn("def rotate_token", src)
        self.assertNotIn("_call_messages_retrying", src)
        self.assertFalse(hasattr(ai_classifier.AIConfig, "rotate_token"))

    def test_there_is_one_advisory_id_length_limit(self):
        """Two different maxima guarded the same field; the second could
        never be reached, so it documented a limit that did not apply."""
        # The surviving limit lives in app.py, where the request is
        # validated. The earlier form looked for a MAX_ADVISORY_ID constant
        # in search_service that has never existed, so it asserted "at most
        # one of nothing" and could not fail.
        caps = [line for line in _source("app.py").splitlines()
                if "len(gid)" in line and "128" in line]
        self.assertEqual(len(caps), 1,
                         f"expected exactly one advisory-id length cap, got {caps}")
        self.assertNotIn("128", _source("modules/search_service.py"),
                         "a second id-length limit came back")

    def test_the_tree_has_no_unused_noqa(self):
        """RUF100 catches these, but only on a full `ruff check .` -- a
        narrowed --select reports a live noqa as unused, which is how a real
        E402 suppression got deleted here once."""
        # NOT `--select RUF100`. Under a narrowed rule set RUF100 reports
        # a *live* noqa as unused, because the rule it suppresses is not
        # enabled in that run -- which is how a real E402 suppression got
        # deleted here once. Only the project's full config is truthful.
        proc = subprocess.run(["ruff", "check", ".", "--output-format", "concise"],
                              cwd=ROOT, capture_output=True, text=True, timeout=300)
        self.assertEqual(proc.returncode, 0,
                         f"ruff is not clean:\n{proc.stdout}\n{proc.stderr}")
        self.assertNotIn("RUF100", proc.stdout)


class TestExtractionsStayExtracted(unittest.TestCase):
    """Refactors. The behaviour is identical by construction; what changed
    is where the logic can be called from, which is assertable."""

    def test_classify_batch_is_callable_without_a_request(self):
        """115 lines of service logic lived in a Flask view, so nothing
        could classify a batch -- or test one -- without a request context."""
        self.assertTrue(callable(ai_classifier.classify_batch))
        params = inspect.signature(ai_classifier.classify_batch).parameters
        self.assertNotIn("request", params)

    def test_the_openapi_limits_are_the_constants_not_copies(self):
        """The document hand-copied the batch and call-cap numbers. They
        were already one revision behind the code when this was found."""
        spec = openapi.build_spec("/")
        # At the path, not anywhere in the blob: assertIn("100", str(spec))
        # and assertIn("500", str(spec)) were both satisfied by the
        # unrelated max_results schema ('maximum': 500, 'default': 100), so
        # the document could publish maxItems: 7 and stay green.
        body = (spec["paths"]["/api/v1/ai/classify"]["post"]["requestBody"]
                ["content"]["application/json"]["schema"])
        self.assertEqual(body["properties"]["advisory_ids"]["maxItems"],
                         MAX_AI_BATCH)
        self.assertIn(f"{MAX_AI_CALLS_PER_REQUEST} per request", str(spec))
        # And the module reads them rather than restating them.
        src = _source("modules/openapi.py")
        self.assertIn("MAX_AI_BATCH", src)
        self.assertIn("MAX_AI_CALLS_PER_REQUEST", src)

    def test_no_generator_binds_the_name_g(self):
        """`g` is the Flask request global, imported and used in the same
        function. The genexp had its own scope so it worked, which is worse:
        it read as a bug and behaved correctly."""
        tree = ast.parse(_source("app.py"))
        # If app.py ever had no comprehensions and no for-loops, "none of
        # them binds `g`" would be true and meaningless.
        self.assertGreater(
            sum(1 for n in ast.walk(tree)
                if isinstance(n, (ast.comprehension, ast.For))), 5,
            "nothing to check; the walk found no loops")
        for node in ast.walk(tree):
            if isinstance(node, (ast.comprehension,)):
                target = node.target
                names = ([target.id] if isinstance(target, ast.Name)
                         else [e.id for e in getattr(target, "elts", [])
                               if isinstance(e, ast.Name)])
                self.assertNotIn("g", names,
                                 "a comprehension binds `g`, shadowing Flask's")
            if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
                self.assertNotEqual(node.target.id, "g",
                                    "a for-loop binds `g`, shadowing Flask's")

    def test_gh_is_resolved_to_a_path_not_invoked_by_bare_name(self):
        """A bare `gh` is resolved against PATH at exec time, so whatever is
        first on an operator's PATH runs with their GitHub credentials."""
        self.assertTrue(hasattr(ghsa_client, "gh_executable"))
        src = _source("modules/ghsa_client.py")
        # No argv list may start with a literal "gh".
        self.assertNotIn('["gh"', src)
        self.assertNotIn("['gh'", src)
        self.assertIn("gh_executable()", src)


class TestThePerformanceFixesAreStillInPlace(unittest.TestCase):
    """Same output, less of it. A revert changes no assertion -- but the
    mechanism that makes it fast is a property, and it either exists or it
    does not."""

    def test_published_bounds_parses_a_window_once(self):
        """It re-parsed the same window string per record. At 5,000 records
        that is 5,000 identical date parses on the hot path."""
        cached = getattr(query_filters, "_published_bounds_cached", None)
        self.assertIsNotNone(cached, "the memoised helper is gone")
        assert cached is not None
        self.assertTrue(hasattr(cached, "cache_info"),
                        "_published_bounds_cached is no longer memoised")

        window = "2026-01-01..2026-02-01"
        cached.cache_clear()
        first = query_filters.published_bounds(window)
        for _ in range(50):
            query_filters.published_bounds(window)
        info = cached.cache_info()
        self.assertEqual(info.misses, 1, "the window is being re-parsed")
        self.assertEqual(info.hits, 50, "the cache is not being hit")
        self.assertEqual(first, query_filters.published_bounds(window))

    def test_the_cache_does_not_swallow_the_type_contract(self):
        """Why the cache is on the private helper: lru_cache raises
        TypeError on an unhashable argument, and every rejection from this
        function is contracted to be a ValueError."""
        # The wrong type is the point of the test, so it is cast rather
        # than smuggled past the signature with a blanket ignore.
        with self.assertRaises(ValueError):
            query_filters.published_bounds(cast(Any, ["not", "a", "string"]))

    def test_the_picker_is_told_what_is_checked_rather_than_asking_the_dom(self):
        """isPicked() ran a document query per option, so opening a 944-row
        catalog meant 944 DOM queries before a single keystroke."""
        src = _source("static/app.js")
        self.assertIn("function isPicked(entry, checked)", src)
        self.assertIn("function checkedClassKeys(", src)

    def test_the_osv_export_is_parsed_once_per_ecosystem(self):
        """Eight concurrent searches each parsed the whole export, which is
        where the out-of-memory kills came from.

        The export is ingested into PostgreSQL now, and the rule holds one
        level up: one ingest per ecosystem at a time. Inside a process that
        is a per-ecosystem lock with a re-read of the ingest state under
        it; across processes, a transaction-scoped advisory lock with a
        freshness re-check under it, so whichever ingest waited writes
        nothing."""
        from modules import osv_client

        ensure = inspect.getsource(osv_client._ensure_ingested)
        self.assertIn("with _ingest_lock(ghsa_ecosystem):", ensure,
                      "concurrent cold searches each download the export")
        self.assertIn("ingest_state(ghsa_ecosystem, cached=False)", ensure,
                      "the search that waited on the lock does not look again")
        write = inspect.getsource(osv_client._write_ingest)
        self.assertIn("pg_advisory_xact_lock", write,
                      "two processes ingest one ecosystem at once")
        self.assertIn("current.fresh(max_age)", write,
                      "the process that waited rewrites the index anyway")


class TestNoTestCanSilentlyStopChecking(unittest.TestCase):
    """A green suite is worth what its tests can still fail.

    `tools/audit_tests.py` sweeps every test method for the shapes a test
    takes once it has stopped checking: no assertion at all, assertions
    reachable only inside an `if` (so an empty result is a pass), and
    comparisons of a value with itself. Running it here means the sweep is
    part of the suite rather than something somebody remembers to do.

    Its first run over this repo flagged 15 of 687 methods. Eleven were
    legitimate -- `self.fail()` inside a guard, determinism tests that
    compare two calls, "must not raise" smoke tests -- and the detector was
    taught about each. Five were real: four would have passed with an empty
    loop, and one browser test would have passed if the wordmark were
    hidden at every width.
    """

    def test_no_test_method_is_flagged_as_unable_to_fail(self):
        import subprocess
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "audit_tests.py"),
             "--strict"],
            cwd=ROOT, capture_output=True, text=True, timeout=180)
        self.assertEqual(proc.returncode, 0,
                         f"tests that cannot fail:\n{proc.stdout}")


class TestTheSharedFixturesMatchTheRealShapes(unittest.TestCase):
    """A fixture that has drifted from the record it stands in for tests a
    shape the product never produces.

    Four test files each hand-built "a normalized advisory" for the AI
    classifier, and the four copies had already diverged: one omitted
    `advisory_id`, which is the first key the cache-id fallback reads, so
    that branch was exercised nowhere. They now share `samples.advisory`,
    and this is what stops the single copy drifting in turn.
    """

    def test_the_advisory_fixture_only_uses_real_normalized_fields(self):
        from modules import ghsa_client
        from samples import SAMPLE, advisory
        real = set(ghsa_client.normalize(SAMPLE))
        invented = sorted(set(advisory()) - real)
        self.assertEqual(
            invented, [],
            f"samples.advisory() carries fields normalize() never emits: "
            f"{invented}")

    def test_the_advisory_fixture_carries_every_field_the_classifier_reads(self):
        """_build_user_prompt and the verdict cache id between them read
        eight keys. A fixture missing one silently tests the empty branch."""
        from samples import advisory
        source = inspect.getsource(ai_classifier)
        read = set(re.findall(r'adv\.get\(["\'](\w+)["\']', source))
        self.assertTrue(read, "the extraction found no adv.get() calls")
        missing = sorted(read - set(advisory()) - {"osv_id"})
        self.assertEqual(
            missing, [],
            f"ai_classifier reads these and the fixture omits them: {missing}")


class TestTheRevertHarnessCannotTouchTheCheckout(unittest.TestCase):
    """It edits source files on purpose. It must do that to a copy.

    The first version edited the checkout and restored in a `finally`,
    which is correct in isolation and wrong the moment anything else reads
    the repo. During one long run somebody ran `docker compose up --build`
    and got an image with a deliberately-broken `app.js` baked in, from a
    compose file that was mid-revert and publishing on every interface. A
    warning in a docstring is not a guard; this is.
    """

    def test_running_a_destructive_check_leaves_the_tree_byte_identical(self):
        watched = ["static/app.js", "docker-compose.yml",
                   "modules/search_service.py"]
        before = {f: hashlib.sha256(_source(f).encode()).hexdigest() for f in watched}

        # Checks that rewrite exactly those three files, chosen so that the
        # modules they route to are cheap. This used to name "opening screen
        # stops", which routes to test_ui_e2e -- so proving the harness does
        # not touch the checkout cost a full Chromium run, 16 times over,
        # inside every battery. "app.js loses its scope wrapper" rewrites the
        # same file and is caught by test_frontend_js in milliseconds.
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "revert_checks.py"),
             "compose publishes", "loses its scope wrapper", "one bad record"],
            cwd=ROOT, capture_output=True, text=True, timeout=900)
        self.assertIn("reverts caught", proc.stdout, proc.stdout + proc.stderr)

        after = {f: hashlib.sha256(_source(f).encode()).hexdigest() for f in watched}
        self.assertEqual(before, after,
                         "the harness modified the working tree")

    def test_it_says_where_it_is_running(self):
        """If it ever stops printing a sandbox path, it is back in the
        checkout and the test above is the only thing standing in the way."""
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "revert_checks.py"),
             "cve_id sorts"],
            cwd=ROOT, capture_output=True, text=True, timeout=900)
        self.assertRegex(proc.stdout, r"running in /")
        self.assertNotIn(ROOT + "\n", proc.stdout)

    def test_in_place_is_opt_in_and_says_so(self):
        source = _source("tools/revert_checks.py")
        self.assertIn("--in-place", source)
        self.assertIn("editing the checkout", source)
        # The default path must build a sandbox.
        self.assertIn("tree = sandbox(REPO)", source)


class TestWriteAtomicKeepsThePermissionsItFound(unittest.TestCase):
    """`mkstemp` creates at 0600 and `os.replace` carries the temp file's
    mode, not the target's -- so every file this touched was silently
    narrowed to 0600. Git tracks only the +x bit, so the change was
    invisible in review, and anything reading those files as a different
    UID (a CI runner, a bind-mounted docs server, a build container) got
    EACCES on a file nobody knowingly changed."""

    def test_a_group_readable_file_stays_group_readable(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "generated.py"
            target.write_text("old\n", encoding="utf-8")
            os.chmod(target, 0o644)
            write_atomic(target, "new\n")
            self.assertEqual(oct(os.stat(target).st_mode)[-3:], "644")
            self.assertEqual(target.read_text(encoding="utf-8"), "new\n")

    def test_a_private_file_stays_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "secret"
            target.write_text("x", encoding="utf-8")
            os.chmod(target, 0o600)
            write_atomic(target, "y\n")
            self.assertEqual(oct(os.stat(target).st_mode)[-3:], "600")

    def test_an_executable_keeps_its_bit(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "script.sh"
            target.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(target, 0o755)
            write_atomic(target, "#!/bin/sh\necho hi\n")
            self.assertEqual(oct(os.stat(target).st_mode)[-3:], "755")

    def test_a_new_file_is_not_born_private(self):
        """0600 on a file that did not exist is the same defect, just
        without a previous mode to compare against."""
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "fresh.py"
            write_atomic(target, "x\n")
            mode = os.stat(target).st_mode & 0o777
            self.assertTrue(mode & 0o044, f"created as {oct(mode)}, unreadable "
                                          f"to anyone but the owner")

    def test_a_failed_write_leaves_the_original_and_no_temp_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp) / "f.py"
            target.write_text("original\n", encoding="utf-8")
            with mock.patch("os.replace", side_effect=OSError("boom")), \
                 self.assertRaises(OSError):
                write_atomic(target, "replacement\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "original\n")
            leftovers = [n for n in os.listdir(tmp) if n.endswith(".tmp")]
            self.assertEqual(leftovers, [], "a temp file was left behind")


class TestTheTestAuditorsDetectorsCanFire(unittest.TestCase):
    """`audit_tests.py` advertised five detectors and implemented three:
    `self-fulfilling` and `reimplements` were produced by no code path at
    all, so `--strict` could not fail on them however bad a test was.

    Reporting clean is worth something only if the detector is capable of
    reporting otherwise. These feed it known-bad and known-good functions.
    """

    def _flags(self, source):
        import ast

        from tools import audit_tests

        source = textwrap.dedent(source)
        tree = ast.parse(source)
        imported = audit_tests._imported_names(tree)
        helpers = {node.name for node in tree.body
                   if isinstance(node, ast.FunctionDef)}
        fn = next(node for node in ast.walk(tree)
                  if isinstance(node, ast.FunctionDef)
                  and node.name.startswith("test_"))
        methods = audit_tests.methods_by_function(tree).get(id(fn))
        return audit_tests.audit_function(source, fn, imported, helpers, methods)

    SELF_FULFILLING = (
        "import unittest\n"
        "class T(unittest.TestCase):\n"
        "    def test_nothing(self):\n"
        "        rows = [{'a': 1}, {'a': 2}]\n"
        "        total = sum(r['a'] for r in rows)\n"
        "        self.assertEqual(total, 3)\n"
    )
    CALLS_THE_PRODUCT = (
        "import unittest\n"
        "from modules import cwe_categories\n"
        "class T(unittest.TestCase):\n"
        "    def test_real(self):\n"
        "        self.assertTrue(cwe_categories.resolve_cwes(['bac'], True))\n"
    )
    PASSES_A_CALLBACK = (
        "import unittest\n"
        "from modules import search_service\n"
        "class T(unittest.TestCase):\n"
        "    def test_sorts(self):\n"
        "        ids = ['CVE-2025-9', 'CVE-2026-1']\n"
        "        self.assertEqual(sorted(ids, key=search_service._cve_sort_key),\n"
        "                         ['CVE-2025-9', 'CVE-2026-1'])\n"
    )
    RECOMPUTES = (
        "import unittest\n"
        "from modules import nvd_client\n"
        "class T(unittest.TestCase):\n"
        "    def test_page_size(self):\n"
        "        sent = nvd_client.page_size_for(200)\n"
        "        self.assertEqual(min(max(sent, 10), 2000),\n"
        "                         min(max(200, 10), 2000))\n"
    )
    LITERAL_EXPECTATION = (
        "import unittest\n"
        "from modules import nvd_client\n"
        "class T(unittest.TestCase):\n"
        "    def test_page_size(self):\n"
        "        self.assertEqual(nvd_client._page_size(200), 200)\n"
    )

    CUSTOM_ASSERTION_REACHES = (
        "import unittest\n"
        "from modules import osv_client\n"
        "class Base(unittest.TestCase):\n"
        "    def assertTagsLikeNaive(self, universe, text):\n"
        "        tagger = osv_client._KeywordTagger(universe)\n"
        "        self.assertEqual(tagger.tags(text),\n"
        "                         sorted(k for k in universe if k in text))\n"
        "class T(Base):\n"
        "    def test_tags(self):\n"
        "        self.assertTagsLikeNaive(('a', 'ab'), 'xab')\n"
    )
    CUSTOM_ASSERTION_INVENTS = (
        "import unittest\n"
        "class T(unittest.TestCase):\n"
        "    def assertAddsUp(self, rows, total):\n"
        "        self.assertAddsUp(rows, total) if not rows else None\n"
        "        self.assertEqual(sum(rows), total)\n"
        "    def test_sum(self):\n"
        "        self.assertAddsUp([1, 2], 3)\n"
    )

    def test_a_test_that_never_touches_the_product_is_flagged(self):
        self.assertIn("self-fulfilling", self._flags(self.SELF_FULFILLING))

    def test_a_custom_assertion_that_reaches_the_product_is_read(self):
        """`self.assertSameAsNaive(...)` builds the product's keyword
        tagger and compares it with a naive one. Reading every `self.assert*`
        as unittest's flagged that test as unable to fail -- the only test
        pinning what the stored OSV tags mean. The helper is on a base class
        here, so following it has to resolve inheritance in the file too."""
        self.assertNotIn("self-fulfilling",
                         self._flags(self.CUSTOM_ASSERTION_REACHES))

    def test_a_custom_assertion_over_invented_values_is_still_flagged(self):
        """Following a helper must not become an escape hatch: one that only
        does arithmetic on its arguments reaches nothing. It also calls
        itself, which the walk has to survive."""
        self.assertIn("self-fulfilling",
                      self._flags(self.CUSTOM_ASSERTION_INVENTS))

    def test_a_test_that_calls_the_product_is_not_flagged(self):
        self.assertNotIn("self-fulfilling", self._flags(self.CALLS_THE_PRODUCT))

    def test_a_product_function_passed_as_a_callback_is_not_flagged(self):
        """`key=search_service._cve_sort_key` reaches the product without
        being called in the test. The first implementation asked only "does
        it call an imported name" and flagged 45 honest tests, which is how
        a gate gets switched off."""
        self.assertNotIn("self-fulfilling", self._flags(self.PASSES_A_CALLBACK))

    def test_a_test_that_recomputes_its_expectation_is_flagged(self):
        """The NVD page-size test did exactly this: it evaluated
        `min(max(results_per_page, 10), 2000)` while the module used
        `remaining`, so replacing the whole expression with
        `params.results_per_page` left it green."""
        self.assertIn("reimplements", self._flags(self.RECOMPUTES))

    def test_a_literal_expectation_is_not_flagged_as_reimplementing(self):
        self.assertNotIn("reimplements", self._flags(self.LITERAL_EXPECTATION))

    def test_the_auditor_refuses_to_sweep_an_empty_directory(self):
        """An empty glob printed "0 test methods / nothing flagged" and
        returned 0 under --strict, so a misconfigured path reported a clean
        sweep of nothing -- the exact shape this tool exists to find."""
        from tools import audit_tests

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(audit_tests, "TESTS", pathlib.Path(tmp)):
                self.assertNotEqual(audit_tests.main(["--strict"]), 0)


class TestTheHarnessCannotReportAnUnmeasuredPass(unittest.TestCase):
    """`129/129 reverts caught` is the strongest claim this repo makes, and
    two separate mechanisms let it be printed without anything being
    measured.

    The harness only ever observed "red after the revert", which is also
    what an already-failing module looks like -- so every check routed to a
    red module reported `caught`. A revert whose replacement breaks an
    import does the same thing: every test errors, the suite is red, the
    harness calls it a pass. And `sync_check_counts.py` wrote
    `**N/N caught**` unconditionally, so the document's evidence row was
    generated to read as a perfect score by a tool that runs no checks."""

    def _toy_tree(self):
        """run_checks writes to the tree it is given, so it gets a scratch
        one. Pointing it at ROOT would have this test doing the single thing
        the harness exists not to do."""
        tmp = tempfile.mkdtemp(prefix="revert-harness-test-")
        self.addCleanup(shutil.rmtree, tmp, True)
        tree = pathlib.Path(tmp)
        (tree / "subject.py").write_text("VALUE = 1\n", encoding="utf-8")
        return tree

    def test_a_module_that_is_already_red_is_not_counted_as_caught(self):
        from tools import revert_checks

        tree = self._toy_tree()
        with mock.patch.object(revert_checks, "suite_is_green",
                               lambda module, t: False):
            results, unrestored = revert_checks.run_checks(
                [("a label", [("subject.py", "VALUE = 1", "VALUE = 2")],
                  "test_subject")], tree)
        self.assertEqual([status for _, status, _ in results], ["BASELINE RED"],
                         "a red module must not launder into 'caught'")
        self.assertEqual(unrestored, [])
        self.assertEqual((tree / "subject.py").read_text(encoding="utf-8"),
                         "VALUE = 1\n", "the revert was applied anyway")

    def test_the_baseline_is_measured_once_per_module_not_once_per_check(self):
        from tools import revert_checks

        tree = self._toy_tree()
        seen = []

        def green(module, _tree):
            seen.append(module)
            return len(seen) == 1       # green on the baseline, red after

        checks = [(f"check {n}",
                   [("subject.py", "VALUE = 1", f"VALUE = {n + 2}")],
                   "test_subject")
                  for n in range(3)]
        with mock.patch.object(revert_checks, "suite_is_green", green):
            results, _ = revert_checks.run_checks(checks, tree)
        self.assertEqual([s for _, s, _ in results], ["caught"] * 3)
        self.assertEqual(seen.count("test_subject"), 4,
                         "expected 1 baseline run plus 3 patched runs")

    def test_parallel_workers_never_see_each_others_reverts(self):
        """--jobs gives each worker a private copy of the tree. Sharing one,
        two reverts would each be measured with the other applied, and a
        check could be scored by the wrong edit."""
        from tools import revert_checks

        tree = self._toy_tree()
        seen_values: dict[str, str] = {}

        def green(module, run_tree):
            text = (run_tree / "subject.py").read_text(encoding="utf-8")
            if text == "VALUE = 1\n":
                return True                         # a baseline, or restored
            seen_values[module] = text
            return False                            # the revert is caught

        checks = [(f"check {n}", [("subject.py", "VALUE = 1", f"VALUE = {n + 2}")],
                   f"test_subject_{n}") for n in range(6)]
        with mock.patch.object(revert_checks, "suite_is_green", green):
            results, unrestored = revert_checks.run_checks(checks, tree, jobs=3)
        self.assertEqual([label for label, _, _ in results], [c[0] for c in checks],
                         "results must come back in the checks' order")
        self.assertEqual([s for _, s, _ in results], ["caught"] * 6)
        # Each module saw exactly its own revert, never another check's.
        self.assertEqual(seen_values, {f"test_subject_{n}": f"VALUE = {n + 2}\n"
                                       for n in range(6)})
        self.assertEqual(unrestored, [])
        self.assertEqual((tree / "subject.py").read_text(encoding="utf-8"), "VALUE = 1\n",
                         "the caller's tree must be untouched in parallel mode")

    def test_parallel_baselines_each_get_their_own_tree(self):
        """A suite can edit the tree it runs in (test_cleanup_stays_clean
        runs this harness inside its cwd). Baselines sharing one tree were
        measured against each other's half-edited files and came back red."""
        from tools import revert_checks

        tree = self._toy_tree()
        trees: list[pathlib.Path] = []
        lock = threading.Lock()

        def green(module, run_tree):
            with lock:
                trees.append(run_tree)
            return True

        modules = [f"test_m{n}" for n in range(4)]
        with mock.patch.object(revert_checks, "suite_is_green", green):
            baseline = revert_checks._baselines(modules, tree, jobs=4)
        self.assertEqual(baseline, dict.fromkeys(modules, True))
        self.assertEqual(len(set(trees)), 4, "every parallel baseline needs its own copy")
        self.assertNotIn(tree, trees)

    def test_the_sandbox_copy_leaves_the_operators_credentials_behind(self):
        """copytree preserved the 0600 mode, so this was never a
        world-readable leak -- but it put live GitHub and AI credentials in
        /tmp on every run, cleaned up only by a `finally` a SIGKILL skips,
        and ran the deliberately-broken suite with the real keys in
        os.environ because modules/config.py calls load_dotenv at import."""
        from tools.revert_checks import _ignore

        names = [".env", ".env.local", ".env.production", ".vulnsight_api_token",
                 ".ai_key_cooldown.json", "advisories.db", "advisories.db-wal",
                 "app.py", "modules"]
        skipped = _ignore(".", names)
        for secret in (".env", ".env.local", ".env.production",
                       ".vulnsight_api_token", ".ai_key_cooldown.json"):
            with self.subTest(name=secret):
                self.assertIn(secret, skipped, f"{secret} is copied to /tmp")
        # And the exclusions that were already right stay right.
        self.assertIn("advisories.db", skipped)
        self.assertEqual({"app.py", "modules"}, set(names) - skipped)

    def test_the_sandboxed_suite_is_not_handed_database_url(self):
        """Several checks deliberately break the guard that keeps a test
        runner off DATABASE_URL. `.env` is left behind, but a DATABASE_URL
        exported in the operator's shell would still reach those broken
        suites -- which truncate every table between tests -- pointed at
        production."""
        from tools import revert_checks

        handed: list[dict[str, str] | None] = []

        def fake_run(*args, **kwargs):
            handed.append(kwargs.get("env"))
            return subprocess.CompletedProcess(args, 0, "", "\nOK\n")

        with mock.patch.dict(os.environ, {"DATABASE_URL": "postgresql://prod.invalid/x"}), \
             mock.patch("tools.revert_checks.subprocess.run", fake_run):
            self.assertTrue(revert_checks.suite_is_green("test_x", pathlib.Path(ROOT)))
        self.assertEqual(len(handed), 1)
        env = handed[0]
        self.assertIsNotNone(env, "the suite inherits the whole environment")
        assert env is not None
        self.assertNotIn("DATABASE_URL", env)
        self.assertEqual(env.get("PATH"), os.environ.get("PATH"),
                         "the rest of the environment must still get through")

    def test_a_suite_that_never_finishes_is_red_not_the_end_of_the_run(self):
        """An uncaught timeout ended the battery and discarded every result
        measured before it."""
        from tools import revert_checks

        def hang(*args, **kwargs):
            raise subprocess.TimeoutExpired(args[0], 900)

        with mock.patch("tools.revert_checks.subprocess.run", hang), \
             mock.patch("sys.stderr"):
            self.assertFalse(revert_checks.suite_is_green("test_x", pathlib.Path(ROOT)))

    def test_the_caught_figure_is_a_measurement_and_not_a_literal(self):
        """sync_check_counts.py must refuse to write a figure when no run
        has published one, rather than invent a perfect score."""
        import json as _json

        from tools import sync_check_counts

        # Asserted as behaviour, not by grepping for the old line: that
        # string now appears in the comment explaining why it is gone.
        body = inspect.getsource(sync_check_counts.main)
        self.assertIn("read_results()", body,
                      "fix_caught no longer consults the recorded run")

        with tempfile.TemporaryDirectory() as tmp:
            missing = pathlib.Path(tmp) / "nope.json"
            with mock.patch.object(sync_check_counts, "RESULTS_PATH", missing):
                self.assertIsNone(sync_check_counts.read_results())
            partial = pathlib.Path(tmp) / "r.json"
            partial.write_text(_json.dumps({"checked": 3, "caught": 2}),
                               encoding="utf-8")
            with mock.patch.object(sync_check_counts, "RESULTS_PATH", partial):
                recorded = sync_check_counts.read_results()
            self.assertIsNotNone(recorded)
            assert recorded is not None
            self.assertEqual(recorded["caught"], 2)

    # The "did the last run actually measure everything?" gate deliberately
    # does NOT live here. Fifteen checks route to this module, so the harness
    # runs it -- and an assertion that the recorded run had no gaps would be
    # red on exactly the run that closes them, which makes this module red,
    # which produces the gap. It lives in tests/test_records.py, which no
    # check targets, so it cannot be its own fixed point.


class TestTheGeneratorsCannotTruncateWhatTheyRewrite(unittest.TestCase):
    """Five tools rewrite a file in place, and `Path.write_text` truncates
    first and writes second. An interruption between the two -- a full
    disk, a Ctrl-C, an OOM kill -- leaves a half-written file. For
    `modules/cwe_catalog.py` that is a module the running server imports,
    so the next start fails on a SyntaxError in generated code nobody
    edited. The codebase already knew the careful pattern; it was used for
    the AI cooldown file and nowhere else."""

    def test_a_failed_write_leaves_the_original_untouched(self):
        with tempfile.TemporaryDirectory() as directory:
            target = pathlib.Path(directory) / "catalog.py"
            target.write_text("ORIGINAL\n", encoding="utf-8")

            class Boom(Exception):
                pass

            real_fdopen = os.fdopen

            def failing_fdopen(fd, *args, **kwargs):
                handle = real_fdopen(fd, *args, **kwargs)

                class Failing:
                    """Writes half of what it is given, then fails -- the
                    shape of a full disk. Not a TextIOBase subclass: the
                    three methods write_atomic uses are the whole contract
                    here, and inheriting the rest only invites a signature
                    mismatch."""

                    def write(self, s):            # half of it lands
                        handle.write(s[: len(s) // 2])
                        raise Boom("disk full")

                    def __enter__(self):
                        return self

                    def __exit__(self, *exc):
                        handle.close()
                        return False

                return Failing()

            os.fdopen = failing_fdopen
            try:
                with self.assertRaises(Boom):
                    write_atomic(target, "NEW CONTENT THAT NEVER ARRIVES\n")
            finally:
                os.fdopen = real_fdopen

            self.assertEqual(target.read_text(encoding="utf-8"), "ORIGINAL\n",
                             "a failed write damaged the original")
            leftovers = [p.name for p in pathlib.Path(directory).iterdir()
                         if p.name != "catalog.py"]
            self.assertEqual(leftovers, [], "a temp file was orphaned")

    def test_a_normal_write_replaces_the_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            target = pathlib.Path(directory) / "x.txt"
            target.write_text("old", encoding="utf-8")
            write_atomic(target, "new")
            self.assertEqual(target.read_text(encoding="utf-8"), "new")

    def test_every_generator_uses_it(self):
        """A generator that goes back to write_text is one truncation away
        from leaving a doc, or an imported module, half-written."""
        generators = ("tools/sync_module_map.py", "tools/sync_bug_classes_doc.py",
                      "tools/sync_testing_doc.py", "tools/sync_check_counts.py",
                      "tools/generate_cwe_catalog.py")
        for name in generators:
            with self.subTest(tool=name):
                source = _source(name)
                self.assertIn("write_atomic", source)
                self.assertNotIn(".write_text(", source,
                                 f"{name} writes a file without the rename")


class TestTheSuiteLeavesNothingBehind(unittest.TestCase):
    """`tests/test_app.py` and `docs/testing.md` both promise the suite
    needs no network and no credentials. It needed both.

    Measured before the fix: two job tests reached the real GitHub
    Advisory API with the operator's `gh` credentials, because the
    `with mock.patch(...)` around the submit call had already exited by the
    time the worker thread ran the search. Four search classes wrote their
    fixtures into the repo's own advisories.db -- `GHSA-a`, `CVE-2026-*`,
    and the genuine CVE-2021-44228 row overwritten with
    `summary: "Log4Shell", description: "d"` inside a 1,059-row cache the
    app serves from. And the classifier tests wrote fixture-token hashes
    into the real `.ai_key_cooldown.json`, which in Docker is the mounted
    volume holding live key cooldowns.

    None of that is visible from a green suite, which is why it survived
    this long. These tests make the residue itself the assertion.

    Those files are gone. Advisories, verdicts, jobs and key cooldowns all
    live in the PostgreSQL database DATABASE_URL names -- which in a
    developer's `.env` is production, loaded into os.environ at import.
    What keeps the suite out of it is modules/db.py ignoring DATABASE_URL
    under a test runner, and tests/pgtest.py giving each process a
    throwaway database. So the suites that write the most run here with
    DATABASE_URL naming a sentinel database, and the sentinel has to come
    back exactly as it went in.
    """

    def _sentinel(self) -> str:
        """A migrated, empty database for DATABASE_URL to name.

        Migrated, not merely created: run_search() treats a failed cache
        write as best-effort, so against an empty schema a stray write
        would fail quietly and leave nothing to find. On the throwaway
        server the suite already uses -- never the one in `.env`.
        """
        sys.path.insert(0, os.path.join(ROOT, "tests"))
        import pgtest
        from psycopg import sql

        from modules import db

        server = pgtest._server_dsn()
        name = f"vulnsight_sentinel_{os.getpid()}_{secrets.token_hex(4)}"
        with pgtest._connect_admin(server) as admin:
            admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))

        def drop() -> None:
            with pgtest._connect_admin(server, timeout=10) as admin:
                admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)")
                              .format(sql.Identifier(name)))

        self.addCleanup(drop)
        dsn = pgtest._with_dbname(server, name)
        db.use_database(dsn)
        try:
            db.migrate()
        finally:
            db.use_database(None)
        return dsn

    @staticmethod
    def _contents(dsn: str) -> dict[str, int]:
        """Rows per table, schema_migrations included."""
        import psycopg
        from psycopg import sql

        from modules.schema import TABLES

        counts: dict[str, int] = {}
        with psycopg.connect(dsn) as conn:
            for table in (*TABLES, "schema_migrations"):
                row = conn.execute(sql.SQL("SELECT count(*) FROM {}")
                                   .format(sql.Identifier(table))).fetchone()
                counts[table] = row[0] if row else -1
        return counts

    def _run_subset(self, pattern: str, database_url: str):
        return subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests",
             "-p", pattern],
            cwd=ROOT, capture_output=True, text=True, timeout=900,
            env={**os.environ, "DATABASE_URL": database_url})

    def _assert_untouched(self, *patterns: str) -> None:
        from modules.schema import MIGRATIONS, TABLES

        sentinel = self._sentinel()
        before = self._contents(sentinel)
        # Not vacuous: an empty, migrated database is what "untouched" means.
        self.assertEqual(before, {**dict.fromkeys(TABLES, 0),
                                  "schema_migrations": len(MIGRATIONS)})
        for pattern in patterns:
            proc = self._run_subset(pattern, sentinel)
            self.assertIn("\nOK", proc.stderr, f"{pattern}:\n{proc.stderr[-2000:]}")
        self.assertEqual(self._contents(sentinel), before,
                         "a test wrote into the database DATABASE_URL names; "
                         "from a developer's .env that is production")

    def test_the_search_and_app_tests_never_reach_database_url(self):
        self._assert_untouched("test_search_service.py", "test_app.py")

    def test_the_classifier_tests_record_no_cooldown_in_database_url(self):
        """Cooldowns were a JSON file that in Docker was the mounted volume
        holding live key state; they are rows in ai_key_cooldowns now, and
        the classifier tests write plenty of them."""
        self._assert_untouched("test_ai_classifier.py")

    def test_the_job_tests_do_not_shell_out_to_gh(self):
        """A job is run by a worker thread after the request returns, so a
        patch scoped to the submit call is already gone by the time the
        search happens."""
        source = _source("tests/test_app.py")
        marker = 'mock.patch(target, return_value=value)'
        self.assertIn(marker, source,
                      "TestJobEndpoints no longer patches gh for the whole "
                      "test; the worker thread will reach GitHub")
        self.assertIn("modules.ghsa_client.fetch_advisories", source)
        self.assertIn("modules.ghsa_client.gh_auth_ok", source)


class TestEveryFixedRowHasAGuard(unittest.TestCase):
    """The disposition table is the author's account of their own work. This
    is the part that is not: every `fixed` row is either locked by a revert
    check or named in the list of kinds that cannot be, and that list has to
    stay honest about which kinds those are."""

    def test_the_doc_names_a_guard_for_every_kind_it_excludes(self):
        from tools.checks import GROUPS

        doc = _source("docs/review-dispositions.md")
        self.assertIn("What is mechanically locked, and what cannot be", doc)
        # Each excluded kind must point at where it *is* covered instead.
        for kind in ("Dead-code removals", "Pure refactors",
                     "Performance-only fixes"):
            self.assertIn(kind, doc, f"{kind} is no longer explained")
        self.assertIn("tests/test_cleanup_stays_clean.py", doc,
                      "the doc must say where the unrevertable fixes are locked")

        total = sum(len(c) for c in GROUPS.values())
        self.assertGreater(total, 80, "revert checks disappeared")


class TestARevertPutsTheWholeBugBack(unittest.TestCase):
    """`tools/revert_checks.py` reverts a fix and asserts the suite goes
    red. A revert that only half happens makes that measurement a lie in
    both directions: the behaviour stays correct, so the suite stays green,
    and the check reports NOT CAUGHT for a guard that is in fact sound --
    or, where the half that landed was the load-bearing one, reports
    `caught` for a revert nobody fully applied.

    `tools/checks/__init__.py` has always warned about this ("reverting
    either alone leaves the behaviour correct and the check reports a false
    pass") and nothing enforced it."""

    def _apply(self, originals, edits):
        from tools.revert_checks import apply_edits
        return apply_edits(originals, edits)

    def test_every_copy_of_the_fix_is_reverted(self):
        """`if sort_field == "cve_id":` occurs three times in
        search_service.py. Undoing one left the other two doing the job."""
        source = 'a\nif X:\n  pass\nif X:\n  pass\nif X:\n  pass\n'
        patched, stale = self._apply({"m.py": source},
                                     [("m.py", "if X:", "if False:")])
        self.assertIsNone(stale)
        self.assertEqual(patched["m.py"].count("if False:"), 3)
        self.assertNotIn("if X:", patched["m.py"])

    def test_a_second_edit_whose_anchor_the_first_consumed_is_reported(self):
        """The replacements apply cumulatively while the caller's
        pre-check reads the original, so edit 1 could eat edit 2's anchor
        and `str.replace` would return the string unchanged in silence."""
        _patched, stale = self._apply(
            {"m.py": "alpha beta\n"},
            [("m.py", "alpha beta", "gamma"), ("m.py", "beta", "delta")])
        self.assertEqual(stale, ("m.py", "beta"),
                         "a vanished anchor was applied as a no-op")

    def test_an_anchor_that_was_never_there_is_reported(self):
        _patched, stale = self._apply({"m.py": "alpha\n"},
                                      [("m.py", "omega", "x")])
        self.assertEqual(stale, ("m.py", "omega"))

    def test_the_originals_are_not_mutated(self):
        """The caller restores from this dict in a `finally`. Mutating it
        would leave the sandbox patched for every later check."""
        originals = {"m.py": "if X:\n"}
        self._apply(originals, [("m.py", "if X:", "if False:")])
        self.assertEqual(originals["m.py"], "if X:\n")

    def test_the_live_checks_with_repeated_anchors_still_resolve(self):
        """The two that prompted this, asserted against the real tree so
        the reason stays attached to a fact rather than a memory."""
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
        from tools.checks import all_checks

        repeated = 0
        for label, edits, _module in all_checks():
            for path, find, _replace in edits:
                text = pathlib.Path(path).read_text(encoding="utf-8")
                self.assertIn(find, text, f"{label}: anchor is gone from {path}")
                if text.count(find) > 1:
                    repeated += 1
        self.assertGreaterEqual(
            repeated, 1,
            "no check has a repeated anchor any more; if that is deliberate, "
            "this test has stopped guarding anything")


if __name__ == "__main__":
    unittest.main()
