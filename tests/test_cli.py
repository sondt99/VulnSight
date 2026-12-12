"""Searching and ranking from a terminal (modules/cli.py).

What a CLI owes a person is that the numbers it prints are the numbers the
API would return for the same question, and that a bad day ends in a
sentence rather than a stack trace. Both are tested here against the real
parser and the real printer; only the network and the database are faked,
because those are the two things a laptop in a meeting room may not have.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import io
import json
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from modules import cli, db, ghsa_client as ghsa, repo_board, search_service


def run(*argv):
    """The CLI as a shell runs it: argv in, exit code and both streams out."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


BOARD = {
    "query": {"categories": ["ssrf"], "ecosystem": "maven", "years": 3, "kinds": []},
    "repos": [
        {"repo": "github.com/apache/camel", "advisories": 6, "confirmed": 4, "scored": 5,
         "worst_severity": "critical", "last_published": "2026-07-06",
         "kind": "library", "kind_reason": "publishes org.apache.camel:camel-core"},
        {"repo": "github.com/geoserver/geoserver", "advisories": 9, "confirmed": 0,
         "scored": 0, "worst_severity": "high", "last_published": "2026-12-09",
         "kind": "unknown", "kind_reason": "nothing the project says decides it"},
    ],
    "total_repos": 2, "total_repos_unfiltered": 2, "advisories": 159,
    "truncated": False, "built_at": 0.0, "age_hours": 0.0, "cached": False,
    "warnings": [],
}

FOUND = [{"advisory_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-1",
          "severity": "high", "published_at": "2026-06-01T00:00:00Z",
          "summary": "a thing", "repo": "github.com/apache/camel"}]


class TestTheTable(unittest.TestCase):
    """Alignment is the whole value of a table; a ragged one is worse than
    JSON, because it looks like it was read."""

    def columns(self, text):
        return [len(line.rstrip()) for line in text.strip().splitlines() if line.strip()]

    def test_every_cell_in_a_column_starts_at_the_same_place(self):
        out = io.StringIO()
        with redirect_stdout(out):
            cli._print_table([["1", "short"], ["2", "a much longer one"]], ["#", "name"])
        lines = out.getvalue().splitlines()
        starts = {line.index(line.split()[1]) for line in lines}
        self.assertEqual(len(starts), 1, f"the second column moves: {lines}")

    def test_an_empty_result_says_so_rather_than_printing_a_bare_header(self):
        out = io.StringIO()
        with redirect_stdout(out):
            cli._print_table([], ["#", "name"])
        self.assertEqual(out.getvalue().strip(), "(nothing)")

    def test_a_long_cell_is_clipped_with_a_mark_that_it_was(self):
        clipped = cli._clip("x" * 80, 20)
        self.assertEqual(len(clipped), 20)
        self.assertTrue(clipped.endswith("…"), "a clipped cell must show it was clipped")

    def test_a_missing_value_prints_as_nothing_rather_than_None(self):
        self.assertEqual(cli._clip(None, 10), "")


class TestWhatTheCommandsPrint(unittest.TestCase):
    def test_classes_lists_what_a_search_can_be_asked_for(self):
        code, out, _ = run("classes")
        self.assertEqual(code, 0)
        self.assertIn("bac", out)
        self.assertIn("Broken Access Control", out)
        self.assertRegex(out, r"\d+ classes")

    def test_a_search_prints_a_row_for_each_advisory_and_counts_them(self):
        outcome = search_service.SearchOutcome(
            results=FOUND, warnings=[], per_source={"ghsa": 1}, stats={})
        with mock.patch.object(search_service, "run_search", return_value=outcome):
            code, out, _ = run("search", "ssrf", "--ecosystem", "maven")
        self.assertEqual(code, 0)
        self.assertIn("GHSA-aaaa-bbbb-cccc", out)
        self.assertIn("1 advisories from ghsa 1.", out)

    def test_a_board_is_numbered_from_one_and_says_how_old_it_is(self):
        with mock.patch.object(repo_board, "build_board", return_value=BOARD):
            code, out, _ = run("repos", "ssrf", "--ecosystem", "maven")
        self.assertEqual(code, 0)
        rows = [line for line in out.splitlines() if re.match(r"^\d+ +github\.com/", line)]
        self.assertEqual(len(rows), 2, out)
        self.assertIn("apache/camel", rows[0])
        self.assertIn("built just now", out)

    def test_an_unknown_kind_is_left_blank_rather_than_called_unknown(self):
        """A column reading "unknown" over and over says nothing and costs
        the width the repository name needs."""
        with mock.patch.object(repo_board, "build_board", return_value=BOARD):
            _, out, _ = run("repos", "ssrf")
        geoserver = next(line for line in out.splitlines() if "geoserver" in line)
        self.assertNotIn("unknown", geoserver)
        self.assertIn("library", out, "a kind that is known is still printed")

    def test_a_row_nothing_scored_shows_a_dash_not_a_zero(self):
        """0/0 reads as "the AI looked and found none"; it did not look."""
        with mock.patch.object(repo_board, "build_board", return_value=BOARD):
            _, out, _ = run("repos", "ssrf")
        geoserver = next(line for line in out.splitlines() if "geoserver" in line)
        self.assertNotIn("0/0", geoserver)
        camel = next(line for line in out.splitlines() if "camel" in line)
        self.assertIn("4/5", camel)

    def test_filtering_says_how_many_were_left_out(self):
        board = {**BOARD, "total_repos": 1, "total_repos_unfiltered": 2}
        with mock.patch.object(repo_board, "build_board", return_value=board):
            _, out, _ = run("repos", "ssrf", "--kind", "library")
        self.assertIn("1 of 2 repositories", out)

    def test_a_truncated_walk_does_not_claim_a_complete_count(self):
        with mock.patch.object(repo_board, "build_board",
                               return_value={**BOARD, "truncated": True}):
            _, out, _ = run("repos", "ssrf")
        self.assertIn("most recent", out)


class TestJsonIsTheApisOwnShape(unittest.TestCase):
    """A demo and a script have to agree, so --json is the API's answer and
    not a second rendering of it."""

    def test_the_board_json_is_the_payload_itself(self):
        with mock.patch.object(repo_board, "build_board", return_value=BOARD):
            code, out, _ = run("--json", "repos", "ssrf")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), BOARD)

    def test_the_search_json_carries_the_count_the_table_prints(self):
        outcome = search_service.SearchOutcome(
            results=FOUND, warnings=["a warning"], per_source={"ghsa": 1}, stats={"fetched": 1})
        with mock.patch.object(search_service, "run_search", return_value=outcome):
            _, out, _ = run("--json", "search", "ssrf")
        got = json.loads(out)
        self.assertEqual(got["count"], 1)
        self.assertEqual(got["results"], FOUND)
        self.assertEqual(got["warnings"], ["a warning"])

    def test_stdout_is_json_and_nothing_else_so_a_pipe_stays_parseable(self):
        """The warnings belong in the document, where a script can read
        them. What must not be there is the prose a person would get."""
        outcome = search_service.SearchOutcome(
            results=FOUND, warnings=["a warning"], per_source={"ghsa": 1}, stats={})
        with mock.patch.object(search_service, "run_search", return_value=outcome):
            _, out, _ = run("--json", "search", "ssrf")
        self.assertEqual(json.loads(out)["warnings"], ["a warning"])
        self.assertNotIn("advisories from ghsa", out)


class TestABadDayEndsInASentence(unittest.TestCase):
    def test_no_database_is_explained_rather_than_traced(self):
        with mock.patch.object(repo_board, "build_board",
                               side_effect=db.DatabaseNotConfigured("DATABASE_URL is not set")):
            code, out, err = run("repos", "ssrf")
        self.assertEqual(code, 2)
        self.assertIn("DATABASE_URL", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "", "an error is not an answer; stdout stays empty")

    def test_github_being_unreachable_is_explained_rather_than_traced(self):
        with mock.patch.object(repo_board, "build_board",
                               side_effect=ghsa.GhsaError("rate limited")):
            code, _, err = run("repos", "ssrf")
        self.assertEqual(code, 3)
        self.assertIn("rate limited", err)
        self.assertNotIn("Traceback", err)

    def test_a_rejected_question_is_the_services_own_message(self):
        with mock.patch.object(search_service, "parse_search_query",
                               side_effect=search_service.SearchError("unknown category: nope")):
            code, out, err = run("search", "nope")
        self.assertEqual(code, 1)
        self.assertIn("unknown category: nope", err)
        self.assertEqual(out, "")

    def test_stopping_a_walk_is_not_a_crash(self):
        """A board walk takes minutes, so Ctrl-C is a normal way to end one."""
        with mock.patch.object(repo_board, "build_board", side_effect=KeyboardInterrupt):
            code, _, err = run("repos", "ssrf")
        self.assertEqual(code, 130)
        self.assertNotIn("Traceback", err)

    def test_a_handled_warning_prints_one_line_not_a_stack(self):
        import logging
        with redirect_stdout(io.StringIO()):
            cli.main(["classes"])  # installs the handler
        out = io.StringIO()
        with redirect_stderr(out):
            logging.getLogger("modules.cache").warning(
                "cache write failed", exc_info=(ValueError, ValueError("x"), None))
        self.assertIn("cache write failed", out.getvalue())
        self.assertNotIn("ValueError", out.getvalue())


class TestTheQuestionReachesTheService(unittest.TestCase):
    """The flags are the whole interface; a dropped one answers a different
    question without saying so."""

    def body_for(self, *argv):
        seen = {}
        outcome = search_service.SearchOutcome(
            results=[], warnings=[], per_source={}, stats={})
        with mock.patch.object(search_service, "parse_search_query",
                               side_effect=lambda b: seen.update(b)), \
             mock.patch.object(search_service, "run_search", return_value=outcome):
            run("search", *argv)
        return seen

    def test_each_flag_arrives_in_the_body(self):
        body = self.body_for("bac,sqli", "--ecosystem", "maven", "--severity", "high",
                             "--published", ">=2026-01-01", "--affects", "org.x:y",
                             "--limit", "7", "--sources", "ghsa,osv")
        self.assertEqual(body["categories"], ["bac", "sqli"])
        self.assertEqual(body["ecosystem"], "maven")
        self.assertEqual(body["severity"], "high")
        self.assertEqual(body["published"], ">=2026-01-01")
        self.assertEqual(body["affects"], "org.x:y")
        self.assertEqual(body["max_results"], 7)
        self.assertEqual(body["sources"], ["ghsa", "osv"])

    def test_an_unset_filter_is_left_out_rather_than_sent_as_any(self):
        """`severity: "any"` is a value the API would have to special-case;
        an absent key already means it."""
        body = self.body_for("bac")
        self.assertNotIn("severity", body)
        self.assertNotIn("published", body)
        self.assertNotIn("affects", body)

    def test_spacing_around_a_comma_is_forgiven(self):
        self.assertEqual(self.body_for("bac, sqli ,xss")["categories"],
                         ["bac", "sqli", "xss"])

    def test_the_kind_filter_reaches_the_board_as_a_list(self):
        seen = {}
        with mock.patch.object(repo_board, "build_board",
                               side_effect=lambda b, **kw: seen.update(b) or BOARD):
            run("repos", "ssrf", "--kind", "library", "--years", "5", "--limit", "3")
        self.assertEqual(seen["kinds"], ["library"])
        self.assertEqual(seen["years"], 5)
        self.assertEqual(seen["limit"], 3)

    def test_no_kind_asks_for_every_kind(self):
        seen = {}
        with mock.patch.object(repo_board, "build_board",
                               side_effect=lambda b, **kw: seen.update(b) or BOARD):
            run("repos", "ssrf")
        self.assertEqual(seen["kinds"], [])

    def test_refresh_is_the_only_thing_that_spends_a_walk(self):
        for argv, expected in ((["repos", "ssrf"], False),
                               (["repos", "ssrf", "--refresh"], True)):
            with self.subTest(argv=argv):
                with mock.patch.object(repo_board, "build_board",
                                       return_value=BOARD) as built:
                    run(*argv)
                self.assertEqual(built.call_args.kwargs["force"], expected)


class TestTheParserRefusesNonsense(unittest.TestCase):
    def test_an_unknown_ecosystem_is_refused_before_anything_is_fetched(self):
        with mock.patch.object(search_service, "run_search") as ran:
            with self.assertRaises(SystemExit):
                run("search", "bac", "--ecosystem", "not-a-registry")
        ran.assert_not_called()

    def test_an_unknown_kind_is_refused(self):
        with self.assertRaises(SystemExit):
            run("repos", "bac", "--kind", "framework")

    def test_a_command_is_required(self):
        with self.assertRaises(SystemExit):
            run()


if __name__ == "__main__":
    unittest.main()
