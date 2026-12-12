"""Building, keeping and re-serving a repository ranking (modules/repo_board.py).

The board is the one answer in this tool that is deliberately stale: it is
built from a walk too slow to repeat per request. What it promises is that
it says how old it is, and that an operator can always ask for today's.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import time
import unittest
from unittest import mock

from pgtest import PgTestCase

from modules import cache, db, ghsa_client as ghsa, repo_board


def advisory(ghsa_id, repo, *, published="2026-06-01T00:00:00Z", cwe="CWE-639",
             severity="high"):
    """A raw GHSA record, as the API sends it."""
    return {
        "ghsa_id": ghsa_id,
        "cve_id": None,
        "summary": "something",
        "description": "",
        "severity": severity,
        "cwes": [{"cwe_id": cwe, "name": "n"}],
        "vulnerabilities": [],
        "references": [],
        "identifiers": [],
        "published_at": published,
        "updated_at": published,
        "source_code_location": f"https://{repo}" if repo else None,
    }


FOUND = [
    advisory("GHSA-a1", "github.com/busy/one"),
    advisory("GHSA-a2", "github.com/busy/one", published="2026-09-01T00:00:00Z"),
    advisory("GHSA-a3", "github.com/busy/one", severity="critical"),
    advisory("GHSA-b1", "github.com/quiet/two"),
    advisory("GHSA-c1", None),                      # names no repository
]


class BoardTestCase(PgTestCase, unittest.TestCase):
    #: What GitHub says about each repository, by name. A test that wants a
    #: kind sets this; the default says nothing, so rows come back unknown.
    facts: dict = {}

    def build(self, body=None, *, found=None, force=False):
        with mock.patch.object(ghsa, "fetch_advisories",
                               return_value=found if found is not None else FOUND) as walk, \
             mock.patch.object(ghsa, "fetch_repo_facts",
                               side_effect=lambda repo: self.facts.get(repo)):
            board = repo_board.build_board(body or {"categories": ["bac"]}, force=force)
        self.walk = walk
        return board


class TestWhatTheBoardSays(BoardTestCase):
    def test_the_repositories_in_order_with_their_counts(self):
        board = self.build()
        self.assertEqual([r["repo"] for r in board["repos"]],
                         ["github.com/busy/one", "github.com/quiet/two"])
        self.assertEqual(board["repos"][0]["advisories"], 3)
        self.assertEqual(board["repos"][0]["worst_severity"], "critical")
        self.assertEqual(board["advisories"], 5, "the count is of advisories walked")
        self.assertEqual(board["total_repos"], 2)

    def test_it_says_how_old_it_is_and_whether_it_was_kept(self):
        fresh = self.build()
        self.assertFalse(fresh["cached"])
        self.assertLess(fresh["age_hours"], 0.1)
        kept = self.build()
        self.assertTrue(kept["cached"], "a second ask rebuilt the board")
        self.assertEqual(self.walk.call_count, 0, "a kept board still walked GHSA")

    def test_the_question_it_answers_comes_back_with_it(self):
        board = self.build({"categories": ["bac"], "ecosystem": "maven", "years": 5})
        self.assertEqual(board["query"], {"categories": ["bac"], "ecosystem": "maven",
                                          "years": 5, "kinds": []})

    def test_the_advisories_it_counted_are_cached_for_the_detail_view(self):
        """A row links to its advisories, and opening one must not need
        another walk."""
        self.build()
        self.assertEqual(sorted(cache.get_advisories(["GHSA-a1", "GHSA-b1"])),
                         ["GHSA-a1", "GHSA-b1"])

    def test_a_row_carries_the_ids_behind_it(self):
        board = self.build()
        self.assertEqual(sorted(board["repos"][0]["advisory_ids"]),
                         ["GHSA-a1", "GHSA-a2", "GHSA-a3"])

    def test_the_limit_cuts_rows_and_says_how_many_there_were(self):
        board = self.build({"categories": ["bac"], "limit": 1})
        self.assertEqual(len(board["repos"]), 1)
        self.assertEqual(board["total_repos"], 2)


class TestKeepingAndRefreshing(BoardTestCase):
    def test_a_refresh_rebuilds_and_replaces(self):
        self.build()
        other = [advisory("GHSA-z1", "github.com/fresh/three")]
        board = self.build(found=other, force=True)
        self.assertEqual(self.walk.call_count, 1)
        self.assertEqual([r["repo"] for r in board["repos"]], ["github.com/fresh/three"])
        self.assertFalse(board["cached"])
        self.assertTrue(self.build()["cached"], "the refreshed board was not kept")

    def test_a_board_past_its_age_rebuilds_itself(self):
        self.build()
        key = repo_board.query_key(["bac"], "any", repo_board.ranking.DEFAULT_YEARS)
        with db.autocommit() as conn:
            conn.execute("UPDATE repo_rankings SET built_at = %s WHERE query_key = %s",
                         (time.time() - repo_board.MAX_AGE_SECONDS - 60, key))
        board = self.build(found=[advisory("GHSA-z1", "github.com/fresh/three")])
        self.assertEqual(self.walk.call_count, 1, "a stale board was served")
        self.assertEqual([r["repo"] for r in board["repos"]], ["github.com/fresh/three"])

    def test_two_questions_are_two_boards(self):
        self.build({"categories": ["bac"]})
        self.build({"categories": ["sqli"]}, found=[advisory("GHSA-s1", "github.com/sql/one")])
        self.assertEqual(self.walk.call_count, 1, "a different question reused a board")
        self.assertEqual([r["repo"] for r in self.build({"categories": ["bac"]})["repos"]],
                         ["github.com/busy/one", "github.com/quiet/two"])

    def test_the_same_question_spelled_two_ways_is_one_board(self):
        self.build({"categories": ["bac", "sqli"]})
        again = self.build({"categories": ["sqli", "bac"]})
        self.assertTrue(again["cached"], "the order of the classes built a second board")

    def test_an_unreachable_github_serves_the_kept_board_and_says_so(self):
        """It is still true about everything up to the day it was built,
        which beats an error page."""
        self.build()
        with mock.patch.object(ghsa, "fetch_advisories",
                               side_effect=ghsa.GhsaError("GitHub answered 503")):
            board = repo_board.build_board({"categories": ["bac"]}, force=True)
        self.assertTrue(board["cached"])
        self.assertEqual(len(board["repos"]), 2)
        self.assertIn("could not be reached", board["warnings"][0])

    def test_an_unreachable_github_with_no_kept_board_is_a_502(self):
        with mock.patch.object(ghsa, "fetch_advisories",
                               side_effect=ghsa.GhsaError("GitHub answered 503")), \
             self.assertRaises(repo_board.BoardError) as caught:
            repo_board.build_board({"categories": ["bac"]})
        self.assertEqual(caught.exception.status, 502)


class TestTheQuestionIsChecked(unittest.TestCase):
    def test_a_board_needs_a_bug_class(self):
        for body in ({}, {"categories": []}, {"categories": "bac"}, {"categories": [1, 2]}):
            with self.subTest(body=body), self.assertRaises(repo_board.BoardError):
                repo_board.parse_board_query(body)

    def test_the_vocabulary_is_the_one_a_search_uses(self):
        categories, ecosystem, years, limit, kinds = repo_board.parse_board_query(
            {"categories": ["bac", "cwe:639"], "ecosystem": "maven", "years": 5,
             "limit": 10, "kinds": ["library"]})
        self.assertEqual(categories, ["bac", "cwe:639"])
        self.assertEqual((ecosystem, years, limit, kinds), ("maven", 5, 10, ["library"]))

    def test_an_ecosystem_nobody_supports_is_refused(self):
        with self.assertRaises(repo_board.BoardError):
            repo_board.parse_board_query({"categories": ["bac"], "ecosystem": "cobol"})

    def test_a_window_and_a_row_count_are_bounded(self):
        for body in ({"years": 0}, {"years": 99}, {"years": "3"}, {"years": True},
                     {"limit": 0}, {"limit": 10_000}, {"limit": "20"}, {"limit": True}):
            with self.subTest(body=body), self.assertRaises(repo_board.BoardError):
                repo_board.parse_board_query({"categories": ["bac"], **body})

    def test_a_whole_number_that_arrived_as_json_is_accepted(self):
        _c, _e, years, limit, _k = repo_board.parse_board_query(
            {"categories": ["bac"], "years": 5.0, "limit": 10.0})
        self.assertEqual((years, limit), (5, 10))

    def test_the_defaults_are_the_documented_ones(self):
        _c, ecosystem, years, limit, kinds = repo_board.parse_board_query({"categories": ["bac"]})
        self.assertEqual((ecosystem, years, limit, kinds),
                         ("any", repo_board.ranking.DEFAULT_YEARS, repo_board.DEFAULT_LIMIT, []))


class TestWhatEachRepositoryIs(BoardTestCase):
    """An SSRF in a library is in every service that depends on it; the
    same bug in a web app is in that app. The board has to say which."""

    def test_each_row_carries_a_kind_and_the_evidence_for_it(self):
        self.facts = {
            "github.com/busy/one": {"description": "An integration framework", "topics": []},
            "github.com/quiet/two": {"description": "A self-hosted dashboard", "topics": []},
        }
        rows = {r["repo"]: r for r in self.build()["repos"]}
        self.assertEqual(rows["github.com/busy/one"]["kind"], "library")
        self.assertIn("framework", rows["github.com/busy/one"]["kind_reason"])
        self.assertEqual(rows["github.com/quiet/two"]["kind"], "application")

    def test_a_repository_github_says_nothing_about_is_unknown(self):
        self.facts = {}
        row = self.build()["repos"][0]
        self.assertEqual(row["kind"], "unknown")
        self.assertTrue(row["kind_reason"])

    def test_the_package_coordinate_is_used_where_there_is_one(self):
        """It is the one piece of evidence an ecosystem enforced."""
        found = [advisory("GHSA-p1", "github.com/jenkinsci/thing")]
        found[0]["vulnerabilities"] = [
            {"package": {"ecosystem": "maven", "name": "org.jenkins-ci.plugins:thing"}}]
        self.facts = {"github.com/jenkinsci/thing": {"description": "", "topics": []}}
        row = self.build(found=found)["repos"][0]
        self.assertEqual(row["kind"], "plugin")
        self.assertIn("org.jenkins-ci.plugins", row["kind_reason"])

    def test_asking_for_one_kind_serves_only_that_kind(self):
        self.facts = {
            "github.com/busy/one": {"description": "An integration framework", "topics": []},
            "github.com/quiet/two": {"description": "A self-hosted dashboard", "topics": []},
        }
        self.build()
        board = self.build({"categories": ["bac"], "kinds": ["library"]})
        self.assertEqual([r["repo"] for r in board["repos"]], ["github.com/busy/one"])
        self.assertEqual(board["total_repos"], 1)
        self.assertEqual(board["total_repos_unfiltered"], 2,
                         "the filter changed what was counted, not just what was shown")
        self.assertEqual(board["query"]["kinds"], ["library"])

    def test_the_filter_does_not_build_a_second_board(self):
        """Keyed on the kinds, "libraries only" and "everything" would be
        two walks of GHSA for one question."""
        self.build()
        again = self.build({"categories": ["bac"], "kinds": ["application"]})
        self.assertTrue(again["cached"], "filtering by kind rebuilt the board")
        self.assertEqual(self.walk.call_count, 0)

    def test_the_filter_cuts_before_the_limit(self):
        """"The 1 library" has to mean one library, not however many of the
        top 1 happened to be one."""
        self.facts = {
            "github.com/busy/one": {"description": "A self-hosted dashboard", "topics": []},
            "github.com/quiet/two": {"description": "An integration framework", "topics": []},
        }
        self.build()
        board = self.build({"categories": ["bac"], "kinds": ["library"], "limit": 1})
        self.assertEqual([r["repo"] for r in board["repos"]], ["github.com/quiet/two"])

    def test_a_kind_nobody_has_is_refused(self):
        with self.assertRaises(repo_board.BoardError):
            repo_board.parse_board_query({"categories": ["bac"], "kinds": ["framework"]})
        with self.assertRaises(repo_board.BoardError):
            repo_board.parse_board_query({"categories": ["bac"], "kinds": "library"})

    def test_rows_past_the_lookup_limit_say_why_they_have_no_kind(self):
        rows = [{"repo": f"github.com/r{n}/x", "advisory_ids": []} for n in range(3)]
        with mock.patch.object(ghsa, "fetch_repo_facts", return_value=None) as looked:
            repo_board.classify_rows(rows, {}, limit=2)
        self.assertEqual(looked.call_count, 2)
        self.assertIn("too far down", rows[2]["kind_reason"])
        self.assertEqual(rows[2]["kind"], "unknown")


class TestTheAiCountCoversEveryClassAsked(unittest.TestCase):
    def test_a_match_in_any_requested_class_counts(self):
        flat = repo_board.aggregate_verdicts({
            "bac": {"GHSA-1": {"is_match": False}, "GHSA-2": {"is_match": True}},
            "sqli": {"GHSA-1": {"is_match": True}},
        })
        self.assertEqual(flat, {"GHSA-1": {"is_match": True}, "GHSA-2": {"is_match": True}})

    def test_an_advisory_no_class_matched_is_still_counted_as_scored(self):
        flat = repo_board.aggregate_verdicts({"bac": {"GHSA-1": {"is_match": False}}})
        self.assertEqual(flat, {"GHSA-1": {"is_match": False}})

    def test_nothing_scored_is_nothing_claimed(self):
        self.assertEqual(repo_board.aggregate_verdicts({}), {})
        self.assertEqual(repo_board.aggregate_verdicts({"bac": {}}), {})


class TestABoardSurvivesLosingItsDatabase(unittest.TestCase):
    """The walk is the expensive part and it needs no database. Losing the
    place the board is kept should cost the caller the cache, not the
    answer, which is what a search already does for its own cache.
    """

    def build_without_a_database(self, error):
        with mock.patch.object(db, "autocommit", side_effect=error), \
             mock.patch.object(ghsa, "fetch_advisories", return_value=FOUND), \
             mock.patch.object(ghsa, "fetch_repo_facts", return_value=None), \
             mock.patch.object(cache, "upsert_advisories", side_effect=error), \
             mock.patch.object(cache, "get_cached_verdicts", side_effect=error):
            return repo_board.build_board({"categories": ["bac"]})

    def test_a_board_is_still_built_when_there_is_no_database_at_all(self):
        board = self.build_without_a_database(
            db.DatabaseNotConfigured("DATABASE_URL is not set"))
        self.assertTrue(board["repos"], "the walk succeeded, so there is a board")
        self.assertFalse(board["cached"])

    def test_a_database_that_breaks_mid_flight_does_not_lose_the_board(self):
        board = self.build_without_a_database(RuntimeError("connection reset"))
        self.assertTrue(board["repos"])

    def test_an_uncached_board_does_not_claim_to_be_older_than_it_is(self):
        """`age_hours` is the one number a reader judges a board by, so an
        unkept board must still say it was built just now."""
        board = self.build_without_a_database(
            db.DatabaseNotConfigured("DATABASE_URL is not set"))
        self.assertLess(board["age_hours"], 0.1, "an unkept board claimed to be stale")

    def test_the_ranking_is_still_a_ranking(self):
        """Losing the cache must not quietly cost the ordering, which is
        the only thing the board is for."""
        board = self.build_without_a_database(
            db.DatabaseNotConfigured("DATABASE_URL is not set"))
        counts = [r["advisories"] for r in board["repos"]]
        self.assertEqual(counts, sorted(counts, reverse=True), board["repos"])

    def test_rows_without_verdicts_say_nothing_was_scored(self):
        """A board built without the verdict table must not read as "the AI
        looked and confirmed none"."""
        board = self.build_without_a_database(RuntimeError("no such table"))
        self.assertTrue(all(r["scored"] == 0 for r in board["repos"]))


class TestABoardKeptBeforeAFactExisted(BoardTestCase):
    """A kept board outlives the code that built it.

    The board is kept for a week, so the week after a fact is added to it
    every question is answered from rows that never carried that fact.
    Filtering on one of those rows answers "none", which reads as "there
    are none of those" rather than "this board predates the question".
    """

    def kept_without_kinds(self):
        """A board in the shape the code wrote before kinds existed."""
        self.build()
        key = repo_board.query_key(["bac"], "any", repo_board.ranking.DEFAULT_YEARS)
        kept = repo_board.read_board(key)
        stripped = [{k: v for k, v in row.items() if k != "kind"} for row in kept["repos"]]
        repo_board.write_board(key, {"categories": ["bac"], "ecosystem": "any",
                                     "years": repo_board.ranking.DEFAULT_YEARS},
                               stripped, kept["advisories"])
        return key

    def test_it_is_rebuilt_rather_than_served(self):
        self.kept_without_kinds()
        board = self.build()
        self.assertFalse(board["cached"], "a board missing a fact was served as current")
        self.assertTrue(all("kind" in row for row in board["repos"]))

    def test_filtering_it_does_not_answer_none(self):
        """The bug this exists for: 0 of 55 repositories, from a board that
        was never asked the question."""
        self.kept_without_kinds()
        board = self.build({"categories": ["bac"], "kinds": ["library"]})
        self.assertFalse(board["cached"])
        self.assertTrue(all("kind" in row for row in board["repos"]))

    def test_a_board_carrying_every_fact_is_still_served_from_what_was_kept(self):
        """The rebuild has to be about the missing fact and nothing else, or
        every board is rebuilt on every request."""
        self.build()
        board = self.build()
        self.assertTrue(board["cached"], "a complete board was rebuilt for no reason")

    def test_it_is_still_better_than_nothing_when_ghsa_is_down(self):
        """An old board is still true about everything up to the day it was
        built, so losing GitHub must not lose it."""
        self.kept_without_kinds()
        with mock.patch.object(ghsa, "fetch_advisories",
                               side_effect=ghsa.GhsaError("rate limited")):
            board = repo_board.build_board({"categories": ["bac"]})
        self.assertTrue(board["repos"], "the kept board was thrown away")
        self.assertTrue(board["cached"])

    def test_a_filter_it_cannot_answer_says_so_rather_than_answering_none(self):
        self.kept_without_kinds()
        with mock.patch.object(ghsa, "fetch_advisories",
                               side_effect=ghsa.GhsaError("rate limited")):
            board = repo_board.build_board({"categories": ["bac"], "kinds": ["library"]})
        self.assertTrue(board["repos"], "a filter it cannot answer emptied the board")
        self.assertIn("cannot be filtered by kind", " ".join(board["warnings"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
