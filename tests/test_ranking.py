"""Repositories ranked by how often a bug class comes back (modules/ranking.py).

The order is the whole product here: a board read top-down is a list of
targets, so what sits at rank 1, and why, is the contract.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import unittest
from datetime import datetime, timezone

from modules import ranking

NOW = datetime(2026, 12, 11, tzinfo=timezone.utc)


def record(repo="github.com/acme/thing", *, published="2026-06-01T00:00:00Z",
           severity="high", cwes=("CWE-639",), advisory_id=None, **extra):
    return {
        "advisory_id": advisory_id or f"GHSA-{abs(hash((repo, published))) % 10**6}",
        "source_repo": f"https://{repo}" if repo else None,
        "published_at": published,
        "severity": severity,
        "cwes": list(cwes),
        **extra,
    }


def names(rows):
    return [r["repo"] for r in rows]


class TestWhatSitsAtRankOne(unittest.TestCase):
    def test_the_repository_the_class_came_back_in_most(self):
        rows = ranking.rank_repos(
            [record("github.com/a/one") for _ in range(3)]
            + [record("github.com/b/two") for _ in range(7)]
            + [record("github.com/c/three")],
            now=NOW)
        self.assertEqual(names(rows), ["github.com/b/two", "github.com/a/one", "github.com/c/three"])
        self.assertEqual([r["advisories"] for r in rows], [7, 3, 1])

    def test_a_tie_goes_to_the_one_that_happened_most_recently(self):
        """Between two projects with the same count, the live one is the
        better target."""
        # Named so that sorting by name would put the stale one first: with
        # "live" and "old" the alphabet agreed with recency, and the test
        # passed with the tie-break removed.
        rows = ranking.rank_repos([
            record("github.com/aaa/stale", published="2024-02-01T00:00:00Z"),
            record("github.com/aaa/stale", published="2024-03-01T00:00:00Z"),
            record("github.com/zzz/live", published="2026-11-02T00:00:00Z"),
            record("github.com/zzz/live", published="2025-01-01T00:00:00Z"),
        ], now=NOW)
        self.assertEqual(names(rows), ["github.com/zzz/live", "github.com/aaa/stale"])
        self.assertEqual(rows[0]["last_published"], "2026-11-02")

    def test_severity_is_reported_and_not_ranked_on(self):
        """One critical in an abandoned project is not a better target than
        five highs in one still shipping, and a board that put it first
        would say the opposite."""
        rows = ranking.rank_repos(
            [record("github.com/quiet/one", severity="critical")]
            + [record("github.com/busy/two", severity="high") for _ in range(5)],
            now=NOW)
        self.assertEqual(names(rows)[0], "github.com/busy/two")
        self.assertEqual(rows[0]["worst_severity"], "high")
        self.assertEqual(rows[1]["worst_severity"], "critical")

    def test_the_worst_severity_is_the_worst_of_them_not_the_last_seen(self):
        rows = ranking.rank_repos([
            record(severity="low"), record(severity="critical"), record(severity="medium"),
        ], now=NOW)
        self.assertEqual(rows[0]["worst_severity"], "critical")

    def test_a_severity_nobody_recognises_does_not_outrank_a_real_one(self):
        rows = ranking.rank_repos(
            [record(severity="wat"), record(severity="medium")], now=NOW)
        self.assertEqual(rows[0]["worst_severity"], "medium")


class TestTheWindow(unittest.TestCase):
    def test_what_fell_out_of_the_window_is_not_counted(self):
        rows = ranking.rank_repos([
            record(published="2019-01-01T00:00:00Z"),
            record(published="2026-01-01T00:00:00Z"),
        ], years=3, now=NOW)
        self.assertEqual(rows[0]["advisories"], 1)
        self.assertEqual(rows[0]["last_published"], "2026-01-01")

    def test_a_wider_window_reaches_further_back(self):
        old = [record(published="2019-01-01T00:00:00Z")]
        self.assertEqual(ranking.rank_repos(old, years=3, now=NOW), [])
        self.assertEqual(ranking.rank_repos(old, years=10, now=NOW)[0]["advisories"], 1)

    def test_the_default_is_three_years(self):
        self.assertEqual(ranking.DEFAULT_YEARS, 3)
        self.assertEqual(ranking.window_start(ranking.DEFAULT_YEARS, NOW).year, 2023)

    def test_a_window_the_caller_invented_is_refused(self):
        for years in (0, -1, 21, 1.5, "3", True, None):
            with self.subTest(years=years), self.assertRaises(ValueError):
                ranking.window_start(years, NOW)

    def test_an_unreadable_date_is_counted_but_dates_nothing(self):
        """Dropping it would undercount a project; trusting it would date
        one to 1970."""
        rows = ranking.rank_repos([
            record(published="whenever"), record(published=None), record(published=""),
        ], now=NOW)
        self.assertEqual(rows[0]["advisories"], 3)
        self.assertIsNone(rows[0]["last_published"])

    def test_dates_in_the_shapes_the_sources_send_them(self):
        for published in ("2026-06-01T00:00:00Z", "2026-06-01T00:00:00+00:00",
                          "2026-06-01T00:00:00", "2026-06-01"):
            with self.subTest(published=published):
                rows = ranking.rank_repos([record(published=published)], now=NOW)
                self.assertEqual(rows[0]["last_published"], "2026-06-01")

    def test_an_undated_repository_sorts_after_a_dated_one_on_a_tie(self):
        rows = ranking.rank_repos([
            record("github.com/undated/one", published=None),
            record("github.com/dated/two", published="2020-01-01T00:00:00Z"),
        ], years=10, now=NOW)
        self.assertEqual(names(rows), ["github.com/dated/two", "github.com/undated/one"])


class TestWhatEachRowCarries(unittest.TestCase):
    def test_a_row_links_to_the_repository_and_names_its_advisories(self):
        rows = ranking.rank_repos([record(advisory_id="GHSA-aaaa"),
                                   record(advisory_id="GHSA-bbbb")], now=NOW)
        self.assertEqual(rows[0]["url"], "https://github.com/acme/thing")
        self.assertEqual(sorted(rows[0]["advisory_ids"]), ["GHSA-aaaa", "GHSA-bbbb"])

    def test_the_cwes_that_earned_their_place_only(self):
        rows = ranking.rank_repos(
            [record(cwes=["CWE-639"]) for _ in range(5)]
            + [record(cwes=["CWE-862"]) for _ in range(3)]
            + [record(cwes=["CWE-285"]) for _ in range(2)]
            + [record(cwes=["CWE-284"])],
            now=NOW)
        self.assertEqual(rows[0]["top_cwes"], ["639", "862", "285"])

    def test_the_ai_count_says_how_many_were_looked_at(self):
        """0 of 0 rather than implying the model disagreed."""
        records = [record(advisory_id=f"GHSA-{n}") for n in range(4)]
        verdicts = {"GHSA-0": {"is_match": True}, "GHSA-1": {"is_match": True},
                    "GHSA-2": {"is_match": False}}
        rows = ranking.rank_repos(records, verdicts=verdicts, now=NOW)
        self.assertEqual((rows[0]["confirmed"], rows[0]["scored"]), (2, 3))
        unscored = ranking.rank_repos(records, now=NOW)
        self.assertEqual((unscored[0]["confirmed"], unscored[0]["scored"]), (0, 0))


class TestWhatIsNotRanked(unittest.TestCase):
    def test_a_record_naming_no_repository_is_left_out(self):
        """An "unknown" row would top every board."""
        rows = ranking.rank_repos([
            record(repo=None, references=[]),
            record(repo=None, references=["https://nvd.nist.gov/vuln/detail/CVE-1"]),
            record("github.com/acme/thing"),
        ], now=NOW)
        self.assertEqual(names(rows), ["github.com/acme/thing"])

    def test_nothing_in_nothing_out(self):
        self.assertEqual(ranking.rank_repos([], now=NOW), [])

    def test_a_limit_cuts_the_board_without_reordering_it(self):
        records = [record(f"github.com/r{n}/x") for n in range(5)
                   for _ in range(5 - n)]
        self.assertEqual(names(ranking.rank_repos(records, limit=2, now=NOW)),
                         ["github.com/r0/x", "github.com/r1/x"])

    def test_the_same_project_spelled_two_ways_is_one_row(self):
        rows = ranking.rank_repos([record("github.com/OpenRemote/OpenRemote"),
                                   record("github.com/openremote/openremote")], now=NOW)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["advisories"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
