"""Which repository an advisory is about (modules/repos.py).

A ranking is only as good as this: two spellings of one project split a row
in half, and a page that is not a repository invents one.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import unittest

from modules import ghsa_client, repos
from samples import SAMPLE


class TestReadingAForgeUrl(unittest.TestCase):
    def test_a_repository_url_in_the_shapes_they_arrive_in(self):
        for url in ("https://github.com/openremote/openremote",
                    "http://github.com/openremote/openremote",
                    "github.com/openremote/openremote",
                    "https://github.com/openremote/openremote/",
                    "https://github.com/openremote/openremote.git",
                    "https://www.github.com/openremote/openremote",
                    "https://github.com/openremote/openremote/tree/master/manager",
                    "https://github.com/openremote/openremote/commit/9fad55e",
                    "https://github.com/openremote/openremote/security/advisories/GHSA-h3m5",
                    "https://github.com/openremote/openremote?tab=readme",
                    "https://github.com/openremote/openremote#install"):
            with self.subTest(url=url):
                self.assertEqual(repos.parse_repo_url(url), "github.com/openremote/openremote")

    def test_one_project_is_one_row_however_it_is_spelled(self):
        """Forges treat these names case-insensitively, and a ranking that
        split OpenRemote from openremote would halve its own count."""
        self.assertEqual(repos.parse_repo_url("https://github.com/OpenRemote/OpenRemote"),
                         repos.parse_repo_url("https://github.com/openremote/openremote"))

    def test_the_other_forges(self):
        for url, expected in (
            ("https://gitlab.com/group/project", "gitlab.com/group/project"),
            ("https://bitbucket.org/team/repo", "bitbucket.org/team/repo"),
            ("https://codeberg.org/owner/thing", "codeberg.org/owner/thing"),
        ):
            with self.subTest(url=url):
                self.assertEqual(repos.parse_repo_url(url), expected)

    def test_a_forge_page_that_is_not_a_repository(self):
        """`github.com/advisories/GHSA-x` is in nearly every record's
        references; read as a repository it would top every ranking."""
        for url in ("https://github.com/advisories/GHSA-h3m5-97jq-qjrf",
                    "https://github.com/security/advisories",
                    "https://github.com/search?q=idor",
                    "https://github.com/blog/something",
                    "https://github.com/orgs/openremote",
                    "https://github.com/openremote"):
            with self.subTest(url=url):
                self.assertIsNone(repos.parse_repo_url(url))

    def test_somewhere_that_is_not_a_forge(self):
        for url in ("https://nvd.nist.gov/vuln/detail/CVE-2026-56120",
                    "https://www.vulncheck.com/advisories/openremote-idor",
                    "https://example.test/owner/name",
                    "https://evil.test/github.com/owner/name",
                    "mailto:security@example.test",
                    "", "   ", None, 42, ["https://github.com/a/b"]):
            with self.subTest(url=url):
                self.assertIsNone(repos.parse_repo_url(url))

    def test_a_lookalike_host_is_not_the_forge(self):
        """`github.com.evil.test` ends in a different registrable domain."""
        for url in ("https://github.com.evil.test/owner/name",
                    "https://notgithub.com/owner/name",
                    "https://github.company.com/owner/name"):
            with self.subTest(url=url):
                self.assertIsNone(repos.parse_repo_url(url))


class TestTheRepositoryAnAdvisoryIsAbout(unittest.TestCase):
    def test_what_the_publisher_said_wins_over_what_is_inferred(self):
        """A reference can point at a fork, a write-up's own repository, or
        the reporter's proof of concept."""
        advisory = {
            "source_repo": "https://github.com/openremote/openremote",
            "references": ["https://github.com/someone/writeups",
                           "https://github.com/another/poc"],
        }
        self.assertEqual(repos.repo_of(advisory), "github.com/openremote/openremote")

    def test_the_references_are_the_fallback_in_their_own_order(self):
        advisory = {"references": ["https://nvd.nist.gov/vuln/detail/CVE-1",
                                   "https://github.com/advisories/GHSA-x",
                                   "https://github.com/openremote/openremote/commit/9fad",
                                   "https://github.com/someone/else"]}
        self.assertEqual(repos.repo_of(advisory), "github.com/openremote/openremote")

    def test_an_unusable_stated_repo_falls_through_rather_than_failing(self):
        advisory = {"source_repo": "https://example.test/not/a/forge",
                    "references": ["https://github.com/openremote/openremote"]}
        self.assertEqual(repos.repo_of(advisory), "github.com/openremote/openremote")

    def test_an_advisory_that_names_no_repository_says_so(self):
        for advisory in ({}, {"references": []}, {"source_repo": None, "references": None},
                         {"references": ["https://nvd.nist.gov/vuln/detail/CVE-1"]}):
            with self.subTest(advisory=advisory):
                self.assertIsNone(repos.repo_of(advisory))


class TestTheFieldSurvivesNormalisation(unittest.TestCase):
    """The ranking counts normalised records, not raw ones."""

    def test_a_ghsa_record_carries_what_github_stated(self):
        raw = dict(SAMPLE, source_code_location="https://github.com/openremote/openremote")
        record = ghsa_client.normalize(raw)
        self.assertEqual(record["source_repo"], "https://github.com/openremote/openremote")
        self.assertEqual(repos.repo_of(record), "github.com/openremote/openremote")

    def test_an_advisory_github_left_blank_still_normalises(self):
        record = ghsa_client.normalize(SAMPLE)
        self.assertIn("source_repo", record, "the field is absent, not empty")
        self.assertIsNone(record["source_repo"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
