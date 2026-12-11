"""What a repository is (modules/repo_kind.py).

The label decides whether a reader treats a bug as reaching them through
their dependencies or only if they run the thing, so a wrong label is worse
than none: every case below is a real repository, with the description and
topics GitHub serves for it.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import unittest

from modules import repo_kind
from modules.repo_kind import APPLICATION, LIBRARY, PLUGIN, UNKNOWN


def kind(repo, description="", topics=(), packages=()):
    return repo_kind.classify(repo, description=description, topics=list(topics),
                              packages=list(packages)).kind


class TestThingsYouDependOn(unittest.TestCase):
    """A framework, an SDK and a client are one kind here: all three arrive
    in your build rather than on your servers."""

    def test_the_author_calls_it_a_library_a_framework_or_an_sdk(self):
        for description in (
            "Apache Camel is an open source integration framework with 350+ connectors",
            "A2A Java SDK",
            "General data-binding package for Jackson",
            "The Simple HTTP toolkit for Kotlin",
            "A client library for talking to the thing",
            "Java wrapper for the popular chat & VOIP service: Discord",
            "A reference implementation of the specification",
            "Appium Java language binding",
            "A fast XML parser",
            "JDBC driver for PostgreSQL",
        ):
            with self.subTest(description=description):
                self.assertEqual(kind("owner/name", description), LIBRARY)

    def test_the_topics_say_so(self):
        for topic in ("library", "framework", "sdk", "api-wrapper", "toolkit", "parser"):
            with self.subTest(topic=topic):
                self.assertEqual(kind("owner/name", topics=[topic]), LIBRARY)

    def test_the_name_says_so_when_nothing_else_does(self):
        for repo in ("aws/aws-sdk", "square/okhttp-client", "acme/thing-api",
                     "nl-portal/nl-portal-backend-libraries"):
            with self.subTest(repo=repo):
                self.assertEqual(kind(repo), LIBRARY)


class TestThingsYouDeploy(unittest.TestCase):
    def test_the_author_calls_it_a_product_you_run(self):
        for description in (
            "An API/Schema registry - stores APIs and Schemas.",
            "Enterprise job scheduling middleware with distributed computing ability.",
            "Advanced manager and monitor for Apache Tomcat",
            "ArcadeDB Multi-Model Database, one DBMS that supports SQL",
            "A web application for tracking invoices",
            "The open source application server for Java",
            "A self-hosted bookmark manager",
            "Apache Kafka, a distributed event streaming platform",
        ):
            with self.subTest(description=description):
                self.assertEqual(kind("owner/name", description), APPLICATION)

    def test_the_topics_say_so(self):
        for topic in ("application-server", "database", "dbms", "control-plane",
                      "job-scheduler", "cms", "self-hosted", "webapp"):
            with self.subTest(topic=topic):
                self.assertEqual(kind("owner/name", topics=[topic]), APPLICATION)


class TestThingsThatExtendSomethingElse(unittest.TestCase):
    def test_the_package_coordinate_settles_it(self):
        """A Jenkins plugin cannot be published under another groupId, so
        this outranks everything the prose claims."""
        self.assertEqual(
            kind("jenkinsci/ldap-plugin",
                 description="The open source application server for Java",
                 packages=["org.jenkins-ci.plugins:ldap"]), PLUGIN)
        self.assertEqual(kind("x/y", packages=["io.jenkins.plugins:something"]), PLUGIN)

    def test_the_author_says_what_it_extends(self):
        for description in ("A macro for rendering UML diagrams",
                            "A plugin for Jenkins that does the thing",
                            "An extension for Grafana",
                            "Add-on for Eclipse"):
            with self.subTest(description=description):
                self.assertEqual(kind("owner/name", description), PLUGIN)

    def test_the_name_says_so(self):
        self.assertEqual(kind("jenkinsci/active-directory-plugin"), PLUGIN)


class TestTheReadingsThatLookObviousAndAreWrong(unittest.TestCase):
    """Both found by running this against 28 real repositories."""

    def test_a_tool_for_building_applications_is_not_an_application(self):
        """Capacitor: "Build cross-platform Native Progressive Web Apps"."""
        self.assertNotEqual(
            kind("ionic-team/capacitor",
                 description="Build cross-platform Native Progressive Web Apps for iOS, Android, and the Web"),
            APPLICATION)
        for description in ("Create web applications quickly",
                            "Develop a platform for your team",
                            "Write apps in Kotlin"):
            with self.subTest(description=description):
                self.assertNotEqual(kind("owner/name", description), APPLICATION)

    def test_cross_platform_is_not_a_platform(self):
        self.assertNotEqual(kind("owner/name", description="A cross-platform thing"), APPLICATION)
        self.assertNotEqual(kind("owner/name", description="Multi-platform support"), APPLICATION)

    def test_applications_it_serves_are_not_what_it_is(self):
        """Keycloak: "Identity and Access Management For Modern Applications
        and Services". The applications are the customers, not the
        product, so this is `unknown` rather than guessed at."""
        self.assertEqual(
            kind("keycloak/keycloak",
                 description="Open Source Identity and Access Management For Modern Applications and Services"),
            UNKNOWN)


class TestWhatItWillNotPretendToKnow(unittest.TestCase):
    def test_a_project_that_says_nothing_says_nothing(self):
        for repo, description, topics in (
            ("liferay/liferay-portal", "", []),
            ("hapifhir/org.hl7.fhir.core", "", ["fhir"]),
            ("geoserver/geoserver", "Official GeoServer repository", ["geoserver", "maps"]),
        ):
            with self.subTest(repo=repo):
                self.assertEqual(kind(repo, description, topics), UNKNOWN)

    def test_the_reason_is_always_given(self):
        for repo, description in (("owner/name", "A framework"), ("owner/name", "")):
            verdict = repo_kind.classify(repo, description=description)
            self.assertTrue(verdict.reason, "a verdict with no evidence behind it")
            self.assertIn(verdict.kind, repo_kind.KINDS)

    def test_the_evidence_is_quoted_so_a_reader_can_disagree_with_it(self):
        verdict = repo_kind.classify("owner/name", description="An integration framework")
        self.assertIn("framework", verdict.reason)
        verdict = repo_kind.classify("owner/name", topics=["sdk"])
        self.assertIn("sdk", verdict.reason)


class TestTheOrderOfEvidence(unittest.TestCase):
    def test_a_package_coordinate_beats_a_topic_beats_prose_beats_a_name(self):
        self.assertEqual(
            kind("acme/thing-sdk", description="A plugin for Jenkins", topics=["database"],
                 packages=["org.jenkins-ci.plugins:x"]), PLUGIN)
        self.assertEqual(
            kind("acme/thing-sdk", description="A plugin for Jenkins", topics=["database"]),
            APPLICATION)
        self.assertEqual(kind("acme/thing-sdk", description="A plugin for Jenkins"), PLUGIN)
        self.assertEqual(kind("acme/thing-sdk"), LIBRARY)


class TestTheFilter(unittest.TestCase):
    def test_what_a_caller_may_ask_to_see(self):
        self.assertEqual(repo_kind.valid_kinds(["library", "plugin"]), ["library", "plugin"])
        self.assertEqual(repo_kind.valid_kinds(["LIBRARY", " library "]), ["library"])
        self.assertEqual(repo_kind.valid_kinds([]), [])
        self.assertEqual(repo_kind.valid_kinds(None), [])

    def test_a_kind_that_does_not_exist_is_refused(self):
        for raw in (["framework"], ["library", "nonsense"], ["app"]):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                repo_kind.valid_kinds(raw)

    def test_something_that_is_not_a_list_is_refused(self):
        for raw in ("library", 3, {"library": True}):
            with self.subTest(raw=raw), self.assertRaises((TypeError, ValueError)):
                repo_kind.valid_kinds(raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
