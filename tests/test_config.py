"""The .env loader, and the ordering guarantee the rest of the code relies on.

Run in a subprocess with a scratch copy of the package: the assertion is about
what happens *at import*, and the modules under test are already imported in
this process, so nothing observable would be left to check in-process.
"""

import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import unittest

from modules import config

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestDotenvIsLoadedBeforeConstants(unittest.TestCase):
    """Constants derived at import must see the .env, whatever imports first.

    app.py used to import the modules and only then call load_dotenv(), so
    every import-time constant was computed against an environment the .env had
    not reached. AI_CLASSIFY_WORKERS worked because it is read at call time and
    AI_CLASSIFY_TIMEOUT did not, which is worse than a knob that plainly does
    not exist.
    """

    # A placeholder host that cannot resolve: nothing here may connect.
    DSN = "postgresql://vs:pw@db.example.invalid:5432/vulnsight"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        shutil.copytree(os.path.join(ROOT, "modules"),
                        os.path.join(self.tmp, "modules"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _probe(self, dotenv: str, expression: str,
               prelude: str = "from modules import ai_classifier, cache, config") -> str:
        with open(os.path.join(self.tmp, ".env"), "w", encoding="utf-8") as fh:
            fh.write(dotenv)
        result = subprocess.run(
            [sys.executable, "-c", f"{prelude}\nprint({expression})"],
            cwd=self.tmp, capture_output=True, text=True,
            # A clean environment, so only the .env can be responsible.
            env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": self.tmp},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_import_time_constants_see_the_dotenv(self):
        cases = [
            ("AI_THINKING=on\n", "ai_classifier.THINKING_ENABLED", "True"),
            ("AI_CLASSIFY_TIMEOUT=999\n", "ai_classifier.CLASSIFY_TIMEOUT", "999"),
            ("AI_CLASSIFY_MAX_TOKENS=1234\n",
             "ai_classifier.CLASSIFY_MAX_TOKENS", "1234"),
        ]
        for dotenv, expression, expected in cases:
            with self.subTest(setting=dotenv.strip()):
                self.assertEqual(self._probe(dotenv, expression), expected)

    def test_the_database_url_comes_from_the_dotenv(self):
        """DATABASE_URL usually exists only in .env. db.py imports config so
        the file is loaded before anything asks which database to use, even
        when db is the first module imported."""
        self.assertEqual(
            self._probe(f"DATABASE_URL={self.DSN}\n", "db.database_url()",
                        prelude="from modules import db"),
            self.DSN,
        )

    def test_a_test_run_never_sees_the_dotenv_database(self):
        """The .env DATABASE_URL is usually production, and load_dotenv runs
        at import, before any test can intervene. Under a runner db.py must
        ignore it, or one suite run truncates the production tables."""
        self.assertEqual(
            self._probe(f"DATABASE_URL={self.DSN}\n", "repr(db.database_url())",
                        prelude="import unittest\nfrom modules import db"),
            "''",
        )

    def test_the_app_import_chain_does_not_look_like_a_test_run(self):
        """The guard above keys off `unittest` being imported. A dependency
        that imports it at module load would make production silently ignore
        DATABASE_URL and refuse to start with "not set"."""
        shutil.copy(os.path.join(ROOT, "app.py"), self.tmp)
        self.assertEqual(
            self._probe(f"DATABASE_URL={self.DSN}\n",
                        "'unittest' in sys.modules or 'pytest' in sys.modules",
                        prelude="import sys\nimport app\nfrom modules import admin"),
            "False",
        )

    def test_a_real_environment_variable_still_wins(self):
        """load_dotenv uses setdefault; the .env is a default, not an override."""
        with open(os.path.join(self.tmp, ".env"), "w", encoding="utf-8") as fh:
            fh.write("AI_CLASSIFY_TIMEOUT=999\n")
        result = subprocess.run(
            [sys.executable, "-c",
             "from modules import ai_classifier\nprint(ai_classifier.CLASSIFY_TIMEOUT)"],
            cwd=self.tmp, capture_output=True, text=True,
            env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": self.tmp,
                 "AI_CLASSIFY_TIMEOUT": "7"},
        )
        self.assertEqual(result.stdout.strip(), "7", result.stderr)


class TestLoadDotenvParsing(unittest.TestCase):
    def test_comments_blanks_and_quotes(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write('# a comment\n\nA="quoted"\nB=plain\nC=\nno_equals_here\n')
            path = fh.name
        try:
            for key in ("A", "B", "C"):
                os.environ.pop(key, None)
            config.load_dotenv(path)
            self.assertEqual(os.environ.get("A"), "quoted")
            self.assertEqual(os.environ.get("B"), "plain")
            self.assertEqual(os.environ.get("C"), "")
        finally:
            for key in ("A", "B", "C"):
                os.environ.pop(key, None)
            os.unlink(path)

    def test_a_missing_file_is_not_an_error(self):
        """Running without a .env is the normal case, not a failure."""
        config.load_dotenv("/nonexistent/.env")   # must not raise


class TestDotenvQuirks(unittest.TestCase):
    """A .env written to be `source`d is a normal thing to hand this tool."""

    def _load(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".env")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(body)
            saved = {k: os.environ.get(k)
                     for k in ("VS_PLAIN", "VS_EXPORTED", "VS_SPACED")}
            for key in saved:
                os.environ.pop(key, None)
            try:
                config.load_dotenv(path)
                return {k: os.environ.get(k) for k in saved}
            finally:
                for key, value in saved.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value

    def test_an_exported_line_sets_the_variable_it_names(self):
        """`export FOO=bar` used to set a variable literally named
        "export FOO", which nothing reads -- the setting silently did not
        apply, with no warning."""
        loaded = self._load("export VS_EXPORTED=yes\nVS_PLAIN=ok\n")
        self.assertEqual(loaded["VS_EXPORTED"], "yes")
        self.assertEqual(loaded["VS_PLAIN"], "ok")

    def test_a_key_that_is_not_an_identifier_is_skipped(self):
        loaded = self._load("not a key = value\nVS_PLAIN=ok\n")
        self.assertEqual(loaded["VS_PLAIN"], "ok")
        # The guard itself, not just "the other key still loaded". Deleting
        # `if not key.isidentifier(): continue` left this green -- and
        # _load restores only VS_* names, so the bad key would stay in
        # os.environ for the rest of the run.
        self.assertNotIn("not a key", loaded)
        self.assertNotIn("not a key", os.environ)

