"""The deployment surface: Dockerfile, compose, entrypoint, run.sh, Vercel.

These four files were never part of the six dimension reviews -- those were
organised by subsystem (HTTP layer, search pipeline, source clients, AI
classifier, taxonomy, frontend), and the files that decide how the app is
actually launched belong to none of them. They are also the most
security-relevant files in the repo after `modules/security.py`: they choose
the bind address, the user, the database the app trusts with every piece of
state, and what else is in an image that holds a GitHub token.
"""

import ast
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Placeholder values for subprocesses. Each one gets a minimal environment:
# this process's os.environ holds whatever the developer's .env put there,
# which is usually the production DATABASE_URL.
FAKE_DSN = "postgresql://vs:pw@db.example.invalid:5432/vulnsight"


def _read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
        return handle.read()


def _read_directives(name):
    """The file with its comment lines removed.

    Every one of these checks is about what the file *does*. Grepping the
    raw text keeps catching the comment that explains the defect being
    guarded against -- which reads as the defect still being present.
    """
    return "\n".join(line for line in _read(name).splitlines()
                      if not line.lstrip().startswith("#"))


def _compose_service(name):
    """One service's block of docker-compose.yml, comments dropped.

    No YAML parser ships with the app, so this reads the block by its
    indentation; `test_compose_accepts_the_file` has compose itself parse it.
    """
    lines = _read_directives("docker-compose.yml").splitlines()
    header = f"  {name}:"
    if header not in lines:
        raise AssertionError(f"docker-compose.yml has no `{name}` service")
    block = []
    for line in lines[lines.index(header) + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= 2:
            break
        block.append(line)
    return "\n".join(block)


def _minimal_env(**extra):
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"), **extra}


def _have_compose():
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "compose", "version"], capture_output=True,
                              timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


class TestTheImageAndItsBind(unittest.TestCase):
    def test_compose_publishes_to_loopback_only(self):
        """Sign-in is mandatory, so a wider bind exposes a sign-in page, not
        the operator's credentials. Loopback is still the default every doc
        promises, and the login rate limit should not be the only thing
        between the LAN and a password guess unless the operator chose that."""
        ports = re.findall(r'^\s*-\s*"([^"]+)"', _compose_service("vulnsight"), re.M)
        self.assertTrue(ports, "no published ports found")
        for mapping in ports:
            self.assertTrue(
                mapping.startswith("127.0.0.1:"),
                f"published port {mapping!r} is not loopback-only")

    def test_the_database_is_not_published(self):
        """The bundled Postgres has a well-known password and holds password
        hashes and encrypted AI keys. The app reaches it over the compose
        network; nothing on the host needs to."""
        self.assertNotRegex(_compose_service("db"), r"^\s*ports:", re.M)

    def test_the_container_runs_as_a_non_root_user(self):
        dockerfile = _read("Dockerfile")
        users = re.findall(r"^USER\s+(\S+)", dockerfile, re.M)
        self.assertTrue(users, "the image never drops root")
        self.assertNotIn("root", users)
        self.assertEqual(users[-1], "vulnsight")

    def test_the_build_tool_is_not_left_in_the_shipped_image(self):
        """curl exists only to fetch the gh keyring at build time. An image
        that holds a GitHub token should not also ship a general-purpose
        HTTP client."""
        dockerfile = _read("Dockerfile")
        self.assertIn("apt-get purge -y --auto-remove curl", dockerfile)


class TestComposeRunsItsOwnDatabase(unittest.TestCase):
    """All state lives in PostgreSQL, so a stock `docker compose up` has to
    bring one up, wait for it, and point the app at it."""

    def test_the_db_service_is_postgres_18_with_its_data_on_a_named_volume(self):
        """The image major and the mount path change together: the 18 images
        keep PGDATA in a versioned directory under /var/lib/postgresql, so a
        mount at the pre-18 path would leave the data in an anonymous volume
        that the next `docker compose down` throws away."""
        db = _compose_service("db")
        self.assertRegex(db, r"image:\s*postgres:18-alpine\b")
        self.assertRegex(db, r"(?m)^\s*-\s*vulnsight-pg:/var/lib/postgresql\s*$")
        self.assertRegex(_read_directives("docker-compose.yml"),
                         r"(?m)^volumes:\n\s+vulnsight-pg:")

    def test_the_db_reports_healthy_only_once_it_accepts_connections(self):
        self.assertRegex(_compose_service("db"),
                         r"healthcheck:\s*\n\s*test:.*pg_isready")

    def test_the_app_waits_for_a_healthy_database(self):
        """Plain `depends_on: [db]` waits only for the container to start.
        create_app() migrates on boot, so the app would crash-loop through
        Postgres's first-run initialisation."""
        self.assertRegex(
            _compose_service("vulnsight"),
            r"depends_on:\s*\n\s+db:\s*\n\s+condition:\s*service_healthy")

    def test_database_url_defaults_to_the_db_service_and_stays_overridable(self):
        """Overridable, so a hosted database is one line in .env. The default
        must use the credentials the db service is created with, or a stock
        `docker compose up` fails authentication."""
        match = re.search(
            r"DATABASE_URL:\s*\$\{DATABASE_URL:-postgresql://([^:]+):([^@]+)"
            r"@db:5432/([^}\s]+)\}",
            _compose_service("vulnsight"))
        self.assertIsNotNone(match, "DATABASE_URL does not default to the db service")
        assert match is not None
        db = _compose_service("db")
        for env_name, value in zip(("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"),
                                   match.groups()):
            with self.subTest(setting=env_name):
                self.assertRegex(db, rf"(?m)^\s*{env_name}:\s*{re.escape(value)}\s*$")

    @unittest.skipUnless(_have_compose(), "docker compose not installed")
    def test_compose_accepts_the_file(self):
        """The checks above read text; compose is the only real parser. Run
        in an empty directory so no .env -- and no real DATABASE_URL -- is
        interpolated into the model."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "docker-compose.yml")
            shutil.copy(os.path.join(ROOT, "docker-compose.yml"), path)
            proc = subprocess.run(
                ["docker", "compose", "-f", path, "config", "--format", "json"],
                cwd=tmp, env=_minimal_env(), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        model = json.loads(proc.stdout)
        app = model["services"]["vulnsight"]
        self.assertEqual(app["environment"]["DATABASE_URL"],
                         "postgresql://vulnsight:vulnsight@db:5432/vulnsight")
        self.assertEqual(app["depends_on"]["db"]["condition"], "service_healthy")
        self.assertTrue(all(p.get("host_ip") == "127.0.0.1" for p in app["ports"]))
        self.assertNotIn("ports", model["services"]["db"])

    @unittest.skipUnless(_have_compose(), "docker compose not installed")
    def test_the_secret_variables_reach_the_container(self):
        """The comment promised DATABASE_URL_FILE and VULNSIGHT_SECRET_KEY_FILE
        "work the same way" as GH_TOKEN_FILE, but neither was in
        `environment:`, so a value set in the shell never reached the
        entrypoint that reads it."""
        passed = {"DATABASE_URL_FILE": "/run/secrets/dsn",
                  "VULNSIGHT_SECRET_KEY": "from-the-shell",
                  "VULNSIGHT_SECRET_KEY_FILE": "/run/secrets/key"}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "docker-compose.yml")
            shutil.copy(os.path.join(ROOT, "docker-compose.yml"), path)
            proc = subprocess.run(
                ["docker", "compose", "-f", path, "config", "--format", "json"],
                cwd=tmp, env=_minimal_env(**passed), capture_output=True, text=True,
                timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        environment = json.loads(proc.stdout)["services"]["vulnsight"]["environment"]
        for name, value in passed.items():
            with self.subTest(variable=name):
                self.assertEqual(environment.get(name), value)

    def test_every_secret_the_entrypoint_reads_from_a_file_is_passed_through(self):
        """Read from the file, so it also holds where compose is not installed."""
        service = _compose_service("vulnsight")
        for name in ("GH_TOKEN_FILE", "DATABASE_URL_FILE",
                     "VULNSIGHT_SECRET_KEY", "VULNSIGHT_SECRET_KEY_FILE"):
            with self.subTest(variable=name):
                self.assertRegex(service, rf"(?m)^\s+{name}:\s*\$\{{{name}:-\}}\s*$")


class TestTheEntrypointAndLauncher(unittest.TestCase):
    def test_both_shell_scripts_fail_fast(self):
        """Without `set -e` a failed migration or pip install is a warning
        and the server starts anyway, in a state nobody chose."""
        for name in ("docker-entrypoint.sh", "run.sh"):
            with self.subTest(script=name):
                head = _read(name).splitlines()[:5]
                self.assertTrue(
                    # `set -u` alone matched the old pattern, so a script
                    # that does not fail fast passed a test named for it.
                    any(re.match(r"set -[a-z]*e", line.strip()) for line in head),
                    f"{name} does not set -e")

    def test_the_entrypoint_execs_rather_than_forking(self):
        """`exec "$@"` makes gunicorn PID 1's child-of-record, so docker
        stop reaches it. A plain call leaves the shell holding the signal."""
        self.assertIn('exec "$@"', _read("docker-entrypoint.sh"))

    def test_run_sh_protects_a_dotenv_it_finds(self):
        """.env holds the database URL and the GitHub and AI tokens."""
        self.assertIn("chmod 600 .env", _read("run.sh"))

    @unittest.skipUnless(
        subprocess.run(["sh", "-c", "command -v sh"],
                       capture_output=True).returncode == 0,
        "no POSIX shell")
    def test_the_shell_scripts_parse(self):
        """Nothing else executes these in CI, so a syntax error ships."""
        for name, shell in (("docker-entrypoint.sh", "sh"), ("run.sh", "bash")):
            with self.subTest(script=name):
                proc = subprocess.run([shell, "-n", os.path.join(ROOT, name)],
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual(proc.returncode, 0,
                                 f"{name} does not parse:\n{proc.stderr}")


class TestTheEntrypointNeedsADatabase(unittest.TestCase):
    """The real entrypoint, run with `sh`. GH_TOKEN is set so it never
    shells out to `gh`, and the "server" is a one-line command that records
    what it was started with."""

    def _run(self, tmp, **env):
        marker = os.path.join(tmp, "started")
        command = ('printf "%s|%s" "${DATABASE_URL:-}" "${VULNSIGHT_SECRET_KEY:-}" > '
                   f'"{marker}"')
        proc = subprocess.run(
            ["sh", os.path.join(ROOT, "docker-entrypoint.sh"), "sh", "-c", command],
            cwd=tmp, env=_minimal_env(GH_TOKEN="dummy", **env),
            capture_output=True, text=True, timeout=30)
        started = None
        if os.path.exists(marker):
            with open(marker, encoding="utf-8") as fh:
                started = fh.read()
        return proc, started

    def test_it_refuses_to_start_without_a_database_url(self):
        """Booting without one fails later, inside gunicorn, as a traceback
        per worker. Saying so before exec is the readable version."""
        with tempfile.TemporaryDirectory() as tmp:
            proc, started = self._run(tmp)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("DATABASE_URL is not set", proc.stdout + proc.stderr)
        self.assertIsNone(started, "the server was started anyway")

    def test_database_url_and_secret_key_can_come_from_files(self):
        """Both are credentials: the URL carries the database password, the
        key decrypts every stored AI key. Neither should have to sit in
        `environment`, where `docker inspect` shows it."""
        with tempfile.TemporaryDirectory() as tmp:
            dsn_file = os.path.join(tmp, "dsn")
            key_file = os.path.join(tmp, "key")
            # Trailing newlines, as `echo value > file` writes them; a DSN
            # with "\n" on the end is not a DSN libpq will parse.
            with open(dsn_file, "w", encoding="utf-8") as fh:
                fh.write(FAKE_DSN + "\n")
            with open(key_file, "w", encoding="utf-8") as fh:
                fh.write("not-a-real-key\n")
            proc, started = self._run(tmp, DATABASE_URL_FILE=dsn_file,
                                      VULNSIGHT_SECRET_KEY_FILE=key_file)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(started, f"{FAKE_DSN}|not-a-real-key")
        output = proc.stdout + proc.stderr
        self.assertIn("DATABASE_URL: loaded from a file", output)
        self.assertNotIn(FAKE_DSN, output, "the entrypoint echoed the DSN")
        self.assertNotIn("not-a-real-key", output, "the entrypoint echoed the key")

    def test_a_secret_file_wins_over_the_plain_variable(self):
        """compose always sets DATABASE_URL (to its own db service), so a
        DATABASE_URL_FILE only works if the entrypoint lets the file win."""
        other = "postgresql://from:file@db.example.invalid:5432/other"
        with tempfile.TemporaryDirectory() as tmp:
            dsn_file = os.path.join(tmp, "dsn")
            with open(dsn_file, "w", encoding="utf-8") as fh:
                fh.write(other + "\n")
            proc, started = self._run(tmp, DATABASE_URL=FAKE_DSN, DATABASE_URL_FILE=dsn_file,
                                      VULNSIGHT_SECRET_KEY="", VULNSIGHT_SECRET_KEY_FILE="")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(started, f"{other}|")

    def test_an_unreadable_secret_file_stops_the_container(self):
        """Falling through would start the app with no credential and a
        confusing failure several minutes later."""
        with tempfile.TemporaryDirectory() as tmp:
            proc, started = self._run(
                tmp, DATABASE_URL=FAKE_DSN,
                VULNSIGHT_SECRET_KEY_FILE=os.path.join(tmp, "missing"))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cannot be read", proc.stdout + proc.stderr)
        self.assertIsNone(started)


class TestBothPagesHaveTheSameHead(unittest.TestCase):
    """Everything that is a property of "a VulnSight page" rather than of
    one page has to be on every rendered template, or the newest one quietly
    degrades -- which is what happened: index.html got a favicon and
    apidocs.html did not, so every first load of /api/docs logged a 404."""

    TEMPLATES = tuple(sorted(
        os.path.join("templates", name)
        for name in os.listdir(os.path.join(ROOT, "templates"))
        if name.endswith(".html")))

    def test_the_sign_in_page_is_one_of_them(self):
        """Sign-in is the first page every visitor sees now."""
        self.assertIn(os.path.join("templates", "login.html"), self.TEMPLATES)
        self.assertGreaterEqual(len(self.TEMPLATES), 3)

    def test_every_page_declares_an_icon(self):
        for name in self.TEMPLATES:
            with self.subTest(template=name):
                self.assertIn('rel="icon"', _read(name),
                              f"{name} leaves the browser to guess /favicon.ico")

    def test_every_page_declares_charset_viewport_and_theme(self):
        for name in self.TEMPLATES:
            source = _read(name)
            for needle in ('charset="utf-8"', 'name="viewport"', 'name="theme-color"'):
                with self.subTest(template=name, meta=needle):
                    self.assertIn(needle, source)

    def test_every_indexable_page_has_a_description(self):
        # A noindex page (sign-in) is never shown in a result list, so a
        # description there would be text nobody reads.
        for name in self.TEMPLATES:
            source = _read(name)
            if re.search(r'name="robots"\s+content="[^"]*noindex', source):
                continue
            with self.subTest(template=name):
                self.assertIn('name="description"', source)

    def test_every_page_declares_a_language(self):
        for name in self.TEMPLATES:
            with self.subTest(template=name):
                self.assertIn('<html lang="en"', _read(name))

    def test_the_icon_they_reference_exists(self):
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "static", "favicon.svg")))


class TestEveryKnobIsDocumented(unittest.TestCase):
    """`tests/test_docs.py` checks that every documented env var exists in
    the code. It never checked the other direction, so a new knob could ship
    read-by-the-code and documented nowhere."""

    _NAMES = (r"VULNSIGHT_[A-Z_]+|AI_[A-Z_]+|NVD_API_KEY|GH_TOKEN|GITHUB_TOKEN"
              r"|CVE_AI_PROVIDER|MAX_REQUEST_BYTES|DATABASE_URL")

    def _env_vars_in_code(self):
        source = _read("app.py")
        modules = os.path.join(ROOT, "modules")
        for name in sorted(os.listdir(modules)):
            if name.endswith(".py"):
                source += _read(os.path.join("modules", name))
        # os.environ.get("X") / os.environ["X"] / env_int("X", ...)
        return set(re.findall(
            r'(?:environ\.get\(|environ\[|env_int\(|env_float\(|env_flag\(|getenv\()'
            r'\s*["\'](' + self._NAMES + r')["\']', source))

    def test_every_env_var_the_code_reads_is_documented(self):
        documented = set()
        for name in ("docs/configuration.md", ".env.example", "README.md"):
            documented |= set(re.findall(self._NAMES, _read(name)))
        undocumented = sorted(self._env_vars_in_code() - documented)
        self.assertEqual(
            undocumented, [],
            f"the code reads these and no doc mentions them: {undocumented}")

    def test_the_required_settings_are_in_the_env_example(self):
        """The scan above cannot see VULNSIGHT_SECRET_KEY: crypto.py reads it
        through a constant. Both settings are required, and .env.example is
        what an operator copies, so both have to be there -- with the command
        that generates the key."""
        example = _read(".env.example")
        self.assertIn("DATABASE_URL", example)
        self.assertIn("VULNSIGHT_SECRET_KEY", example)
        self.assertIn("modules.admin secret-key", example)

    def test_the_first_account_is_documented_where_a_deploy_starts(self):
        """Sign-in is mandatory, so a fresh deploy is a locked door until an
        account exists. The command has to be where the operator looks
        first, not only in docs/."""
        for name in (".env.example", "docker-compose.yml"):
            with self.subTest(file=name):
                self.assertIn("modules.admin user add", _read(name))


class TestVercelFindsTheApp(unittest.TestCase):
    """Vercel's Python runtime reads the source rather than importing it: it
    walks app.py, index.py, server.py, main.py, wsgi.py and asgi.py, then the
    same names under src/, app/ and api/, and serves the first file that binds
    `app` or `application` at the top level -- by assignment, annotated
    assignment, def or `from ... import` -- or defines a class `handler`. A
    deploy failed with FLASK_ENTRYPOINT_NOT_FOUND because no file did.
    `_binds_app` is that rule, from vercel/vercel's python-analysis crate."""

    NAMES = ("app", "index", "server", "main", "wsgi", "asgi")
    DIRS = ("", "src", "app", "api")
    BOUND = ("app", "application")

    def _binds_app(self, relpath):
        for node in ast.parse(_read(relpath)).body:
            if isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id in self.BOUND for t in node.targets):
                return True
            if (isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
                    and node.target.id in self.BOUND):
                return True
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in self.BOUND:
                return True
            if isinstance(node, ast.ImportFrom) and any(
                    (alias.asname or alias.name) in self.BOUND for alias in node.names):
                return True
            if isinstance(node, ast.ClassDef) and node.name.lower() == "handler":
                return True
        return False

    def test_the_file_vercel_serves_is_wsgi_py(self):
        served = next((path for path in (os.path.join(d, f"{n}.py") for d in self.DIRS for n in self.NAMES)
                       if os.path.isfile(os.path.join(ROOT, path)) and self._binds_app(path)), None)
        self.assertEqual(served, "wsgi.py")

    def test_app_py_binds_no_app_so_importing_it_builds_nothing(self):
        """A top-level app in app.py would win the search, and would be built
        -- a database connection and a migration run -- by every import of
        app.py, the test suite's included."""
        self.assertFalse(self._binds_app("app.py"))

    def test_wsgi_builds_the_app_with_the_factory(self):
        assigns = [n for n in ast.parse(_read("wsgi.py")).body if isinstance(n, ast.Assign)]
        self.assertEqual(len(assigns), 1)
        call = assigns[0].value
        self.assertIsInstance(call, ast.Call)
        assert isinstance(call, ast.Call)
        self.assertEqual(getattr(call.func, "id", None), "create_app")
        self.assertEqual((call.args, call.keywords), ([], []))


class TestTheVercelConfig(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(_read("vercel.json"))
        self.function = self.config["functions"]["wsgi.py"]
        self.excluded = self.function["excludeFiles"].strip("{}").split(",")

    def test_every_function_it_configures_exists(self):
        for name in self.config["functions"]:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, name)), name)

    def test_the_bundle_keeps_what_the_app_reads_and_drops_the_rest(self):
        for kept in ("app.py", "wsgi.py", "requirements.txt", "modules/db.py", "modules/cwe_catalog.py",
                     "templates/index.html", "templates/login.html", "static/app.js", "static/style.css"):
            self.assertFalse(any(fnmatch.fnmatch(kept, glob) for glob in self.excluded), kept)
        for dropped in ("tests/test_app.py", "docs/operations.md", "tools/revert_checks.py",
                        "node_modules/eslint/package.json", "modules/__pycache__/db.cpython-312.pyc"):
            self.assertTrue(any(fnmatch.fnmatch(dropped, glob) for glob in self.excluded), dropped)

    def test_it_runs_in_one_region_within_the_hobby_duration_limit(self):
        """Every page makes several round trips to the database, so the
        function belongs in the one region nearest it, and 300 seconds is the
        most a Hobby project may ask for."""
        self.assertEqual(len(self.config["regions"]), 1)
        self.assertLessEqual(self.function["maxDuration"], 300)

    def test_the_vercel_settings_are_documented(self):
        doc = _read("docs/operations.md")
        for name in ("wsgi.py", "vercel.json", "DATABASE_URL", "VULNSIGHT_SECRET_KEY",
                     "VULNSIGHT_TRUST_PROXY", "VULNSIGHT_SECURE_COOKIES", self.config["regions"][0]):
            self.assertIn(name, doc.split("## Vercel", 1)[1].split("\n## ", 1)[0], name)


class TestTheImageDoesNotTrustItsOwnRuntimeUser(unittest.TestCase):
    """`chown -R vulnsight:vulnsight /app /data` made the application source
    writable by the account the app runs as. The app imports from /app, so
    any file-write primitive -- a traversal in a report path, an archive
    extraction -- became persistent code execution that survives a restart.
    Now that every piece of state is in PostgreSQL, nothing in the image
    needs to be writable by that account at all."""

    def test_app_is_not_chowned_to_the_runtime_user(self):
        self.assertNotRegex(
            _read_directives("Dockerfile"),
            r"chown\s+-R\s+vulnsight:vulnsight[^\n]*\s/app",
            "/app is writable by the user the app runs as")

    def test_app_is_owned_by_root(self):
        self.assertRegex(_read_directives("Dockerfile"), r"chown\s+-R\s+root:root\s+/app")

    def test_group_and_other_write_are_stripped_from_app(self):
        self.assertIn("chmod -R go-w /app", _read_directives("Dockerfile"))

    def test_the_image_keeps_no_local_state(self):
        """A VOLUME makes `docker run` create an anonymous volume each time,
        and any state written there diverges per container -- the exact
        split PostgreSQL replaced. The data-dir knob is gone with it."""
        dockerfile = _read_directives("Dockerfile")
        self.assertNotRegex(dockerfile, r"(?m)^VOLUME\b")
        self.assertNotIn("/data", dockerfile)
        self.assertNotIn("VULNSIGHT_DATA_DIR", dockerfile)
        self.assertNotIn("VULNSIGHT_DATA_DIR", _read_directives("docker-compose.yml"))

    def test_the_gh_apt_source_is_not_left_in_the_image(self):
        """The keyring and the sources.list entry exist to install gh at
        build time. Leaving them means the shipped image carries an extra
        third-party apt source it never uses again."""
        dockerfile = _read("Dockerfile")
        self.assertRegex(dockerfile, r"rm -f /etc/apt/sources\.list\.d/github-cli\.list")


class TestDependenciesArePinnedExactly(unittest.TestCase):
    """A range plus Docker layer caching ships a stale wheel forever: the
    `pip install` layer is keyed on requirements.txt, which never changes,
    so a rebuild after a security release installs nothing new. Two builds
    from one commit were also not reproducible."""

    def _requirements(self):
        return [line.strip() for line in _read("requirements.txt").splitlines()
                if line.strip() and not line.strip().startswith("#")]

    def test_every_requirement_is_an_exact_version(self):
        for line in self._requirements():
            with self.subTest(requirement=line):
                self.assertRegex(
                    line, r"^[A-Za-z0-9_.\-]+(\[[A-Za-z0-9_,.\-]+\])?==[0-9][^,]*$",
                    "pin this exactly; a range cannot invalidate the layer")
                self.assertNotIn(">", line)
                self.assertNotIn("<", line)

    def test_the_storage_and_crypto_dependencies_are_pinned(self):
        """`psycopg[binary]`, not bare `psycopg`: the slim image has no
        libpq, and bare psycopg cannot load without one. cryptography is the
        AES-GCM for stored AI keys; the standard library has no AEAD."""
        names = {line.partition("==")[0] for line in self._requirements()}
        for name in ("psycopg[binary]", "psycopg-pool", "cryptography"):
            with self.subTest(requirement=name):
                self.assertIn(name, names)

    def test_gunicorn_is_pinned_too(self):
        self.assertRegex(_read("Dockerfile"), r'"gunicorn==[0-9]')


class TestCredentialsNeedNotLiveInTheEnvironment(unittest.TestCase):
    """A value in `environment` is visible in `docker inspect`, in
    /proc/1/environ, in a crash dump and in `docker compose config` -- the
    last being the first thing anyone pastes into a bug report. The
    entrypoint accepts the *_FILE form for every credential instead."""

    def test_the_entrypoint_reads_every_credential_from_a_file_if_asked(self):
        # The loop's own list: DATABASE_URL also appears in the "not set"
        # check further down, so a substring test passed with it missing here.
        match = re.search(r"for var in ([^;]+); do", _read("docker-entrypoint.sh"))
        self.assertIsNotNone(match, "the *_FILE loop is gone")
        assert match is not None
        loop_vars = set(match.group(1).replace("\\", " ").split())
        for var in ("GH_TOKEN", "GITHUB_TOKEN", "NVD_API_KEY", "AI_TOKEN",
                    "VULNSIGHT_API_TOKEN", "DATABASE_URL", "VULNSIGHT_SECRET_KEY"):
            with self.subTest(var=var):
                self.assertIn(var, loop_vars)

    def test_the_secret_value_is_never_echoed(self):
        entrypoint = _read_directives("docker-entrypoint.sh")
        for line in entrypoint.splitlines():
            stripped = line.strip()
            if not stripped.startswith("echo"):
                continue
            with self.subTest(line=stripped[:60]):
                self.assertNotIn("$(cat", stripped)

    def test_the_image_still_declares_a_healthcheck_of_its_own(self):
        """compose has one; `docker run` does not read compose. Both must
        probe a route that answers without a session, or the container
        reports unhealthy forever now that sign-in is mandatory."""
        dockerfile = _read("Dockerfile")
        self.assertIn("HEALTHCHECK", dockerfile)
        self.assertIn("/api/meta", dockerfile[dockerfile.index("HEALTHCHECK"):])
        self.assertIn("/api/meta", _compose_service("vulnsight"))


class TestTheLauncherRefusesAReadableDotEnv(unittest.TestCase):
    """`chmod 600 .env 2>/dev/null || true` defeated the `set -e` above it,
    discarded the error and never checked the result -- so the server could
    start with a world-readable credentials file and say nothing."""

    def test_the_chmod_is_not_swallowed(self):
        self.assertNotIn("chmod 600 .env 2>/dev/null || true",
                         _read_directives("run.sh"))

    def test_the_check_runs_before_the_slow_work(self):
        """Finding out after a minute of `pip install` is a minute spent
        with the tokens still readable."""
        directives = _read_directives("run.sh")
        self.assertLess(directives.index("if [ -f .env ]"),
                        directives.index("pip install"))

    def test_it_verifies_the_resulting_mode(self):
        run_sh = _read("run.sh")
        self.assertRegex(run_sh, r"stat .*\.env")
        self.assertRegex(run_sh, r"600\|400")

    def _run_launcher(self, mode, dotenv="GH_TOKEN=xxx\n", migrate_exit=0):
        """The real script, against a real .env at *mode*.

        Copied into a scratch directory because run.sh does
        `cd "$(dirname "$0")"` -- pointing cwd at a temp dir is not enough,
        it would read this repo's own .env. A stub .venv skips the
        bootstrap, and a chmod shim lets the mode under test survive to the
        check, which is the state an operator reaches when .env is owned by
        someone else. pip, gh and python are shims too; python appends its
        arguments to python.log instead of migrating or serving anything.
        """
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(os.path.join(ROOT, "run.sh"), os.path.join(tmp, "run.sh"))
            os.makedirs(os.path.join(tmp, ".venv", "bin"))
            with open(os.path.join(tmp, ".venv", "bin", "activate"), "w") as fh:
                fh.write("# stub\n")
            env_path = os.path.join(tmp, ".env")
            with open(env_path, "w", encoding="utf-8") as fh:
                fh.write(dotenv)
            os.chmod(env_path, mode)
            shim = os.path.join(tmp, "bin")
            os.makedirs(shim)
            log = os.path.join(tmp, "python.log")
            shims = {
                "chmod": "exit 0",
                # pip must not actually run; the mode check is meant to come first.
                "pip": "echo PIP-RAN; exit 0",
                "gh": "exit 0",
                "python": (f'echo "$*" >> "{log}"\n'
                           f'case "$*" in *migrate*) exit {migrate_exit};; esac\nexit 0'),
            }
            for name, body in shims.items():
                path = os.path.join(shim, name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(f"#!/bin/sh\n{body}\n")
                os.chmod(path, 0o755)
            proc = subprocess.run(
                ["bash", os.path.join(tmp, "run.sh")], cwd=tmp,
                env=_minimal_env(PATH=shim + os.pathsep + os.environ.get("PATH", "")),
                capture_output=True, text=True, timeout=120)
            calls = []
            if os.path.exists(log):
                with open(log, encoding="utf-8") as fh:
                    calls = fh.read().splitlines()
            return proc, calls

    def test_a_group_readable_dotenv_stops_the_launcher(self):
        proc, _calls = self._run_launcher(0o644)
        output = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0,
                            "the launcher started with a readable .env")
        self.assertIn("Refusing to start", output)
        self.assertNotIn("PIP-RAN", output,
                         "it did a minute of work before checking")

    def test_no_database_url_stops_the_launcher_before_anything_runs(self):
        proc, calls = self._run_launcher(0o600, dotenv="GH_TOKEN=xxx\n")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("DATABASE_URL is not set", proc.stdout + proc.stderr)
        self.assertEqual(calls, [], "it migrated or served without a database")

    def test_it_migrates_and_only_then_serves(self):
        proc, calls = self._run_launcher(0o600, dotenv=f"DATABASE_URL={FAKE_DSN}\n")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(calls, ["-m modules.admin migrate", "app.py"])

    def test_it_accepts_every_line_the_app_reads(self):
        """modules/config.py takes `export DATABASE_URL=...`, blanks around
        `=` and a quoted value; the launcher's `^DATABASE_URL=.` refused
        them and stopped a setup the app itself would have run."""
        for line in (f"export DATABASE_URL={FAKE_DSN}",
                     f'  DATABASE_URL = "{FAKE_DSN}"',
                     f"export DATABASE_URL='{FAKE_DSN}'"):
            with self.subTest(line=line):
                proc, calls = self._run_launcher(0o600, dotenv=f"GH_TOKEN=x\n{line}\n")
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertEqual(calls, ["-m modules.admin migrate", "app.py"])

    def test_it_refuses_every_line_the_app_reads_as_unset(self):
        """`DATABASE_URL=""` passed `^DATABASE_URL=.`; the app strips the
        quotes and has no database."""
        for line in ('DATABASE_URL=""', "DATABASE_URL=", f"# DATABASE_URL={FAKE_DSN}",
                     "DATABASE_URL_FILE=/run/secrets/dsn"):
            with self.subTest(line=line):
                proc, calls = self._run_launcher(0o600, dotenv=f"{line}\n")
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("DATABASE_URL is not set", proc.stdout + proc.stderr)
                self.assertEqual(calls, [])

    def test_a_failed_migration_does_not_start_the_server(self):
        """A server on a schema it does not expect fails per request, with
        errors that point everywhere but the migration."""
        proc, calls = self._run_launcher(0o600, dotenv=f"DATABASE_URL={FAKE_DSN}\n",
                                         migrate_exit=1)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(calls, ["-m modules.admin migrate"])


if __name__ == "__main__":
    unittest.main()
