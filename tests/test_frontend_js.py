"""The frontend's checks, run as part of the Python suite.

Two halves. The toolchain half runs what `npm run check` runs -- the Node
unit tests in tests/frontend/, the strict type-check of the sources and of
those tests, ESLint, Stylelint and the build-drift check -- and fails with
the tool's own output. It skips only when Node or node_modules is absent,
as on the Python-only service image.

The static half holds design rules no linter expresses, read straight from
frontend/styles/app.css, templates/index.html and login.html, and
frontend/src. Each test's docstring names the bug it exists to stop coming
back.
"""

import os
import re
import shutil
import subprocess
import sys
import unittest
from typing import NamedTuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

STATIC_DIR = os.path.join(ROOT, "static")
SRC_DIR = os.path.join(ROOT, "frontend", "src")
APP_CSS = os.path.join(ROOT, "frontend", "styles", "app.css")
APIDOCS_CSS = os.path.join(STATIC_DIR, "apidocs.css")
BUILD_SCRIPT = os.path.join(ROOT, "frontend", "build.mjs")
# The two pages built from app.css. apidocs.html is a standalone page with
# its own sheet, held only to the rules that name apidocs.css.
TEMPLATES = tuple(os.path.join(ROOT, "templates", name)
                  for name in ("index.html", "login.html"))

NODE = shutil.which("node") or ""
NPM = shutil.which("npm") or ""


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _sources() -> dict[str, str]:
    """frontend/src/*.ts by file name."""
    return {name: _read(os.path.join(SRC_DIR, name))
            for name in sorted(os.listdir(SRC_DIR)) if name.endswith(".ts")}


def _markup() -> dict[str, str]:
    """Every file that emits markup: the two templates and the TypeScript."""
    files = {os.path.basename(path): _read(path) for path in TEMPLATES}
    files.update(_sources())
    return files


# --- A small CSS reader -------------------------------------------------------


class Block(NamedTuple):
    """One `{...}` block: the headers enclosing it (outermost first, its own
    last) and its own declarations, nested blocks excluded."""

    path: tuple[str, ...]
    body: str

    @property
    def header(self) -> str:
        return self.path[-1]

    @property
    def selectors(self) -> list[str]:
        return [s.strip() for s in self.header.split(",") if s.strip()]

    def declarations(self) -> list[tuple[str, str]]:
        pairs = []
        for decl in self.body.split(";"):
            prop, sep, value = decl.partition(":")
            if sep and prop.strip():
                pairs.append((prop.strip().lower(), value.strip()))
        return pairs


def _strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def _blocks(css: str) -> list[Block]:
    """Every block in a sheet. Enough CSS for these rules: comments are
    stripped, and neither sheet puts a brace or semicolon inside a string."""
    css = _strip_comments(css)
    blocks: list[Block] = []
    stack: list[tuple[str, list[str]]] = []
    buf = ""
    for char in css:
        if char == "{":
            stack.append((buf.strip(), []))
            buf = ""
        elif char == "}":
            if not stack:
                raise AssertionError("unbalanced braces")
            header, body = stack.pop()
            body.append(buf)
            blocks.append(Block((*(h for h, _ in stack), header), "".join(body)))
            buf = ""
        elif char == ";":
            if stack:
                stack[-1][1].append(buf + ";")
            buf = ""  # a top-level @import or @source
        else:
            buf += char
    if stack:
        raise AssertionError(f"unclosed block: {stack[-1][0]!r}")
    return blocks


def _style_rules(css: str) -> list[Block]:
    """Blocks whose header is a selector, outside @keyframes and @font-face."""
    return [b for b in _blocks(css)
            if not b.header.startswith("@")
            and not any(h.startswith(("@keyframes", "@font-face")) for h in b.path[:-1])]


def _theme(css: str) -> str:
    """The body of the plain `@theme` block (not `@theme inline`)."""
    bodies = [b.body for b in _blocks(css) if b.path == ("@theme",)]
    if len(bodies) != 1:
        raise AssertionError(f"expected one @theme block, found {len(bodies)}")
    return bodies[0]


# --- Class names in the markup ---------------------------------------------------


def _class_tokens(text: str) -> list[str]:
    """Every class token in `class="..."` attributes. Template and TypeScript
    interpolations are dropped, keeping only the quoted literals inside them
    (`${a.withdrawn_at ? ' is-dim' : ''}`, `{{ 'dot-ok' if ok else 'dot-bad' }}`)."""
    tokens: list[str] = []
    for value in re.findall(r'class="([^"]*)"', text):
        literals: list[str] = []
        previous = None
        while previous != value:
            previous = value
            for inner in re.findall(r"\$\{([^{}]*)\}", value):
                literals += re.findall(r"'([^']*)'", inner)
            value = re.sub(r"\$\{[^{}]*\}", " ", value)
        for inner in re.findall(r"\{\{(.*?)\}\}", value):
            literals += re.findall(r"'([^']*)'", inner)
        value = re.sub(r"\{\{.*?\}\}|\{%.*?%\}", " ", value)
        tokens += value.split()
        for literal in literals:
            tokens += literal.split()
    return tokens


def _utility(token: str) -> str:
    """A class token without its variants: `split:grid-cols-[a:b]` -> `grid-cols-[a:b]`."""
    depth = 0
    start = 0
    for i, char in enumerate(token):
        if char in "[(":
            depth += 1
        elif char in "])":
            depth -= 1
        elif char == ":" and depth == 0:
            start = i + 1
    return token[start:].lstrip("!-")


def _unescape_selector(name: str) -> str:
    name = re.sub(r"\\([0-9a-fA-F]{1,6})\s?", lambda m: chr(int(m.group(1), 16)), name)
    return re.sub(r"\\(.)", r"\1", name)


# =============================================================================
# The toolchain
# =============================================================================


def _toolchain_missing() -> str:
    if not NODE:
        return "node is not installed"
    if not NPM:
        return "npm is not installed"
    if not os.path.isdir(os.path.join(ROOT, "node_modules", ".bin")):
        return "node_modules is missing: run `npm ci` first"
    return ""


def _excerpt(output: str, limit: int = 20000) -> str:
    """The part of a long run worth reading: TAP's `not ok` blocks and its
    summary, or else the tail."""
    if len(output) <= limit:
        return output
    lines = output.splitlines()
    keep: list[str] = []
    inside = False
    for line in lines:
        if line.lstrip().startswith("not ok"):
            inside = True
        if inside or line.startswith("# "):
            keep.append(line)
        if inside and line.strip() == "...":
            inside = False
    text = "\n".join(keep)
    return text[-limit:] if text.strip() else output[-limit:]


@unittest.skipIf(_toolchain_missing(), _toolchain_missing() or "toolchain present")
class TestTheFrontendToolchain(unittest.TestCase):
    """Each check `npm run check` makes, so the Python suite cannot pass with
    a frontend that does not build, type-check, lint or test clean."""

    def _run(self, label: str, *argv: str, timeout: int = 300) -> str:
        proc = subprocess.run(list(argv), cwd=ROOT, capture_output=True, text=True,
                              timeout=timeout, check=False)
        output = proc.stdout + proc.stderr
        if proc.returncode != 0:
            self.fail(f"`{label}` exited {proc.returncode}:\n{_excerpt(output)}")
        return output

    def test_the_unit_tests_pass(self):
        """`npm test` used to be `node --test tests/frontend/`, which Node 22
        reads as a module path and fails on before running anything; and a
        glob that matched nothing would pass with zero tests. So the count
        is checked as well as the exit code."""
        output = self._run("npm test", NPM, "test")
        ran = re.search(r"^# tests (\d+)$", output, re.M)
        self.assertIsNotNone(ran, f"no TAP summary in the output:\n{_excerpt(output)}")
        assert ran is not None
        self.assertGreater(int(ran.group(1)), 0, "npm test ran no tests")
        self.assertRegex(output, r"(?m)^# fail 0$")

    def test_the_sources_type_check(self):
        self._run("npm run typecheck", NPM, "run", "typecheck")

    def test_the_unit_tests_type_check(self):
        """Node strips the types from tests/frontend without checking them,
        so a test calling a changed signature with stale arguments would
        still run. The first run of this check found `.map(textContent)`
        passing each array index as textContent's separator argument."""
        tsc = os.path.join(ROOT, "node_modules", "typescript", "bin", "tsc")
        self._run("tsc -p tests/frontend/tsconfig.json", NODE, tsc,
                  "-p", os.path.join("tests", "frontend", "tsconfig.json"))

    def test_eslint_is_clean(self):
        self._run("npm run lint", NPM, "run", "lint")

    def test_stylelint_is_clean(self):
        self._run("npm run lint:css", NPM, "run", "lint:css")

    def test_the_committed_build_matches_the_sources(self):
        """static/app.js and static/style.css are committed so the service
        never needs Node; this is what stops them drifting from frontend/."""
        self._run("node frontend/build.mjs --check", NODE, BUILD_SCRIPT, "--check")

    def test_the_shipped_javascript_parses(self):
        """The bundle is what the browser runs, whatever the sources say."""
        self._run("node --check static/app.js", NODE, "--check",
                  os.path.join(STATIC_DIR, "app.js"), timeout=60)


# =============================================================================
# The built files
# =============================================================================


class TestTheBuiltFiles(unittest.TestCase):

    def test_app_js_is_the_generated_bundle_in_one_scope(self):
        """The hand-written file had no wrapper: ~79 functions and all of its
        state were true globals, and `let AI = {}` collided with the
        browser's own `AI`. esbuild's IIFE keeps everything in one scope, and
        the banner tells the next person not to edit the output."""
        banner = re.search(r"const BANNER = '([^']+)';", _read(BUILD_SCRIPT))
        self.assertIsNotNone(banner, "build.mjs no longer declares BANNER")
        assert banner is not None
        source = _read(os.path.join(STATIC_DIR, "app.js"))
        lines = source.splitlines()
        self.assertEqual(lines[0], banner.group(1).replace("\\`", "`"))
        self.assertEqual(lines[1:3], ['"use strict";', "(() => {"], "the IIFE wrapper is gone")
        self.assertTrue(source.rstrip().endswith("})();"), "the IIFE is not closed at the end")

    def test_the_fonts_are_exactly_the_ones_the_build_copies(self):
        """`build.mjs --check` compares the files a fresh build writes, so a
        font the build stopped listing stays committed -- and preloaded --
        forever without failing it. Every font is also a face in app.css,
        and every preload names one that exists."""
        listed = set(re.findall(r"\['@fontsource-variable/[\w-]+', '([\w.-]+\.woff2)'\]",
                                _read(BUILD_SCRIPT)))
        self.assertEqual(len(listed), 5, "build.mjs FONTS changed shape")
        shipped = set(os.listdir(os.path.join(STATIC_DIR, "fonts")))
        self.assertEqual(shipped, listed, "static/fonts/ differs from build.mjs FONTS")
        faces = set(re.findall(r'url\("/static/fonts/([\w.-]+)"\)', _read(APP_CSS)))
        self.assertEqual(faces, listed, "an @font-face and the shipped fonts disagree")
        for path in TEMPLATES:
            for font in re.findall(r"filename='fonts/([\w.-]+)'", _read(path)):
                with self.subTest(template=os.path.basename(path), font=font):
                    self.assertIn(font, listed, "preloads a font that is not shipped")

    def test_the_global_hidden_rule_is_present(self):
        """Every [hidden] in this app is hidden by one declaration. The UA
        stylesheet's `[hidden] { display: none }` loses to any class that
        sets display -- .combo-list, .sheet and .detail-pane all do -- and
        without the !important rule the CWE popup stays painted with
        hidden=true on it."""
        pattern = r"\[hidden\]\s*\{[^}]*display:\s*none\s*!important"
        self.assertRegex(_strip_comments(_read(APP_CSS)), pattern, "app.css lost it")
        self.assertRegex(_read(os.path.join(STATIC_DIR, "style.css")), pattern,
                         "the built sheet lost it")


# =============================================================================
# Colour
# =============================================================================


LIGHT = ":root"
SYSTEM_DARK = ':root:not([data-theme="light"])'
CHOSEN_DARK = ':root[data-theme="dark"]'
TOKEN_BLOCKS = (LIGHT, SYSTEM_DARK, CHOSEN_DARK)

HEX = re.compile(r"(?<![\w&])#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{3,4})(?![\w-])")
COLOUR_FUNCTION = re.compile(r"\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(")
NAMED_COLOUR = re.compile(r"\b(?:white|black|red|green|blue|gr[ae]y|orange|yellow|purple|pink|"
                          r"silver|navy|maroon|teal|olive|lime|aqua|fuchsia)\b", re.I)


def _token_block(css: str, selector: str) -> dict[str, str]:
    found = [b for b in _blocks(css) if b.header == selector]
    if len(found) != 1:
        raise AssertionError(f"expected one {selector} block, found {len(found)}")
    return dict(found[0].declarations())


class TestColourIsATokenRule(unittest.TestCase):
    """Structure is monochrome and the only hues are severity and the AI's
    verdict, so every colour on the page has to be one of a dozen named
    roles. That holds only while colour values live in one place."""

    def test_colour_literals_appear_only_in_the_token_blocks(self):
        css = _read(APP_CSS)
        for block in _blocks(css):
            if block.header in TOKEN_BLOCKS:
                continue
            for prop, value in block.declarations():
                with self.subTest(rule=block.header, prop=prop):
                    self.assertIsNone(HEX.search(value), f"a hex colour: {value}")
                    self.assertIsNone(COLOUR_FUNCTION.search(value), f"a colour function: {value}")
                    self.assertIsNone(NAMED_COLOUR.search(value), f"a named colour: {value}")

    def test_the_two_dark_themes_are_the_same_theme(self):
        """Following the system and choosing dark are the same palette, and
        CSS makes it be written twice: once under the media query, once under
        the attribute. An edit to one copy is a bug only a dark-mode user
        with the toggle in one particular state ever sees."""
        css = _read(APP_CSS)
        system, chosen = _token_block(css, SYSTEM_DARK), _token_block(css, CHOSEN_DARK)
        self.assertEqual(system, chosen, "the system and chosen dark themes differ")
        self.assertEqual(set(system), set(_token_block(css, LIGHT)),
                         "the dark theme does not restate exactly the light tokens")
        system_block = next(b for b in _blocks(css) if b.header == SYSTEM_DARK)
        self.assertEqual(system_block.path[0], "@media (prefers-color-scheme: dark)")

    def test_every_token_is_declared_and_used(self):
        """A var() naming a token that does not exist is silently its
        initial value; a token nobody references is a decision nobody made."""
        css = _strip_comments(_read(APP_CSS))
        declared = {name[len("--vs-"):] for name in _token_block(css, LIGHT) if name.startswith("--vs-")}
        used = set(re.findall(r"var\(--vs-([\w-]+)", css))
        self.assertEqual(sorted(used - declared), [], "referenced but never declared")
        self.assertEqual(sorted(declared - used), [], "declared but never used")

    def test_no_colour_in_the_templates_or_the_typescript(self):
        """The one literal colour HTML needs is <meta name="theme-color">,
        which cannot read a custom property. main.ts rewrites it from
        --vs-ground when the theme changes, so the literal is the first
        paint's value and must be the light ground."""
        ground = _token_block(_read(APP_CSS), LIGHT)["--vs-ground"]
        for name, text in _markup().items():
            for meta in re.findall(r'<meta name="theme-color" content="([^"]+)">', text):
                with self.subTest(file=name, meta=meta):
                    self.assertEqual(meta.lower(), ground.lower(), "theme-color is not --vs-ground")
            text = re.sub(r'<meta name="theme-color" content="[^"]+">', "", text)
            with self.subTest(file=name):
                self.assertEqual(HEX.findall(text), [], "a hex colour outside app.css")
                self.assertIsNone(COLOUR_FUNCTION.search(text), "a colour function outside app.css")


# =============================================================================
# Tailwind
# =============================================================================


class TestTailwindIsHeldToTheTokens(unittest.TestCase):
    """app.css clears Tailwind's palette, type scale, radii and shadows, so a
    utility can only name a value the file defines. The clear has two ways
    to fail quietly: a class naming a cleared value generates nothing, and an
    arbitrary value generates whatever it says."""

    # Classes with no rule on purpose: main.ts finds the element by them.
    JS_HOOKS = {
        "export-menu": "the Export <details>, closed when the results clear",
        "nvd-hint": "the line under the NVD source that says what it costs",
        "taxonomy-item": "a class in the More filters list, hidden by its filter",
    }
    # Neither styled nor queried, and so dead; listed so this test can name it
    # without failing on it. Remove the class from the markup, then from here.
    KNOWN_DEAD = {"cwe-finder"}

    def test_the_default_theme_is_cleared(self):
        theme = _theme(_read(APP_CSS))
        for namespace in ("color", "font", "text", "radius", "shadow"):
            with self.subTest(namespace=namespace):
                self.assertRegex(theme, rf"--{namespace}-\*:\s*initial",
                                 f"Tailwind's default --{namespace}-* values are back")
        built = _read(os.path.join(STATIC_DIR, "style.css"))
        palette = re.findall(r"--color-(?:red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|"
                             r"blue|indigo|violet|purple|fuchsia|pink|rose|slate|gray|zinc|"
                             r"neutral|stone)-\d+", built)
        self.assertEqual(palette, [], "the built sheet carries Tailwind's palette")
        self.assertIsNone(re.search(r"--text-(?:xs|sm|base|lg|\d?xl):", built),
                          "the built sheet carries Tailwind's type scale")

    def test_no_arbitrary_value_routes_around_a_token(self):
        """`text-[13px]`, `bg-[#fff]` or `rounded-[3px]` builds fine and
        reintroduces exactly the hand-set values the clear exists to stop.
        Arbitrary layout values -- a measure in ch, a grid track -- are not
        tokens and stay allowed."""
        tokened = re.compile(
            r"^(?:text|bg|border(?:-[xytrbl])?|outline|ring|fill|stroke|decoration|accent|"
            r"caret|placeholder|divide|from|via|to|shadow|inset-shadow|drop-shadow|"
            r"rounded(?:-[a-z]{1,2})?|font|leading|tracking)-[\[(]")
        for name, text in _markup().items():
            with self.subTest(file=name):
                bad = [t for t in _class_tokens(text) if tokened.match(_utility(t))]
                self.assertEqual(bad, [], "an arbitrary value where a token belongs")

    def test_every_class_in_the_markup_is_styled_or_a_hook(self):
        """With the default scale cleared, `text-sm`, `rounded-lg` or
        `bg-gray-100` generates no CSS at all, and a typo like `text-mutd`
        is equally silent. So every class the templates and the TypeScript
        emit must select something in the built sheet, or be a named hook."""
        built = _read(os.path.join(STATIC_DIR, "style.css"))
        styled = {_unescape_selector(m) for m in
                  re.findall(r"\.((?:\\[0-9a-fA-F]{1,6}\s?|\\.|[\w-])+)", built)}
        allowed = styled | set(self.JS_HOOKS) | self.KNOWN_DEAD
        for name, text in _markup().items():
            with self.subTest(file=name):
                missing = sorted({t for t in _class_tokens(text) if t not in allowed})
                self.assertEqual(missing, [], "classes that style nothing and no script reads")

    def test_every_hook_is_queried(self):
        """The hook list is an assertion too: a hook nothing queries is dead."""
        sources = "\n".join(_sources().values())
        for hook in self.JS_HOOKS:
            with self.subTest(hook=hook):
                self.assertIn(f".{hook}", sources, "no script queries this hook")


# =============================================================================
# Type, radius, and no inline style
# =============================================================================


class TestTheScales(unittest.TestCase):

    def _steps(self) -> dict[str, float]:
        return {name: float(rem) for name, rem in
                re.findall(r"--text-([a-z]+):\s*([\d.]+)rem", _theme(_read(APP_CSS)))}

    def test_no_stylesheet_sets_a_size_by_hand(self):
        """Both sheets. The hand-written sheet set 14 hard-coded font sizes
        -- ten inside a 6px band -- beside a scale it declared and did not
        use; apidocs.css carried seven and no tokens. Every px inside a
        font-size counts, including inside clamp() or calc()."""
        for path in (APP_CSS, APIDOCS_CSS):
            css = _strip_comments(_read(path))
            sizes = {px for decl in re.findall(r"font-size:\s*([^;}]+)[;}]", css)
                     for px in re.findall(r"([\d.]+)px", decl)}
            sizes |= set(re.findall(r"font:[^;]*?\b([\d.]+)px(?=[/ ])", css))
            with self.subTest(sheet=os.path.basename(path)):
                self.assertEqual(sizes, set(), f"sizes outside the scale: {sorted(sizes)}")

    def test_every_type_step_is_used(self):
        """Six of nine declared type tokens were once dead. A step nobody
        uses is a decision nobody made."""
        steps = set(self._steps())
        self.assertGreaterEqual(len(steps), 5, "the scale lost steps")
        used = set(re.findall(r"var\(--text-([a-z]+)\)", _strip_comments(_read(APP_CSS))))
        for text in _markup().values():
            used |= {u[len("text-"):] for u in map(_utility, _class_tokens(text)) if u.startswith("text-")}
        self.assertEqual(sorted(steps - used), [], "declared type steps nobody uses")

    def test_the_type_steps_are_distinct_ranks(self):
        """Ten sizes inside a 6px band is not a hierarchy. Each step must be
        far enough from the last to read as a different rank."""
        sizes = sorted(self._steps().values())
        for smaller, larger in zip(sizes, sizes[1:]):
            self.assertGreaterEqual(larger / smaller, 1.10,
                                    f"{smaller}rem and {larger}rem are too close to read as ranks")

    # Corners on marks, not surfaces: the 3px severity bar on a row and the
    # 0.55rem severity square. The smallest surface radius (4px) would make
    # the bar a pill.
    MARK_RADII = {"2px": ".sev::before", "0 2px 2px 0": ".row::before"}

    def test_radii_come_from_the_scale(self):
        """The hand-written sheet had five radius tokens, two references, and
        both `99px` and `999px` for the same pill. Tokens, `0` (no corner),
        `50%` (a circle), or a named mark."""
        found: dict[str, str] = {}
        for block in _style_rules(_read(APP_CSS)):
            for prop, value in block.declarations():
                if re.fullmatch(r"border(?:-[a-z]+)*-radius", prop):
                    found[value] = block.header
        raw = {v: where for v, where in found.items()
               if not re.fullmatch(r"var\(--radius-[\w-]+\)", v) and v not in ("0", "50%")}
        self.assertEqual(raw, self.MARK_RADII, "a hand-set radius, or a mark radius that is gone")

    def test_the_markup_never_carries_a_style_attribute(self):
        """The CSP is `style-src 'self'`, so the browser drops a style=
        attribute without a word: a confidence bar drawn with
        style="width: 40%" renders empty. The meter is a <progress> for that
        reason. Setting a CSSOM property from script is allowed, and the
        bfcache guard in main.ts does."""
        for name, text in _markup().items():
            with self.subTest(file=name):
                self.assertIsNone(re.search(r"\bstyle\s*=\s*[\"'{$]", text), "a style= attribute")
                self.assertIsNone(re.search(r"setAttribute\(\s*['\"]style['\"]", text),
                                  "setAttribute('style', ...)")


# =============================================================================
# Words
# =============================================================================


class TestNothingIsShouted(unittest.TestCase):

    def test_no_uppercase_anywhere(self):
        """The hand-written sheet kept one uppercase rule after a long
        cleanup, the API page kept three (an eyebrow over every section,
        shouted column headers, a REQUIRED flag), and nothing checked the
        second sheet. The redesign has none: a severity is capitalised, and
        acronyms are typed as acronyms."""
        for path in (APP_CSS, APIDOCS_CSS):
            with self.subTest(sheet=os.path.basename(path)):
                self.assertNotRegex(_strip_comments(_read(path)), r"text-transform:\s*uppercase")
        for name, text in _markup().items():
            with self.subTest(file=name):
                self.assertNotIn("uppercase", map(_utility, _class_tokens(text)))

    def test_the_status_words_are_plain_and_say_what_a_user_sees(self):
        """They read AUTHED / OFFLINE / READY / OFF: shouted, and the first
        is `gh auth status` vocabulary rather than anything a user would
        say. Now each is the lowercase rest of a sentence: "GitHub
        connected", "AI not configured"."""
        index = _read(TEMPLATES[0])
        pairs = re.findall(r">\{\{\s*'([^']+)'\s+if\s+\w+\s+else\s+'([^']+)'\s*\}\}<", index)
        self.assertEqual(len(pairs), 2, "expected the GitHub and AI status words")
        for word in (w for pair in pairs for w in pair):
            with self.subTest(word=word):
                self.assertRegex(word, r"^[a-z]+(?: [a-z]+)*$")
                self.assertNotIn("auth", word)

    def test_the_summary_is_separate_facts_not_a_dot_chain(self):
        """Seven facts -- count, order, two warnings, provenance, the CWE
        list and the cache state -- arrived as one run of text with " · "
        between them, so a warning looked like a label and there was no way
        to skip to the one that mattered."""
        main = _sources()["main.ts"]
        summary = re.search(r"\nfunction renderSummary\b.*?\n\}", main, re.S)
        self.assertIsNotNone(summary, "renderSummary is gone from main.ts")
        assert summary is not None
        self.assertNotIn("·", summary.group(0))
        self.assertIn("summary-fact", summary.group(0))

    def test_kev_is_not_painted_in_a_severity_colour(self):
        """`--sev-high` once filled the KEV badge, so on a critical row the
        loudest thing was orange -- the hue of the band below. "Being
        exploited" is a different axis, not a fifth severity."""
        rules = [b for b in _style_rules(_read(APP_CSS)) if "flag-kev" in b.header]
        self.assertTrue(rules, "no .flag-kev rule")
        for block in rules:
            self.assertNotIn("--vs-sev-", block.body, block.header)


class TestTheStatusDotsDifferByShape(unittest.TestCase):
    """The dots say whether GitHub and the AI endpoint are reachable: whether
    a search returns anything and whether a classify run can spend money.
    They were two filled circles separated by hue alone."""

    def _rule(self, selector: str) -> dict[str, str]:
        found = [dict(b.declarations()) for b in _style_rules(_read(APP_CSS)) if b.header == selector]
        self.assertEqual(len(found), 1, f"expected one {selector} rule")
        return found[0]

    def test_unreachable_is_a_ring_and_reachable_is_a_disc(self):
        base, ok, bad = self._rule(".dot"), self._rule(".dot-ok"), self._rule(".dot-bad")
        # `border: 0` is not a ring, and a bare \d matched it once.
        self.assertRegex(bad.get("border", ""), r"^[1-9]\d*px solid ", "the unreachable dot is not a ring")
        for rule in (base, bad):
            self.assertIn(rule.get("background", "none"), ("none", "transparent"),
                          "a ring with a fill is still a coloured dot")
        self.assertIn("background", ok, "the reachable dot is not filled")
        self.assertNotRegex(ok.get("border", ""), r"[1-9]\d*px", "the two differ only by colour")


# =============================================================================
# Mono means "this is a code"
# =============================================================================


class TestMonoMeansThisIsACode(unittest.TestCase):
    """The monospace face is for ids the reader may copy -- CWE, CVE and GHSA
    ids, CVSS vectors, versions -- never texture on a label. The
    hand-written sheet stated that rule and broke it in seven places: group
    headings, the Clear and Retry buttons, the skip link, "4 hours ago".
    A rule nothing checks is a comment, so every use is named here, and
    adding one is a decision about whether the thing is a code.

    tests/frontend/render.test.ts checks the rendered text of every mono
    element; this checks the places mono can be asked for."""

    RULES = {
        "code": "inline code",
        ".chip-code": "the CWE id on a query chip",
        ".combo-code": "a CWE id in the finder",
        ".row-id": "the advisory id on a result row",
    }

    # The content each `font-mono` utility wraps, as written in the source.
    UTILITIES = {
        "CWE-${esc(c.id)}": "render.ts: a CWE id in the Weakness list",
        "${esc(p.vulnerable_version_range || '')}": "render.ts: a version range",
        "${esc(p.first_patched_version)}": "render.ts: the fixed-in version",
        "${esc(a.cve_id)}": "render.ts: the CVE id",
        "${esc(a.cvss_vector)}": "render.ts: the CVSS vector",
        "${esc(cwes)}": "main.ts: the CWE ids a search covered",
    }

    def test_every_monospace_rule_is_named(self):
        used = {s for b in _style_rules(_read(APP_CSS))
                if re.search(r"font-family:\s*var\(--font-mono\)", b.body) for s in b.selectors}
        self.assertEqual(sorted(used - set(self.RULES)), [],
                         "these set mono without saying why; if they render an id add them with "
                         "the reason, and if a label, use the sans face")
        self.assertEqual(sorted(set(self.RULES) - used), [], "named rules that are gone")

    def test_every_font_mono_utility_wraps_a_code(self):
        found: set[str] = set()
        for name, text in _markup().items():
            for content in re.findall(r'<[a-z]+\s[^>]*\bclass="[^"]*\bfont-mono\b[^"]*"[^>]*>([^<]*)', text):
                found.add(content.strip())
                with self.subTest(file=name, content=content):
                    self.assertIn(content.strip(), self.UTILITIES,
                                  "font-mono on something not known to be a code")
        self.assertEqual(sorted(set(self.UTILITIES) - found), [], "named uses that are gone")


# =============================================================================
# Media queries
# =============================================================================


class TestNoBaseRuleIsTrappedInAMediaQuery(unittest.TestCase):
    """A rule that exists only inside a media query styles the page at some
    widths and not others. The search warnings spent a while inside
    `@media (max-width: 1180px)`, because the edit that moved them matched
    a copy of the anchor rule inside that block: every desktop rendered them
    as a bare bulleted list, and every "does the rule exist" test passed.
    So this asks which selectors have no base rule at all. `@layer` does not
    count as a condition; @media, @supports and @container do."""

    MEDIA_ONLY = {
        SYSTEM_DARK: "the dark tokens, when the system asks and no theme is chosen",
        "*": "reduced motion",
        "*::before": "reduced motion",
        "*::after": "reduced motion",
    }

    def _split(self) -> tuple[set[str], set[str]]:
        base: set[str] = set()
        conditional: set[str] = set()
        for block in _style_rules(_read(APP_CSS)):
            if any(h.startswith("@") and not h.startswith("@layer") for h in block.path[:-1]):
                conditional.update(block.selectors)
            else:
                base.update(block.selectors)
        return base, conditional

    def test_every_other_selector_has_a_rule_at_every_width(self):
        base, conditional = self._split()
        self.assertGreater(len(base), 80, "the parse found almost no rules")
        trapped = sorted(conditional - base - set(self.MEDIA_ONLY))
        self.assertEqual(trapped, [], "styled at some widths only: move the base rule out of the "
                                      "query, or add it to MEDIA_ONLY and say why")
        self.assertEqual(sorted(set(self.MEDIA_ONLY) - conditional), [],
                         "MEDIA_ONLY lists selectors that are gone")

    def test_the_search_warnings_are_styled_at_every_width(self):
        """The specific regression, named, so the failure says what broke."""
        base, _ = self._split()
        for selector in (".warning", ".summary-facts", ".summary-fact.is-warn"):
            with self.subTest(selector=selector):
                self.assertIn(selector, base)


# =============================================================================
# Prose and the register
# =============================================================================


class TestProseHasAMeasure(unittest.TestCase):
    """The AI's reasoning is the one block read closely rather than scanned.
    It once ran the full width of the card: 150 characters a line at 1440px
    and 186 at 1920, against the 45-80 a reader can track. The cap is in
    `ch`, the width of a zero; tools/design_audit.py measures the rendered
    line, and this guards the caps and the gate from being removed."""

    PROSE = {
        APP_CSS: (".detail-prose", ".verdict-reason", ".warning"),
        APIDOCS_CSS: (".desc", ".lede", ".note"),
    }

    def test_every_prose_block_declares_a_measure(self):
        checked = 0
        for path, selectors in self.PROSE.items():
            rules = {s: b for b in _style_rules(_read(path)) for s in b.selectors}
            for selector in selectors:
                with self.subTest(sheet=os.path.basename(path), selector=selector):
                    self.assertIn(selector, rules, "no rule at all")
                    self.assertRegex(rules[selector].body, r"max-width:\s*\d+ch",
                                     "no measure, so it runs as wide as its container")
                    checked += 1
        self.assertEqual(checked, 6, "a prose block stopped being checked")

    def test_the_audit_still_fails_on_an_unreadable_line(self):
        """A gate whose threshold is raised out of reach measures nothing."""
        source = _read(os.path.join(ROOT, "tools", "design_audit.py"))
        self.assertIn('data.get("prose", [])', source, "the audit no longer measures line length")
        threshold = re.search(r'row\["chars"\]\s*>\s*(\d+)', source)
        self.assertIsNotNone(threshold, "no line-length threshold")
        assert threshold is not None
        self.assertLessEqual(int(threshold.group(1)), 90,
                             "the line-length gate is set past anything a reader can track")


class TestTheRegisterEntrySaysTwoThings(unittest.TestCase):
    """A register entry carries the class name and its CWE count. It once
    carried four parts: a mono code in a gutter spelt the name a second time,
    and a track drew the printed count again as a length.
    tests/frontend/render.test.ts checks the rendered entry; this keeps the
    sheet from styling a part the renderer no longer emits."""

    def test_no_register_rule_outlives_its_markup(self):
        emitted = set(re.findall(r'class="(register-[a-z-]+)', _sources()["render.ts"]))
        self.assertTrue({"register-label", "register-count"} <= emitted, "the entry lost a part")
        styled = set(re.findall(r"\.(register-[a-z-]+)", _strip_comments(_read(APP_CSS))))
        self.assertEqual(sorted(styled - emitted), [], "a .register-* rule outlived its markup")
        self.assertEqual(sorted({"register-label", "register-count"} - styled), [],
                         "an entry part that paints text has no rule")


# =============================================================================
# The design audit
# =============================================================================


class TestTheAuditLooksAtTheSurfacesPeopleUse(unittest.TestCase):
    """tools/design_audit.py measured fourteen states, every one of them the
    page at rest. The surfaces that float above it -- the filter sheet, the
    CWE list, a toast -- and the recent searches were never opened, so
    nothing had checked what they composite onto."""

    def _audit(self):
        import importlib
        return importlib.import_module("tools.design_audit")

    def test_every_floating_surface_has_a_state(self):
        audit = self._audit()
        covered = {s[6] for s in audit.STATES if len(s) > 6}
        self.assertEqual(covered, set(audit.OVERLAYS),
                         "an opener exists that no state uses, or the reverse")
        for wanted in ("drawer", "combo", "toast", "history"):
            with self.subTest(surface=wanted):
                self.assertIn(wanted, covered)

    def test_a_state_that_measures_nothing_new_is_reported(self):
        """The first recent-searches state waited on a button that is always
        present, so it measured the results page element for element and
        reported a clean pass for a surface nobody had opened. Exercised
        rather than grepped for: a revert to `base_by_shape = {}` satisfied
        a grep while making the guard inert."""
        audit = self._audit()
        states = [
            ("base", "", 1440, 900, "light", False),
            ("overlay", "", 1440, 900, "light", False, "combo"),
        ]
        same = {"text": [0] * 7, "targets": [0] * 3}
        identical = audit.duplicate_states({"base": same, "overlay": dict(same)}, states)
        self.assertEqual(len(identical), 1, "a state measuring the page twice was not reported")
        self.assertIn("overlay", identical[0])
        self.assertIn("base", identical[0])

    def test_a_state_that_adds_elements_is_accepted(self):
        audit = self._audit()
        states = [
            ("base", "", 1440, 900, "light", False),
            ("overlay", "", 1440, 900, "light", False, "combo"),
        ]
        report = {"base": {"text": [0] * 7, "targets": [0] * 3},
                  "overlay": {"text": [0] * 9, "targets": [0] * 4}}
        self.assertEqual(audit.duplicate_states(report, states), [])

    def test_a_state_with_no_comparable_base_is_left_alone(self):
        """Comparing an overlay against a base of a different shape would
        report every state as suspicious, and the check would be turned off."""
        audit = self._audit()
        states = [
            ("base", "", 1440, 900, "light", False),
            ("overlay", "", 390, 844, "dark", False, "drawer"),
        ]
        same = {"text": [0] * 7, "targets": [0] * 3}
        self.assertEqual(audit.duplicate_states({"base": same, "overlay": dict(same)}, states), [])

    def test_a_populated_row_carries_a_verdict(self):
        """The fixture stopped at the advisory, so the verdict -- half of
        what the detail panel shows -- was never measured."""
        audit = self._audit()
        self.assertIn("ai", audit._sample_advisory(0), "no AI verdict on the sample advisory")
        classes = {bool(audit._sample_verdict(i)["is_match"]) for i in range(4)}
        self.assertEqual(classes, {True, False}, "the sample verdicts are all one class")


if __name__ == "__main__":
    unittest.main()
