#!/usr/bin/env python3
"""Measure the UI instead of looking at it, across widths and both themes.

A screenshot proves a page rendered. It does not prove the text is readable,
that the layout does not overflow a phone, or that a control is reachable --
and a reviewer eyeballing a screenshot gets contrast wrong almost every time.
This drives a real browser and measures:

  * text contrast against the actually-painted background (walking up to the
    first non-transparent ancestor), against the WCAG AA threshold for that
    element's own size and weight;
  * tap targets on the real hit area -- the wrapping <label> where there is
    one, not the 16px checkbox inside it;
  * horizontal overflow, at every width measured;
  * keyboard focus visibility, by pressing Tab;
  * uncaught JS errors and console errors;
  * the type scale and font stacks in use, so drift is visible.

    python tools/design_audit.py                        # starts its own server
    python tools/design_audit.py --out /tmp/shots       # keep the screenshots
    python tools/design_audit.py --url http://host:5000/

Exits non-zero when something measured fails. Needs playwright
(requirements-dev.txt) and a browser; it skips with a message otherwise.

Signing in is mandatory, so every state but the sign-in page is measured
through a real session. The server this starts runs against a throwaway
database from tests/pgtest.py -- the test suite's own disposable server,
never the database `.env` names -- with one account whose random password
exists nowhere else. Against `--url` there is no database to create an
account in, so it signs in as VULNSIGHT_AUDIT_EMAIL with the password in
VULNSIGHT_AUDIT_PASSWORD, and without them measures the sign-in page alone
and says what it skipped.

Three cautions this script exists to encode, each of which produced a false
finding before it was understood:

  * `el.focus()` does not put Chrome into `:focus-visible` for a button, so
    probing focus that way reports a correctly-styled page as having none.
    Tab is the only honest way to ask.
  * a focus ring often lives on a wrapper via `:focus-within`, so checking
    only `document.activeElement` reports composed controls as unfocusable.
  * a 16x16 checkbox is not a 16x16 tap target when it sits inside a 294x137
    label. Measure what the user can actually hit.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pathlib
import socket
import sys
import threading
import time
from urllib.parse import urlsplit

ROOT = pathlib.Path(__file__).resolve().parent.parent

# (name, path, width, height, theme, populate[, overlay])
#
# `populate` runs a search against stubbed sources before measuring, so the
# results surface -- the list beside the detail, where the operator spends
# the whole session -- is measured and not just the opening register.
# `overlay` opens one more surface on top (see OVERLAYS) and is compared
# against the plain state of the same shape, so an opener that silently
# stopped working is reported instead of counted.
#
# /api/docs is a second page with its own template and stylesheet; it stays
# in the table because nothing else measures the page an integrator reads
# before writing a client.
STATES = [
    # The opening screen: the bug-class register under the query bar.
    ("01-browse-light", "", 1440, 900, "light", False),
    ("02-browse-dark", "", 1440, 900, "dark", False),
    ("03-browse-phone", "", 390, 844, "dark", False),
    ("04-browse-narrow", "", 320, 844, "light", False),
    ("05-browse-tablet", "", 768, 1024, "light", False),
    # Results: list and detail side by side from 72rem, the list alone below.
    ("06-results-light", "", 1440, 900, "light", True),
    ("07-results-dark", "", 1440, 900, "dark", True),
    ("08-results-phone", "", 390, 844, "dark", True),
    ("09-results-narrow", "", 320, 844, "light", True),
    # Surfaces that float above the page. Each composites onto whatever is
    # beneath it, so its contrast is a property of the stack and has to be
    # measured open. The finder is measured twice because on a phone it is
    # a row of its own, which is the layout that once left it one letter wide.
    ("10-finder", "", 1440, 900, "light", False, "combo"),
    ("11-finder-phone", "", 390, 844, "dark", False, "combo"),
    ("12-filters-sheet", "", 390, 844, "dark", False, "drawer"),
    ("13-detail-sheet", "", 390, 844, "dark", True, "detail"),
    ("14-spend-dialog", "", 1440, 900, "dark", True, "spend"),
    ("15-history", "", 1440, 900, "light", False, "history"),
    ("16-toast", "", 1440, 900, "dark", False, "toast"),
    ("17-export-menu", "", 1440, 900, "light", True, "export"),
    # The sign-in page, the one every user meets first, at phone width, where
    # a form is likeliest to break.
    ("18-sign-in", "login", 390, 844, "light", False),
    ("19-apidocs-dark", "api/docs", 1440, 900, "dark", False),
    ("20-apidocs-phone", "api/docs", 390, 844, "light", False),
]

# Paths that answer without a session. Everything else is measured signed
# in, and a state that lands anywhere else -- the sign-in page, after a
# redirect that answers 200 -- is reported rather than measured.
PUBLIC_PATHS = frozenset({"login"})

# Each opener puts exactly one extra surface on screen, and names the
# selector that must be VISIBLE before anything is measured. The wait is
# the point: without it a trigger that silently stopped working would let
# the state measure the ordinary page underneath and report a clean pass
# for a surface nobody had looked at. That is how the first recent-searches
# state passed -- it waited for a button that is always present, so it
# measured the results page twice and called it an overlay.
OVERLAYS = {
    # The finder's list of matches under the command field.
    "combo": "#cwe-options .combo-option",
    # The More filters sheet. The key is the old name for the same job --
    # the settings a search rarely needs, on a surface of their own.
    "drawer": "#filters",
    # Below 72rem the selected advisory is a full-screen sheet over the list.
    "detail": "#detail[data-open=true] article",
    # The dialog every AI spend goes through.
    "spend": "#spend-dialog[open]",
    "toast": ".toast-region .toast",
    # Recent searches sit above the register, seeded per account.
    "history": "#history-section .history-item",
    # The Export popover. A closed <details> hides its content while the
    # content goes on reporting the box it last had, so the three formats
    # were once "measured" in every results state with the menu shut --
    # and, once that was fixed, in none.
    "export": ".export-menu[open] [data-fmt]",
}

# One advisory per severity band, each carrying the fields the list and the
# detail render: a KEV flag, several sources, a CWE label, a package range,
# an EPSS score, references and a verdict. Stubbed at the network boundary,
# so no credentials and no requests.
_SEVERITIES = ("critical", "high", "medium", "low")

_DESCRIPTION = (
    "An authenticated user can read records belonging to another tenant by "
    "changing the identifier in the request path. The handler loads the "
    "record by id and returns it without checking that it belongs to the "
    "caller's organisation.\n\nUpgrade to 4.17.21, which scopes every lookup "
    "to the tenant of the session.")


def _sample_advisory(index: int) -> dict:
    severity = _SEVERITIES[index % 4]
    return {
        "advisory_id": f"GHSA-aaaa-bbbb-{index:04d}",
        "ghsa_id": f"GHSA-aaaa-bbbb-{index:04d}",
        "cve_id": f"CVE-2026-{1000 + index}",
        "severity": severity,
        "summary": ("Improper access control allows an authenticated user to "
                    "read another tenant's records"),
        "description": _DESCRIPTION,
        "references": ["https://github.com/advisories/GHSA-aaaa-bbbb",
                       "https://nvd.nist.gov/vuln/detail/CVE-2026-1000"],
        "severity_by_source": {"ghsa": severity, "nvd": severity},
        "nvd_status": "Analyzed",
        "withdrawn_at": "2026-09-20T00:00:00Z" if index == 5 else None,
        "cvss_score": (9.8, 8.1, 5.4, 3.1)[index % 4],
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwes": ["639"],
        "cwe_labels": [{"id": "639",
                        "label": "Authorization Bypass Through User-Controlled Key"}],
        # Two packages on the first record, so the row's "+1" -- faint text
        # on the selected row, the darkest surface it can sit on -- is measured.
        "packages": [{"ecosystem": "npm", "name": "lodash",
                      "vulnerable_version_range": "< 4.17.21",
                      "first_patched_version": "4.17.21"}]
                    + ([{"ecosystem": "npm", "name": "lodash-es",
                         "vulnerable_version_range": "< 4.17.21",
                         "first_patched_version": "4.17.21"}] if index == 0 else []),
        "ecosystems": ["npm"],
        "sources": ["ghsa", "nvd"],
        "published_at": "2026-08-15T00:00:00Z",
        "updated_at": "2026-09-01T00:00:00Z",
        "html_url": "https://github.com/advisories/GHSA-aaaa-bbbb",
        "epss_percentage": (0.97, 0.42, 0.08, 0.01)[index % 4],
        "epss_percentile": (0.99, 0.78, 0.31, 0.05)[index % 4],
        "kev": index % 4 == 0,
        "aliases": [f"CVE-2026-{1000 + index}"],
        # The verdict block in the detail -- state, confidence bar, reason
        # prose and the notes on the score -- and the verdict mark on each
        # row. `a.ai` is the render fallback the UI already uses, so no
        # endpoint needs stubbing. All four verdict classes appear across the
        # six records.
        "ai": _sample_verdict(index),
    }


_VERDICTS = (
    {"is_match": True, "confidence": 0.94, "vuln_type": "IDOR",
     "reason": "The advisory describes an authenticated user reading another "
               "tenant's records by supplying a different identifier, which "
               "is the access-control failure this class covers.",
     "cached": False, "has_errors": False},
    {"is_match": False, "confidence": 0.12, "vuln_type": "",
     "reason": "A denial of service in the parser; no authorization decision "
               "is involved.",
     "cached": True, "has_errors": False},
    {"is_match": True, "confidence": 0.71, "vuln_type": "Path traversal",
     "reason": "Reads a file outside the intended directory. Scored from the "
               "summary alone; the description was unavailable.",
     "cached": True, "has_errors": True},
    {"is_match": None, "confidence": 0.0, "vuln_type": "",
     "reason": "Scoring failed for one of the selected classes.",
     "cached": False, "has_errors": True},
)


def _sample_verdict(index: int) -> dict:
    return dict(_VERDICTS[index % 4])


def _stub_and_search(page) -> None:
    """Fill the workspace with results, without touching the network."""
    records = [_sample_advisory(i) for i in range(6)]
    body = json.dumps({
        "results": records,
        "count": len(records),
        "query": {"categories": ["bac"], "max_results": 100, "cwes": ["639"],
                  "per_source": {"ghsa": 4, "nvd": 3}},
        # One warning, so the slot under the summary is measured too.
        "warnings": ["NVD cannot filter by ecosystem, so its rows were "
                     "filtered locally."],
    })
    page.route("**/api/search", lambda route: route.fulfill(
        status=200, content_type="application/json", body=body))
    # Through the DOM, so a control that moved behind a sheet at some width
    # cannot make a narrow state silently measure the empty page instead.
    page.evaluate("() => document.querySelector('#search-btn').click()")
    page.wait_for_selector("#results .row", timeout=20000)

# Two recent searches, in the shape loadHistory() accepts: it drops any
# row whose categories do not survive sanitizeCategories(), so an invented
# class here would leave the list empty and the section hidden.
_HISTORY = json.dumps([
    {"sig": "a", "at": 1763000000000, "count": 128, "matches": 31,
     "query": {"categories": ["bac"], "sources": ["ghsa", "nvd"],
               "max_results": 100, "severity": "any", "ecosystem": "maven"}},
    {"sig": "b", "at": 1762800000000, "count": 6, "matches": 0,
     "query": {"categories": ["ssrf", "cwe:918"], "sources": ["ghsa"],
               "max_results": 50, "severity": "critical", "ecosystem": "npm"}},
])


def _open_overlay(page, kind: str) -> None:
    """Put one more surface on screen and wait for it, or raise."""
    wanted = OVERLAYS[kind]
    if kind == "toast":
        # A real failure path, not a hand-made lookalike: with every source
        # unticked, Search refuses and says so. Going through the app's own
        # toast() is what makes this measure the element the UI builds.
        page.evaluate("""() => {
          document.querySelectorAll('input[name=source]').forEach(el => {
            el.checked = false;
            el.dispatchEvent(new Event('change', {bubbles: true}));
          });
          document.querySelector('#search-btn').click();
        }""")
    elif kind == "history":
        # Recent searches are read from localStorage at load, so they have
        # to be seeded before the page runs rather than after -- under the
        # signed-in account's own key. The page deletes the old global
        # 'vulnsight_history' on load, so seeding that measures nothing.
        page.evaluate(
            "rows => localStorage.setItem("
            "'vulnsight_history:' + window.BOOT.HISTORY_SCOPE, rows)", _HISTORY)
        page.reload(wait_until="networkidle")
    elif kind == "combo":
        page.fill("#cwe-search", "sql")
    elif kind == "detail":
        # A row other than the first, by a real click: on a phone that is
        # what opens the sheet.
        page.click("#results .row >> nth=1")
    elif kind == "spend":
        # The sample verdicts were scored for no class, so every row still
        # needs a pass and Classify has a cost to ask about.
        page.click("#ai-btn")
    elif kind == "export":
        page.click("#export-btn")
    else:
        page.click("#filters-toggle")
    page.wait_for_selector(wanted, state="visible", timeout=8000)
    if kind == "drawer":
        # A control from inside the sheet's scrolling body, not its heading:
        # a sheet that rendered its frame and nothing else would otherwise
        # pass the wait above.
        page.wait_for_selector("#max_results", state="visible", timeout=8000)


MEASURE = r"""
() => {
  const srgb = c => (c /= 255) <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  const lum = ([r, g, b]) => 0.2126 * srgb(r) + 0.7152 * srgb(g) + 0.0722 * srgb(b);
  // getComputedStyle answers in the notation the colour was written in:
  // rgb() in 0-255, color(srgb r g b) in 0-1 (what color-mix() resolves
  // to), and oklab() for Tailwind's opacity modifiers -- `bg-ground/95` on
  // the top bar. Each was once read by a regex: the second made #eff1f3
  // almost black and reported 16:1 text as 1.17:1; the third reported ink
  // on the light top bar as 1.22:1. A canvas parses every notation the
  // browser does, so the colour is read back as the pixel it paints.
  // Always [r, g, b, alpha] with r, g, b in 0-255 and alpha in 0-1.
  const pen = document.createElement('canvas').getContext('2d', {willReadFrequently: true});
  const parse = s => {
    pen.clearRect(0, 0, 1, 1);
    pen.fillStyle = 'rgba(0, 0, 0, 0)';
    pen.fillStyle = String(s);          // an unparseable value leaves it clear
    pen.fillRect(0, 0, 1, 1);
    const [r, g, b, a] = pen.getImageData(0, 0, 1, 1).data;
    return [r, g, b, a / 255];
  };
  // checkVisibility, not the element's own display: text inside the closed
  // filters sheet, the closed dialog or the hidden results view has a
  // display of its own and was counted in the type scale as if on screen.
  const shown = el => el.checkVisibility({checkVisibilityCSS: true})
    && getComputedStyle(el).opacity !== '0';
  // The painted background is what the stack of ancestors actually composites
  // to, not the element's own `background-color`, which is usually
  // transparent.
  //
  // This used to return the first ancestor with any alpha at all and throw
  // the alpha away -- so a 12%-opacity tint over a panel was measured as if
  // it were the tint at full strength. That is wrong in both directions: it
  // invented a failure for accent-coloured text on a faint accent wash, and
  // it would equally have passed white text on a 5% black veil over white.
  // The top bar (ground at 95%) and the result command bar are translucent
  // by design, and so are the scrim and the dialog backdrop, so a figure
  // measured through one of them is only right if the layers are composited.
  const bgOf = el => {
    const layers = [];
    for (let n = el; n; n = n.parentElement) {
      const [r, g, b, a] = parse(getComputedStyle(n).backgroundColor);
      if (a <= 0) continue;
      layers.push([r, g, b, a]);
      if (a >= 0.999) break;      // nothing below an opaque layer shows
    }
    // Composite bottom-up, source-over. If no opaque layer was found the
    // root's background shows through, and white if even that is clear.
    const root = parse(getComputedStyle(document.documentElement).backgroundColor);
    const bottom = layers.length && layers[layers.length - 1][3] >= 0.999
      ? layers.pop().slice(0, 3)
      : (root[3] > 0 ? root.slice(0, 3) : [255, 255, 255]);
    let out = bottom;
    for (let i = layers.length - 1; i >= 0; i--) {
      const [r, g, b, a] = layers[i];
      out = [r * a + out[0] * (1 - a),
             g * a + out[1] * (1 - a),
             b * a + out[2] * (1 - a)];
    }
    return out;
  };
  const ratio = (fg, bg) => {
    const [a, b] = [lum(fg), lum(bg)].sort((x, y) => y - x);
    return (a + 0.05) / (b + 0.05);
  };
  // Text drawn at partial opacity -- the keyboard hints are at 70% -- is
  // that much closer to its background. The product of the element's and
  // its ancestors' opacity is applied to the text colour; the backgrounds
  // between it and the dimmed group are taken at full strength, which is
  // exact for the hints and errs towards a failure everywhere else.
  const opacityOf = el => {
    let a = 1;
    for (let n = el; n; n = n.parentElement) a *= Number(getComputedStyle(n).opacity);
    return a;
  };
  const textColour = (el, bg) => {
    const [r, g, b, alpha] = parse(getComputedStyle(el).color);
    const a = alpha * opacityOf(el);
    return [r * a + bg[0] * (1 - a), g * a + bg[1] * (1 - a), b * a + bg[2] * (1 - a)];
  };

  const text = [];
  const seen = new Set();
  for (const el of document.querySelectorAll('body *')) {
    if (!shown(el)) continue;
    const own = [...el.childNodes]
      .filter(n => n.nodeType === 3 && n.textContent.trim())
      .map(n => n.textContent.trim()).join(' ');
    if (!own) continue;
    const box = el.getBoundingClientRect();
    if (box.width < 2 || box.height < 2) continue;   // visually hidden
    // WCAG exempts inactive controls: a disabled button is dimmed on purpose.
    if (el.closest(':disabled, [aria-disabled="true"]')) continue;
    const style = getComputedStyle(el);
    const size = parseFloat(style.fontSize);
    const weight = Number(style.fontWeight) || 400;
    const bg = bgOf(el);
    const r = ratio(textColour(el, bg), bg);
    const large = size >= 24 || (size >= 18.66 && weight >= 700);
    const need = large ? 3.0 : 4.5;
    const key = `${own.slice(0, 40)}|${size}|${Math.round(r * 100)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    text.push({
      sample: own.slice(0, 56), size, weight,
      ratio: Math.round(r * 100) / 100, required: need, passes: r >= need,
      tag: el.tagName.toLowerCase(),
      cls: (typeof el.className === 'string' ? el.className.split(/\s+/)[0] : ''),
    });
  }

  // The hit area is the wrapping label where there is one: a 16px checkbox
  // inside a 294x137 label is a 294x137 target.
  const targets = [];
  for (const el of document.querySelectorAll(
      'button, a[href], input, select, summary, [role="button"]')) {
    if (!shown(el)) continue;
    const lab = el.closest('label')
      || (el.id && document.querySelector(`label[for="${CSS.escape(el.id)}"]`));
    const own = el.getBoundingClientRect();
    const wrap = lab && lab.getBoundingClientRect();
    // Clicking the caption focuses the control, so the caption counts -- but
    // only when it is the bigger surface. A caption-only or .sr-only label
    // is smaller than the control and is not the hit area.
    const useLabel = wrap && wrap.width * wrap.height > own.width * own.height;
    const box = useLabel ? wrap : own;
    if (!box.width || !box.height) continue;
    targets.push({
      tag: el.tagName.toLowerCase(), type: el.type || '',
      via: useLabel ? 'label' : 'self',
      label: (el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 36),
      w: Math.round(box.width), h: Math.round(box.height),
    });
  }

  const sizes = {};
  for (const el of document.querySelectorAll('body *')) {
    if (!shown(el)) continue;
    const px = parseFloat(getComputedStyle(el).fontSize);
    if (px) sizes[px] = (sizes[px] || 0) + 1;
  }

  // Characters per line, for the blocks a reader has to read rather than
  // scan. Measured from the element's own font -- the `ch` unit is the
  // width of a zero, which for a proportional face is far wider than the
  // average glyph, so a CSS cap in `ch` does not tell you what you got.
  // The AI's reasoning once ran 150 characters a line at 1440 and 186 at
  // 1920; the advisory description in the detail is the other block that
  // has to be read closely rather than scanned.
  const prose = [];
  for (const el of document.querySelectorAll('p, .desc, .lede, .note, .warning')) {
    const words = (el.innerText || '').trim();
    if (words.length < 70 || !shown(el)) continue;
    const box = el.getBoundingClientRect();
    if (!box.width) continue;
    const style = getComputedStyle(el);
    const probe = document.createElement('canvas').getContext('2d');
    probe.font = `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
    const advance = probe.measureText('abcdefghijklmnopqrstuvwxyz ').width / 27;
    if (!advance) continue;
    const inner = box.width
      - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    prose.push({
      cls: String(el.className || el.tagName).slice(0, 30),
      chars: Math.round(inner / advance),
      sample: words.slice(0, 40),
    });
  }

  return {
    text, targets, prose,
    typeScale: Object.entries(sizes).sort((a, b) => b[1] - a[1]).slice(0, 12),
    fonts: [...new Set([...document.querySelectorAll('body *')]
      .map(e => getComputedStyle(e).fontFamily))].slice(0, 6),
    overflowX: document.documentElement.scrollWidth > window.innerWidth + 1,
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
    h1: [...document.querySelectorAll('h1')].map(h => h.textContent.trim()),
  };
}
"""

# Walks ancestors: a wrapper with :focus-within is the normal pattern for a
# composed control, and checking only activeElement reports those as bare.
FOCUS_RING = r"""
() => {
  // name=value as a last resort: the sheet's 29 class checkboxes have no
  // id and no text, and keyed on those alone they counted as one stop.
  const ident = el => ({
    tag: el.tagName.toLowerCase(), id: el.id,
    text: (el.textContent || el.getAttribute('aria-label')
           || (el.name ? `${el.name}=${el.value}` : '')).trim().slice(0, 30),
  });
  const el = document.activeElement;
  if (!el || el === document.body) return null;
  for (let n = el; n && n !== document.body; n = n.parentElement) {
    const s = getComputedStyle(n);
    const outline = s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0;
    const shadow = s.boxShadow && s.boxShadow !== 'none';
    // Identity is returned either way: keying only the failures collapsed
    // every passing stop into one and reported "1/1 focus stops".
    if (outline || shadow) return { ok: true, ...ident(el), on: n.tagName.toLowerCase() };
  }
  return { ok: false, ...ident(el) };
}
"""


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# The account the audit signs in with when it starts its own server. Its
# password is random per run and the database it lives in is dropped at exit.
AUDIT_EMAIL = "design-audit@example.test"

# Pinned rather than inherited from a developer's .env, which load_dotenv
# never lets override a variable that is already set. A Secure session
# cookie is never sent back to http://127.0.0.1, so with
# VULNSIGHT_SECURE_COOKIES on the audit would sign in and then measure the
# sign-in page eighteen times; and the limiter would refuse a run that
# loads the page this often.
_PINNED_ENV = {
    "VULNSIGHT_RATE_LIMIT": "off",
    "VULNSIGHT_SECURE_COOKIES": "",
    "VULNSIGHT_TRUST_PROXY": "",
}


@contextlib.contextmanager
def serve():
    """Run the app on a loopback port with one account, as the e2e suite does.

    Yields (base URL, email, password). The database is a throwaway one
    from tests/pgtest.py -- created on the suite's disposable server,
    migrated, and dropped at exit -- and DATABASE_URL is pointed at it as
    well as the in-process override, so nothing can fall through to the
    database a developer's `.env` names, which is production.
    """
    import secrets
    import wsgiref.simple_server
    from wsgiref.simple_server import WSGIRequestHandler

    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tests"))
    import pgtest
    from modules import accounts, db

    pinned = {**_PINNED_ENV, "DATABASE_URL": pgtest.database_url_for_tests()}
    previous = {key: os.environ.get(key) for key in pinned}
    os.environ.update(pinned)
    try:
        pgtest.use_test_database()
        if db.database_url() != pinned["DATABASE_URL"]:
            raise RuntimeError("the audit server is not on its throwaway database")
        password = secrets.token_urlsafe(18)
        accounts.create_user(AUDIT_EMAIL, password)
        import app as app_module

        class Quiet(WSGIRequestHandler):
            # The parameter name matches BaseHTTPRequestHandler's, shadowing
            # the builtin; renaming it is a signature mismatch to a type
            # checker.
            def log_message(self, format, *args):
                pass

        port = free_port()
        httpd = wsgiref.simple_server.make_server(
            "127.0.0.1", port, app_module.create_app(), handler_class=Quiet)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{port}/", AUDIT_EMAIL, password
        finally:
            httpd.shutdown()
            httpd.server_close()      # shutdown() alone leaks the listening socket
            thread.join(timeout=5)
    finally:
        pgtest.release_test_database()
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def sign_in(browser, base: str, email: str, password: str):
    """Through the real form, once. Returns the session as storage state.

    Raises when the form does not let the account in: every state measured
    after a failed sign-in would be the sign-in page under another name.
    """
    context = browser.new_context()
    try:
        page = context.new_page()
        page.goto(base + "login", wait_until="networkidle")
        page.fill("#login-email", email)
        page.fill("#login-password", password)
        page.click("form button[type=submit]")
        page.wait_for_load_state("networkidle")
        if urlsplit(page.url).path.rstrip("/").endswith("/login"):
            error = page.locator(".notice[role=alert]")
            reason = error.text_content() if error.count() else "no error shown"
            raise RuntimeError(f"sign-in as {email} failed: {reason}")
        return context.storage_state()
    finally:
        context.close()


def launch(pw):
    try:
        return pw.chromium.launch()
    except Exception:
        return pw.chromium.launch(channel="chrome")


def duplicate_states(report: dict, states) -> list[str]:
    """Overlay states that measured exactly what the page at rest did.

    This is the check the recent-searches state needed and did not have.
    It waited for `.history-drop`, a button that is present whether or not
    the panel is open, so it measured the results page element for element
    -- 223 text nodes, 74 targets -- and reported a clean pass for a
    surface nobody had opened. Waiting for a *visible* selector is not
    enough, because the selector was visible.

    So each overlay state is compared against the plain state of the same
    shape (same path, viewport, theme and populate flag). Identical counts
    mean the opener did nothing and the state is counting the page twice,
    which is worse than having no state at all: the number of states
    implies coverage.
    """
    base_by_shape = {state[1:6]: state[0] for state in states
                     if len(state) == 6}
    found: list[str] = []
    for state in states:
        if len(state) <= 6:
            continue
        name = state[0]
        if name not in report:
            continue
        base = base_by_shape.get(tuple(state[1:6]))
        if not base or base == name or base not in report:
            continue
        here, there = report[name], report[base]
        if (len(here["text"]), len(here["targets"])) == (
                len(there["text"]), len(there["targets"])):
            found.append(
                f"{name}: measured {len(here['text'])} text nodes and "
                f"{len(here['targets'])} targets -- identical to {base}, so "
                f"the overlay added nothing and this state is counting the "
                f"page at rest a second time")
    return found


def audit(base: str, out: pathlib.Path | None, states=None,
          credentials: tuple[str, str] | None = None) -> tuple[dict, list]:
    """Measure each state. Signed-in states need *credentials* (email, password)."""
    from playwright.sync_api import sync_playwright

    report: dict = {}
    problems: list = []
    with sync_playwright() as pw:
        browser = launch(pw)
        session = None
        if credentials is not None:
            try:
                session = sign_in(browser, base, *credentials)
            except Exception as exc:  # reported below, state by state
                problems.append(f"could not sign in: {type(exc).__name__}: {exc}")
        for state in (STATES if states is None else states):
            name, path, width, height, theme, populate = state[:6]
            overlay = state[6] if len(state) > 6 else None
            public = path in PUBLIC_PATHS
            if not public and session is None:
                problems.append(f"{name}: not measured; it needs a signed-in "
                                f"session and the audit has no account")
                continue
            # A public page gets a fresh context: signed in, /login sends the
            # browser straight on to the app.
            page = browser.new_page(viewport={"width": width, "height": height},
                                    storage_state=None if public else session)
            errors: list[str] = []
            page.on("pageerror",
                    lambda exc, sink=errors: sink.append(f"pageerror: {exc}"))
            page.on("console",
                    lambda msg, sink=errors: sink.append(f"console: {msg.text}")
                    if msg.type == "error" else None)
            response = page.goto(base + path, wait_until="networkidle")
            # Flask's 404 body is exactly one <h1>, with no overflow and no
            # JS errors -- so it satisfies every structural check here. If
            # /api/docs ever stopped registering, the three states added to
            # cover that page would have audited the 404 and reported clean.
            if response is not None and response.status >= 400:
                problems.append(
                    f"{name}: {base + path} returned HTTP {response.status}; "
                    f"nothing below measured the intended page")
                page.close()
                continue
            # The other way to measure the wrong page: a session that lapsed
            # or never took is a redirect to /login, which answers 200 and
            # passes every structural check here.
            landed = urlsplit(page.url).path
            if landed != urlsplit(base + path).path:
                problems.append(
                    f"{name}: asked for /{path} and landed on {landed}; "
                    f"nothing below measured the intended page")
                page.close()
                continue
            page.evaluate(f"() => document.documentElement.dataset.theme = '{theme}'")
            if populate:
                _stub_and_search(page)
            if overlay:
                try:
                    _open_overlay(page, overlay)
                except Exception as exc:  # the trigger moved or broke
                    problems.append(
                        f"{name}: could not open the {overlay} overlay "
                        f"({type(exc).__name__}: {exc}); the page beneath it "
                        f"was not measured in its place")
                    page.close()
                    continue
            page.wait_for_timeout(300)

            data = page.evaluate(MEASURE)
            data["jsErrors"] = errors
            # Before the focus walk below, which scrolls the page and closes
            # whatever floats: the picture is of the state that was measured.
            if out:
                out.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(out / f"{name}.png"))

            no_ring, seen = [], set()
            for _ in range(40):
                page.keyboard.press("Tab")
                ring = page.evaluate(FOCUS_RING)
                if not ring:
                    continue
                key = (ring.get("tag"), ring.get("id"), ring.get("text"))
                if key in seen:
                    continue
                seen.add(key)
                if not ring["ok"]:
                    no_ring.append(ring)
            data["focusStops"] = len(seen)
            data["noFocusRing"] = no_ring

            report[name] = data
            page.close()
        browser.close()
    return report, problems


def summarise(report: dict, problems: list, out: pathlib.Path | None) -> int:
    print(f"{'state':<18} {'contrast':>12}  {'targets':>10}  {'focus':>8}  "
          f"{'overflow':>8}  {'js':>3}")
    for name, data in report.items():
        bad = [t for t in data["text"] if not t["passes"]]
        small = [t for t in data["targets"] if t["h"] < 24 or t["w"] < 24]
        total_t, total_g = len(data["text"]), len(data["targets"])
        print(f"{name:<18} {total_t - len(bad):>5}/{total_t:<6} "
              f"{total_g - len(small):>4}/{total_g:<5} "
              f"{data['focusStops'] - len(data['noFocusRing']):>3}/"
              f"{data['focusStops']:<4} "
              f"{data['overflowX']!s:>8}  {len(data['jsErrors']):>3}")
        problems += [
            f"{name}: contrast {t['ratio']} < {t['required']} on "
            f"{t['size']}px/{t['weight']} <{t['tag']}.{t['cls']}> {t['sample']!r}"
            for t in bad
        ]
        problems += [
            f"{name}: tap target {t['w']}x{t['h']} (via {t['via']}) "
            f"<{t['tag']} {t['type']}> {t['label']!r}"
            for t in small
        ]
        problems += [
            f"{name}: no focus ring on <{r['tag']}> #{r['id']} {r['text']!r}"
            for r in data["noFocusRing"]
        ]
        if data["overflowX"]:
            problems.append(f"{name}: horizontal overflow "
                            f"({data['scrollWidth']} > {data['innerWidth']})")
        problems += [f"{name}: {err}" for err in data["jsErrors"]]
        if len(data["h1"]) != 1:
            problems.append(f"{name}: expected exactly one <h1>, got {data['h1']}")
        if data["focusStops"] == 0:
            problems.append(f"{name}: nothing is reachable by Tab")
        # 80 is the brief's cap; 85 is where it is called a defect, so a
        # word landing awkwardly does not fail a run on its own.
        problems += [
            f"{name}: {row['chars']} characters a line in "
            f".{row['cls']} {row['sample']!r} (over 80)"
            for row in data.get("prose", []) if row["chars"] > 85
        ]

    # An overlay state has to measure something the page at rest does not.
    # This is the check the recent-searches state needed and did not have:
    # it waited for a button that is always present, measured 223 text
    # nodes and 74 targets -- the results page, element for element -- and
    # reported a clean pass for a surface nobody had opened. Comparing
    # against the matching base state is what makes "19 states" mean
    # nineteen surfaces rather than nineteen runs.
    problems += duplicate_states(report, STATES)

    first = report.get(STATES[0][0])
    if first is not None:
        print("\ntype scale (browse):",
              ", ".join(f"{px}px x{n}" for px, n in first["typeScale"][:8]))
        print("fonts:")
        for font in first["fonts"]:
            print(f"  {font}")

    if out:
        (out / "report.json").write_text(json.dumps(report, indent=1))
        print(f"\nscreenshots and report.json in {out}")

    if problems:
        print(f"\n{len(problems)} problem(s):")
        for line in problems:
            print(f"  {line}")
        return 1
    print("\nno problems measured")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="audit a running server instead of starting one")
    parser.add_argument("--out", type=pathlib.Path, help="directory for screenshots")
    args = parser.parse_args(argv)

    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        # 77, the conventional "skipped" code, not 0. Returning success
        # meant this tool wired into CI without a browser passed forever
        # having measured nothing -- indistinguishable from "measured
        # everything, all good", which is the failure mode it exists to
        # catch in other people's work.
        print("playwright is not installed (pip install -r requirements-dev.txt)",
              file=sys.stderr)
        print("SKIPPED: nothing was measured", file=sys.stderr)
        return 77

    if args.url:
        # No database to create an account in, so the operator names one.
        # The password comes from the environment, never argv, where every
        # other user on the host can read it in the process list.
        base = args.url if args.url.endswith("/") else args.url + "/"
        email = os.environ.get("VULNSIGHT_AUDIT_EMAIL", "").strip()
        password = os.environ.get("VULNSIGHT_AUDIT_PASSWORD", "")
        credentials = (email, password) if email and password else None
        report, problems = audit(base, args.out, credentials=credentials)
        if credentials is None:
            problems.append("set VULNSIGHT_AUDIT_EMAIL and VULNSIGHT_AUDIT_PASSWORD "
                            "to measure the signed-in states of a running server")
        return summarise(report, problems, args.out)

    with serve() as (base, email, password):
        time.sleep(0.3)
        report, problems = audit(base, args.out, credentials=(email, password))
    return summarise(report, problems, args.out)

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
