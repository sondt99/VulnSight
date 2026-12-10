"""OSV.dev source: bulk export ingested into PostgreSQL, filtered there by CWE.

Why bulk and not the API: the OSV REST API is *package-centric* — you can only
query by package/commit/purl/id. It has NO CWE filter and no "list everything in
an ecosystem" browse (POST /v1/query with {"cwe":...} returns "Invalid query").
So to browse by bug class / CWE the way this tool does, we take OSV's
per-ecosystem bulk export and index it ourselves.

Bulk export layout:
  https://osv-vulnerabilities.storage.googleapis.com/{Ecosystem}/all.zip
  -> a zip of one JSON file per vulnerability (OSV schema).

Each record is normalised to the SAME shape as ghsa_client.normalize() so the
cache, AI layer, and UI treat GHSA and OSV records identically, then stored in
``osv_records`` (see modules/schema.py) with the columns a search filters on
pulled out beside it:

* ``cwes`` -- the record's CWE ids, normalised, for the CWE path.
* ``native`` / ``keywords`` -- for the CWE-less path: which records only the
  AI can reach, and which bug-class keywords each one's text contains. The
  keyword match is computed once, at ingest, because doing it per query
  meant scanning npm's 194k CWE-less records on every search -- measured at
  up to 2.7 s against a hosted database.
* ``payload`` -- the full record, compressed against a per-ecosystem zlib
  preset dictionary. npm's export is ~310 MB of normalised JSON and ~42 MB
  this way; per-record compression without the dictionary only reaches
  ~166 MB, because a single 1 KB record has almost nothing to compress
  against.

OSV records for maven/npm/pip/Go/crates are largely mirrored from GHSA (their id
is GHSA-...), so merging dedupes heavily; the genuine additions are source-native
records (GO-..., RUSTSEC-..., PYSEC-..., etc.).
"""

from __future__ import annotations

import functools
import hashlib
import json
import logging
import random
import re
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from typing import IO, LiteralString

from . import db, http_retry
from .cvss import base_score, is_v4_vector, severity_from_score
from .cwe_categories import CATEGORIES, NAMES, category_keywords, normalize_cwe_id
from .query_filters import matches_common_filters

logger = logging.getLogger(__name__)

OSV_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
DEFAULT_MAX_AGE = 24 * 3600  # re-ingest an ecosystem at most once a day
USER_AGENT = "vulnsight/1.0 (+osv bulk)"

# GHSA ecosystem name  ->  OSV ecosystem name (OSV uses different casing/labels).
ECOSYSTEM_MAP: dict[str, str] = {
    "maven": "Maven",
    "go": "Go",
    "npm": "npm",
    "pip": "PyPI",
    "composer": "Packagist",
    "rubygems": "RubyGems",
    "nuget": "NuGet",
    "rust": "crates.io",
    "pub": "Pub",
    "swift": "SwiftURL",
    "erlang": "Hex",
    "actions": "GitHub Actions",
}

# npm, the largest export, is ~220 MB. 512 MB leaves headroom while keeping
# the damage from a runaway or hostile response bounded -- the cap is what
# stops a response that never ends from filling the disk.
MAX_BULK_BYTES = 512 << 20
# Per-member inflated cap. One advisory JSON is kilobytes; 64 MB is four
# orders of magnitude of headroom and still bounds a decompression bomb.
MAX_MEMBER_BYTES = 64 << 20

# zlib's preset dictionary window is 32 KiB; the dictionary is sampled from
# this many records spread evenly through the export.
_DICT_BYTES = 32 * 1024
_DICT_SAMPLES = 400
# Rows decoded per database round trip while filtering.
_PAGE_SIZE = 500
# How long a process trusts its last look at osv_ingests before asking again.
_STATE_TTL = 60.0

# One ingest per ecosystem per process at a time. Across processes the
# advisory lock taken in _write_ingest serialises the writes, and the
# freshness re-check under it turns the loser's ingest into a no-op.
_INGEST_LOCKS: dict[str, threading.Lock] = {}
_INGEST_LOCKS_GUARD = threading.Lock()


def _ingest_lock(ecosystem: str) -> threading.Lock:
    with _INGEST_LOCKS_GUARD:
        return _INGEST_LOCKS.setdefault(ecosystem, threading.Lock())


class OsvError(RuntimeError):
    pass


def supported_ecosystem(ghsa_ecosystem: str) -> bool:
    return ghsa_ecosystem in ECOSYSTEM_MAP


# ---------------------------------------------------------------------------
# Version ranges
# ---------------------------------------------------------------------------

def _introduced_range(ranges: list) -> str | None:
    """A readable ">= x, < y" from OSV's event list, or None.

    `vulnerable_version_range` sat hard-coded None next to a raw copy of
    `ranges` that nothing read. This is the part of it a reader wants.

    OSV expresses several vulnerable branches as repeated
    introduced/fixed pairs inside one range, and folding the whole event
    list into a single pair kept only the last of each. Measured against
    OSV's own Go export: 928 of 15,341 affected entries (6.0%)
    carry more than one `introduced`, and 906 rendered a range that
    contradicted the `first_patched_version` printed beside it.
    GO-2021-0068 showed ">= 1.15.0-0, < 1.15.7" next to
    "first_patched_version: 1.14.14" when the truth is
    [0, 1.14.14) U [1.15.0-0, 1.15.7) -- so an operator on Go 1.13 read it
    and concluded they were unaffected. That is an under-report, which is
    the expensive direction for a triage tool.

    Each introduced/fixed pair is now its own interval, joined with " or ".
    """
    parts: list[str] = []
    for rng in ranges or []:
        for introduced, fixed in _intervals(rng.get("events") or []):
            # OSV writes introduced "0" for "since the beginning", which is
            # not a bound worth rendering.
            lower = None if introduced == "0" else introduced
            if lower and fixed:
                parts.append(f">= {lower}, < {fixed}")
            elif lower:
                parts.append(f">= {lower}")
            elif fixed:
                parts.append(f"< {fixed}")
        if parts:
            return " or ".join(parts)
    return None


def _intervals(events: list) -> list[tuple[str | None, str | None]]:
    """OSV's flat event list, paired into (introduced, fixed) intervals.

    Events are ordered; an `introduced` opens an interval and the next
    `fixed` (or `last_affected`) closes it. An interval left open at the end
    of the list is still vulnerable and is returned with no upper bound.
    """
    out: list[tuple[str | None, str | None]] = []
    current: str | None = None
    open_interval = False
    for event in events:
        if not isinstance(event, dict):
            continue
        if event.get("introduced") is not None:
            if open_interval:
                out.append((current, None))      # unbounded, still vulnerable
            current = event.get("introduced")
            open_interval = True
        elif event.get("fixed") is not None:
            out.append((current, event.get("fixed")))
            current, open_interval = None, False
        elif event.get("last_affected") is not None:
            out.append((current, None))
            current, open_interval = None, False
    if open_interval:
        out.append((current, None))
    return out


# ---------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------

def _download(osv_eco: str, dest: IO[bytes], timeout: int = 120) -> int:
    """Stream the ecosystem's all.zip into *dest*; return its size in bytes.

    Streamed in chunks rather than read() into memory: npm's export is
    ~220 MB. The running cap also stops a hostile or broken upstream
    streaming until the process dies, which no Content-Length check would
    catch.
    """
    # quote(): several OSV ecosystem names contain a space ("GitHub
    # Actions"). Interpolated raw, http.client rejects the path outright.
    url = f"{OSV_BASE}/{urllib.parse.quote(osv_eco)}/all.zip"
    req = urllib.request.Request(url, headers={"user-agent": USER_AGENT})

    def _once() -> int:
        dest.seek(0)
        dest.truncate()
        written = 0
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_BULK_BYTES:
                    raise OsvError(
                        f"OSV bulk for {osv_eco} exceeded "
                        f"{MAX_BULK_BYTES // (1 << 20)} MB; refusing it")
                dest.write(chunk)
        return written

    try:
        return http_retry.with_retries(_once, what=f"OSV bulk {osv_eco}", attempts=2)
    except OsvError:
        raise
    except Exception as e:  # surface a clean message to the UI
        raise OsvError(f"could not download OSV bulk for {osv_eco}: {e}") from e


_QUAL_MAP = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium",
             "HIGH": "high", "CRITICAL": "critical"}
_CVE_RE = re.compile(r"^CVE-\d{4}-\d+$", re.I)
_GHSA_RE = re.compile(r"^GHSA-", re.I)


# ---------------------------------------------------------------------------
# Normalise one OSV record -> the shared advisory shape
# ---------------------------------------------------------------------------

def normalize_osv(rec: dict) -> dict:
    osv_id = rec.get("id", "")
    aliases = rec.get("aliases") or []
    ghsa_id = osv_id if _GHSA_RE.match(osv_id) else next(
        (a for a in aliases if _GHSA_RE.match(a)), osv_id)
    cve_id = next((a for a in aliases if _CVE_RE.match(a)), None)
    if not cve_id and _CVE_RE.match(osv_id):
        cve_id = osv_id

    cwes = list((rec.get("database_specific") or {}).get("cwe_ids") or [])

    # Score from the v3 vector, which is computed exactly per the spec. v4 used
    # to be tried first, which meant the 922 records carrying both got the
    # made-up v4 number in place of the correct v3 one. v4 is no longer scored
    # at all (see cvss.is_v4_vector); the vector is still carried so an operator
    # can look it up, and severity for a v4-only record comes from the
    # publisher's own qualitative rating.
    ds_sev = (rec.get("database_specific") or {}).get("severity")
    cvss_score = None
    cvss_vector = None
    for s in rec.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            score = base_score(s.get("score", ""))
            if score is not None:
                cvss_score, cvss_vector = score, s.get("score", "")
                break
    if cvss_vector is None:
        # No usable v3. Surface whatever vector there is, unscored.
        cvss_vector = next(
            (s.get("score", "") for s in rec.get("severity") or []
             if is_v4_vector(s.get("score", ""))),
            None,
        )
    if ds_sev and str(ds_sev).upper() in _QUAL_MAP:
        severity = _QUAL_MAP[str(ds_sev).upper()]
    else:
        severity = severity_from_score(cvss_score)

    packages = []
    ecos = set()
    for aff in rec.get("affected") or []:
        pkg = (aff or {}).get("package") or {}
        name = pkg.get("name")
        if not name:
            continue
        ranges = aff.get("ranges") or []
        fixed_versions = [
            ev["fixed"]
            for rng in ranges
            for ev in rng.get("events") or []
            if ev.get("fixed")
        ]
        eco = pkg.get("ecosystem")
        if eco:
            ecos.add(eco)
        packages.append({
            "ecosystem": eco,
            "name": name,
            # purl, ranges and versions are not kept: nothing reads
            # them -- not the UI, not app.py, not search_service -- and they
            # were ~8% of the cached payload by bytes and 13% of the memory
            # retained for the Go export, persisted verbatim into SQLite.
            # The one thing a reader wants out of `ranges` is the introduced
            # version, which fills the field that sat hard-coded None beside
            # the raw copy.
            "vulnerable_version_range": _introduced_range(ranges),
            "first_patched_version": fixed_versions[0] if fixed_versions else None,
            "fixed_versions": fixed_versions,
        })

    return {
        "advisory_id": ghsa_id,
        "ghsa_id": ghsa_id,
        "cve_id": cve_id,
        "summary": rec.get("summary") or (rec.get("details") or "")[:120],
        "description": rec.get("details") or "",
        "severity": severity,
        "cvss_score": cvss_score,
        # The vector the score came from, or the v4 vector when there is no
        # score. A v4-only advisory now shows its vector rather than a number
        # nothing computed honestly.
        "cvss_vector": cvss_vector,
        "cwes": cwes,
        "packages": packages,
        "ecosystems": sorted(ecos),
        "html_url": f"https://osv.dev/vulnerability/{osv_id}",
        "references": [r.get("url") for r in (rec.get("references") or []) if r.get("url")],
        "published_at": rec.get("published"),
        "updated_at": rec.get("modified"),
        "withdrawn_at": rec.get("withdrawn"),
        "type": "osv",
        "source": "osv",
        "osv_id": osv_id,
        "aliases": aliases,
    }


# ---------------------------------------------------------------------------
# Keyword tagging (the CWE-less path)
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=1)
def keyword_universe() -> tuple[str, ...]:
    """Every keyword any valid category can ask fetch_osv_native for.

    A category is a curated class or a CWE that MITRE defines (see
    cwe_categories.is_known_category), so the union over all of them is a
    superset of any request's keywords -- which is what makes a match against
    the stored tags exact rather than approximate.
    """
    categories = list(CATEGORIES) + [f"cwe:{cwe_id}" for cwe_id in NAMES]
    return tuple(sorted(category_keywords(categories)))


@functools.lru_cache(maxsize=1)
def keyword_fingerprint() -> str:
    joined = "\n".join(keyword_universe()).encode("utf-8")
    return hashlib.sha256(joined).hexdigest()[:32]


def _trie_pattern(words) -> str:
    """A regex alternation shaped as a trie, so matching never backtracks
    across keywords that share no prefix."""
    trie: dict = {}
    for word in words:
        node = trie
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = {}

    def emit(node: dict) -> str:
        children = sorted((ch, child) for ch, child in node.items() if ch)
        if not children:
            return ""
        alternatives = [re.escape(ch) + emit(child) for ch, child in children]
        body = (alternatives[0] if len(alternatives) == 1
                else "(?:" + "|".join(alternatives) + ")")
        return f"(?:{body})?" if "" in node else body

    return emit(trie)


class _KeywordTagger:
    """Which keywords of the universe occur as substrings of a text.

    Exactly `{k for k in universe if k in text}` -- the semantics the native
    filter has always had -- about seven times faster on npm's export. At
    each position the trie regex returns the longest keyword starting there;
    every shorter keyword starting at the same position is a prefix of that
    one, so adding the longest match's keyword-prefixes recovers all of them.
    """

    def __init__(self, universe: tuple[str, ...]):
        words = [w for w in universe if w]
        self._pattern = re.compile("(?=(" + _trie_pattern(words) + "))")
        known = set(words)
        self._prefixes = {
            w: tuple(w[:i] for i in range(1, len(w) + 1) if w[:i] in known)
            for w in words
        }

    def tags(self, text: str) -> list[str]:
        found: set[str] = set()
        for match in self._pattern.finditer(text):
            longest = match.group(1)
            if longest:
                found.update(self._prefixes[longest])
        return sorted(found)


@functools.lru_cache(maxsize=1)
def _tagger() -> _KeywordTagger:
    return _KeywordTagger(keyword_universe())


def _is_native(record: dict) -> bool:
    # Case-insensitive, to match _GHSA_RE (re.I) which set the field: a
    # lowercase "ghsa-..." id would otherwise come back as native *and* from
    # the CWE path, and be queued for an AI classification it did not need.
    if str(record.get("ghsa_id", "")).upper().startswith("GHSA"):
        return False          # GHSA-sourced -> already covered by the CWE path
    return not record.get("cwes")   # CWE-tagged -> reachable via the CWE filter


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class IngestState:
    ecosystem: str
    ingested_at: float
    record_count: int
    skipped_count: int
    source_bytes: int
    keyword_fingerprint: str

    def fresh(self, max_age: float = DEFAULT_MAX_AGE) -> bool:
        return (self.keyword_fingerprint == keyword_fingerprint()
                and time.time() - self.ingested_at < max_age)


_STATE: dict[str, tuple[float, IngestState | None]] = {}
_STATE_GUARD = threading.Lock()


def _read_state(conn: db.Connection, ecosystem: str) -> IngestState | None:
    row = conn.execute(
        """SELECT ecosystem, ingested_at, record_count, skipped_count,
                  source_bytes, keyword_fingerprint
             FROM osv_ingests WHERE ecosystem = %s""",
        (ecosystem,),
    ).fetchone()
    return IngestState(**row) if row else None


def ingest_state(ecosystem: str, *, cached: bool = True) -> IngestState | None:
    now = time.monotonic()
    if cached:
        with _STATE_GUARD:
            hit = _STATE.get(ecosystem)
        if hit is not None and now - hit[0] < _STATE_TTL:
            return hit[1]
    with db.autocommit() as conn:
        state = _read_state(conn, ecosystem)
    with _STATE_GUARD:
        _STATE[ecosystem] = (now, state)
    return state


def _forget_state(ecosystem: str) -> None:
    with _STATE_GUARD:
        _STATE.pop(ecosystem, None)


def _members(zf: zipfile.ZipFile) -> list[str]:
    return [name for name in zf.namelist() if name.endswith(".json")]


def _read_member(zf: zipfile.ZipFile, name: str) -> dict | None:
    """One normalised record, or None when the member is unusable.

    Bounded on the INFLATED size: the download cap does not limit what
    zf.read() decompresses, so a hostile or corrupt export could inflate one
    member to arbitrary size in memory.
    """
    info = zf.getinfo(name)
    if info.file_size > MAX_MEMBER_BYTES:
        logger.warning("OSV: skipping %s, inflates to %d MB (cap %d MB)",
                       name, info.file_size >> 20, MAX_MEMBER_BYTES >> 20)
        return None
    try:
        return normalize_osv(json.loads(zf.read(name)))
    except Exception:
        # One record of the wrong shape -- a JSON array where an object was
        # expected -- must not make an export of 230k records all-or-nothing.
        logger.debug("skipping unusable OSV record %s", name)
        return None


def _encode(record: dict) -> bytes:
    """The record's JSON as UTF-8.

    A lone surrogate ("\\ud83d", half an emoji) is valid in JSON and in a
    Python str but has no UTF-8 form, and one such record used to raise out
    of the ingest and leave the whole export unindexed. Escaped instead, it
    decodes back to the identical string.
    """
    try:
        return json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(record, separators=(",", ":")).encode("ascii")


def _build_dictionary(zf: zipfile.ZipFile, names: list[str]) -> bytes:
    """A zlib preset dictionary sampled from the export.

    zlib weights the end of the dictionary most, and the samples are records
    of this very ecosystem, so the strings every record repeats -- field
    names, the per-source boilerplate of malicious-package reports, URL
    prefixes -- are already "seen" when each record is compressed alone.

    Random, not evenly spaced: the export is sorted by id, so an evenly
    spaced sample ends on the newest records of the last prefix, and only
    the end of the dictionary survives the 32 KiB window. On npm that put
    nothing but MAL-2026 reports in the window and the payloads came out
    at 78 MB; a shuffled sample of the same size gives 42 MB. Seeded, so
    one export always yields one dictionary.
    """
    rng = random.Random(f"vulnsight-osv-dict:{len(names)}")
    samples = []
    for name in rng.sample(names, min(len(names), _DICT_SAMPLES)):
        record = _read_member(zf, name)
        if record is not None:
            samples.append(_encode(record))
    return b"".join(samples)[-_DICT_BYTES:] or b" "


def _compress(data: bytes, zdict: bytes) -> bytes:
    packer = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY, zdict)
    return packer.compress(data) + packer.flush()


def _decompress(payload: bytes, zdict: bytes) -> dict:
    unpacker = zlib.decompressobj(-15, zdict)
    return json.loads(unpacker.decompress(bytes(payload)) + unpacker.flush())


def _content_hash(encoded: bytes) -> bytes:
    """Identity of a stored row's contents.

    The keyword fingerprint is folded in because `keywords` is derived from
    the record *and* the keyword list: the same record under a new list is a
    row that has to be rewritten.
    """
    digest = hashlib.sha256(encoded)
    digest.update(keyword_fingerprint().encode("ascii"))
    return digest.digest()[:16]


_COLUMNS = "ecosystem, osv_id, published, cwes, native, keywords, content_hash, payload"


def _changed_rows(ecosystem: str, zf: zipfile.ZipFile, names: list[str], zdict: bytes,
                  existing: dict[str, bytes], seen: set[str],
                  counts: dict[str, int]) -> Iterator[tuple]:
    """Rows to write: records that are new or whose contents changed.

    Every record is parsed and hashed, but only a changed one is tagged and
    compressed -- the two expensive steps -- and only a changed one reaches
    the database.

    A record whose id, date or CWEs cannot be stored in a text column (a NUL,
    an unpaired surrogate) is skipped and counted like any other unusable
    record. Written, it failed the COPY and with it every row of the export.
    """
    tagger = _tagger()
    for name in names:
        record = _read_member(zf, name)
        osv_id = record.get("osv_id") if record else None
        if not record or not osv_id or osv_id in seen:
            counts["skipped"] += 1
            continue
        columns = (osv_id, record.get("published_at") or "", *(record.get("cwes") or []))
        if not all(db.storable(str(value)) for value in columns):
            logger.debug("skipping OSV record %s: a value no text column can hold", name)
            counts["skipped"] += 1
            continue
        seen.add(osv_id)
        counts["records"] += 1
        encoded = _encode(record)
        content_hash = _content_hash(encoded)
        if existing.get(osv_id) == content_hash:
            continue
        native = _is_native(record)
        keywords = (tagger.tags(
            (record.get("summary", "") + " " + record.get("description", "")).lower())
            if native else [])
        cwes = sorted({normalize_cwe_id(str(c)) for c in record.get("cwes") or []})
        counts["written"] += 1
        yield (ecosystem, osv_id, record.get("published_at") or "", cwes, native,
               keywords, content_hash, _compress(encoded, zdict))


def _write_ingest(ecosystem: str, zf: zipfile.ZipFile, source_bytes: int,
                  *, force: bool, max_age: float,
                  rebuild_dictionary: bool) -> IngestState:
    """Bring the ecosystem's rows in line with the export, in one transaction.

    A diff, not a replace: OSV changes a few hundred records a day, and
    deleting and re-inserting all 230k of npm's rows each time left as many
    dead tuples behind -- the table grew by its own size per refresh until
    vacuum caught up, which on a hosted database is storage you pay for. The
    compression dictionary is kept across refreshes for the same reason: a
    new one would change every payload's bytes and force a full rewrite.

    A long transaction: npm's COPY alone runs ~35 s, past the statement
    timeout every other session has, and the advisory lock may queue behind
    another process's ingest of the same ecosystem.
    """
    names = _members(zf)
    counts = {"records": 0, "skipped": 0, "written": 0, "removed": 0}
    with db.long_transaction() as conn:
        # Transaction-scoped, so it works through PgBouncer's transaction
        # pooling and is released by the COMMIT that publishes the ingest.
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                     (f"osv-ingest:{ecosystem}",))
        current = _read_state(conn, ecosystem)
        if not force and current is not None and current.fresh(max_age):
            return current        # another process finished it while we downloaded
        zdict = None
        if current is not None and not rebuild_dictionary:
            row = conn.execute("SELECT compression_dict FROM osv_ingests WHERE ecosystem = %s",
                               (ecosystem,)).fetchone()
            zdict = bytes(row["compression_dict"]) if row else None
        if zdict is None:
            zdict = _build_dictionary(zf, names)
            # Every payload must be re-encoded against the new dictionary.
            conn.execute("DELETE FROM osv_records WHERE ecosystem = %s", (ecosystem,))
        existing = {
            row["osv_id"]: bytes(row["content_hash"])
            for row in conn.execute(
                "SELECT osv_id, content_hash FROM osv_records WHERE ecosystem = %s",
                (ecosystem,))
        }
        conn.execute(
            """INSERT INTO osv_ingests (ecosystem, ingested_at, record_count,
                   skipped_count, source_bytes, keyword_fingerprint, compression_dict)
               VALUES (%s, %s, 0, 0, %s, %s, %s)
               ON CONFLICT (ecosystem) DO UPDATE SET
                 ingested_at = excluded.ingested_at,
                 source_bytes = excluded.source_bytes,
                 keyword_fingerprint = excluded.keyword_fingerprint,
                 compression_dict = excluded.compression_dict""",
            (ecosystem, time.time(), source_bytes, keyword_fingerprint(), zdict),
        )
        seen: set[str] = set()
        rows = _changed_rows(ecosystem, zf, names, zdict, existing, seen, counts)
        # Nothing here is visible before COMMIT. Readers take each page in its
        # own snapshot and check the dictionary digest read with it (_query).
        if not existing:
            with conn.cursor() as cur, cur.copy(
                    f"COPY osv_records ({_COLUMNS}) FROM STDIN") as copy:
                for row in rows:
                    copy.write_row(row)
        else:
            conn.execute("CREATE TEMP TABLE osv_stage (LIKE osv_records) ON COMMIT DROP")
            with conn.cursor() as cur, cur.copy(
                    f"COPY osv_stage ({_COLUMNS}) FROM STDIN") as copy:
                for row in rows:
                    copy.write_row(row)
            conn.execute(
                f"""INSERT INTO osv_records ({_COLUMNS})
                    SELECT {_COLUMNS} FROM osv_stage
                    ON CONFLICT (ecosystem, osv_id) DO UPDATE SET
                      published = excluded.published, cwes = excluded.cwes,
                      native = excluded.native, keywords = excluded.keywords,
                      content_hash = excluded.content_hash,
                      payload = excluded.payload""")
            removed = [osv_id for osv_id in existing if osv_id not in seen]
            if removed:
                conn.execute(
                    "DELETE FROM osv_records WHERE ecosystem = %s AND osv_id = ANY(%s)",
                    (ecosystem, removed))
            counts["removed"] = len(removed)
        conn.execute(
            "UPDATE osv_ingests SET record_count = %s, skipped_count = %s "
            "WHERE ecosystem = %s",
            (counts["records"], counts["skipped"], ecosystem),
        )
        state = _read_state(conn, ecosystem)
    logger.info("OSV %s: %d records, %d written, %d removed, %d skipped", ecosystem,
                counts["records"], counts["written"], counts["removed"], counts["skipped"])
    if counts["skipped"]:
        # At INFO, not debug: silent data loss is the failure mode this whole
        # tool exists to avoid.
        logger.info("OSV %s: skipped %d unusable record(s) of %d", ecosystem,
                    counts["skipped"], counts["skipped"] + counts["records"])
    assert state is not None
    return state


def ingest_ecosystem(ghsa_ecosystem: str, *, force: bool = False,
                     max_age: float = DEFAULT_MAX_AGE,
                     rebuild_dictionary: bool = False) -> IngestState:
    """Download one ecosystem's export and bring its rows in line, atomically."""
    osv_eco = ECOSYSTEM_MAP.get(ghsa_ecosystem)
    if not osv_eco:
        raise OsvError(f"ecosystem '{ghsa_ecosystem}' not supported by OSV bulk mode")
    started = time.monotonic()
    with tempfile.TemporaryFile(prefix="vulnsight-osv-") as tmp:
        size = _download(osv_eco, tmp)
        tmp.seek(0)
        # Validated before anything is written: a half-written or non-zip
        # download must never replace an index that still works.
        if not zipfile.is_zipfile(tmp):
            raise OsvError(f"OSV bulk response for {osv_eco} is not a valid zip archive")
        tmp.seek(0)
        try:
            with zipfile.ZipFile(tmp) as zf:
                state = _write_ingest(ghsa_ecosystem, zf, size, force=force,
                                      max_age=max_age,
                                      rebuild_dictionary=rebuild_dictionary)
        except zipfile.BadZipFile as e:
            raise OsvError(f"invalid OSV bulk archive for {osv_eco}: {e}") from e
    _forget_state(ghsa_ecosystem)
    logger.info("OSV %s ingested: %d records in %.1fs", ghsa_ecosystem,
                state.record_count, time.monotonic() - started)
    return state


def _ensure_ingested(ghsa_ecosystem: str, *, force: bool,
                     need_keywords: bool) -> IngestState:
    """The ecosystem's ingest, refreshed first when it is missing or stale."""
    state = ingest_state(ghsa_ecosystem)
    if not force and state is not None and state.fresh():
        return state
    with _ingest_lock(ghsa_ecosystem):
        state = ingest_state(ghsa_ecosystem, cached=False)
        if not force and state is not None and state.fresh():
            return state
        try:
            return ingest_ecosystem(ghsa_ecosystem, force=force)
        except Exception as e:
            # A stale index beats no index -- unless its keyword tags came
            # from a different keyword list, which would answer the native
            # path with wrong rows rather than old ones.
            usable = (state is not None and not force
                      and (not need_keywords
                           or state.keyword_fingerprint == keyword_fingerprint()))
            if usable:
                assert state is not None
                logger.warning(
                    "OSV refresh for %s failed (%s); using the existing index, "
                    "which is %.1f hours old", ghsa_ecosystem, e,
                    (time.time() - state.ingested_at) / 3600)
                return state
            if isinstance(e, OsvError):
                raise
            raise OsvError(f"could not ingest OSV bulk for {ghsa_ecosystem}: {e}") from e


# ---------------------------------------------------------------------------
# Query
# ---------------------------------------------------------------------------

# Compression dictionaries by (ecosystem, md5 of the dictionary). Keyed by
# content, not by ingest time: a refresh keeps the dictionary, so the cached
# copy stays valid across refreshes and is only re-fetched after a rebuild.
_DICTS: dict[tuple[str, str], bytes] = {}
_DICTS_GUARD = threading.Lock()


def _dictionary(conn: db.Connection, ecosystem: str, digest: str) -> bytes | None:
    """The dictionary whose md5 is *digest*, or None if it has been replaced."""
    key = (ecosystem, digest)
    with _DICTS_GUARD:
        hit = _DICTS.get(key)
    if hit is not None:
        return hit
    row = conn.execute(
        "SELECT compression_dict FROM osv_ingests WHERE ecosystem = %s",
        (ecosystem,),
    ).fetchone()
    if row is None:
        return None
    zdict = bytes(row["compression_dict"])
    if hashlib.md5(zdict, usedforsecurity=False).hexdigest() != digest:
        return None         # rebuilt between the page and this read
    with _DICTS_GUARD:
        for stale in [k for k in _DICTS if k[0] == ecosystem]:
            del _DICTS[stale]
        _DICTS[key] = zdict
    return zdict


def _query(ecosystem: str, where: LiteralString, params: tuple, *, published, affects,
           severity, max_results: int) -> list[dict]:
    """Records matching *where*, newest first, through the common filters.

    The common filters (published / affects / severity) stay in Python --
    query_filters is the one vocabulary every source is filtered with -- so
    rows are pulled a page at a time in published order and decoding stops
    as soon as max_results have passed. Sorting before the filters is safe:
    filtering a sorted list keeps it sorted.

    Each page is one autocommit statement -- one round trip -- that returns
    the md5 of the dictionary its payloads were compressed with, read in the
    same snapshot as the rows. A rebuild that commits mid-read therefore
    cannot pair payloads with the wrong dictionary: the digest no longer
    matches, and the page is read again.
    """
    out: list[dict] = []
    if max_results <= 0:
        return out
    with db.autocommit() as conn:
        cursor_key: tuple[str, str] | None = None
        retried = False
        # Pages are separate snapshots, so a refresh between two of them can
        # move a record's `published` older and hand it back a second time.
        seen: set[str] = set()
        while len(out) < max_results:
            page_where = where
            page_params = params
            if cursor_key is not None:
                # Keyset pagination in (published DESC, osv_id) order.
                page_where += " AND (published < %s OR (published = %s AND osv_id > %s))"
                page_params = (*params, cursor_key[0], cursor_key[0], cursor_key[1])
            rows = conn.execute(
                "SELECT d.digest, r.osv_id, r.published, r.payload"
                " FROM (SELECT md5(compression_dict) AS digest FROM osv_ingests"
                "        WHERE ecosystem = %s) d"
                " CROSS JOIN LATERAL ("
                "   SELECT osv_id, published, payload FROM osv_records"
                "    WHERE ecosystem = %s AND " + page_where +
                "    ORDER BY published DESC, osv_id LIMIT %s) r",
                (ecosystem, ecosystem, *page_params, _PAGE_SIZE),
            ).fetchall()
            if not rows:
                break
            zdict = _dictionary(conn, ecosystem, rows[0]["digest"])
            if zdict is None:
                if retried:
                    raise OsvError(f"OSV index for {ecosystem} kept changing mid-query")
                retried = True
                continue
            for row in rows:
                if row["osv_id"] in seen:
                    continue
                seen.add(row["osv_id"])
                record = _decompress(row["payload"], zdict)
                if matches_common_filters(
                    record, published=published, affects=affects, severity=severity
                ):
                    out.append(record)
                    if len(out) >= max_results:
                        break
            if len(rows) < _PAGE_SIZE:
                break
            cursor_key = (rows[-1]["published"], rows[-1]["osv_id"])
    return out


def fetch_osv(ecosystem: str, cwes: list[str], affects: str | None = None,
              severity: str | None = None, max_results: int = 200,
              force_refresh: bool = False,
              published: str | None = None) -> list[dict]:
    """The ecosystem's OSV records carrying any of *cwes* (+ optional filters).

    Records with none of the target CWEs are dropped. Sorted newest-first.
    """
    if ecosystem in (None, "", "any"):
        raise OsvError("OSV bulk mode needs a specific ecosystem (not 'any')")
    if not supported_ecosystem(ecosystem):
        raise OsvError(f"ecosystem '{ecosystem}' not supported by OSV bulk mode")
    # str(): a non-string here raised out as an AttributeError, which is
    # not an OsvError, so it escaped per-source degradation and 500'd the
    # entire search instead of dropping OSV.
    want = sorted({normalize_cwe_id(str(c)) for c in cwes})
    _ensure_ingested(ecosystem, force=force_refresh, need_keywords=False)
    if not want:
        return []
    return _query(ecosystem, "cardinality(cwes) > 0 AND cwes && %s::text[]", (want,),
                  published=published, affects=affects, severity=severity,
                  max_results=max_results)


def fetch_osv_native(
    ecosystem: str,
    categories: list[str],
    max_results: int = 100,
    force_refresh: bool = False,
    affects: str | None = None,
    severity: str | None = None,
    published: str | None = None,
) -> list[dict]:
    """Return source-native OSV records (GO-/RUSTSEC-/PYSEC-…) that CWE filtering
    can never reach, narrowed by bug-class keywords so the AI has a sane pool.

    These carry no CWE tag, so the caller is expected to run the AI classifier on
    them to decide which are genuinely BAC / injection / etc.
    """
    if ecosystem in (None, "", "any"):
        raise OsvError("OSV native mode needs a specific ecosystem (not 'any')")
    if not supported_ecosystem(ecosystem):
        raise OsvError(f"ecosystem '{ecosystem}' not supported by OSV bulk mode")
    kws = category_keywords(categories)
    unindexed = sorted(set(kws) - set(keyword_universe()))
    if unindexed:
        # Cannot happen for a category is_known_category accepts. Refused
        # loudly rather than answered from tags that never looked for it.
        raise OsvError(f"keywords not in the OSV keyword index: {', '.join(unindexed)}")
    _ensure_ingested(ecosystem, force=force_refresh, need_keywords=True)
    if kws:
        where, params = "native AND keywords && %s::text[]", (kws,)
    else:
        where, params = "native", ()
    rows = _query(ecosystem, where, params, published=published, affects=affects,
                  severity=severity, max_results=max_results)
    return [dict(r, native=True) for r in rows]


def cache_status() -> list[dict]:
    """For the UI: which ecosystems are indexed, how big and how old."""
    with db.autocommit() as conn:
        rows = conn.execute(
            "SELECT ecosystem, ingested_at, record_count, source_bytes FROM osv_ingests"
        ).fetchall()
    by_eco = {row["ecosystem"]: row for row in rows}
    now = time.time()
    return [
        {
            "ecosystem": eco,
            "size_mb": round(by_eco[eco]["source_bytes"] / 1e6, 1),
            "age_hours": round((now - by_eco[eco]["ingested_at"]) / 3600, 1),
            "records": by_eco[eco]["record_count"],
        }
        for eco in ECOSYSTEM_MAP
        if eco in by_eco
    ]
