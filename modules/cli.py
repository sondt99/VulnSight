"""Searching and ranking from a terminal.

The same engine the web UI runs on, called directly rather than over HTTP:
no server to start, no token to mint, and `--json` for the cases where a
person is not the one reading. `modules.admin` is the operator's side of
the same line, and this is the analyst's.

Printed for a person by default, because a wall of JSON is not an answer
anyone reads. Every number a table states is the one the API states, from
the same call, so a demo and a script cannot disagree.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys

from . import config, db, ghsa_client as ghsa, repo_board, search_service
from .cwe_categories import CATEGORIES, ECOSYSTEMS

#: Wide enough for the longest advisory id and repository name in practice,
#: narrow enough that two columns still fit an 80-column terminal.
_ID = 24
_REPO = 44


def _print_table(rows: list[list[str]], headers: list[str]) -> None:
    """Columns aligned on their widest cell, which is all a table needs."""
    if not rows:
        print("(nothing)")
        return
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(len(headers))]
    print("  ".join(h.ljust(widths[i]) for i, h in enumerate(headers)).rstrip())
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())


def _clip(text: object, width: int) -> str:
    text = str(text if text is not None else "")
    return text if len(text) <= width else text[: width - 1] + "…"


def _categories(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def cmd_classes(args) -> int:
    """What a search can be asked for, because `bac` is not guessable."""
    if args.json:
        print(json.dumps({k: v["label"] for k, v in CATEGORIES.items()}, indent=2))
        return 0
    rows = [[key, _clip(spec["label"], 44), str(len(spec["core"]) + len(spec["extended"]))]
            for key, spec in sorted(CATEGORIES.items())]
    _print_table(rows, ["class", "name", "cwes"])
    print(f"\n{len(rows)} classes. Any single CWE also works, as cwe:639.")
    return 0


def cmd_search(args) -> int:
    body = {
        "categories": _categories(args.classes),
        "ecosystem": args.ecosystem,
        "max_results": args.limit,
        "sources": [s.strip() for s in args.sources.split(",") if s.strip()],
    }
    if args.severity != "any":
        body["severity"] = args.severity
    if args.published:
        body["published"] = args.published
    if args.affects:
        body["affects"] = args.affects
    try:
        query = search_service.parse_search_query(body)
        outcome = search_service.run_search(query)
    except search_service.SearchError as e:
        print(f"error: {e.public_message}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({"count": len(outcome.results), "results": outcome.results,
                          "warnings": outcome.warnings, "stats": outcome.stats}, indent=2))
        return 0

    rows = [[_clip(a.get("advisory_id"), _ID), _clip(a.get("cve_id") or "", 18),
             _clip(a.get("severity"), 8), _clip((a.get("published_at") or "")[:10], 10),
             _clip(a.get("summary"), 58)]
            for a in outcome.results]
    _print_table(rows, ["advisory", "cve", "severity", "published", "summary"])
    print(f"\n{len(outcome.results)} advisories from "
          f"{', '.join(f'{k} {v}' for k, v in sorted(outcome.per_source.items())) or 'no source'}.")
    for warning in outcome.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return 0


def cmd_repos(args) -> int:
    body = {
        "categories": _categories(args.classes),
        "ecosystem": args.ecosystem,
        "years": args.years,
        "limit": args.limit,
        "kinds": [args.kind] if args.kind else [],
    }
    try:
        board = repo_board.build_board(body, force=args.refresh)
    except repo_board.BoardError as e:
        print(f"error: {e.public_message}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(board, indent=2))
        return 0

    rows = [[str(rank), _clip(r["repo"], _REPO), str(r["advisories"]),
             (f"{r['confirmed']}/{r['scored']}" if r["scored"] else "-"),
             _clip(r["kind"] if r["kind"] != "unknown" else "", 12),
             _clip(r["worst_severity"], 8), r["last_published"] or "-"]
            for rank, r in enumerate(board["repos"], 1)]
    _print_table(rows, ["#", "repository", "adv", "ai", "kind", "worst", "last"])

    counted = (f"the {board['advisories']} most recent advisories" if board["truncated"]
               else f"{board['advisories']} advisories")
    shown = (f"{board['total_repos']} of {board['total_repos_unfiltered']} repositories"
             if args.kind else f"{board['total_repos']} repositories")
    age = "just now" if not board["cached"] else f"{board['age_hours']:.0f} hours ago"
    print(f"\n{shown} across {counted}, built {age}. Pass --refresh for today's.")
    for warning in board["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m modules.cli",
        description="Search advisories by bug class, and rank the repositories "
                    "a class keeps coming back in.")
    parser.add_argument("--json", action="store_true",
                        help="the API's own shape, for a script rather than a person")
    parser.add_argument("--debug", action="store_true",
                        help="full tracebacks, for when the one-line reason is not enough")
    sub = parser.add_subparsers(dest="command", required=True)

    classes = sub.add_parser("classes", help="the bug classes a search accepts")
    classes.set_defaults(func=cmd_classes)

    search = sub.add_parser("search", help="advisories matching a bug class")
    search.add_argument("classes", help="comma separated: bac,sqli or cwe:639")
    search.add_argument("--ecosystem", default="any", choices=["any", *ECOSYSTEMS])
    search.add_argument("--severity", default="any",
                        choices=["any", "low", "medium", "high", "critical"])
    search.add_argument("--published", default="", help='a date filter, like ">=2026-01-01"')
    search.add_argument("--affects", default="", help="an exact package name")
    search.add_argument("--sources", default="ghsa", help="comma separated: ghsa,osv,nvd")
    search.add_argument("--limit", type=int, default=20, help="1 to 500 (default 20)")
    search.set_defaults(func=cmd_search)

    repos = sub.add_parser("repos", help="repositories ranked by how often a class recurs")
    repos.add_argument("classes", help="comma separated: bac,sqli or cwe:639")
    repos.add_argument("--ecosystem", default="any", choices=["any", *ECOSYSTEMS])
    repos.add_argument("--kind", default="",
                       choices=["", "library", "application", "plugin", "unknown"],
                       help="serve only this kind")
    repos.add_argument("--years", type=int, default=repo_board.ranking.DEFAULT_YEARS,
                       help=f"how far back to count (default {repo_board.ranking.DEFAULT_YEARS})")
    repos.add_argument("--limit", type=int, default=20, help="rows (default 20)")
    repos.add_argument("--refresh", action="store_true",
                       help="walk GHSA again instead of serving the kept board; minutes")
    repos.set_defaults(func=cmd_repos)
    return parser


class _OneLine(logging.Handler):
    """A warning a person can act on, without the traceback under it.

    The library logs with `exc_info=True` because a server's log is read
    by whoever maintains it. A terminal is read by whoever is working, and
    thirty frames of a handled cache miss bury the answer they asked for.
    `--debug` puts the frames back.
    """

    def emit(self, record: logging.LogRecord) -> None:
        print(f"{record.levelname.lower()}: {record.getMessage()}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.debug:
        logging.basicConfig(level=logging.DEBUG, stream=sys.stderr)
    else:
        logging.basicConfig(level=logging.WARNING, handlers=[_OneLine()], force=True)
    # Loaded here rather than at import: `--help` should work in a checkout
    # with no .env, and importing this module should not read one.
    config.load_dotenv()
    try:
        return args.func(args)
    except db.DatabaseNotConfigured:
        print("error: this needs a database for the part it keeps between runs. "
              "Set DATABASE_URL, or run it from a checkout with a .env.",
              file=sys.stderr)
        return 2
    except ghsa.GhsaError as e:
        print(f"error: GitHub could not be reached: {e}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        # A board walk takes minutes, so this is a normal way to end one.
        print("\nstopped.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
