"""Which source repository an advisory is about.

A bug class says what kind of mistake was made; a repository says who keeps
making it. Ranking repositories by how often the same class comes back is
how an operator picks what to look at next, so every advisory has to name
one, consistently enough that two spellings of the same project do not
become two rows.

GitHub states it outright in `source_code_location`, and it is populated on
98% of reviewed advisories (measured over 300 under CWE-639/862/285/284, all
of them on github.com). The rest, and every OSV record, name the repository
only in a reference URL, so that is the fallback.
"""

from __future__ import annotations

import re

#: Forges whose URLs are `host/owner/name`. Each one's own aliases map to a
#: single host, so `www.github.com/a/b` and `github.com/a/b` are one repo.
HOSTS: dict[str, str] = {
    "github.com": "github.com",
    "www.github.com": "github.com",
    "gitlab.com": "gitlab.com",
    "www.gitlab.com": "gitlab.com",
    "bitbucket.org": "bitbucket.org",
    "www.bitbucket.org": "bitbucket.org",
    "codeberg.org": "codeberg.org",
    "gitea.com": "gitea.com",
}

#: Paths under a forge that are not an owner: a blog, the docs, a search.
#: `github.com/advisories/GHSA-x` is an advisory page, not the repository it
#: describes, and it appears in nearly every record's references.
NOT_AN_OWNER = frozenset({
    "about", "advisories", "apps", "blog", "collections", "contact", "docs",
    "enterprise", "events", "explore", "features", "issues", "login",
    "marketplace", "new", "notifications", "orgs", "pricing", "pulls",
    "search", "security", "settings", "site", "sponsors", "stars", "topics",
    "trending", "users",
})

#: What a repository page can be followed by: a path we discard, a query, a
#: fragment, or nothing. `/tree/main`, `/commit/abc`, `/security/advisories`.
_REPO_URL = re.compile(
    r"^(?:https?://)?(?P<host>[A-Za-z0-9.-]+)/"
    r"(?P<owner>[A-Za-z0-9][\w.-]*)/"
    r"(?P<name>[A-Za-z0-9][\w.-]*?)(?:\.git)?"
    r"(?:[/?#].*)?$"
)


def parse_repo_url(url: object) -> str | None:
    """`host/owner/name` for a forge URL, or None.

    The name is returned lower-cased: forges treat owner and repository
    names case-insensitively, and `OpenRemote/openremote` and
    `openremote/openremote` are one project, which a ranking must not split.
    """
    if not isinstance(url, str) or not url.strip():
        return None
    match = _REPO_URL.match(url.strip())
    if not match:
        return None
    host = HOSTS.get(match["host"].lower())
    if host is None:
        return None
    owner, name = match["owner"].lower(), match["name"].lower()
    if owner in NOT_AN_OWNER or name in (".", ".."):
        return None
    return f"{host}/{owner}/{name}"


def repo_of(advisory: dict) -> str | None:
    """The repository an advisory is about, or None when nothing names one.

    `source_code_location` is what the publisher said; a reference URL is an
    inference, and the first forge URL among the references is the right one
    to infer from because GitHub lists the project's own links before the
    external write-ups.
    """
    stated = parse_repo_url(advisory.get("source_repo"))
    if stated:
        return stated
    for reference in advisory.get("references") or []:
        found = parse_repo_url(reference)
        if found:
            return found
    return None
