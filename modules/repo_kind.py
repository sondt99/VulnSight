"""What a repository is: something you depend on, deploy, or extend.

The distinction an operator is making when they read a board is not
"framework or not". It is whether a bug in this project reaches them
through their own dependencies, or only if they run the thing. An SSRF in
`jackson-databind` is in every service that parses JSON with it; the same
bug in GeoServer is in GeoServer. So the axis is how the code arrives:

  library      you depend on it. A framework, an SDK and a client are all
               this, because all three arrive as a dependency
  application  you deploy and run it: a web app, a server, a platform
  plugin       it extends another product and cannot run alone
  unknown      nothing in the project says, which is reported rather than
               guessed at

Every answer carries the evidence it was reached by, so a reader can
disagree with a specific sentence rather than with a label. The evidence is
the project's own words: the package coordinate its ecosystem made it use,
the topics and description its authors wrote, and the name they chose. None
of it is an opinion about the code, and where a project says nothing the
answer is `unknown` rather than a default.

Two readings that look obvious and are wrong, both found by measuring this
against 28 real repositories: "Build cross-platform web apps" describes a
tool for building applications rather than an application, and
"cross-platform" is not a platform.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

LIBRARY = "library"
APPLICATION = "application"
PLUGIN = "plugin"
UNKNOWN = "unknown"
KINDS = (LIBRARY, APPLICATION, PLUGIN, UNKNOWN)


@dataclass(frozen=True)
class Verdict:
    kind: str
    reason: str

    def as_dict(self) -> dict:
        return {"kind": self.kind, "kind_reason": self.reason}


#: Package coordinates that say what a thing is because the ecosystem makes
#: them say it. A Jenkins plugin cannot be published under another groupId.
_PACKAGE_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"^org\.jenkins-ci\.plugins\b"), PLUGIN, "published under org.jenkins-ci.plugins"),
    (re.compile(r"^io\.jenkins\.plugins\b"), PLUGIN, "published under io.jenkins.plugins"),
)

#: A description that opens with a verb of making is telling you what the
#: project *builds*, not what it *is*: "Build cross-platform web apps" is a
#: tool for building applications. Checked over the whole description
#: rather than as a lookbehind, because a determiner sits between the verb
#: and the noun ("Develop a platform") and `re` has no variable-width one.
_MAKES = re.compile(r"^\s*(?:build|create|develop|write|make|ship|generate)s?\b", re.I)
#: And "cross-platform" is not a platform.
_NOT_COMPOUND = r"(?<!cross-)(?<!multi-)(?<!any-)"

_APPLICATION_NOUNS = (
    r"server|platform|suite|portal|cms|registry|database|dbms|wiki"
    r"|dashboard|control panel|control plane|middleware|scheduler"
)

#: Words an author uses about their own project. Ordered: the first match
#: wins, so the more specific phrasings come first.
_DESCRIPTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bplugin for\b|\bplugin that\b|\bextension for\b|\badd-?on for\b"
                r"|\bmacro for\b"
                r"|\b(?:jenkins|wordpress|grafana|maven|gradle|eclipse) plugin\b", re.I), PLUGIN),
    (re.compile(r"\b(?:client )?librar(?:y|ies)\b|\bsdk\b|\bframework\b|\btoolkit\b"
                r"|\bbindings?\b|\bwrapper for\b|\bapi (?:client|wrapper)\b"
                r"|\bdriver for\b|\bdata-?binding\b|\bparser\b"
                r"|\bimplementation of\b", re.I), LIBRARY),
    (re.compile(r"\bself-?hosted\b|\b(?:monitor|manager) for\b"
                rf"|{_NOT_COMPOUND}\b(?:an?|the|open[- ]source) (?:web )?(?:app|application)\b"
                rf"|{_NOT_COMPOUND}\b(?:{_APPLICATION_NOUNS})\b", re.I), APPLICATION),
)

#: Topics an author puts on their own repository, read the same way.
_TOPIC_KINDS: dict[str, str] = {
    "library": LIBRARY, "framework": LIBRARY, "sdk": LIBRARY, "client": LIBRARY,
    "api-client": LIBRARY, "api-wrapper": LIBRARY, "toolkit": LIBRARY, "parser": LIBRARY,
    "jenkins-plugin": PLUGIN, "plugin": PLUGIN, "extension": PLUGIN,
    "wordpress-plugin": PLUGIN, "gradle-plugin": PLUGIN, "maven-plugin": PLUGIN,
    "webapp": APPLICATION, "web-application": APPLICATION, "cms": APPLICATION,
    "self-hosted": APPLICATION, "server": APPLICATION, "platform": APPLICATION,
    "application-server": APPLICATION, "database": APPLICATION, "dbms": APPLICATION,
    "control-plane": APPLICATION, "job-scheduler": APPLICATION, "scheduler": APPLICATION,
}

#: Repository name endings the ecosystem uses consistently enough to read.
_NAME_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"-plugin$|^plugin-"), PLUGIN, "the repository is named as a plugin"),
    (re.compile(r"-sdk$|^sdk-|-client$|-api$|-lib$|-libraries$"), LIBRARY,
     "the repository is named as a library"),
)


def _packages_say(packages: list[str]) -> Verdict | None:
    for name in packages:
        if not isinstance(name, str):
            continue
        for pattern, kind, reason in _PACKAGE_RULES:
            if pattern.search(name):
                return Verdict(kind, reason)
    return None


def _topics_say(topics: list[str]) -> Verdict | None:
    for topic in topics:
        kind = _TOPIC_KINDS.get(str(topic).strip().lower())
        if kind:
            return Verdict(kind, f'the repository is tagged "{topic}"')
    return None


def _description_says(description: str) -> Verdict | None:
    builds_things = bool(_MAKES.match(description))
    for pattern, kind in _DESCRIPTION_RULES:
        if kind is APPLICATION and builds_things:
            continue
        found = pattern.search(description)
        if found:
            return Verdict(kind, f'its description says "{found.group(0).strip()}"')
    return None


def _name_says(repo: str) -> Verdict | None:
    name = repo.rsplit("/", 1)[-1].lower()
    for pattern, kind, reason in _NAME_RULES:
        if pattern.search(name):
            return Verdict(kind, reason)
    return None


def classify(repo: str, *, description: str = "", topics: list[str] | None = None,
             packages: list[str] | None = None) -> Verdict:
    """What this repository is, and the evidence for it.

    The order is what the evidence is worth. A package coordinate is a fact
    the ecosystem enforced. A topic is the author choosing from a shared
    vocabulary, so it is read before their prose, which is written to sell
    the project rather than to categorise it. A name is a convention and
    comes last.
    """
    for found in (_packages_say(packages or []),
                  _topics_say(topics or []),
                  _description_says(description or ""),
                  _name_says(repo)):
        if found is not None:
            return found
    return Verdict(UNKNOWN, "nothing in the project says what it is")


def valid_kinds(raw: object) -> list[str]:
    """The kinds a caller asked to see, checked. Empty means all of them."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise TypeError("kinds must be a list")
    wanted = [str(k).strip().lower() for k in raw if str(k).strip()]
    unknown = [k for k in wanted if k not in KINDS]
    if unknown:
        raise ValueError(f"Unsupported kind(s): {', '.join(unknown)}")
    return list(dict.fromkeys(wanted))
