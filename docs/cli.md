# The command line

The same engine the web UI runs on, called directly. No server to start,
no token to mint, and a database only for the part it keeps between runs.

```bash
python -m modules.cli classes
python -m modules.cli search ssrf --ecosystem maven --limit 10
python -m modules.cli repos ssrf --ecosystem maven --kind library
```

Add `--json` to any of them for the API's own answer, so a demo and a
script cannot disagree about a number.

## What each command is for

`classes` lists what a search can be asked for, because `bac` is not
guessable. Any single CWE works too, written `cwe:639`.

`search` finds advisories of one bug class. It is the fast one: a few
seconds, and it does not need a database.

`repos` ranks the repositories a bug class keeps coming back in, which is
the question worth asking before choosing a target. The first run for a
question walks GHSA and takes about a minute; after that it is served
from what was kept, for a week. `--refresh` spends a fresh walk.

## The flags worth knowing

| Flag | Means |
| --- | --- |
| `--ecosystem maven` | one registry: maven, npm, pypi, go, nuget, rubygems, composer, rust |
| `--kind library` | only the kind asked for, applied before the row limit |
| `--years 5` | how far back to count, for `repos` (default 3) |
| `--severity high` | at least this severe, for `search` |
| `--published ">=2026-01-01"` | a date filter, for `search` |
| `--affects org.apache.camel:camel-core` | one exact package |
| `--refresh` | walk GHSA again rather than serve the kept board |
| `--json` | the API's answer rather than a table |
| `--debug` | full tracebacks, when the one-line reason is not enough |

## Reading the board

```
#  repository                             adv  ai   kind     worst     last
1  github.com/apache/camel                6    4/5  library  critical  2026-07-06
2  github.com/fasterxml/jackson-databind  2    -    library  medium    2026-09-28
```

`adv` counts advisories of this class in the window. `ai` is how many of
the ones the AI scored it confirmed, and `-` means none were scored
rather than none were confirmed. `kind` is blank when nothing the project
says decides it, which is not the same as having been looked at and found
to be neither. `worst` is reported, not ranked on: one critical does not
outrank five highs, because the question is which bug class recurs here.

## Why a kind is blank

A kind is read from what the project says about itself, in the order the
evidence is worth: the package coordinate its ecosystem made it use, then
its topics, then its description, then its name. When none of those
decide, the row says nothing rather than guessing, because a label that
is confidently wrong is worse for targeting than no label. `--json`
carries `kind_reason` for every row, which quotes the evidence.

## When it cannot reach something

A search and a board are both built from GitHub, and kept in Postgres
afterwards. Losing the database costs the keeping, not the answer: the
board is still built and still printed, with a warning line saying it was
not kept. Losing GitHub ends in `error: GitHub could not be reached`,
except for a board that was kept earlier, which is served with a warning
that it is the board as it was last built.

Exit codes are `0` for an answer, `1` for a question the service refused,
`2` for a missing database, `3` for GitHub being unreachable, and `130`
for Ctrl-C, which is a normal way to end a walk that takes minutes.

## The API instead

Everything here is also an HTTP endpoint, which is what a script on
another machine should use: see [the API guide](api-guide.md) for the
five tasks as pasteable commands, and [the API reference](api.md) for
every parameter.
