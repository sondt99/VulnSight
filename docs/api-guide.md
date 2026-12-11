# Using the API

Five things people actually do with VulnSight from a script, each one a
command you can paste. [HTTP API](api.md) is the reference: every endpoint,
every field, every error. This page is the way in.

Everything below works against a local install or a deployment; set `VS` to
whichever you are using.

```bash
VS=http://127.0.0.1:5000        # or https://your-deployment.example
```

## 1. Get a token

Every endpoint but `/api/v1/meta` needs credentials. There are two ways to
get one, and they produce the same kind of token.

**From the browser.** Sign in, then **API tokens** in the top bar. Name what
will use it, choose how long it should last, and copy it. The dialog also
shows a `curl` command and a short Python program with the token and your
host already in them, so the first call is a paste.

**From the command line**, where the app runs:

```bash
python -m modules.admin token create "nightly scan"
```

Either way it is printed once: only its SHA-256 is stored, so it cannot be
read back. A token lasts 90 days unless you say otherwise, and
`python -m modules.admin token list` shows every token with its state and
last use. `token revoke ID`, or the button in that dialog, ends one.

```bash
TOKEN=...        # keep it out of your shell history: read it from a file,
                 # or a password manager, rather than typing it inline
```

A token is a full credential: it can search, spend AI budget and read every
result. The one thing it cannot do is make or revoke tokens, so a leaked one
cannot mint replacements for itself.

## 2. Find the advisories for a bug class

```bash
curl -s -X POST $VS/api/v1/search \
  -H "X-VulnSight-Token: $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"categories":["sqli"],"ecosystem":"maven","max_results":20}'
```

`categories` is the whole idea: a bug class rather than a keyword. Pass a
curated class (`sqli`, `xss`, `bac`, `ssrf`, `deserialization`, and 24
more), or a single CWE as `cwe:639`. `GET $VS/api/v1/meta` lists every
class and needs no token.

The useful filters are `ecosystem`, `severity`, `published` (`">=2026-01-01"`),
`affects` (an exact package name) and `sources`. Read `stats` in the
response rather than guessing why `count` is smaller than you expected: it
names each stage, so "the same advisory from two sources" and "a local
filter rejected them" are different numbers.

## 3. Rank the repositories a bug class keeps coming back in

A search says which advisories match. This says which project to look at.

```bash
curl -s -X POST $VS/api/v1/repos \
  -H "X-VulnSight-Token: $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"categories":["bac"],"ecosystem":"maven","years":3,"limit":20}'
```

A compact board:

```bash
curl -s -X POST $VS/api/v1/repos \
  -H "X-VulnSight-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{"categories":["bac"],"ecosystem":"maven","years":3,"limit":10}' \
| python3 -c 'import json, sys
board = json.load(sys.stdin)
print(board["total_repos"], "repositories across", board["advisories"], "advisories")
for rank, repo in enumerate(board["repos"], 1):
    ai = "%s/%s" % (repo["confirmed"], repo["scored"]) if repo["scored"] else "-"
    print("%2d  %-44s %4d  %6s  %s" % (rank, repo["repo"], repo["advisories"],
                                       ai, repo["last_published"]))'
```

```
159 repositories across 1240 advisories
 1  github.com/keycloak/keycloak                   38   18/18  2026-10-29
 2  github.com/liferay/liferay-portal              33     2/2  2025-12-12
 3  github.com/xwiki/xwiki-platform                31   10/10  2026-08-19
```

Only the libraries, which is usually the question worth asking:

```bash
curl -s -X POST $VS/api/v1/repos \
  -H "X-VulnSight-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{"categories":["cwe:918"],"ecosystem":"maven","kinds":["library"],"limit":10}'
```

An SSRF in `jackson-databind` is in every service that parses JSON with it;
the same bug in GeoServer is in GeoServer. `kind` is that distinction:
`library` arrives as a dependency (a framework, an SDK and a client all
count), `application` is deployed, `plugin` extends another product, and
`unknown` means the project does not say. `kind_reason` quotes the evidence.

Three things to know before you act on a board:

- **It ranks on the count inside the window**, not on severity. One critical
  in an abandoned project is not a better target than five highs in one
  still shipping. Ties go to whichever had an advisory most recently.
- **The AI column is read, not computed.** `scored` is how many of that
  repository's advisories the model has been run on at some point, and
  `confirmed` how many of those it agreed with. `0` and `0` means it has not
  been run, not that it disagreed. Building a board costs no AI calls.
- **`truncated: true` means the walk hit its ceiling** of 5,000 advisories,
  so the board ranks the most recent ones rather than all of them.

Building a board walks GHSA and takes a couple of minutes, so the result is
kept for a week and re-served in well under a second. `age_hours` says how
old it is; `"refresh": true` builds today's.

`advisory_ids` on each row is the advisories behind it, for pulling the
detail from a search or sending them to the AI pass.

## 4. Have the AI judge what a search found

Searching costs nothing. This spends real money, one model call per
(advisory, class) pair, so it is a separate call you make deliberately.

```bash
curl -s -X POST $VS/api/v1/ai/classify \
  -H "X-VulnSight-Token: $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"categories":["bac"],"advisory_ids":["GHSA-h3m5-97jq-qjrf"]}'
```

The advisories have to be in the cache already, so run the search first;
unknown ids come back under `missing` rather than failing the request. A
verdict is kept, so asking again about the same advisory and class costs
nothing, and it is the same cache the repository board reads.

## 5. Run a slow query without holding a connection open

NVD without an API key sleeps about 6.5 s per CWE, and a bug class can
resolve to over a hundred. Queue it instead:

```bash
JOB=$(curl -s -X POST $VS/api/v1/jobs \
  -H "X-VulnSight-Token: $TOKEN" -H "Content-Type: application/json" \
  -d '{"categories":["bac"],"sources":["nvd"]}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])')

curl -s $VS/api/v1/jobs/$JOB -H "X-VulnSight-Token: $TOKEN"
```

`status` goes `queued`, `running`, then `done` or `failed`; `result` on a
finished job is byte-identical to what `/api/v1/search` would have
returned. [Scripting and CI](automation.md) has a polling loop that backs
off properly and handles the failure cases.

**Not on a serverless deployment.** A platform that freezes a process once
its response is sent kills the worker with it, and the job is reported
failed. Call `/api/v1/search` directly there.

## Conventions worth knowing

- **Every POST takes a JSON object** with `Content-Type: application/json`.
  Anything else is a `415` or `400`, deliberately: it blocks cross-origin
  form posts.
- **Every error is `{"error": "..."}`** with an operator-facing message.
  Exception strings and tracebacks are never returned.
- **`Authorization: Bearer <token>` works too**, if that suits your client
  better than `X-VulnSight-Token`.
- **Rate limits** are per client address: 30 searches and 20 AI calls a
  minute by default. A `429` carries `Retry-After`. Serving a kept board
  costs nothing; refreshing one spends from the search budget.
- **Use `/api/v1/`.** Every path also answers without the prefix, and those
  spellings are permanent, but `/v1` is the one whose response shape is held
  stable.

## Where to go next

- [HTTP API](api.md): every endpoint, field and error, with the request and
  response shapes in full.
- [Scripting and CI](automation.md): running this from cron or a pipeline,
  including what will bite you.
- `GET /api/v1/openapi.json`: the machine-readable description, for Postman
  or a client generator. Signed in, `/api/docs` renders it as a page.
