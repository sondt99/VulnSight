#!/usr/bin/env bash
# Bootstrap venv, install deps, and launch VulnSight.
set -euo pipefail
cd "$(dirname "$0")"

# 3.11+: modules/db.py and modules/osv_client.py import typing.LiteralString.
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
  echo "!! Python 3.11 or newer is required (found $(python3 -V 2>&1))."
  exit 1
fi

VENV=".venv"
if [ ! -d "$VENV" ]; then
  echo "==> Creating virtualenv"
  python3 -m venv "$VENV"
fi
# shellcheck disable=SC1091
source "$VENV/bin/activate"

# Before anything slow. A readable credentials file is a reason to stop,
# and finding that out after a minute of `pip install` is a minute spent
# with the tokens still readable.
if [ -f .env ]; then
  # Not best-effort. `chmod 600 .env 2>/dev/null || true` defeated the
  # `set -e` above, discarded the error and never checked the result, so the
  # server could start with a world-readable credentials file and say
  # nothing. If the mode cannot be fixed -- another owner, a symlink, a
  # filesystem without permission bits -- that is worth stopping for.
  if ! chmod 600 .env 2>/dev/null; then
    echo "!! Could not chmod 600 .env (owned by someone else, or a symlink?)."
    echo "!! It holds your GitHub and AI tokens. Fix it, or move it aside."
    exit 1
  fi
  mode="$(stat -c '%a' .env 2>/dev/null || stat -f '%Lp' .env 2>/dev/null || echo '')"
  case "$mode" in
    600|400) ;;
    "") echo "!! Could not read the mode of .env; continuing." ;;
    *)
      echo "!! .env is mode $mode: group or world readable, and it holds"
      echo "!! your GitHub and AI tokens. Refusing to start."
      exit 1
      ;;
  esac
else
  echo "!! No .env found. Copy .env.example and add your own AI token for AI."
fi

echo "==> Installing dependencies"
pip install -q --upgrade pip >/dev/null
pip install -q -r requirements.txt

# Preflight checks
# The same lines modules/config.py's loader accepts: leading blanks, an
# `export ` prefix, blanks around `=`, a quoted value. `^DATABASE_URL=.`
# refused `export DATABASE_URL=...` that the app itself would have read, and
# took `DATABASE_URL=""` -- which the app reads as unset -- as configured.
if [ -z "${DATABASE_URL:-}" ] && ! grep -Eqs \
    "^[[:space:]]*(export +)?DATABASE_URL[[:space:]]*=[[:space:]]*[\"']*[^[:space:]\"']" .env; then
  echo "!! DATABASE_URL is not set (in the environment or .env). VulnSight keeps"
  echo "!! all of its state in PostgreSQL; see .env.example."
  exit 1
fi
if [ -z "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ] \
   && ! grep -qE "^[[:space:]]*(export +)?GH_TOKEN[[:space:]]*=[[:space:]]*[^[:space:]\"']" .env 2>/dev/null \
   && ! { command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; }; then
  echo "!! No GitHub token. GHSA searches will still work, but GitHub allows"
  echo "!! an unauthenticated address only 60 requests an hour. Run"
  echo "!! \`gh auth login\`, or set GH_TOKEN in .env."
fi


echo "==> Applying database migrations"
python -m modules.admin migrate

echo "==> Starting server on http://127.0.0.1:${PORT:-5000}"
exec python app.py "$@"
