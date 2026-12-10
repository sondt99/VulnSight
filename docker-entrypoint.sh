#!/bin/sh
set -eu

# Docker secrets, read here rather than passed as environment variables.
#
# A value in the environment shows up in `docker inspect`, in
# /proc/1/environ, in any crash dump, and in `docker compose config` --
# which is the first thing anyone pastes into a bug report. A secret is a
# 0400 file in a tmpfs that only this container can read. The *_FILE
# convention is what the postgres and redis images use, so it is the shape
# an operator already expects.
#
# Environment variables still work, so nothing that worked before stops.
for var in GH_TOKEN GITHUB_TOKEN NVD_API_KEY AI_TOKEN GLM_TOKEN \
           OPENAI_TOKEN ANTHROPIC_TOKEN VULNSIGHT_API_TOKEN \
           DATABASE_URL VULNSIGHT_SECRET_KEY; do
  eval "file=\${${var}_FILE:-}"
  if [ -n "${file}" ]; then
    if [ ! -r "${file}" ]; then
      echo "!! ${var}_FILE is set to ${file}, which cannot be read." >&2
      exit 1
    fi
    # No echo of the value, and the subshell keeps it off the process list.
    eval "export ${var}=\"\$(cat \"${file}\")\""
    echo "==> ${var}: loaded from a file"
  fi
done

if [ -n "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ]; then
  echo "==> GitHub: using the token from the environment"
else
  echo "!! No GH_TOKEN. GHSA searches will work, but GitHub allows an"
  echo "   unauthenticated address only 60 requests an hour."
  echo "   Pass a token:  GH_TOKEN=\$(gh auth token) docker compose up --build"
  echo "   or set GH_TOKEN in .env"
fi

if [ -z "${DATABASE_URL:-}" ]; then
  echo "!! DATABASE_URL is not set. VulnSight keeps all of its state in PostgreSQL."
  exit 1
fi

exec "$@"
