#!/usr/bin/env bash
# @@License : WTFPL
#
# Runs the basic Phase 2 binary-validation tier, per AI.md PART 29.
set -eo pipefail

if command -v docker &>/dev/null; then
  echo "Docker detected - running the basic tests..."
  exec "$(dirname "${BASH_SOURCE[0]}")/docker.sh"
else
  echo "ERROR: docker not found: every test script builds with Docker" >&2
  echo "Install Docker: https://docker.com/" >&2
  exit 69
fi
