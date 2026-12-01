#!/usr/bin/env bash
# release-common.sh — Shared helpers for the /release-agent-lint scripts.
#
# Source this file; do not execute it. Every helper stays compatible with the
# bash 3.2 that macOS ships, because the release skill runs on an operator Mac.
#
# Environment (tests only; release runs use the defaults):
#   RELEASE_POLL_INTERVAL_SECONDS  seconds between polls (default 30)
#   RELEASE_POLL_ATTEMPTS          polls before giving up (default 10)

RELEASE_POLL_INTERVAL_SECONDS=${RELEASE_POLL_INTERVAL_SECONDS:-30}
RELEASE_POLL_ATTEMPTS=${RELEASE_POLL_ATTEMPTS:-10}

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

# require_value FLAG VALUE — reject a flag that is missing its value.
require_value() {
  [[ -n "${2:-}" && "${2:0:2}" != "--" ]] || fail "$1 requires a value"
}

# require_semver VERSION — accept only a bare X.Y.Z release version.
require_semver() {
  local pattern='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
  [[ "$1" =~ $pattern ]] ||
    fail "version must be X.Y.Z without a leading 'v' (got '$1')"
}

# require_poll_settings — reject non-numeric polling overrides.
require_poll_settings() {
  [[ "$RELEASE_POLL_INTERVAL_SECONDS" =~ ^[0-9]+$ ]] ||
    fail "RELEASE_POLL_INTERVAL_SECONDS must be a non-negative integer"
  [[ "$RELEASE_POLL_ATTEMPTS" =~ ^[1-9][0-9]*$ ]] ||
    fail "RELEASE_POLL_ATTEMPTS must be a positive integer"
}
