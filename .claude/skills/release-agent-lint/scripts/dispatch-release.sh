#!/usr/bin/env bash
# dispatch-release.sh — Dispatch the release workflow from main and wait for it.
#
# Contract:
#   - Fetch origin/main and record the commit the workflow will build.
#   - Refuse to dispatch again while a release.yml dispatch run for that commit
#     is queued, running, or has already succeeded; name that run so the caller
#     can watch it with --run-id instead.
#   - Otherwise dispatch release.yml on main and poll for a dispatch run on that
#     commit that was not there before. Comparing run IDs, not timestamps, keeps
#     discovery independent of local clock skew.
#   - Print the run's identity before watching it, then fail if it fails or is
#     never found.
#   - With --run-id, only watch that run (resume after an interrupted watch).
#
# Usage:
#   dispatch-release.sh [--run-id <id>]
#
# Output (stdout):
#   RELEASE_COMMIT=<sha>     (dispatch mode)
#   RUN_ID=<id>
#   RUN_URL=<url>
#   RUN_RESULT=success       (only when the run succeeded)
#
# Exit codes: 0 when the run succeeds; 1 otherwise.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=release-common.sh
. "$SCRIPT_DIR/release-common.sh"

RUN_ID=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --run-id)
      require_value "$1" "${2:-}"
      RUN_ID="$2"
      shift 2
      ;;
    *) fail "unknown argument: $1" ;;
  esac
done
[[ -z "$RUN_ID" || "$RUN_ID" =~ ^[0-9]+$ ]] || fail "--run-id must be a numeric run ID"
require_poll_settings

WORKFLOW="release.yml"

if [[ -z "$RUN_ID" ]]; then
  git fetch --quiet origin main || fail "could not fetch origin/main"
  RELEASE_COMMIT=$(git rev-parse --verify origin/main)

  # list_dispatch_runs FILTER — apply FILTER to the release.yml dispatch runs on
  # RELEASE_COMMIT and print the result.
  list_dispatch_runs() {
    gh run list --workflow "$WORKFLOW" --branch main --event workflow_dispatch \
      --limit 50 --json databaseId,headSha,status,conclusion \
      --jq "[.[] | select(.headSha == \"${RELEASE_COMMIT}\")] | $1"
  }

  ACTIVE_RUN=$(list_dispatch_runs \
    'map(select(.status != "completed" or .conclusion == "success")) | .[0].databaseId // ""') ||
    fail "could not list existing ${WORKFLOW} runs"
  [[ -z "$ACTIVE_RUN" ]] ||
    fail "${WORKFLOW} run ${ACTIVE_RUN} for ${RELEASE_COMMIT} is in progress or succeeded; rerun with --run-id ${ACTIVE_RUN} instead of dispatching again"
  EXISTING_RUNS=$(list_dispatch_runs '.[].databaseId') ||
    fail "could not list existing ${WORKFLOW} runs"

  gh workflow run "$WORKFLOW" --ref main || fail "could not dispatch ${WORKFLOW}"
  echo "RELEASE_COMMIT=${RELEASE_COMMIT}"

  attempt=1
  while [[ "$attempt" -le "$RELEASE_POLL_ATTEMPTS" ]]; do
    if CURRENT_RUNS=$(list_dispatch_runs '.[].databaseId'); then
      while IFS= read -r run; do
        [[ -n "$run" ]] || continue
        if ! printf '%s\n' "$EXISTING_RUNS" | grep -Fxq -- "$run"; then
          RUN_ID="$run"
          break
        fi
      done <<<"$CURRENT_RUNS"
    fi
    [[ -z "$RUN_ID" ]] || break
    if [[ "$attempt" -lt "$RELEASE_POLL_ATTEMPTS" ]]; then
      sleep "$RELEASE_POLL_INTERVAL_SECONDS"
    fi
    attempt=$((attempt + 1))
  done
  [[ -n "$RUN_ID" ]] ||
    fail "no new ${WORKFLOW} run for ${RELEASE_COMMIT} appeared after ${RELEASE_POLL_ATTEMPTS} polls; if origin/main moved after the fetch, inspect 'gh run list --workflow ${WORKFLOW}' before dispatching again"
fi

RUN_URL=$(gh run view "$RUN_ID" --json url --jq '.url') ||
  fail "could not read the URL of run ${RUN_ID}"
echo "RUN_ID=${RUN_ID}"
echo "RUN_URL=${RUN_URL}"

gh run watch "$RUN_ID" --exit-status --interval "$RELEASE_POLL_INTERVAL_SECONDS" ||
  fail "release workflow run failed: ${RUN_URL}"
echo "RUN_RESULT=success"
