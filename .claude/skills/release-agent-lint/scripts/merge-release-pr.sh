#!/usr/bin/env bash
# merge-release-pr.sh — Wait for the release PR's checks, merge it, verify main.
#
# Contract:
#   - Resolve the PR whose head is release/v<X.Y.Z> to its number and head
#     commit, so later calls do not depend on the checked-out branch
#     (`gh pr merge --delete-branch` switches the checkout to main).
#   - For an open PR: wait for checks to register, then watch them; fail without
#     merging if any check fails or none ever appear. Squash-merge with the
#     administrator override only if the head is still the commit just checked,
#     and delete the branch.
#   - For an already-merged PR (a rerun after a partial failure), skip straight
#     to verification. A `gh pr merge` error after the server merged is treated
#     the same way.
#   - Fail unless the PR's merge commit is on origin/main.
#
# Usage:
#   merge-release-pr.sh --version <X.Y.Z>
#
# Output (stdout, on success):
#   PR_URL=<url>
#   MERGE_COMMIT=<sha>
#
# Exit codes: 0 when the merge commit is on origin/main; 1 otherwise.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=release-common.sh
. "$SCRIPT_DIR/release-common.sh"

VERSION=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      require_value "$1" "${2:-}"
      VERSION="$2"
      shift 2
      ;;
    *) fail "unknown argument: $1" ;;
  esac
done
[[ -n "$VERSION" ]] || fail "usage: merge-release-pr.sh --version <X.Y.Z>"
require_semver "$VERSION"
require_poll_settings

BRANCH="release/v${VERSION}"
PR_LINE=$(gh pr view "$BRANCH" --json number,state,url,headRefOid \
  --jq '"\(.number) \(.state) \(.url) \(.headRefOid)"') ||
  fail "no pull request found for $BRANCH"
read -r PR_NUMBER PR_STATE PR_URL PR_HEAD <<<"$PR_LINE"

case "$PR_STATE" in
  OPEN)
    attempt=1
    CHECK_COUNT=0
    while [[ "$attempt" -le "$RELEASE_POLL_ATTEMPTS" ]]; do
      CHECK_COUNT=$(gh pr view "$PR_NUMBER" --json statusCheckRollup \
        --jq '.statusCheckRollup | length') || CHECK_COUNT=0
      [[ "$CHECK_COUNT" -eq 0 ]] || break
      if [[ "$attempt" -lt "$RELEASE_POLL_ATTEMPTS" ]]; then
        sleep "$RELEASE_POLL_INTERVAL_SECONDS"
      fi
      attempt=$((attempt + 1))
    done
    [[ "$CHECK_COUNT" -gt 0 ]] ||
      fail "no checks registered on $PR_URL after ${RELEASE_POLL_ATTEMPTS} polls"

    gh pr checks "$PR_NUMBER" --watch --interval "$RELEASE_POLL_INTERVAL_SECONDS" ||
      fail "checks did not pass on $PR_URL; fix the release PR before merging"

    if ! gh pr merge "$PR_NUMBER" --squash --admin --delete-branch \
      --match-head-commit "$PR_HEAD"; then
      PR_STATE=$(gh pr view "$PR_NUMBER" --json state --jq '.state') || PR_STATE=UNKNOWN
      [[ "$PR_STATE" == "MERGED" ]] || fail "could not merge $PR_URL (state: $PR_STATE)"
      echo "gh pr merge reported an error, but $PR_URL is merged; verifying it" >&2
    fi
    ;;
  MERGED)
    echo "$PR_URL is already merged; verifying its merge commit" >&2
    ;;
  *) fail "$PR_URL is $PR_STATE, not OPEN or MERGED" ;;
esac

git fetch --quiet origin main || fail "could not fetch origin/main"
MERGE_COMMIT=$(gh pr view "$PR_NUMBER" --json mergeCommit --jq '.mergeCommit.oid // ""') ||
  fail "could not read the merge commit of $PR_URL"
[[ -n "$MERGE_COMMIT" ]] || fail "$PR_URL has no merge commit"
git merge-base --is-ancestor "$MERGE_COMMIT" origin/main ||
  fail "merge commit $MERGE_COMMIT is not on origin/main"

echo "PR_URL=${PR_URL}"
echo "MERGE_COMMIT=${MERGE_COMMIT}"
