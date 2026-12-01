#!/usr/bin/env bash
# cleanup-release-branch.sh — Return to an up-to-date main and drop the release branch.
#
# Contract:
#   - Switch to main and fast-forward it from origin/main.
#   - When `gh pr merge --delete-branch` already removed the local
#     release/v<X.Y.Z> branch, succeed without deleting anything.
#   - When the branch still exists, delete it only if its PR is merged and the
#     local tip is the PR's head commit. A squash merge never makes the branch an
#     ancestor of main, so `git branch -d` cannot prove it safe; the PR head can.
#
# Usage:
#   cleanup-release-branch.sh --version <X.Y.Z>
#
# Output (stdout, on success):
#   BRANCH_DELETED=true|false
#
# Exit codes: 0 when main is current and the branch is gone; 1 otherwise.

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
[[ -n "$VERSION" ]] || fail "usage: cleanup-release-branch.sh --version <X.Y.Z>"
require_semver "$VERSION"

BRANCH="release/v${VERSION}"

git switch --quiet main || fail "could not switch to main"
git pull --quiet --ff-only origin main || fail "could not fast-forward main from origin/main"

if ! git show-ref --verify --quiet "refs/heads/${BRANCH}"; then
  echo "BRANCH_DELETED=false"
  exit 0
fi

PR_LINE=$(gh pr view "$BRANCH" --json state,headRefOid --jq '"\(.state) \(.headRefOid)"') ||
  fail "could not find the pull request for $BRANCH; leaving the local branch"
read -r PR_STATE PR_HEAD <<<"$PR_LINE"
[[ "$PR_STATE" == "MERGED" ]] ||
  fail "pull request for $BRANCH is $PR_STATE; leaving the local branch"
LOCAL_TIP=$(git rev-parse --verify "refs/heads/${BRANCH}")
[[ "$LOCAL_TIP" == "$PR_HEAD" ]] ||
  fail "local $BRANCH is at $LOCAL_TIP but the merged PR head is $PR_HEAD; leaving it"

git branch --quiet -D "$BRANCH"
echo "BRANCH_DELETED=true"
