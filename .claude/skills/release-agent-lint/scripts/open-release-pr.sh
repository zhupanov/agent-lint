#!/usr/bin/env bash
# open-release-pr.sh — Create the release/v<X.Y.Z> branch, version commit, and PR.
#
# Contract:
#   - Require a clean checkout of main, an existing baseline tag, and a readable
#     classifier reasoning file.
#   - Create release/v<X.Y.Z> from main and apply the version bump with the
#     bump-version skill's apply-bump.sh.
#   - Push the branch and open a PR titled "Release v<X.Y.Z>" whose body (written
#     to a temporary file) holds the reasoning and the commits since the baseline.
#   - Resume after a failed push or PR creation: when release/v<X.Y.Z> already
#     holds exactly one "Bump version to <X.Y.Z>" commit on top of main, reuse
#     it, push it again, and reuse an open PR for the branch if one exists.
#
# Usage:
#   open-release-pr.sh --version <X.Y.Z> --baseline-tag <tag> --reasoning-file <path>
#
# Output (stdout, on success):
#   BRANCH=release/v<X.Y.Z>
#   PR_URL=<url>
#
# Exit codes: 0 when the PR is open; 1 otherwise.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=release-common.sh
. "$SCRIPT_DIR/release-common.sh"
APPLY_BUMP="$SCRIPT_DIR/../../bump-version/scripts/apply-bump.sh"

VERSION=""
BASELINE_TAG=""
REASONING_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      require_value "$1" "${2:-}"
      VERSION="$2"
      shift 2
      ;;
    --baseline-tag)
      require_value "$1" "${2:-}"
      BASELINE_TAG="$2"
      shift 2
      ;;
    --reasoning-file)
      require_value "$1" "${2:-}"
      REASONING_FILE="$2"
      shift 2
      ;;
    *) fail "unknown argument: $1" ;;
  esac
done
[[ -n "$VERSION" && -n "$BASELINE_TAG" && -n "$REASONING_FILE" ]] ||
  fail "usage: open-release-pr.sh --version <X.Y.Z> --baseline-tag <tag> --reasoning-file <path>"
require_semver "$VERSION"
[[ -f "$REASONING_FILE" && -r "$REASONING_FILE" ]] ||
  fail "reasoning file is not readable: $REASONING_FILE"
git rev-parse --verify --quiet "refs/tags/${BASELINE_TAG}^{commit}" >/dev/null ||
  fail "baseline tag does not exist: $BASELINE_TAG"
BRANCH="release/v${VERSION}"
CURRENT_BRANCH=$(git branch --show-current)
[[ "$CURRENT_BRANCH" == "main" || "$CURRENT_BRANCH" == "$BRANCH" ]] ||
  fail "run from main; the release branch is created from it"
[[ -z "$(git status --porcelain)" ]] || fail "working tree is not clean"

RESUME=false
if git show-ref --verify --quiet "refs/heads/${BRANCH}"; then
  [[ "$(git log -1 --format=%s "refs/heads/${BRANCH}")" == "Bump version to ${VERSION}" &&
    "$(git rev-parse "refs/heads/${BRANCH}^")" == "$(git rev-parse main)" ]] ||
    fail "local branch $BRANCH exists but is not a single version commit on main; inspect it"
  RESUME=true
fi

BODY_FILE=$(mktemp)
trap 'rm -f "$BODY_FILE"' EXIT
{
  printf '# Release v%s\n\n' "$VERSION"
  printf '## Version bump rationale\n\n'
  cat "$REASONING_FILE"
  printf '\n## Changes since %s\n\n' "$BASELINE_TAG"
  git log --format='- %s (%h)' "${BASELINE_TAG}..main"
} >"$BODY_FILE"

if [[ "$RESUME" == true ]]; then
  echo "Resuming with the existing version commit on $BRANCH" >&2
  git switch --quiet "$BRANCH"
else
  git switch --quiet --create "$BRANCH" main
  if ! "$APPLY_BUMP" --new-version "$VERSION"; then
    # apply-bump.sh restores the files it touched; drop the empty branch so a
    # corrected rerun can create it again.
    git switch --quiet main
    git branch --quiet -D "$BRANCH"
    fail "apply-bump.sh failed for $VERSION"
  fi
fi
git push --quiet --set-upstream origin "$BRANCH" || fail "could not push $BRANCH"

PR_URL=""
if [[ "$RESUME" == true ]]; then
  # `gh pr view` fails when the branch has no PR yet; that means "create it".
  PR_URL=$(gh pr view "$BRANCH" --json state,url \
    --jq 'if .state == "OPEN" then .url else "" end' 2>/dev/null) || PR_URL=""
fi
if [[ -z "$PR_URL" ]]; then
  PR_URL=$(gh pr create --base main --head "$BRANCH" \
    --title "Release v${VERSION}" --body-file "$BODY_FILE") ||
    fail "could not open the release PR for $BRANCH"
fi

echo "BRANCH=${BRANCH}"
echo "PR_URL=${PR_URL}"
