#!/usr/bin/env bash
# promote-major-tag.sh — Move the floating v<MAJOR> tag to a published release.
#
# Contract:
#   - Fetch v<X.Y.Z> from the remote and resolve the commit it names.
#   - Refuse to move an existing v<MAJOR> to a commit that does not descend from
#     the one it peels to now, unless --allow-rewind is given.
#   - Force-update the annotated v<MAJOR> tag to that commit and push it with a
#     lease on the remote value read above, so a concurrent move is not clobbered.
#   - Re-fetch v<MAJOR> from the remote and fail unless its peeled commit equals
#     the version tag's commit.
#
# Run only after the release workflow for v<X.Y.Z> has succeeded. The push uses
# the operator's authenticated remote rather than an Actions token.
#
# Usage:
#   promote-major-tag.sh --version <X.Y.Z> [--remote <name>] [--allow-rewind]
#
# Output (stdout, on success):
#   MAJOR_TAG=v<MAJOR>
#   COMMIT=<sha>
#
# Exit codes: 0 when the remote v<MAJOR> peels to v<X.Y.Z>'s commit; 1 otherwise.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=release-common.sh
. "$SCRIPT_DIR/release-common.sh"

VERSION=""
REMOTE="origin"
ALLOW_REWIND=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      require_value "$1" "${2:-}"
      VERSION="$2"
      shift 2
      ;;
    --remote)
      require_value "$1" "${2:-}"
      REMOTE="$2"
      shift 2
      ;;
    --allow-rewind)
      ALLOW_REWIND=true
      shift
      ;;
    *) fail "unknown argument: $1" ;;
  esac
done
[[ -n "$VERSION" ]] ||
  fail "usage: promote-major-tag.sh --version <X.Y.Z> [--remote <name>] [--allow-rewind]"
require_semver "$VERSION"

VERSION_TAG="v${VERSION}"
MAJOR_TAG="v${VERSION%%.*}"
MAJOR_REF="refs/tags/${MAJOR_TAG}"

git fetch --quiet "$REMOTE" "+refs/tags/${VERSION_TAG}:refs/tags/${VERSION_TAG}" ||
  fail "could not fetch ${VERSION_TAG} from ${REMOTE}; has the release workflow published it?"
VERSION_OID=$(git rev-parse --verify --quiet "refs/tags/${VERSION_TAG}^{commit}") ||
  fail "${VERSION_TAG} does not name a commit"

# The remote's current v<MAJOR> ref value (empty when the tag does not exist yet).
REMOTE_REFS=$(git ls-remote "$REMOTE" "$MAJOR_REF") ||
  fail "could not read ${MAJOR_TAG} from ${REMOTE}"
OLD_MAJOR_VALUE=$(printf '%s\n' "$REMOTE_REFS" | awk -v ref="$MAJOR_REF" '$2 == ref { print $1 }')

if [[ -n "$OLD_MAJOR_VALUE" ]]; then
  git fetch --quiet "$REMOTE" "+${MAJOR_REF}:${MAJOR_REF}" ||
    fail "could not fetch ${MAJOR_TAG} from ${REMOTE}"
  OLD_MAJOR_OID=$(git rev-parse --verify --quiet "${MAJOR_REF}^{commit}") ||
    fail "${MAJOR_TAG} on ${REMOTE} does not name a commit"
  if [[ "$ALLOW_REWIND" != true ]] &&
    ! git merge-base --is-ancestor "$OLD_MAJOR_OID" "$VERSION_OID"; then
    fail "${MAJOR_TAG} is at ${OLD_MAJOR_OID}, which ${VERSION_TAG} does not descend from; pass --allow-rewind only to roll ${MAJOR_TAG} back deliberately"
  fi
fi

git tag --force --annotate --message "Update ${MAJOR_TAG} to ${VERSION_TAG}" \
  "$MAJOR_TAG" "$VERSION_OID"
git push --quiet --force-with-lease="${MAJOR_REF}:${OLD_MAJOR_VALUE}" \
  "$REMOTE" "${MAJOR_REF}:${MAJOR_REF}" ||
  fail "could not push ${MAJOR_TAG} to ${REMOTE}"

git fetch --quiet "$REMOTE" "+${MAJOR_REF}:${MAJOR_REF}" ||
  fail "could not re-fetch ${MAJOR_TAG} from ${REMOTE}"
REMOTE_MAJOR_OID=$(git rev-parse --verify --quiet "${MAJOR_REF}^{commit}") ||
  fail "${MAJOR_TAG} on ${REMOTE} does not name a commit"
[[ "$REMOTE_MAJOR_OID" == "$VERSION_OID" ]] ||
  fail "${MAJOR_TAG} on ${REMOTE} peels to ${REMOTE_MAJOR_OID}, expected ${VERSION_TAG} commit ${VERSION_OID}"

echo "MAJOR_TAG=${MAJOR_TAG}"
echo "COMMIT=${VERSION_OID}"
