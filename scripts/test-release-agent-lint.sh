#!/usr/bin/env bash
# Regression checks for the /release-agent-lint skill:
#   - the manual local-install handoff (no `sudo`, never run by the skill);
#   - every command block in SKILL.md is simple enough for the agent shell to
#     run as written (multi-step logic lives in scripts);
#   - black-box behavior of the release scripts against temporary Git
#     repositories and a stub `gh`.

set -euo pipefail

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RELEASE_DIR="$REPO_ROOT/.claude/skills/release-agent-lint"
RELEASE_SKILL="$RELEASE_DIR/SKILL.md"
RELEASE_SCRIPTS="$RELEASE_DIR/scripts"
UPGRADE_SKILL="$REPO_ROOT/.claude/skills/upgrade-agent-lint/SKILL.md"
INSTALLER_README="$REPO_ROOT/.claude/skills/upgrade-agent-lint/README.md"
INSTALL_COMMAND='.claude/skills/upgrade-agent-lint/scripts/upgrade-agent-lint.sh'
HANDOFF_DOCS=(
  "$RELEASE_SKILL"
  "$INSTALLER_README"
  "$REPO_ROOT/README.md"
  "$REPO_ROOT/docs/development.md"
)

TEST_ROOT=$(mktemp -d)
trap 'rm -rf "$TEST_ROOT"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

assert_contains() {
  local output="$1"
  local expected="$2"
  [[ "$output" == *"$expected"* ]] || fail "expected '$expected' in: $output"
}

assert_equals() {
  local actual="$1"
  local expected="$2"
  local label="$3"
  [[ "$actual" == "$expected" ]] || fail "$label: expected '$expected', got '$actual'"
}

# ---------------------------------------------------------------------------
# Local-install handoff
# ---------------------------------------------------------------------------

assert_exact_line() {
  local file="$1"
  grep -F "$INSTALL_COMMAND" "$file" |
    grep -Eq '^[[:space:]]*\.claude/skills/upgrade-agent-lint/scripts/upgrade-agent-lint\.sh$' ||
    fail "expected the manual install command on its own line in ${file#"$REPO_ROOT"/}"
}

[[ ! -e "$UPGRADE_SKILL" ]] || fail "the retired upgrade skill still exists"
for doc in "${HANDOFF_DOCS[@]}"; do
  assert_exact_line "$doc"
  if grep -Eq 'sudo[[:space:]]+(\./)?\.claude/skills/upgrade-agent-lint/scripts/upgrade-agent-lint\.sh' "$doc"; then
    fail "${doc#"$REPO_ROOT"/} tells the operator to run the installer under sudo"
  fi
  if grep -Fq "\`sudo\` authorization" "$doc"; then
    fail "${doc#"$REPO_ROOT"/} still asks the operator for sudo authorization"
  fi
done

if grep -Fq 'Bash(.claude/skills/upgrade-agent-lint/scripts/upgrade-agent-lint.sh:*)' "$RELEASE_SKILL"; then
  fail "the release skill may not invoke the installer"
fi

# ---------------------------------------------------------------------------
# SKILL.md command shape
# ---------------------------------------------------------------------------

# Every line in a ```bash block of the release skill must be one simple command:
# no command substitution, parameter expansion, here-strings, arithmetic, loops,
# or shell variables. Such blocks were refused by the agent shell (bash 3.2).
BASH_LINES=$(awk '
  /^```bash[[:space:]]*$/ { inside = 1; next }
  /^```[[:space:]]*$/ { inside = 0; next }
  inside { print }
' "$RELEASE_SKILL")
[[ -n "$BASH_LINES" ]] || fail "found no bash blocks in the release skill"
while IFS= read -r line; do
  # Placeholders such as <new-version> are not redirections.
  stripped=$(printf '%s\n' "$line" | sed -E 's/<[a-z][a-z-]*>//g')
  case "$stripped" in
    *'$'* | *'`'* | *'<'* | *'>'* | *'(('* | *'|'* | *'&'* | *';'* | *'{'* | *'}'* | *\\) ;;
    *) continue ;;
  esac
  fail "release skill command is not a simple command: $line"
done <<<"$BASH_LINES"

# Every release script the skill runs exists, is executable, and is allowed.
SCRIPT_COMMANDS=$(printf '%s\n' "$BASH_LINES" |
  grep -oE '^\.claude/skills/release-agent-lint/scripts/[a-z-]+\.sh' | sort -u)
for expected in open-release-pr merge-release-pr dispatch-release promote-major-tag cleanup-release-branch; do
  printf '%s\n' "$SCRIPT_COMMANDS" |
    grep -Fxq ".claude/skills/release-agent-lint/scripts/${expected}.sh" ||
    fail "the release skill does not run ${expected}.sh"
done
while IFS= read -r script; do
  [[ -x "$REPO_ROOT/$script" ]] || fail "$script is not an executable file"
  grep -Fq "Bash(${script}:*)" "$RELEASE_SKILL" || fail "$script is missing from allowed-tools"
done <<<"$SCRIPT_COMMANDS"

# ---------------------------------------------------------------------------
# Script fixtures: hermetic Git configuration and a stub gh
# ---------------------------------------------------------------------------

export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL="$TEST_ROOT/gitconfig"
git config --file "$GIT_CONFIG_GLOBAL" user.name "Release Test"
git config --file "$GIT_CONFIG_GLOBAL" user.email "release-test@example.invalid"
git config --file "$GIT_CONFIG_GLOBAL" init.defaultBranch main
git config --file "$GIT_CONFIG_GLOBAL" commit.gpgSign false
git config --file "$GIT_CONFIG_GLOBAL" tag.gpgSign false
git config --file "$GIT_CONFIG_GLOBAL" advice.detachedHead false
export RELEASE_POLL_INTERVAL_SECONDS=0
export RELEASE_POLL_ATTEMPTS=3

SHIM_DIR="$TEST_ROOT/bin"
mkdir -p "$SHIM_DIR"
export PATH="$SHIM_DIR:$PATH"

# The release skill runs on an operator Mac, whose system bash is 3.2. Where
# /bin/bash is that old, make `#!/usr/bin/env bash` resolve to it so the
# scripts are exercised under the oldest shell they must support.
if [[ -x /bin/bash ]] && /bin/bash -c '[[ "${BASH_VERSINFO[0]}" -lt 4 ]]'; then
  ln -s /bin/bash "$SHIM_DIR/bash"
fi

# The stub gh logs every call to $GH_STATE/log. Read commands answer from JSON
# fixtures in $GH_STATE and apply the caller's real --jq filter with jq, so the
# scripts' filters are exercised. Files in $GH_STATE control each case.
cat >"$SHIM_DIR/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$GH_STATE/log"
value() { cat "$GH_STATE/$1" 2>/dev/null || printf '%s' "${2:-}"; }
jq_arg() {
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == "--jq" ]]; then printf '%s' "$2"; return; fi
    shift
  done
  printf '.'
}
FILTER=$(jq_arg "$@")
case "$1 $2" in
  "pr view")
    [[ -e "$GH_STATE/pr.json" ]] || { echo "no pull requests found" >&2; exit 1; }
    if [[ -e "$GH_STATE/merged" ]]; then
      jq -c --arg oid "$(value merge-commit)" '.state = "MERGED" | .mergeCommit = {oid: $oid}' \
        "$GH_STATE/pr.json" >"$GH_STATE/pr.json.next"
      mv "$GH_STATE/pr.json.next" "$GH_STATE/pr.json"
    fi
    jq -r "$FILTER" "$GH_STATE/pr.json"
    ;;
  "pr checks") exit "$(value checks-exit 0)" ;;
  "pr merge")
    head=""
    while [[ $# -gt 0 ]]; do
      [[ "$1" != "--match-head-commit" ]] || head="$2"
      shift
    done
    [[ "$head" == "$(jq -r '.headRefOid' "$GH_STATE/pr.json")" ]] || exit 3
    [[ "$(value merge-applies true)" != true ]] || touch "$GH_STATE/merged"
    exit "$(value merge-exit 0)"
    ;;
  "pr create")
    shift 2
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --body-file) cp "$2" "$GH_STATE/pr-body"; shift 2 ;;
        --title) printf '%s\n' "$2" >"$GH_STATE/pr-title"; shift 2 ;;
        *) shift ;;
      esac
    done
    echo "https://example.test/pull/43"
    ;;
  "run list")
    if [[ -e "$GH_STATE/dispatched" ]]; then runs=runs-after.json; else runs=runs-before.json; fi
    jq -r "$FILTER" "$GH_STATE/$runs"
    ;;
  "workflow run") touch "$GH_STATE/dispatched" ;;
  "run view") jq -n -r --arg id "$3" "{url: (\"https://example.test/runs/\" + \$id)} | $FILTER" ;;
  "run watch") exit "$(value watch-exit 0)" ;;
  *) exit 2 ;;
esac
EOF
chmod +x "$SHIM_DIR/gh"

# write_pr STATE HEAD [CHECKS] — the stub's PR fixture for release/v9.8.7.
write_pr() {
  jq -n --arg state "$1" --arg head "$2" --argjson checks "${3:-3}" '{
    number: 42,
    state: $state,
    url: "https://example.test/pull/42",
    headRefOid: $head,
    statusCheckRollup: [range($checks) | {name: "check", conclusion: "SUCCESS"}],
    mergeCommit: null
  }' >"$GH_STATE/pr.json"
}

# write_runs FILE [ID SHA STATUS CONCLUSION]... — a `gh run list` fixture.
write_runs() {
  local file="$1"
  shift
  local runs="[]"
  while [[ $# -gt 0 ]]; do
    runs=$(jq -c --argjson id "$1" --arg sha "$2" --arg status "$3" --arg conclusion "$4" \
      '. + [{databaseId: $id, headSha: $sha, status: $status, conclusion: $conclusion}]' \
      <<<"$runs")
    shift 4
  done
  printf '%s\n' "$runs" >"$GH_STATE/$file"
}

# new_case NAME — fresh gh state plus a bare origin and an operator clone.
# Origin main: A (tagged v9.8.6, annotated v9) <- B (tagged v9.8.7).
new_case() {
  CASE_DIR="$TEST_ROOT/$1"
  export GH_STATE="$CASE_DIR/gh"
  ORIGIN="$CASE_DIR/origin.git"
  SEED="$CASE_DIR/seed"
  WORK="$CASE_DIR/work"
  mkdir -p "$GH_STATE"
  git init --quiet --bare "$ORIGIN"
  git init --quiet "$SEED"
  git -C "$SEED" commit --quiet --allow-empty -m "Initial release"
  COMMIT_A=$(git -C "$SEED" rev-parse HEAD)
  git -C "$SEED" tag v9.8.6
  git -C "$SEED" tag -a v9 -m "Update v9 to v9.8.6"
  git -C "$SEED" commit --quiet --allow-empty -m "Add a feature"
  COMMIT_B=$(git -C "$SEED" rev-parse HEAD)
  git -C "$SEED" tag v9.8.7
  git -C "$SEED" push --quiet "$ORIGIN" main --tags
  git clone --quiet "$ORIGIN" "$WORK"
  SCRIPT_UNDER_TEST_DIR="$RELEASE_SCRIPTS"
}

# run_script NAME ARGS... — run a release script in $WORK, capturing output.
run_script() {
  local name="$1"
  shift
  set +e
  OUTPUT=$(cd "$WORK" && "$SCRIPT_UNDER_TEST_DIR/$name" "$@" 2>&1)
  STATUS=$?
  set -e
}

assert_failed_with() {
  local expected="$1"
  local label="$2"
  [[ "$STATUS" -ne 0 ]] || fail "$label: expected failure, got success: $OUTPUT"
  assert_contains "$OUTPUT" "$expected"
}

assert_no_call() {
  local prefix="$1"
  if [[ -e "$GH_STATE/log" ]] && grep -q "^${prefix}" "$GH_STATE/log"; then
    fail "unexpected gh call: $prefix"
  fi
}

# ---------------------------------------------------------------------------
# promote-major-tag.sh
# ---------------------------------------------------------------------------

new_case promote
run_script promote-major-tag.sh --version 9.8.7
assert_equals "$STATUS" 0 "promote exit status ($OUTPUT)"
assert_contains "$OUTPUT" "MAJOR_TAG=v9"
assert_contains "$OUTPUT" "COMMIT=$COMMIT_B"
assert_equals "$(git -C "$ORIGIN" rev-parse 'v9^{commit}')" "$COMMIT_B" "remote v9 commit"
assert_equals "$(git -C "$ORIGIN" cat-file -t v9)" tag "remote v9 object type"
assert_equals "$(git -C "$ORIGIN" rev-parse 'v9.8.7^{commit}')" "$COMMIT_B" "remote v9.8.7 commit"

run_script promote-major-tag.sh --version 9.8.7
assert_equals "$STATUS" 0 "promote rerun exit status ($OUTPUT)"

for bad in v9.8.7 9.8 9.08.7 ""; do
  run_script promote-major-tag.sh --version "$bad"
  if [[ -z "$bad" ]]; then
    assert_failed_with "--version requires a value" "promote empty version"
  else
    assert_failed_with "version must be X.Y.Z" "promote version '$bad'"
  fi
done
run_script promote-major-tag.sh
assert_failed_with "usage:" "promote without --version"
run_script promote-major-tag.sh --version 9.8.7 --bogus
assert_failed_with "unknown argument: --bogus" "promote unknown argument"

new_case promote-missing-tag
run_script promote-major-tag.sh --version 9.9.0
assert_failed_with "could not fetch v9.9.0" "promote without a published version tag"
assert_equals "$(git -C "$ORIGIN" rev-parse 'v9^{commit}')" "$COMMIT_A" "remote v9 left alone"

# The first release of a major creates v<MAJOR>.
new_case promote-new-major
git -C "$SEED" tag v10.0.0
git -C "$SEED" push --quiet "$ORIGIN" v10.0.0
run_script promote-major-tag.sh --version 10.0.0
assert_equals "$STATUS" 0 "promote new major exit status ($OUTPUT)"
assert_equals "$(git -C "$ORIGIN" rev-parse 'v10^{commit}')" "$COMMIT_B" "remote v10 commit"

# Moving v<MAJOR> backwards needs --allow-rewind.
new_case promote-rewind
run_script promote-major-tag.sh --version 9.8.7
assert_equals "$STATUS" 0 "promote before rewind ($OUTPUT)"
run_script promote-major-tag.sh --version 9.8.6
assert_failed_with "does not descend from" "promote backwards"
assert_equals "$(git -C "$ORIGIN" rev-parse 'v9^{commit}')" "$COMMIT_B" "remote v9 kept on rewind refusal"
run_script promote-major-tag.sh --version 9.8.6 --allow-rewind
assert_equals "$STATUS" 0 "promote with --allow-rewind ($OUTPUT)"
assert_equals "$(git -C "$ORIGIN" rev-parse 'v9^{commit}')" "$COMMIT_A" "remote v9 after rewind"

# A remote that accepts the push but ends with v9 elsewhere must fail the check.
new_case promote-mismatch
cat >"$ORIGIN/hooks/post-receive" <<EOF
#!/usr/bin/env bash
git update-ref refs/tags/v9 $COMMIT_A
EOF
chmod +x "$ORIGIN/hooks/post-receive"
run_script promote-major-tag.sh --version 9.8.7
assert_failed_with "v9 on origin peels to $COMMIT_A" "promote with a diverging remote"

# ---------------------------------------------------------------------------
# cleanup-release-branch.sh
# ---------------------------------------------------------------------------

# Branch already deleted by `gh pr merge --delete-branch`; origin main moved on.
new_case cleanup-absent
git -C "$SEED" commit --quiet --allow-empty -m "Release v9.8.7 (#42)"
git -C "$SEED" push --quiet "$ORIGIN" main
git -C "$WORK" switch --quiet -c unrelated
run_script cleanup-release-branch.sh --version 9.8.7
assert_equals "$STATUS" 0 "cleanup without branch exit status ($OUTPUT)"
assert_contains "$OUTPUT" "BRANCH_DELETED=false"
assert_equals "$(git -C "$WORK" branch --show-current)" main "cleanup final branch"
assert_equals "$(git -C "$WORK" rev-parse main)" "$(git -C "$SEED" rev-parse HEAD)" "cleanup fast-forward"
assert_no_call "pr view"

# Branch left behind at the merged PR head: deleted even though squash-merged.
new_case cleanup-present
git -C "$WORK" switch --quiet -c release/v9.8.7
git -C "$WORK" commit --quiet --allow-empty -m "Bump version to 9.8.7"
write_pr MERGED "$(git -C "$WORK" rev-parse HEAD)"
run_script cleanup-release-branch.sh --version 9.8.7
assert_equals "$STATUS" 0 "cleanup with branch exit status ($OUTPUT)"
assert_contains "$OUTPUT" "BRANCH_DELETED=true"
if git -C "$WORK" show-ref --verify --quiet refs/heads/release/v9.8.7; then
  fail "cleanup left the merged release branch"
fi

# assert_cleanup_keeps NAME EXPECTED — the branch survives a refused cleanup.
assert_cleanup_keeps() {
  run_script cleanup-release-branch.sh --version 9.8.7
  assert_failed_with "$2" "$1"
  git -C "$WORK" show-ref --verify --quiet refs/heads/release/v9.8.7 ||
    fail "$1: cleanup deleted the release branch"
}

new_case cleanup-diverged
git -C "$WORK" switch --quiet -c release/v9.8.7
git -C "$WORK" commit --quiet --allow-empty -m "Unpushed work"
write_pr MERGED "$COMMIT_B"
assert_cleanup_keeps "cleanup of a branch that differs from the PR head" "merged PR head is $COMMIT_B"

for state in OPEN CLOSED; do
  new_case "cleanup-$state"
  git -C "$WORK" switch --quiet -c release/v9.8.7
  git -C "$WORK" commit --quiet --allow-empty -m "Bump version to 9.8.7"
  write_pr "$state" "$(git -C "$WORK" rev-parse HEAD)"
  assert_cleanup_keeps "cleanup with a $state PR" "is $state"
done

new_case cleanup-no-pr
git -C "$WORK" switch --quiet -c release/v9.8.7
git -C "$WORK" commit --quiet --allow-empty -m "Bump version to 9.8.7"
assert_cleanup_keeps "cleanup without a PR" "could not find the pull request"

# ---------------------------------------------------------------------------
# merge-release-pr.sh
# ---------------------------------------------------------------------------

# new_merge_case NAME — a case whose squash commit is already on origin main.
new_merge_case() {
  new_case "$1"
  git -C "$SEED" commit --quiet --allow-empty -m "Release v9.8.7 (#42)"
  git -C "$SEED" push --quiet "$ORIGIN" main
  git -C "$SEED" rev-parse HEAD >"$GH_STATE/merge-commit"
  write_pr OPEN "$COMMIT_B"
}

new_merge_case merge
run_script merge-release-pr.sh --version 9.8.7
assert_equals "$STATUS" 0 "merge exit status ($OUTPUT)"
assert_contains "$OUTPUT" "PR_URL=https://example.test/pull/42"
assert_contains "$OUTPUT" "MERGE_COMMIT=$(cat "$GH_STATE/merge-commit")"
assert_contains "$(cat "$GH_STATE/log")" "pr checks 42 --watch"
assert_contains "$(cat "$GH_STATE/log")" "pr merge 42 --squash --admin --delete-branch --match-head-commit $COMMIT_B"

# A rerun after the merge only verifies.
run_script merge-release-pr.sh --version 9.8.7
assert_equals "$STATUS" 0 "merge rerun exit status ($OUTPUT)"
assert_contains "$OUTPUT" "already merged"
[[ "$(grep -c '^pr merge' "$GH_STATE/log")" -eq 1 ]] || fail "merge rerun merged again"

# gh reports an error after the server merged: verify instead of failing.
new_merge_case merge-partial
echo 1 >"$GH_STATE/merge-exit"
run_script merge-release-pr.sh --version 9.8.7
assert_equals "$STATUS" 0 "merge after a partial gh failure ($OUTPUT)"
assert_contains "$OUTPUT" "is merged; verifying it"

new_merge_case merge-refused
echo 1 >"$GH_STATE/merge-exit"
echo false >"$GH_STATE/merge-applies"
run_script merge-release-pr.sh --version 9.8.7
assert_failed_with "could not merge https://example.test/pull/42 (state: OPEN)" "merge refused by GitHub"

new_merge_case merge-failed-checks
echo 1 >"$GH_STATE/checks-exit"
run_script merge-release-pr.sh --version 9.8.7
assert_failed_with "checks did not pass" "merge with failing checks"
assert_no_call "pr merge"

new_merge_case merge-no-checks
write_pr OPEN "$COMMIT_B" 0
run_script merge-release-pr.sh --version 9.8.7
assert_failed_with "no checks registered" "merge without checks"
assert_no_call "pr merge"

new_merge_case merge-not-on-main
git -C "$WORK" commit --quiet --allow-empty -m "Local only"
git -C "$WORK" rev-parse HEAD >"$GH_STATE/merge-commit"
run_script merge-release-pr.sh --version 9.8.7
assert_failed_with "is not on origin/main" "merge commit off main"

new_merge_case merge-closed
write_pr CLOSED "$COMMIT_B"
run_script merge-release-pr.sh --version 9.8.7
assert_failed_with "is CLOSED, not OPEN or MERGED" "merge of a closed PR"

new_case merge-no-pr
run_script merge-release-pr.sh --version 9.8.7
assert_failed_with "no pull request found for release/v9.8.7" "merge without a PR"

# ---------------------------------------------------------------------------
# dispatch-release.sh
# ---------------------------------------------------------------------------

# The new run is listed second, after a run on another commit, and an older
# failed run on the same commit must not be mistaken for it.
new_case dispatch
write_runs runs-before.json 100 "$COMMIT_B" completed failure
write_runs runs-after.json 102 "$COMMIT_A" in_progress "" 101 "$COMMIT_B" queued "" \
  100 "$COMMIT_B" completed failure
run_script dispatch-release.sh
assert_equals "$STATUS" 0 "dispatch exit status ($OUTPUT)"
assert_contains "$OUTPUT" "RELEASE_COMMIT=$COMMIT_B"
assert_contains "$OUTPUT" "RUN_ID=101"
assert_contains "$OUTPUT" "RUN_URL=https://example.test/runs/101"
assert_contains "$OUTPUT" "RUN_RESULT=success"
assert_contains "$(cat "$GH_STATE/log")" "workflow run release.yml --ref main"
assert_contains "$(cat "$GH_STATE/log")" "run watch 101 --exit-status"

new_case dispatch-not-found
write_runs runs-before.json 100 "$COMMIT_B" completed failure
write_runs runs-after.json 102 "$COMMIT_A" queued "" 100 "$COMMIT_B" completed failure
run_script dispatch-release.sh
assert_failed_with "no new release.yml run" "dispatch without a new run"
assert_no_call "run watch"

new_case dispatch-run-failed
write_runs runs-before.json
write_runs runs-after.json 101 "$COMMIT_B" in_progress ""
echo 1 >"$GH_STATE/watch-exit"
run_script dispatch-release.sh
assert_failed_with "release workflow run failed" "dispatch with a failing run"
assert_contains "$OUTPUT" "RUN_ID=101"

for active in "in_progress:" "completed:success"; do
  new_case "dispatch-active-${active%%:*}"
  write_runs runs-before.json 100 "$COMMIT_B" "${active%%:*}" "${active#*:}"
  run_script dispatch-release.sh
  assert_failed_with "rerun with --run-id 100" "dispatch while run 100 is ${active}"
  assert_no_call "workflow run"
done

new_case dispatch-resume
run_script dispatch-release.sh --run-id 101
assert_equals "$STATUS" 0 "dispatch --run-id exit status ($OUTPUT)"
assert_contains "$OUTPUT" "RUN_URL=https://example.test/runs/101"
assert_no_call "workflow run"
assert_contains "$(cat "$GH_STATE/log")" "run watch 101 --exit-status"
run_script dispatch-release.sh --run-id abc
assert_failed_with "--run-id must be a numeric run ID" "dispatch with a bad run ID"

# ---------------------------------------------------------------------------
# open-release-pr.sh (run from a copy inside the fixture with a stub apply-bump)
# ---------------------------------------------------------------------------

# new_pr_case NAME — new_case plus the release scripts and a stub apply-bump.sh
# committed to the operator clone, mirroring the real skill layout.
new_pr_case() {
  new_case "$1"
  mkdir -p "$WORK/.claude/skills/release-agent-lint" "$WORK/.claude/skills/bump-version/scripts"
  cp -R "$RELEASE_SCRIPTS" "$WORK/.claude/skills/release-agent-lint/scripts"
  cat >"$WORK/.claude/skills/bump-version/scripts/apply-bump.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ -z "${STUB_APPLY_BUMP_FAIL:-}" ]] || { echo "APPLIED=false"; exit 1; }
printf '%s\n' "$2" >VERSION
git add VERSION
git commit --quiet -m "Bump version to $2"
echo "APPLIED=true"
EOF
  chmod +x "$WORK/.claude/skills/bump-version/scripts/apply-bump.sh"
  git -C "$WORK" add .claude
  git -C "$WORK" commit --quiet -m "Add release tooling"
  git -C "$WORK" push --quiet origin main
  REASONING="$CASE_DIR/reasoning.md"
  echo "PATCH: one fix since the baseline." >"$REASONING"
  SCRIPT_UNDER_TEST_DIR="$WORK/.claude/skills/release-agent-lint/scripts"
}

run_open_pr() {
  run_script open-release-pr.sh --version 9.8.8 --baseline-tag v9.8.7 --reasoning-file "$REASONING"
}

new_pr_case open-pr
run_open_pr
assert_equals "$STATUS" 0 "open-pr exit status ($OUTPUT)"
assert_contains "$OUTPUT" "BRANCH=release/v9.8.8"
assert_contains "$OUTPUT" "PR_URL=https://example.test/pull/43"
assert_equals "$(git -C "$ORIGIN" log -1 --format=%s release/v9.8.8)" "Bump version to 9.8.8" "pushed release commit"
assert_equals "$(cat "$GH_STATE/pr-title")" "Release v9.8.8" "PR title"
PR_BODY=$(cat "$GH_STATE/pr-body")
assert_contains "$PR_BODY" "# Release v9.8.8"
assert_contains "$PR_BODY" "PATCH: one fix since the baseline."
assert_contains "$PR_BODY" "## Changes since v9.8.7"
assert_contains "$PR_BODY" "- Add release tooling ("

# Resume after `gh pr create` failed: the version commit is reused, not redone.
new_pr_case open-pr-resume
git -C "$WORK" switch --quiet -c release/v9.8.8
(cd "$WORK" && .claude/skills/bump-version/scripts/apply-bump.sh --new-version 9.8.8 >/dev/null)
RESUME_COMMIT=$(git -C "$WORK" rev-parse HEAD)
git -C "$WORK" switch --quiet main
run_open_pr
assert_equals "$STATUS" 0 "open-pr resume exit status ($OUTPUT)"
assert_contains "$OUTPUT" "Resuming with the existing version commit"
assert_contains "$OUTPUT" "PR_URL=https://example.test/pull/43"
assert_equals "$(git -C "$ORIGIN" rev-parse release/v9.8.8)" "$RESUME_COMMIT" "resumed release commit"

# Resume when the PR already exists: reuse it instead of opening another.
write_pr OPEN "$RESUME_COMMIT"
: >"$GH_STATE/log"
run_open_pr
assert_equals "$STATUS" 0 "open-pr resume with PR exit status ($OUTPUT)"
assert_contains "$OUTPUT" "PR_URL=https://example.test/pull/42"
assert_no_call "pr create"

new_pr_case open-pr-foreign-branch
git -C "$WORK" switch --quiet -c release/v9.8.8
git -C "$WORK" commit --quiet --allow-empty -m "Something else"
git -C "$WORK" switch --quiet main
run_open_pr
assert_failed_with "is not a single version commit on main" "open-pr with a foreign branch"

new_pr_case open-pr-bump-fails
export STUB_APPLY_BUMP_FAIL=1
run_open_pr
unset STUB_APPLY_BUMP_FAIL
assert_failed_with "apply-bump.sh failed for 9.8.8" "open-pr with a failing bump"
assert_equals "$(git -C "$WORK" branch --show-current)" main "branch after failed bump"
if git -C "$WORK" show-ref --verify --quiet refs/heads/release/v9.8.8; then
  fail "open-pr left the release branch after a failed bump"
fi
[[ ! -e "$GH_STATE/log" ]] || fail "open-pr called gh after a failed bump"

new_pr_case open-pr-dirty
echo dirty >"$WORK/untracked.txt"
run_open_pr
assert_failed_with "working tree is not clean" "open-pr with a dirty tree"

new_pr_case open-pr-wrong-branch
git -C "$WORK" switch --quiet -c unrelated
run_open_pr
assert_failed_with "run from main" "open-pr off main"

new_pr_case open-pr-bad-baseline
run_script open-release-pr.sh --version 9.8.8 --baseline-tag v1.0.0 --reasoning-file "$REASONING"
assert_failed_with "baseline tag does not exist: v1.0.0" "open-pr with a missing baseline tag"

echo "Release agent-lint tests passed."
