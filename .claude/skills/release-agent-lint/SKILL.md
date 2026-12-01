---
name: release-agent-lint
description: Create and publish an agent-lint release through a version pull request and a manually dispatched release workflow.
argument-hint: "[--dry-run] [--bump major|minor|patch]"
allowed-tools: Bash(git:*), Bash(gh:*), Bash(.claude/skills/bump-version/scripts/classify-bump.sh:*), Bash(.claude/skills/release-agent-lint/scripts/open-release-pr.sh:*), Bash(.claude/skills/release-agent-lint/scripts/merge-release-pr.sh:*), Bash(.claude/skills/release-agent-lint/scripts/dispatch-release.sh:*), Bash(.claude/skills/release-agent-lint/scripts/promote-major-tag.sh:*), Bash(.claude/skills/release-agent-lint/scripts/cleanup-release-branch.sh:*), Read
disable-model-invocation: true
---

# Release agent-lint

Run this operator-only skill from the repository root to publish one
agent-lint release. A merge to `main` requires an explicit release trigger;
prefer keeping publication under the release workflow's explicit control. This
skill creates a version PR, waits for it to pass CI, merges it, and explicitly
dispatches the release workflow.

## Flags

| Flag | Purpose |
| --- | --- |
| `--dry-run` | Inspect the proposed version and release window without creating a branch, PR, release, or tag. |
| `--bump major\|minor\|patch` | Override the bump classifier. Use only to escalate a release after reviewing its changes. |

Parse `$ARGUMENTS` before running any command. Reject unknown flags and a
missing or invalid value for `--bump`. All flags default to false or unset.

Run every command below exactly as written, one command per shell call, with
the `<...>` placeholders replaced by literal values taken from earlier
output, because shell variables do not carry over between calls. Multi-step
logic lives in `.claude/skills/release-agent-lint/scripts/`; each script
validates its arguments, works on the macOS system bash 3.2, and prints
`KEY=value` lines on success. Run the script itself rather than pasting its
logic inline. The scripts share argument and polling helpers from
`.claude/skills/release-agent-lint/scripts/release-common.sh`, which they
source; it is not a release step.

## 1. Guard and synchronize

Before making any change, require that the current branch is `main` and the
working tree is clean. Refuse to continue if local `main` has unpublished
commits or diverges from `origin/main`; rather than rebasing it automatically,
preserve its branch state. Fetch
and fast-forward only when local `main` is behind.

```bash
git status --short
git branch --show-current
git fetch origin main --quiet
git merge --ff-only origin/main
```

Find the latest version tag (the baseline tag) and list the commits that will
be released. Stop when no commits have landed since that tag, unless the
operator explicitly confirms an empty release window.

```bash
git describe --tags --match 'v[0-9]*.[0-9]*.[0-9]*' --abbrev=0 origin/main
git log --oneline <baseline-tag>..origin/main
```

For `--dry-run`, run the step 2 classifier command, report the version it
proposes, and stop before creating a branch or changing any remote state. The
classifier only fetches `origin/main` and writes its reasoning to a temporary
directory.

## 2. Create the version PR

Run the existing version classifier from the synchronized `main`. It prints
`NEW_VERSION=<x.y.z>` and `REASONING_FILE=<path>`; read that reasoning file
and apply the highest justified bump. `--bump` may only escalate the
classifier result; otherwise, preserve it.

```bash
.claude/skills/bump-version/scripts/classify-bump.sh
```

Then create the version PR. The script creates `release/v<new-version>` from
`main`, applies the bump with `apply-bump.sh`, pushes the branch, and opens a
pull request titled `Release v<new-version>`. It writes the PR body, with the
classifier reasoning and the commits since the baseline tag, to a temporary
file and passes it with `gh pr create --body-file` rather than passing release
notes inline. If the push or PR creation fails, fix the cause and rerun the
same command; it reuses the existing version commit and any open PR.

```bash
.claude/skills/release-agent-lint/scripts/open-release-pr.sh --version <new-version> --baseline-tag <baseline-tag> --reasoning-file <reasoning-file>
```

## 3. Verify and merge

Wait for every PR check, then merge the release PR with the authenticated
administrator override, using the repository's squash-merge policy, and
confirm its commit is on `origin/main`. The script waits for checks to
register, watches them at a 30-second refresh interval, and exits non-zero
without merging if any check fails; then stop and fix the version PR before
continuing. It merges only the head commit whose checks it watched. It can run
for many minutes, so run it in the background and wait for it to finish. If it
stops after the PR merged, rerun the same command: it detects the merged PR
and only verifies the merge commit.

```bash
.claude/skills/release-agent-lint/scripts/merge-release-pr.sh --version <new-version>
```

`gh pr merge --delete-branch` switches the checkout to `main` and usually
deletes the local release branch; step 4's cleanup handles either outcome.

## 4. Publish and clean up

Explicitly dispatch the release workflow from `main`; it creates the immutable
version tag, GitHub Release, and artifacts. The script records the
`origin/main` commit it dispatches, identifies the new run for that commit,
watches it at a 30-second refresh interval, and exits non-zero if the run
fails or never appears. In a recovery, the dispatched commit is the current
workflow-fix commit rather than the original version-PR merge commit. Like the
merge script, it can run for many minutes, so run it in the background and wait
for it to finish.

```bash
.claude/skills/release-agent-lint/scripts/dispatch-release.sh
```

The script prints `RUN_ID=<id>` before it starts watching. If the watch is cut
off, resume it with that ID rather than dispatching a second release; the
script also refuses to dispatch while a run for the same commit is in progress
or has succeeded, and names the run to resume:

```bash
.claude/skills/release-agent-lint/scripts/dispatch-release.sh --run-id <run-id>
```

Only after that workflow succeeds, update the floating major tag locally using
the operator's already-authenticated `origin` remote. This avoids relying on
the default Actions token, which GitHub blocks from moving a ref across a
workflow-file change. The immutable version tag and release remain created by
the workflow; the floating major tag is a final local promotion step. The
script fetches the version tag, force-updates the annotated `v<MAJOR>` tag,
pushes it, re-fetches it, and exits non-zero unless the remote peeled commit
equals the version tag's commit. It refuses to move `v<MAJOR>` to a commit that
does not descend from its current one; pass `--allow-rewind` only when the
operator explicitly asks to roll the major tag back.

```bash
.claude/skills/release-agent-lint/scripts/promote-major-tag.sh --version <new-version>
```

Then return to `main`, fast-forward from `origin/main`, and delete the local
release branch if `gh pr merge --delete-branch` left it behind. The script
succeeds whether or not the branch still exists.

```bash
.claude/skills/release-agent-lint/scripts/cleanup-release-branch.sh --version <new-version>
```

Finally, print the following exact command for the operator to run in their
own terminal to install the new release locally; leave running it to the
operator. The installer runs as the operator, without `sudo`, and asks for a
password only if the install directory needs elevated permissions:

```bash
.claude/skills/upgrade-agent-lint/scripts/upgrade-agent-lint.sh
```

Report the released version, PR URL, workflow URL, and that same local-install
command to the operator.

## Failed release recovery

If the release workflow fails, stop publication and inspect the failed job log
before retrying. Treat a failed GitHub API request (including HTTP 503) as
unknown state, then verify the release and tag explicitly before proceeding.

Check the release state explicitly: the version tag, GitHub Release, uploaded
artifacts, and floating major tag must all agree. A failure after GitHub Release
creation can leave a partial release: for example, the version tag and release
may exist while the floating major tag remains on the previous release. Repair
that state with the `promote-major-tag.sh` step above; keep major-tag
promotion outside the Actions workflow.

Fix the workflow in a separate PR, wait for its checks, merge it according to
repository policy, and only then explicitly re-dispatch the release workflow
from `main` by running `dispatch-release.sh` again. Verify the successful recovery run and every expected release
output before reporting completion. Reuse the existing release version when
recovering a partial release.
