# Configuration

Agent Lint reads an optional **`agent-lint.toml`** file from the analysis
root: the `PATH` argument, or the current directory when it is omitted. When
`PATH` is below the Git top level, the `agent-lint.toml` there governs the run
and one at the top level is not read.

## File Format

```toml
[lint]
suppress = ["M001"]                        # suppress entirely (by code)
error    = ["S033", "G005"]                # promote to error (by code or name)
warn     = ["plugin-json-invalid"]         # downgrade to warning (by name)
exclude  = ["docs/*.md", "skills/internal-*/**"]  # skip files matching globs
desc-truncated-max-chars = 200              # tighten S015 (default: 1536)
skill-closure-max-lines = 700               # enable S062 budget
claude-import-max-lines = 120               # enable D004 per-import budget
claude-import-total-max-lines = 400          # enable D004 total budget
claude-import-path-budgets = { "AGENTS.md" = 89, "BASH_AUTHORING.md" = 115 }
instruction-files = ["AGENTS.md", "SECURITY.md", "CLAUDE.md"]
inline-path-prefixes = ["src/", "docs/", "skills/", "scripts/"]
script-inventory = "scripts/portable-scripts.txt" # optional G009-G011 scope

[[lint.overrides]]
files = ["legacy/AGENTS.md"]
suppress = ["I004"]
reason = "kept compatible with an external consumer"

[[lint.overrides]]
files = ["vendor/**/SKILL.md", "third_party/**/*.md"]
suppress = ["S033", "desc-too-long"]
reason = "upstream-owned files retain published metadata"

[[lint.prompt-source-budgets]]
name = "design"
roots = ["skills/design/SKILL.md"]
conditional-sources = ["skills/design/references/failure-path.md"]
root-max-lines = 700
closure-max-lines = 1800
closure-max-tokens = 55000
closure-max-content-tokens = 54800
conditional-max-lines = 800

[[lint.prompt-source-budgets]]
name = "review-panel"
roots = ["agents/reviewer-correctness.md", "agents/reviewer-testing.md"]
closure-max-lines = 900
closure-max-tokens = 18000

[platforms]
cursor = true   # force-enable Cursor checks; false disables them
codex = false   # disable Codex checks even when Codex files exist
```

## Options

| Key | Type | Description |
|-----|------|-------------|
| `suppress` | string array | Rules to suppress completely (no output, no exit code effect) |
| `error` | string array | Rules to promote to error (overrides default severity) |
| `warn` | string array | Rules to downgrade to warning (printed, but exit 0) |
| `exclude` | string array | File glob patterns -- matching files are skipped entirely |
| `overrides` | array of tables | Suppress selected rules only for matching diagnostic subject paths |
| `desc-truncated-max-chars` | positive integer | S015 per-entry listing cap for combined `description` and `when_to_use`; defaults to 1536 |
| `skill-closure-max-lines` | positive integer | Enables S062 with a transitive Markdown prompt-source line budget |
| `claude-import-max-lines` | positive integer | Enables D004 with a per-import line budget |
| `claude-import-total-max-lines` | positive integer | Enables D004 with a total recursive `@`-import closure budget |
| `claude-import-path-budgets` | path-to-positive-integer table | D004 per-import caps that override the global per-import cap for matching normalized paths |
| `prompt-source-budgets` | array of tables | Named S062 groups with explicit sources and metric caps |
| `instruction-files` | string array | Repository-relative instruction roots scanned by D005 and L001--L004; an included root `CLAUDE.md` also seeds D004 |
| `inline-path-prefixes` | string array | Repository-relative prefixes, each ending in `/`, recognized by D005 |
| `script-inventory` | string | Repository-relative newline-delimited inventory used by G009-G011 |

Closure limits are disabled when omitted. The two D004 limits may be used
independently. D004 follows only readable UTF-8 regular files reached through
repository-local, source-relative `@` imports and counts each source once.
Absolute and `~/` imports, and excluded imported files, are intentionally
outside this repository-local budget.

S015 models Claude Code's per-entry listing cap only. Its separate global
listing budget can truncate entries below that cap when many skills are
installed, which Agent Lint does not model per file.

### Import path budgets

`claude-import-path-budgets` keys are normalized repository-relative paths.
Each key must name an existing regular, non-symlinked file beneath the
repository root. Unsafe, missing, zero-valued, and duplicate normalized paths
are configuration errors. When an imported path has a path-specific cap, that
cap replaces `claude-import-max-lines` for that path; otherwise the compatible
global cap applies. `claude-import-total-max-lines` remains independent. D004
diagnostics include the normalized path, measured line count, and effective
cap.

### Named prompt-source budgets

Each `[[lint.prompt-source-budgets]]` entry has a unique `name`, one or more
explicit `roots`, and at least one maximum. Repeat the table for individual
skills such as `design`, `implement`, and `review`, or for non-skill groups such
as a reviewer panel assembled from agent and shared prompt files.

Available caps are:

| Scope | Line cap | Estimated-token cap | Content-token cap |
|-------|----------|---------------------|-------------------|
| Configured roots only | `root-max-lines` | `root-max-tokens` | `root-max-content-tokens` |
| Roots plus transitive mandatory Markdown references | `closure-max-lines` | `closure-max-tokens` | `closure-max-content-tokens` |
| `conditional-sources` plus their transitive references | `conditional-max-lines` | `conditional-max-tokens` | `conditional-max-content-tokens` |

Token estimates are the Unicode character count divided by four and rounded
up. Content-token estimates use the same calculation after blank lines are
removed. Conditional closure excludes files already counted in the always
loaded closure, keeping the two source sets separate. Explicit source paths are
normalized, sorted, required to exist, and may not overlap within a group.

`skill-closure-max-lines` remains compatible and continues to apply the same
transitive line cap to every discovered skill. Named groups are opt-in and are
enforced independently. Run `agent-lint --closure-report` for deterministic
JSON rows containing `group`, `source_set`, `scope`, `metric`,
`measured_value`, and `cap`.

Mandatory transitive references are discovered from the shared Markdown
adapter. Markdown link destinations always resolve source-relatively.
Inline-code references whose first normalized component is `skills`,
`.claude/skills`, `docs`, `agents`, or `scripts` resolve from the repository
root; every other inline-code relative reference (including `references/...`
and safe `../...`) resolves from the owning source file. Plain-path extraction
is limited to those same repository-root prefixes. Live raw `@path.md`
directives in authored prose also enter the always-loaded closure and always
resolve source-relatively (no repository-root fallback). Only `.md` targets
participate in prompt-source budgets; non-Markdown `@` imports remain an
instruction-graph concern for D004 and L001--L004. The selected base is never
retried against the other base when missing. A clause enters the always-loaded
closure for an explicit `@` import without requiring `read|load|open` strength
cues, or when it contains `read|load|open` plus a strength cue
(`before|first|completely|always|entire|required|must`), provided it has no
negation/conditional cue (`do not`, `don't`, `never`, `must not`, `need not`,
`cannot`, `can't`, `without`, `if`, `when`, `unless`, `as needed`, `optional`,
`only when`, or `may`). Negation and conditional cues are checked before the
explicit-`@` positive, so `@path.md if needed` stays out. Fenced/indented code,
blockquotes, HTML comments, and example sections are excluded.

When `script-inventory` is set, blank lines and full-line `#` comments are
ignored and every other line must name an existing regular supported script
file beneath the repository root. Supported kinds are `.sh`, `.bash`,
`.inc.bash`, `.awk`, `.py`, `.js`, `.mjs`, and extensionless files. Entries are
sorted and deduplicated;
they do not need to be tracked by Git. The inventory becomes the authoritative
scope for G009-G011, so those rules scan every listed file on every invocation,
including pre-commit runs. Invalid, unreadable, escaping, symlinked, missing, or
unsupported entries make configuration loading fail with exit code 2.

## Platform Activation

Cursor and Codex surfaces are detected automatically. Shared `AGENTS.md` and
`.agents/skills/` surfaces are observed independently and do not imply either
platform. Platform-specific validators run in both Basic and Plugin modes when
their platform has a recognized unique surface. Basic/Plugin mode therefore
controls the existing Claude rule set; it does not disable detected platform
or shared-surface checks.

Use the optional `[platforms]` section to override detection per platform.
Each value is a boolean: `true` force-enables that platform (including in a
repository with no platform files), and `false` disables its platform-specific
validators. Omit a key to use auto-detection. Only `cursor` and `codex` are
accepted.

Cursor project rules are discovered repository-wide as
`**/.cursor/rules/**/*.mdc`. An included `.md` file below any
`**/.cursor/rules/` directory is not a live rule; it activates Cursor only so
CU020 can report the required rename to `.mdc`. Other Cursor surfaces are
`.cursorrules`, `.cursor/mcp.json`,
`.cursor/hooks.json`, `.cursor/agents/**/*.md`, `.cursor/environment.json`,
and `**/.cursor/skills/**/SKILL.md`. Cursor discovers skills below every
repository `.cursor/skills/` and `.agents/skills/` directory; that shared,
deduplicated inventory is used for Cursor skill checks, including nested
monorepo packages. A `.cursor/skills/.../SKILL.md` activates Cursor, while a
shared `.agents/skills/.../SKILL.md` alone does not. Shared skills join the
Cursor inventory only when Cursor is activated by another unique surface or
`[platforms].cursor = true`; `false` disables Cursor checks on both locations.
Unique Codex surfaces are
`.codex/config.toml`, `.codex-plugin/plugin.json`, and root
`AGENTS.override.md`. Root or nested `AGENTS.md` and
`**/.agents/skills/**/SKILL.md` are shared surfaces. Discovery skips `.git` and
conventional dependency/build directories (`node_modules`, `vendor`, `target`,
`dist`, and `build`), and respects `[lint].exclude`.

Inside a Git repository, discovery also skips git-ignored paths. The decision
is Git's own, asked of `git check-ignore`, so every ignore source counts --
`.gitignore` at the Git top level and in any directory along the way (including
directories above an analysis root that is below the top level),
`.git/info/exclude`, and `core.excludesFile` -- and a tracked file is never
ignored, however the patterns read. A git-ignored instruction file, skill, or
script asset is not configuration the repository ships, so no rule sees it: a
tools clone under an ignored `.tools/` directory, or a personal skill under an
ignored `.claude/skills/` entry, no longer fails the lint. Outside a Git
repository, or when Git cannot be run, nothing is ignored on this basis, and
`[lint].exclude` remains the way to skip paths there.

## Rule Identifiers

Rules can be referenced by **code** (e.g., `M001`) or **human-readable
name** (e.g., `plugin-json-missing`). In normal mode, disposition precedence
is global `suppress`, matching override `suppress`, global `error`, global
`warn`, then the compiled default.

The CLI accepts the same identifiers through repeatable, comma-delimited
`--only` values for invocation-scoped focused execution. Selection is not
persisted in this file. See the [CLI reference](cli.md#--only) for its
interaction with suppression, strictness modes, autofix, and unused overrides.

## Per-file Suppression Overrides

Each `[[lint.overrides]]` table requires non-empty `files` and `suppress`
arrays. `files` contains repository-relative exact paths or globs. `suppress`
accepts the same rule codes and canonical names as the global lists. The
optional `reason` must contain non-whitespace text and is retained for audit
output. Unknown keys, unknown rules, invalid globs, unsafe paths, and missing
or empty required fields make configuration loading fail with exit code 2.

Diagnostic paths are structured metadata, not text parsed from the rendered
message. Before matching, a path is made repository-relative, a leading `./`
is removed, and `\\` separators become `/`. Exact paths need no special
syntax. Multiple matching blocks combine; ordering does not affect the result.
Only the listed rule is suppressed for a matching path, while other rules for
that file and the same rule for other files continue to report. Truly
repository-wide and multi-source diagnostics have no single subject path and
can be suppressed only by global `suppress`. Multi-source findings may still
list participating paths in structured `related_subjects` JSON metadata; that
array does not participate in per-file override matching.

An override rule entry that suppresses no diagnostic during the final visible
lint pass emits a non-failing `config/unused-override` warning with its rule,
patterns, and optional reason. Usage is tracked per rule within each block, so
stale entries are visible even when another rule in the block remains useful.
Silent internal autofix passes do not emit these warnings.

`--autofix` applies the same rule/path policy before every candidate mutation.
An unsuppressed diagnostic in one file can therefore never cause that rule's
fixer to rewrite a different file where an override suppresses it.

## File Exclusion

The `exclude` option accepts a list of glob patterns. Files matching any
pattern are invisible to file-walking validators. The sole explicit-scope
exception is G009-G011: a path named by `script-inventory` is still scanned by
those rules. This lets repositories retain broad exclusions needed by unrelated
rules without silently weakening their portability inventory.

**Glob semantics** (provided by the same `globset` matcher for exclusions and
overrides, without negation or gitignore-only behavior):

- `*` matches any characters except `/` (single directory level)
- `**` matches across directory boundaries (recursive)
- `docs/*.md` matches `docs/readme.md` but **not** `docs/sub/nested.md`
- `docs/**/*.md` matches both `docs/readme.md` and `docs/sub/nested.md`

**Scope**: File exclusion applies to file-walking validators (skills, agents,
scripts, docs), except for explicit G009-G011 inventory entries as described
above. It does **not** apply to fixed-path structural checks (e.g.,
`plugin.json` must exist, `SECURITY.md` must exist). Use `suppress` to suppress
those rules instead.

## Default Severity

Each rule has a compiled-in default severity (**error**, **warn**, or
**suppressed**). Use `error = [...]` in `agent-lint.toml` to promote
rules to errors, or `suppress = [...]` to suppress them. See
[rules.md](rules.md) for the default severity of each rule.

## Strictness Modes

Two CLI flags override the default severity model. They are mutually
exclusive (using both exits with code 2).

**`--pedantic`**: Promotes all warnings (both `warn`-listed and
default-warning rules) to errors, except too-long rules (`name-too-long`,
`desc-too-long`, `body-too-long`, `compat-too-long`). Rules in `suppress`
and matching per-file overrides stay suppressed.

**`--all`**: Forces every rule to fire as an error. Global and per-file
suppression plus the `warn` list are bypassed entirely -- all registered rules
are promoted to errors. File exclusions (`exclude`) remain in effect. Note:
`--all` applies to rules emittable by the detected lint mode. In Basic mode
(Claude, Cursor, Codex, or standalone MCP configuration), plugin-only rules are
not dispatched regardless of `--all`. Because override suppression is
intentionally disabled, unused-override warnings are also not reported in this
mode.

When `--only` is also present, either strictness mode transforms only the
selected rules. In particular, `--all --only ...` does not enable rules outside
the focused selection.

## Behavior Without Config

If `agent-lint.toml` is absent, all rules fire at their compiled-in
default severity. See [rules.md](rules.md) for each rule's default. A
malformed config file, unknown rule code/name, or invalid glob pattern
causes exit code 2.

## Diagnostic Output

Each line is `severity[code/name]: location: message`. The location is the
finding's subject path followed by its line when the rule proves one, and the
path alone when it does not; a repository-wide finding has no location. The
same subject path and line are the `subject_path` and `location` fields of
`--format json`.

```text
error[M001/plugin-json-missing]: .claude-plugin/plugin.json: is missing
error[M002/plugin-json-invalid]: .claude-plugin/plugin.json:2: is not valid JSON: EOF while parsing an object at line 2 column 0
error[Q002/prompt-negative-only]: AGENTS.md:7: operative negative instruction lacks a positive imperative in the same instruction scope (add one within 3 source lines)
```
