# Development

## Prerequisites

- [Rust](https://rustup.rs/) (toolchain pinned in `rust-toolchain.toml`,
  auto-installed by `rustup`). The minimum supported Rust version is
  **1.100.1** (`rust-version` in `Cargo.toml`); the pinned toolchain is
  the same release, so CI builds at the MSRV.
- [pre-commit](https://pre-commit.com/) for local linters
- [Node.js](https://nodejs.org/) ^22.22.2 or >=24.15.0 (the markdownlint
  hook installs its npm dependencies with the system Node)
- `jq` (used by the JSON lint hook)

## Setup

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
pip install pre-commit
make setup   # runs: pre-commit install
```

## Makefile Targets

| Target | Command | Description |
| --- | --- | --- |
| `make lint` | `script-tests`, then `pre-commit run --all-files` | Script tests and full-repository pre-commit check |
| `make script-tests` | the four `test-*` targets | Four script tests; with `make -k` all run even after one failed |
| `make rust-check` | `bash scripts/rust-check.sh` | Run changed-target Rust Clippy validation |
| `make fmt` | `cargo fmt -- --check` | Check Rust formatting |
| `make shellcheck` | `pre-commit run shellcheck --all-files` | Run ShellCheck on shell scripts |
| `make shellcheck-skills` | `scripts/shellcheck-scripts.sh` | Run ShellCheck on skill-discovered scripts |
| `make markdownlint` | `pre-commit run markdownlint --all-files` | Run markdownlint |
| `make jsonlint` | `pre-commit run jsonlint --all-files` | Validate JSON files |
| `make actionlint` | `pre-commit run actionlint --all-files` | Lint GitHub Actions workflows |
| `make setup` | `pre-commit install` | Install pre-commit git hooks |

## Ordinary local Rust validation

`make rust-check` is the only ordinary local Rust validation command. With no
explicit paths, it deterministically combines branch, staged, unstaged, and
untracked changes. The underlying `scripts/rust-check.sh` driver also accepts
repository-relative paths when pre-commit supplies them.

For Rust source files, it uses Cargo metadata to select only the affected
package's default production targets or the exact changed binary, integration
test, example, or benchmark target. Cargo manifests, the lockfile, toolchain
files, and Cargo configuration select one conservative default-feature
workspace Clippy run. An unmappable Rust path is an error rather than a skipped
check.

Each invocation uses `cargo clippy --locked --offline ... -- -D warnings` with
incremental compilation and development/test debug information disabled. It
does not run a separate compile, build, test, coverage, optimized, release,
all-target, or all-feature command. `cargo fmt -- --check` remains a
pre-commit formatting check; `make fmt` is available for an explicitly selected
format-only pass.

CI, not the ordinary local workflow, owns `cargo build`, `cargo test`, the
comprehensive Clippy contract (including all-target and all-feature variants),
coverage, and release builds. Keep those CI jobs as the complete validation
contract; do not add them to the default pre-commit or `rust-check` routes.

## Project Structure

```text
src/
+-- main.rs              # CLI entry point: arg parsing, repo root, mode detection
+-- config.rs            # agent-lint.toml loading and rule resolution
+-- context.rs           # LintContext, ManifestState, LintMode
+-- diagnostic.rs        # DiagnosticCollector, structured subjects, config-aware filtering
+-- json_output.rs       # Versioned JSON adapter over structured diagnostics
+-- frontmatter.rs       # YAML frontmatter extraction
+-- rules.rs             # Central LintRule enum, codes, names, and defaults
+-- markdown.rs           # Shared Comrak Markdown facts
+-- markdown_refs.rs      # Source-positioned Markdown reference adapter
+-- repo_path.rs          # Repository-safe path resolution
+-- prompt_budget.rs      # Prompt-source closure measurement (S062/D004)
+-- validators/
    +-- mod.rs           # run_all -> run_basic / run_plugin dispatch
    +-- manifest.rs      # M001-M024: plugin.json & marketplace.json, component paths
    +-- hooks.rs         # H001-H007, H025: discovered plugin hooks, settings.json, settings.local.json
    +-- hook_schema.rs   # H008-H024: shared hook object schema engine
    +-- skills.rs        # S002-S008: skills layout & frontmatter
    +-- skill_content/   # S009-S057, S063-S071: name, description, body, MCP, execution fields, security
    +-- contracts.rs     # S058-S062, G008-G011, D004-D005, L001-L005
    +-- npm_scripts.rs   # L006
    +-- agents.rs        # A001-A031: agent frontmatter, live-prose contracts, templates, description quality
    +-- prompt_content.rs # Q001-Q004: shared CLAUDE.md, skill-body, and agent-body prompt checks
    +-- hygiene.rs       # G001-G007: PWD hygiene, scripts, executability, TODO detection
    +-- docs.rs          # D001-D003: docs file references, CLAUDE.md size, TODO detection
    +-- email.rs         # E001/E002: email metadata format and type
    +-- user_config.rs   # U001-U002, U004-U008: userConfig validation
    +-- mcp.rs           # P001, P009-P012, P017-P019, P022-P027: MCP configuration adapters
    +-- claude_config.rs # R001-R003, O001-O006, T001-T002: .claude/ rules, output styles (private + plugin-shipped), settings
    +-- codex_config.rs  # CX001-CX036, CX061-CX062: .codex/config.toml validation
    +-- codex_constants.rs # Codex config key/enum tables
docs/
+-- rules.md             # Complete lint rules reference table
+-- cli.md               # CLI flags, exit codes, --autofix, --list-scripts
+-- configuration.md     # agent-lint.toml format, strictness modes
+-- github-action.md     # Action inputs, token configuration, CI setup
+-- development.md       # Local setup, Makefile targets, project structure, CI/CD
```

## Diagnostic subjects and policy

File-attributable validators report through `DiagnosticCollector::report_at`
or an explicit `with_subject_path` scope. The collector normalizes and stores
that path before resolving global and per-file policy; validators must never
recover a filename by parsing their human-readable message. Fixed-path checks
use their logical repository-relative target even when the target is missing.
Repository-wide checks use `report` without a subject. The named multi-source
prompt-budget checks remain pathless because one finding can describe several
configured roots and their shared closure.

Disposition and usage accounting stay in `diagnostic.rs`; TOML parsing and
compiled glob ownership stay in `config.rs`; candidate mutation filtering
stays in `autofix.rs`. A new file-attributable validator or fixer must test
that an exact-path override suppresses only its rule and that autofix leaves a
suppressed candidate byte-for-byte unchanged.

Diagnostics may also carry a `SourceSpan`, bounded evidence, and a suggestion.
Public source lines and columns are one-based Unicode-scalar positions. A
range start is inclusive and its end is exclusive; a point or line-only
location has no end. Unknown locations and columns remain absent and must not
be recovered from the human message. The message remains the canonical
explanation and fallback for renderers.

Validators add optional fields through `DiagnosticMetadata` and
`report_with`/`report_at_with`. Evidence is limited to 512 UTF-8 bytes. Values
that match the shared sensitive-evidence heuristic are stored as
`[redacted: possible secret]` rather than copied into the diagnostic. The
collector resolves policy and stores diagnostics during validation; rendering
happens afterward. The default text renderer intentionally emits only the
existing severity, rule identity, and canonical message, so this model adds no
text-output compatibility change. Silent autofix passes are never rendered.

## JSON Schema validation pilots

Use JSON Schema only for a configuration surface's structural contract: object
shape, required properties, value types, and nested arrays or objects. Keep
cross-field semantics, security policy, filesystem checks, and product-specific
rules in explicit Rust validators.

An embedded or vendored schema must be compiled once with `LazyLock`, use
`jsonschema` with default features disabled, and contain no external `$ref`.
Vendored schemas must record their upstream URL, retrieval date, and a reviewed
refresh command next to the artifact. This prevents linting from reading local
schema files or making network requests. The adapter must map each schema error
back to an existing `LintRule` and a stable, user-facing instance path.

Migrate another surface only after a pilot preserves its accepted and rejected
fixtures and demonstrates a maintenance or production-line reduction after
counting the schema and diagnostic adapter. Do not add schema validation merely
to move hand-written checks into a different format.

## CI/CD

### CI (`.github/workflows/ci.yaml`)

Runs on pull requests to `main`, on every push to `main`, and on
`workflow_dispatch`. Only the runs for pushes to `main` save caches; pull
requests and manual runs restore them. Repair a red run on `main` before the
next merge.

Every check runs even when an earlier one of its job failed, so one run names
every independent failure. Only a failed set-up skips them. A compile error, a
conformance corpus that isn't admitted, or the first fault inside one script
test can still hide later ones.

- **lint** -- script tests, pre-commit linters (shell, markdown, JSON, YAML, actionlint,
  Rust fmt), then Clippy for all targets and features
- **build-and-test** -- every Rust test, the conformance corpus included, once,
  with the line-coverage floor, then the tests of the two version-bump scripts
- **musl-build** -- builds the static `x86_64-unknown-linux-musl` binary and
  runs it
- **self-lint** -- runs agent-lint against its own repo and validates
  `--list-scripts` output
- **e2e-test** -- runs the latest published `zhupanov/agent-lint` GitHub
  Action against this repository in default, pedantic, and all modes, serving
  as both end-to-end validation and a reference model for users adding CI
  (workflow pins may lag the in-tree package version during unreleased majors)

### CodeQL (`.github/workflows/codeql.yaml`)

Scans `main` after a merge and once a week. The Rust scan takes about
6 minutes, so pull requests don't run it. When merges follow each other
quickly, only the newest one that waits is scanned; it holds the others.

- **analyze** -- CodeQL's default queries for Rust and for the workflows. Rust
  is read without `cfg(test)`: tests hold made-up secrets, which CodeQL
  reports as leaks. A fault in such code is therefore not found.
- **alerts** -- fails while any alert is open on `main`. Repair the code, or
  let a maintainer dismiss a false alarm; the next run is then green.

### Release (`.github/workflows/release.yml`)

Triggered only by `workflow_dispatch`, normally by the repository-local
`/release-agent-lint` skill after its version PR merges:

1. **build** -- builds for Linux (x86_64, aarch64 musl) and macOS (aarch64),
   each on its own architecture, and starts the packaged binary
2. **release** -- creates a GitHub Release with tarballs and checksums
3. **floating-major promotion** -- after the workflow succeeds, the release
   skill runs `.claude/skills/release-agent-lint/scripts/promote-major-tag.sh`
   locally to move the floating `v4` tag forward so `@v4` action references
   resolve to the newest 4.x release; the script fails unless the remote tag
   then peels to the release commit
4. **local installation or upgrade** -- after publication, the release skill
   tells the operator to run this command in their own terminal, without
   `sudo`. The installer asks for a password only if the install directory
   needs elevated permissions:

   ```bash
   .claude/skills/upgrade-agent-lint/scripts/upgrade-agent-lint.sh
   ```
