# Agent Lint

- A linter for Claude Code, Cursor, and Codex configuration.
- Validates `.claude/`, `.claude-plugin/`, `.cursor/`, `.cursorrules`,
  `.codex/`, `.codex-plugin/`, `AGENTS.md`, `.agents/skills/`, and MCP
  configuration.
- Implemented in Rust (minimum supported Rust version 1.100.1), and fully
  configurable.

## Features

- **~300 lint rules**, backed by a complete live registry and documented in the
  [rules reference](docs/rules.md)
- **Two lint modes**:
  - **Basic mode** -- validates detected Claude, Cursor, Codex, and standalone
    MCP configuration
  - **Plugin mode** -- runs the full rule suite when `.claude-plugin/` is
    present
- **Configurable** -- suppress or downgrade rules via `agent-lint.toml`
- **Focused execution** -- run selected rules by code or name with `--only`
- **GitHub Action** for CI integration
- **Cross-platform** binaries (Linux x86_64/aarch64, macOS aarch64)

## Quick Start

The recommended ways to use agent-lint are via
[CI integration](#github-action) and [pre-commit](#pre-commit).

### GitHub Action

```yaml
- uses: zhupanov/agent-lint@v4
  with:
    version: "4.0.8"
    path: "."
```

See [GitHub Action docs](docs/github-action.md) for all inputs and
token configuration.

### Pre-commit

Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/zhupanov/agent-lint
    rev: v4.0.8  # pin to exact version
    hooks:
      - id: agent-lint
```

> **Pin to an exact version** (e.g., `rev: v4.0.8`) to protect your
> workflow from breaking changes. agent-lint is under active development
> and minor/patch releases may change lint behavior. Run
> `pre-commit autoupdate` when you are ready to upgrade.

The hook automatically downloads the pre-built binary for your platform
and caches it. Pass CLI flags via `args`:

```yaml
      - id: agent-lint
        args: [--pedantic]
```

### Install or upgrade on macOS

Clone this repository, authenticate the GitHub CLI, and run the release
installer from the repository root in a terminal, without `sudo`:

```bash
.claude/skills/upgrade-agent-lint/scripts/upgrade-agent-lint.sh
```

The command downloads and verifies the latest published release before
installing it to `/usr/local/bin/agent-lint`. It asks for your password only
if that directory is not writable by you. Run the same command to upgrade.

### CLI

```bash
agent-lint [OPTIONS] [PATH]
```

If `PATH` is omitted, the current directory is used. `PATH` is the root of the
run, so a monorepo project directory below the Git top level is linted with its
own `.claude/` and `agent-lint.toml`. The tool selects Basic or Plugin mode
automatically based on the configuration it finds.

See [CLI Reference](docs/cli.md) for flags, exit codes, autofix, focused
`--only` runs, and machine-readable output. Use
`agent-lint --format json .` for the versioned diagnostic payload; its
checked-in schema and examples are in
[JSON Diagnostic Output](docs/json-output.md).

## Lint Rules

Agent Lint ships 294 rules organized into 19 code-prefix categories. A category
is one rule-code prefix in the registry (for example, `S`, `CX`, or `I`).

| Category | Prefix | Rules | Description |
|----------|--------|-------|-------------|
| Manifest | M | 24 | `plugin.json` and `marketplace.json` validation, component path safety |
| Hooks | H | 26 | `hooks.json` / `settings.json` hook paths and hook object schema |
| Skills | S | 68 | Skill frontmatter, prompt contracts, execution fields, descriptions, shell fences, security |
| Agents | A | 31 | Agent frontmatter, field values, tool/evidence/stop contracts, templates, description quality |
| Prompt Content | Q | 6 | Fence-aware quality checks shared by Claude instructions, skill bodies, and agent bodies |
| Claude Rules | R | 3 | `.claude/rules/` frontmatter, paths contract, and fields |
| Output Styles | O | 5 | `.claude/output-styles/` frontmatter and body |
| Settings | T | 2 | `.claude/settings.json` / `settings.local.json` field values |
| Hygiene | G | 12 | Plugin path-root hygiene, script integrity, portability, GitHub payload safety, TODO detection |
| Email | E | 2 | Email metadata type and format validation |
| User Config | U | 8 | `userConfig` structure, key format, option shapes, and secret-safe defaults |
| MCP | P | 14 | MCP server configuration, transport, security, and compatibility |
| Codex | CX | 53 | Codex configuration, instructions, plugins, and skills |
| Shared Instruction Files | I | 4 | Shared instruction-file content, secrets, path references, and generic-only guidance |
| Cursor Rules | CU | 19 | Cursor rules, hooks, subagents, and cloud environment configuration |
| Cursor Skills | CR-SK | 1 | Unsupported Cursor skill frontmatter fields |
| Docs | D | 5 | Docs pointers, CLAUDE.md import closure and size, TODO detection |
| Markdown Structure | X | 5 | Strict YAML frontmatter, unclosed fences, XML tag balance |
| Link/import integrity | L | 6 | `@import` graph (missing, circular, depth, duplicate) and markdown-link/script integrity for instruction files |

For the complete rule table with codes, names, defaults, and auto-fixable
rules, see **[docs/rules.md](docs/rules.md)**.

### Lint Modes

| Mode | Trigger | Scope |
|------|---------|-------|
| **Basic** | Claude, Cursor, Codex, or MCP configuration is present | Detected platform configuration plus always-mode Claude rules |
| **Plugin** | `.claude-plugin/` directory exists | All registered rules including manifest, agents, hygiene, MCP, and plugin-only S- and L-rules |

If no supported agent or MCP configuration exists, the tool prints "Nothing to lint" and exits 0,
warning about any agent configuration directory below the root that it left unread.

## Scope and Non-Goals

Agent Lint performs deterministic static validation of repository configuration
and documentation. It does not execute or evaluate an agent at runtime, and a
clean lint result is not a safety or correctness proof for an agent, model,
tool, command, or deployment.

[Larch](https://github.com/character-ai/larch) is the separate downstream
`character-ai/larch` repository. It consumes related lint behavior, but
"Larch" is not another name for Agent Lint.

## Configuration

Agent Lint reads an optional **`agent-lint.toml`** from the analysis root (`PATH`)
to suppress, promote, or downgrade rules, suppress selected rules for matching
files, and exclude files from every applicable validator.

```toml
[lint]
suppress = ["M001"]
exclude = ["generated/**"]

[[lint.overrides]]
files = ["vendor/**/SKILL.md"]
suppress = ["S033", "desc-too-long"]
reason = "upstream-owned metadata"
```

See [Configuration docs](docs/configuration.md) for the full reference.

## Documentation

| Document | Description |
|----------|-------------|
| [Rules Reference](docs/rules.md) | Complete rule table with codes, names, defaults, and auto-fixable rules |
| [CLI Reference](docs/cli.md) | Flags, exit codes, `--only`, diagnostic formats, `--autofix`, and utility commands |
| [JSON Output](docs/json-output.md) | Versioned machine-readable diagnostic schema and examples |
| [GitHub Action](docs/github-action.md) | Action inputs, token configuration, adding CI to your repo |
| [Configuration](docs/configuration.md) | `agent-lint.toml` format, rule identifiers, per-file suppression, file exclusion, strictness modes |
| [YAML parser policy](docs/yaml.md) | Parser selection, compatibility behavior, and input limits |
| [Development](docs/development.md) | Local setup, Makefile targets, project structure, CI/CD |
| [Architectural Guidelines](ARCHITECTURAL_GUIDELINES.md) | Preferred design, ownership, testing, and change practices |
| [Architectural Invariants](ARCHITECTURAL_INVARIANTS.md) | Absolute contracts for the lint pipeline and public behavior |
