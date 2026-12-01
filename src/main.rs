#[cfg(test)]
mod architecture_consistency;
mod autofix;
mod config;
#[cfg(test)]
mod conformance_coverage;
mod context;
mod diagnostic;
#[cfg(test)]
mod documentation_consistency;
mod fence;
mod frontmatter;
mod hook_commands;
mod json_locate;
mod json_output;
mod live_instructions;
mod markdown;
mod markdown_commands;
mod markdown_refs;
mod platforms;
mod plugin_paths;
mod prompt_budget;
mod pwd_hygiene;
mod repo_path;
mod rules;
mod script_paths;
mod sensitive;
#[cfg(test)]
mod source_policy;
#[cfg(test)]
mod test_helpers;
mod traversal;
mod unfinished_work;
mod validators;
mod yaml;

use clap::{ArgGroup, CommandFactory, Parser, ValueEnum, error::ErrorKind};
use config::{CliMode, LintConfig, RunPolicy};
use context::{LintContext, LintMode};
use diagnostic::DiagnosticCollector;
use platforms::{DetectedSurfaces, ValidationTargets};
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "agent-lint",
    version,
    about = "Configuration linter for Claude Code"
)]
#[command(group(
    ArgGroup::new("operation")
        .args(["list_scripts", "closure_report", "autofix"])
        .multiple(false)
))]
struct Cli {
    /// List discovered script paths and exit
    #[arg(long)]
    list_scripts: bool,

    /// Print configured prompt-source budget measurements as JSON
    #[arg(long)]
    closure_report: bool,

    /// Promote warnings to errors (except too-long rules)
    #[arg(long, conflicts_with = "all")]
    pedantic: bool,

    /// Force every rule to error, ignoring config overrides
    #[arg(long, conflicts_with = "pedantic")]
    all: bool,

    /// Fix auto-fixable violations in-place and report remaining issues
    #[arg(long)]
    autofix: bool,

    /// Run only these rule codes or names (repeatable and comma-delimited)
    #[arg(long, value_name = "RULE[,RULE]...")]
    only: Vec<String>,

    /// Select human-readable or versioned JSON diagnostic output
    #[arg(
        long,
        value_enum,
        default_value_t = OutputFormat::Text,
        conflicts_with_all = ["list_scripts", "closure_report"]
    )]
    format: OutputFormat,

    /// Repository directory to lint
    #[arg(value_name = "PATH", default_value = ".")]
    target: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

struct OutputContext {
    strictness: CliMode,
    format: OutputFormat,
    notices: Vec<json_output::Notice>,
}

fn main() {
    let cli = Cli::parse();

    let cli_mode = if cli.all {
        CliMode::All
    } else if cli.pedantic {
        CliMode::Pedantic
    } else {
        CliMode::Normal
    };
    // Resolve repo root from the target path.
    let resolved_root = match resolve_repo_root(&cli.target) {
        Ok(root) => root,
        Err(msg) => {
            emit_usage_error(
                cli.format,
                cli_mode,
                &RunPolicy::default(),
                "setup",
                &msg,
                Vec::new(),
            );
            std::process::exit(2);
        }
    };
    let repo_root = resolved_root.path;
    let below_git_top = resolved_root.below_git_top;
    let mut notices = Vec::new();
    if resolved_root.used_fallback {
        emit_warning(
            cli.format,
            &mut notices,
            "repository-root",
            "not a git repository, using target directory as root".into(),
        );
    }

    if std::env::set_current_dir(&repo_root).is_err() {
        emit_usage_error(
            cli.format,
            cli_mode,
            &RunPolicy::default(),
            "setup",
            &format!("cannot cd to repo root: {}", cli.target.display()),
            notices,
        );
        std::process::exit(2);
    }

    let run_policy = match RunPolicy::resolve(cli_mode, &cli.only) {
        Ok(run_policy) => run_policy,
        Err(message) if cli.format == OutputFormat::Json => {
            emit_usage_error(
                cli.format,
                cli_mode,
                &RunPolicy::default(),
                "usage",
                &message,
                notices,
            );
            std::process::exit(2);
        }
        Err(message) => Cli::command()
            .error(ErrorKind::ValueValidation, message)
            .exit(),
    };

    // A config file can force-enable a platform with no detected surface, so
    // it participates in deciding whether this repository has work to lint.
    // Repositories with neither a surface nor a config retain the silent
    // no-work behavior before configuration is parsed.
    if detect_mode().is_none() && !std::path::Path::new("agent-lint.toml").is_file() {
        if cli.list_scripts {
            std::process::exit(0);
        }
        if cli.closure_report {
            println!("[]");
            std::process::exit(0);
        }
        warn_nothing_linted(
            &config::ExcludeSet::default(),
            below_git_top,
            cli.format,
            &mut notices,
        );
        if cli.format == OutputFormat::Json {
            json_output::write_report(
                None,
                cli_mode,
                &run_policy,
                ValidationTargets::default(),
                None,
                notices,
            );
        } else {
            println!(
                "Nothing to lint (no supported agent configuration or MCP configuration found)."
            );
        }
        std::process::exit(0);
    }

    if cli.format == OutputFormat::Json
        && !Path::new("agent-lint.toml").is_file()
        && Path::new("claude-lint.toml").is_file()
    {
        notices.push(json_output::Notice::warning(
            "legacy-configuration",
            "found 'claude-lint.toml' which is no longer read; rename it to 'agent-lint.toml'",
        ));
    }
    let loaded_config = if cli.format == OutputFormat::Json {
        LintConfig::load_quiet(&repo_root)
    } else {
        LintConfig::load(&repo_root)
    };
    let mut lint_config = match loaded_config {
        Ok(cfg) => cfg,
        Err(msg) => {
            emit_usage_error(
                cli.format,
                cli_mode,
                &run_policy,
                "configuration",
                &msg,
                notices,
            );
            std::process::exit(2);
        }
    };

    lint_config.apply_run_policy(&run_policy);

    if cli.closure_report {
        run_closure_report(&lint_config);
    }

    let exclude = lint_config.build_exclude_set();
    let targets = DetectedSurfaces::discover(&exclude).resolve(lint_config.platforms);
    let mode = match detect_mode_for_targets(targets)
        .or_else(|| config_selects_basic_mode(&lint_config).then_some(LintMode::Basic))
    {
        Some(mode) => mode,
        None => {
            if cli.list_scripts {
                std::process::exit(0);
            }
            warn_nothing_linted(&exclude, below_git_top, cli.format, &mut notices);
            if cli.format == OutputFormat::Json {
                json_output::write_report(None, cli_mode, &run_policy, targets, None, notices);
            } else {
                println!("Nothing to lint (no Claude, Cursor, Codex, or MCP configuration found).");
            }
            std::process::exit(0);
        }
    };

    // --list-scripts: print discovered script paths and exit.
    if cli.list_scripts {
        if let Some(scripts) = &lint_config.script_inventory {
            for path in scripts.iter().filter(|path| {
                crate::script_paths::script_kind(std::path::Path::new(path)).is_some()
            }) {
                println!("{path}");
            }
        } else {
            let scripts = validators::hygiene::collect_script_paths(mode, &exclude);
            for path in &scripts {
                println!("{path}");
            }
        }
        std::process::exit(0);
    }

    warn_nested_configuration(
        &exclude,
        platforms::UNREAD_NESTED_CONFIG_DIRS,
        cli.format,
        &mut notices,
    );

    if cli.autofix {
        run_autofix(
            &repo_root,
            mode,
            lint_config,
            &run_policy,
            &exclude,
            targets,
            OutputContext {
                strictness: cli_mode,
                format: cli.format,
                notices,
            },
        );
    } else {
        run_lint(
            &repo_root,
            mode,
            lint_config,
            &run_policy,
            &exclude,
            targets,
            OutputContext {
                strictness: cli_mode,
                format: cli.format,
                notices,
            },
        );
    }
}

/// Most nested configuration directories one warning names.
const NESTED_CONFIGURATION_LIST_LIMIT: usize = 5;

/// Print a non-rule warning in text mode, or record it as a JSON notice.
fn emit_warning(
    format: OutputFormat,
    notices: &mut Vec<json_output::Notice>,
    kind: &'static str,
    message: String,
) {
    if format == OutputFormat::Text {
        eprintln!("warning: {}", diagnostic::sanitize_for_terminal(&message));
    } else {
        notices.push(json_output::Notice::warning(kind, message));
    }
}

/// Explain why a run found nothing to lint when that may hide configuration:
/// a root below the Git top level does not read configuration above it, and
/// configuration directories below the root are read only from the root.
fn warn_nothing_linted(
    exclude: &config::ExcludeSet,
    below_git_top: bool,
    format: OutputFormat,
    notices: &mut Vec<json_output::Notice>,
) {
    if below_git_top {
        emit_warning(
            format,
            notices,
            "repository-root",
            "the root is a subdirectory of a Git work tree, so configuration outside \
             it is not read; run agent-lint from the work tree's top level to lint it"
                .into(),
        );
    }
    warn_nested_configuration(
        exclude,
        platforms::NO_WORK_NESTED_CONFIG_DIRS,
        format,
        notices,
    );
}

/// Warn about agent configuration directories below the root that this run
/// does not read, so their contents cannot pass as linted.
fn warn_nested_configuration(
    exclude: &config::ExcludeSet,
    names: &[&str],
    format: OutputFormat,
    notices: &mut Vec<json_output::Notice>,
) {
    if let Some(message) =
        nested_configuration_message(&platforms::nested_config_dirs(exclude, names))
    {
        emit_warning(format, notices, "nested-configuration", message);
    }
}

fn nested_configuration_message(dirs: &[String]) -> Option<String> {
    if dirs.is_empty() {
        return None;
    }
    let mut listed = dirs
        .iter()
        .take(NESTED_CONFIGURATION_LIST_LIMIT)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if dirs.len() > NESTED_CONFIGURATION_LIST_LIMIT {
        listed.push_str(&format!(
            " and {} more",
            dirs.len() - NESTED_CONFIGURATION_LIST_LIMIT
        ));
    }
    Some(format!(
        "agent configuration below the root was not linted: {listed}; \
         run agent-lint on the directory that contains it"
    ))
}

fn config_selects_basic_mode(config: &LintConfig) -> bool {
    !config.overrides.is_empty()
        || config.script_inventory.is_some()
        || config.skill_closure_max_lines.is_some()
        || config.claude_import_max_lines.is_some()
        || config.claude_import_total_max_lines.is_some()
        || !config.claude_import_path_budgets.is_empty()
        || !config.prompt_source_budgets.is_empty()
}

fn run_closure_report(lint_config: &LintConfig) -> ! {
    let mut rows = Vec::new();
    for budget in &lint_config.prompt_source_budgets {
        let measurement = match prompt_budget::measure_budget(budget) {
            Ok(measurement) => measurement,
            Err(message) => {
                eprintln!("ERROR: prompt-source-budgets '{}': {message}", budget.name);
                std::process::exit(2);
            }
        };
        rows.extend(prompt_budget::report_rows(budget, &measurement));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&rows).expect("closure report rows serialize")
    );
    std::process::exit(0);
}

fn run_lint(
    repo_root: &Path,
    mode: LintMode,
    lint_config: LintConfig,
    run_policy: &RunPolicy,
    exclude: &config::ExcludeSet,
    targets: ValidationTargets,
    output: OutputContext,
) {
    let OutputContext {
        strictness,
        format,
        mut notices,
    } = output;
    let ctx = LintContext::new(repo_root, mode);
    let mut diag = DiagnosticCollector::with_run_policy(lint_config, run_policy.clone());

    validators::run_all_with_targets(&ctx, &mut diag, exclude, targets);

    if format == OutputFormat::Text {
        let stderr = std::io::stderr();
        let mut stderr = stderr.lock();
        diag.render_text(&mut stderr);
        diag.emit_unused_override_warnings(&mut stderr);
    } else {
        notices.extend(diag.unused_override_warnings().into_iter().map(|warning| {
            let message = warning
                .strip_prefix("warning[config/unused-override]: ")
                .unwrap_or(&warning);
            json_output::Notice::warning("unused-override", message)
        }));
        json_output::write_report(
            Some(mode),
            strictness,
            run_policy,
            targets,
            Some(&diag),
            notices,
        );
    }

    let errors = diag.error_count();
    let warnings = diag.warning_count();
    let suppressed = diag.suppressed_count();

    if errors == 0 && warnings == 0 {
        if format == OutputFormat::Text {
            if matches!(ctx.mode, LintMode::Plugin) {
                println!("Plugin structure OK");
            } else {
                println!("Config OK");
            }
            if suppressed > 0 {
                eprintln!("({suppressed} suppressed)");
            }
        }
        std::process::exit(0);
    } else if errors == 0 {
        if format == OutputFormat::Text {
            eprintln!("Lint: {warnings} warning(s)");
            if suppressed > 0 {
                eprintln!("({suppressed} suppressed)");
            }
        }
        std::process::exit(0);
    } else {
        if format == OutputFormat::Text {
            eprintln!("Lint: {errors} error(s), {warnings} warning(s)");
            if suppressed > 0 {
                eprintln!("({suppressed} suppressed)");
            }
        }
        std::process::exit(1);
    }
}

const MAX_FIX_ITERATIONS: usize = 50;

fn run_autofix(
    repo_root: &Path,
    mode: LintMode,
    lint_config: LintConfig,
    run_policy: &RunPolicy,
    exclude: &config::ExcludeSet,
    targets: ValidationTargets,
    output: OutputContext,
) {
    // Autofix loop: silently re-validate, fix one rule at a time
    for _ in 0..MAX_FIX_ITERATIONS {
        let ctx = LintContext::new(repo_root, mode);
        let mut diag =
            DiagnosticCollector::with_run_policy(lint_config.clone(), run_policy.clone());
        validators::run_all_with_targets(&ctx, &mut diag, exclude, targets);

        // Collect unique auto-fixable rules that have violations
        let fixable_rules: Vec<rules::LintRule> = {
            let mut seen = std::collections::HashSet::new();
            diag.diagnostics()
                .iter()
                .filter(|d| d.rule.is_autofixable())
                .filter(|d| seen.insert(d.rule))
                .map(|d| d.rule)
                .collect()
        };

        if fixable_rules.is_empty() {
            break;
        }

        let mut made_progress = false;
        for rule in fixable_rules {
            if autofix::apply_fix(rule, mode, targets, exclude, &lint_config) {
                made_progress = true;
                break; // Re-validate after each fix
            }
        }
        if !made_progress {
            break;
        }
    }

    // Final validation pass through the selected visible renderer.
    run_lint(
        repo_root,
        mode,
        lint_config,
        run_policy,
        exclude,
        targets,
        output,
    );
}

/// Detect lint mode based on Claude, Codex, Cursor, or MCP configuration.
fn detect_mode() -> Option<LintMode> {
    let targets = DetectedSurfaces::discover(&config::ExcludeSet::default())
        .resolve(config::PlatformOverrides::default());
    detect_mode_for_targets(targets)
}

fn detect_mode_for_targets(targets: ValidationTargets) -> Option<LintMode> {
    if std::path::Path::new(".claude-plugin").is_dir() {
        Some(LintMode::Plugin)
    } else if std::path::Path::new(".claude").is_dir() || targets.has_work() {
        Some(LintMode::Basic)
    } else if has_mcp_config() {
        // A standalone MCP configuration is a Basic configuration project.
        Some(LintMode::Basic)
    } else {
        None
    }
}

fn has_mcp_config() -> bool {
    traversal::recursive_files(std::path::Path::new("."), std::path::Path::new("."), None)
        .entries
        .iter()
        .any(|entry| {
            entry
                .path
                .file_name()
                .is_some_and(|name| name == ".mcp.json")
        })
}

#[derive(Debug)]
struct ResolvedRoot {
    path: PathBuf,
    /// Git did not confirm a work tree; the target directory is the root.
    used_fallback: bool,
    /// The root is a directory below its Git work tree's top level.
    below_git_top: bool,
}

/// Resolve the analysis root: the canonical target directory.
///
/// Inside a Git work tree the target is the work tree's top or a directory
/// below it. A subdirectory is linted as a root of its own, with its own
/// `.claude/` and `agent-lint.toml`, the way an agent launched there reads it.
/// Outside a work tree the target is still the root, and the caller warns that
/// Git could not confirm it.
fn resolve_repo_root(target: &Path) -> Result<ResolvedRoot, String> {
    let path = std::fs::canonicalize(target)
        .map_err(|e| format!("cannot resolve path '{}': {e}", target.display()))?;
    if !path.is_dir() {
        return Err(format!(
            "cannot lint '{}': PATH must be a directory",
            target.display()
        ));
    }
    let git_top = std::process::Command::new("git")
        .arg("-C")
        .arg(&path)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|top| !top.is_empty());
    let below_git_top = git_top.as_deref().is_some_and(|top| {
        std::fs::canonicalize(top).is_ok_and(|top| top != path && path.starts_with(&top))
    });
    Ok(ResolvedRoot {
        used_fallback: git_top.is_none(),
        below_git_top,
        path,
    })
}

fn emit_usage_error(
    format: OutputFormat,
    strictness: CliMode,
    run_policy: &RunPolicy,
    kind: &'static str,
    message: &str,
    notices: Vec<json_output::Notice>,
) {
    if format == OutputFormat::Json {
        json_output::write_usage_error(strictness, run_policy, kind, message, notices);
    } else {
        eprintln!("ERROR: {message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    // ── detect_mode ──────────────────────────────────────────────────

    #[test]
    fn explicit_contract_configuration_selects_basic_mode() {
        let config = LintConfig {
            claude_import_path_budgets: std::collections::BTreeMap::from([(
                "AGENTS.md".into(),
                10,
            )]),
            ..LintConfig::default()
        };
        assert!(config_selects_basic_mode(&config));
        assert!(!config_selects_basic_mode(&LintConfig::default()));
    }

    #[test]
    fn per_file_overrides_select_basic_mode_for_unused_reporting() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp.path().join("agent-lint.toml"),
            "[lint]\n[[lint.overrides]]\nfiles = [\"missing.md\"]\nsuppress = [\"M001\"]\n",
        )
        .unwrap();
        let config = LintConfig::load(tmp.path()).unwrap();
        assert!(config_selects_basic_mode(&config));
    }

    #[test]
    #[serial]
    fn detect_mode_plugin_dir_returns_plugin() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        std::fs::create_dir(".claude-plugin").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Plugin));
    }

    #[test]
    #[serial]
    fn detect_mode_basic_dir_returns_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        std::fs::create_dir(".claude").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));
    }

    #[test]
    #[serial]
    fn detect_mode_codex_config_returns_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        std::fs::create_dir(".codex").unwrap();
        std::fs::write(".codex/config.toml", "model = 'gpt-5'\n").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));
    }

    #[test]
    #[serial]
    fn detect_mode_shared_and_codex_surfaces_return_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        std::fs::create_dir("nested").unwrap();
        std::fs::write("nested/AGENTS.md", "# Instructions\n").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));

        std::fs::remove_dir_all("nested").unwrap();
        std::fs::create_dir_all(".codex-plugin").unwrap();
        std::fs::write(".codex-plugin/plugin.json", "{}").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));

        std::fs::remove_dir_all(".codex-plugin").unwrap();
        std::fs::create_dir_all(".agents/skills/example").unwrap();
        std::fs::write(".agents/skills/example/SKILL.md", "# Skill\n").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));
    }

    #[test]
    #[serial]
    fn detect_mode_cursor_surfaces_return_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        std::fs::create_dir_all(".cursor/rules").unwrap();
        std::fs::write(".cursor/rules/project.mdc", "# Rule\n").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));
    }

    #[test]
    #[serial]
    fn detect_mode_legacy_cursor_rules_return_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();
        std::fs::write(".cursorrules", "Use strict mode.\n").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));
    }

    #[test]
    #[serial]
    fn detect_mode_plugin_takes_precedence_over_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        std::fs::create_dir(".claude-plugin").unwrap();
        std::fs::create_dir(".claude").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Plugin));
    }

    #[test]
    #[serial]
    fn detect_mode_neither_dir_returns_none() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        assert_eq!(detect_mode(), None);
    }

    #[test]
    #[serial]
    fn detect_mode_root_mcp_config_returns_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        std::fs::write(".mcp.json", "{}").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));
    }

    #[test]
    #[serial]
    fn detect_mode_nested_claude_mcp_config_returns_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        std::fs::create_dir("config").unwrap();
        std::fs::write("config/.mcp.json", "{}").unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));
    }

    #[test]
    #[serial]
    fn detect_mode_cursor_mcp_config_returns_basic() {
        let _guard = test_helpers::CwdGuard::new();
        let tmp = tempfile::tempdir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        std::fs::create_dir(".cursor").unwrap();
        std::fs::write(".cursor/mcp.json", r#"{"mcpServers":{}}"#).unwrap();
        assert_eq!(detect_mode(), Some(context::LintMode::Basic));
    }

    // ── resolve_repo_root ────────────────────────────────────────────

    #[test]
    fn resolve_repo_root_valid_git_repo() {
        // Use CARGO_MANIFEST_DIR (absolute) to avoid CWD races with serial tests.
        let result = resolve_repo_root(Path::new(env!("CARGO_MANIFEST_DIR")));
        assert!(result.is_ok());
        let root = result.unwrap();
        assert!(!root.path.as_os_str().is_empty());
        assert!(root.path.join(".git").exists());
        assert!(!root.used_fallback);
    }

    #[test]
    fn resolve_repo_root_keeps_a_subdirectory_of_a_git_repo_as_the_root() {
        let tmp = tempfile::tempdir().unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(tmp.path())
            .status()
            .unwrap();
        assert!(status.success());
        let sub = tmp.path().join("project/packages");
        std::fs::create_dir_all(&sub).unwrap();

        let root = resolve_repo_root(&sub).unwrap();
        assert_eq!(root.path, sub.canonicalize().unwrap());
        assert!(!root.used_fallback);
        assert!(root.below_git_top);

        let top = resolve_repo_root(tmp.path()).unwrap();
        assert_eq!(top.path, tmp.path().canonicalize().unwrap());
        assert!(!top.used_fallback);
        assert!(!top.below_git_top);

        let file = sub.join("CLAUDE.md");
        std::fs::write(&file, "# Agents\n").unwrap();
        let error = resolve_repo_root(&file).unwrap_err();
        assert!(error.contains("PATH must be a directory"), "{error}");
    }

    #[test]
    fn nested_configuration_message_lists_a_bounded_set() {
        assert_eq!(nested_configuration_message(&[]), None);
        let one = nested_configuration_message(&["project/.claude".into()]).unwrap();
        assert!(one.contains("not linted: project/.claude;"), "{one}");

        let many: Vec<String> = (0..7).map(|index| format!("p{index}/.claude")).collect();
        let message = nested_configuration_message(&many).unwrap();
        assert!(message.contains("p4/.claude and 2 more;"), "{message}");
        assert!(!message.contains("p5/.claude"), "{message}");
    }

    #[test]
    fn resolve_repo_root_non_git_dir_falls_back_to_target() {
        let tmp = tempfile::tempdir().unwrap();
        let result = resolve_repo_root(tmp.path());
        assert!(result.is_ok());
        let root = result.unwrap();
        // The returned path should be the canonicalized temp dir.
        let expected = tmp.path().canonicalize().unwrap();
        assert_eq!(root.path, expected);
        assert!(root.used_fallback);
        assert!(!root.below_git_top);
    }

    #[test]
    fn resolve_repo_root_nonexistent_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let nonexistent = tmp.path().join("does-not-exist");
        let result = resolve_repo_root(&nonexistent);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("cannot resolve path"));
    }
}
