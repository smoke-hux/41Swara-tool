// --- External crate imports ---
use clap::{Parser, ValueEnum}; // CLI argument parsing framework
use colored::*; // Terminal color output support
use git2::{Delta, DiffOptions, Repository}; // Git integration for diff-based scanning
use glob::Pattern;
use indicatif::{ProgressBar, ProgressStyle}; // Progress bars for directory scans
use notify::{Event, EventKind, RecursiveMode, Result as NotifyResult, Watcher}; // File watcher for --watch mode
use rayon::prelude::*; // Parallel iterator support for multi-threaded scanning
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel; // Channel for file watcher event communication
use std::sync::{Arc, Mutex}; // Thread-safe shared state for parallel scanning
use std::time::Instant; // Performance timing
use walkdir::WalkDir; // Recursive directory traversal // Glob pattern matching for --exclude-pattern

// --- Internal modules ---
// These live in the library root (`src/lib.rs`); imported here as plain names so the
// bare `parser::`, `config::`, `integrations::` paths used throughout this file resolve.
use crate::{cache, config, integrations, parser};

// --- Types used across the CLI ---
use crate::abi_scanner::ABIScanner;
use crate::ai::{AiConfig, AiReport, AiScope, AiSession, FpPolicy, ProtocolInput, ProviderKind};
use crate::professional_reporter::{AuditInfo, ProfessionalReporter};
use crate::reporter::VulnerabilityReporter;
use crate::sarif_report::SarifReport;
use crate::scanner::{ContractScanner, ScannerConfig};
use crate::vulnerabilities::{Vulnerability, VulnerabilitySeverity};
/// Type alias for thread-safe shared scan results (reduces type complexity warnings).
type SharedResults<T> = Arc<Mutex<Vec<T>>>;

/// Minimum severity threshold for filtering scan results.
/// Used with `--min-severity` CLI flag to suppress lower-priority findings.
/// Ordered from most to least severe: Critical > High > Medium > Low > Info.
#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq, PartialOrd, Ord)]
enum MinSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl MinSeverity {
    /// Returns true if the given vulnerability severity meets or exceeds this threshold.
    /// For example, MinSeverity::High matches Critical and High but not Medium/Low/Info.
    fn matches(&self, severity: &VulnerabilitySeverity) -> bool {
        match (self, severity) {
            (MinSeverity::Critical, VulnerabilitySeverity::Critical) => true,
            (MinSeverity::Critical, _) => false,
            (MinSeverity::High, VulnerabilitySeverity::Critical | VulnerabilitySeverity::High) => {
                true
            }
            (MinSeverity::High, _) => false,
            (
                MinSeverity::Medium,
                VulnerabilitySeverity::Critical
                | VulnerabilitySeverity::High
                | VulnerabilitySeverity::Medium,
            ) => true,
            (MinSeverity::Medium, _) => false,
            (MinSeverity::Low, VulnerabilitySeverity::Info) => false,
            (MinSeverity::Low, _) => true,
            (MinSeverity::Info, _) => true,
        }
    }
}

#[derive(Parser)]
// The installed binaries are `41swara` and `41`; `--version` printed
// "solidity-scanner 0.13.0", a name that appears nowhere else in the product.
#[command(name = "41swara")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(author = "41Swara Security Team")]
#[command(
    about = "High-performance smart contract vulnerability scanner - Security Researcher Edition"
)]
#[command(long_about = None)]
struct Args {
    /// Path to smart contract file (.sol) or directory to scan (default: current directory)
    #[arg(value_name = "PATH", default_value = ".")]
    path: PathBuf,

    /// Output format
    #[arg(short, long, default_value = "text", value_parser = ["text", "json", "sarif"])]
    format: String,

    /// Minimum severity level to report
    #[arg(long, value_enum, default_value = "info")]
    min_severity: MinSeverity,

    /// Enable verbose output with detailed analysis
    #[arg(short, long)]
    verbose: bool,

    /// Number of parallel threads (0 = auto-detect CPU cores)
    #[arg(short = 'j', long, default_value = "0")]
    threads: usize,

    /// Show usage examples
    #[arg(long)]
    examples: bool,

    /// Generate clean PDF-style report
    #[arg(long)]
    report: bool,

    /// Generate professional audit report
    #[arg(long, conflicts_with = "report")]
    audit: bool,

    /// Project name for audit report (requires --audit)
    #[arg(long, requires = "audit")]
    project: Option<String>,

    /// Sponsor name for audit report (requires --audit)
    #[arg(long, requires = "audit")]
    sponsor: Option<String>,

    /// Enable advanced project-wide analysis with cross-file vulnerability detection
    #[arg(long)]
    project_analysis: bool,

    /// Scan ABI JSON file for security vulnerabilities
    #[arg(long)]
    abi: bool,

    /// Show performance statistics
    #[arg(long)]
    stats: bool,

    /// Quiet mode - only show summary
    #[arg(short, long)]
    quiet: bool,

    /// Fail with non-zero exit code if findings above threshold
    #[arg(long, value_enum, value_name = "SEVERITY")]
    fail_on: Option<MinSeverity>,

    /// Enable git diff mode - scan only modified .sol files
    #[arg(long)]
    git_diff: bool,

    /// Git branch/commit to compare against (default: HEAD)
    #[arg(long, default_value = "HEAD", requires = "git_diff")]
    git_branch: String,

    /// Watch mode - continuously monitor and rescan on file changes
    #[arg(long, conflicts_with = "git_diff")]
    watch: bool,

    /// Write the report to FILE in the requested --format (json/sarif: instead of
    /// stdout, and no other file is written; text: a Markdown report, default
    /// reports/41swara_report_<name>_<time>.md)
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    // ============================================================================
    // NEW CLI OPTIONS (Phase 5: Tool Integration)
    // ============================================================================
    /// Combine results with Slither JSON output
    #[arg(long, value_name = "PATH")]
    slither_json: Option<PathBuf>,

    /// Generate Foundry PoC tests for findings
    #[arg(long)]
    generate_poc: bool,

    /// Directory for --generate-poc output (default: ./41swara-poc; never inside the
    /// scanned tree, which would feed the tests back into the next scan)
    #[arg(long, value_name = "DIR", requires = "generate_poc")]
    poc_out: Option<PathBuf>,

    /// Run and correlate with Foundry test results
    #[arg(long)]
    foundry_correlate: bool,

    /// Run dynamic/fuzzing/symbolic/formal external tool orchestration
    #[arg(long)]
    dynamic_analysis: bool,

    /// List supported dynamic-analysis tools and exit
    #[arg(long)]
    dynamic_list_tools: bool,

    /// Dynamic-analysis tools to run (comma-separated; use 'all' for every tool)
    #[arg(long, value_name = "TOOL", value_delimiter = ',', action = clap::ArgAction::Append)]
    dynamic_tool: Vec<String>,

    /// Plan dynamic-analysis commands without executing external tools
    #[arg(long)]
    dynamic_dry_run: bool,

    /// RPC URL used by fork-capable dynamic tools
    #[arg(long, value_name = "URL")]
    dynamic_fork_url: Option<String>,

    /// Comparison target for Diffusc differential fuzzing
    #[arg(long, value_name = "PATH")]
    dynamic_diff_target: Option<PathBuf>,

    /// Enable DeFi-specific analysis (AMM, lending, oracle, MEV)
    #[arg(long)]
    defi_analysis: bool,

    /// Enable Phase 6 advanced detectors (ERC4626, Permit2, LayerZero, etc.)
    #[arg(long)]
    advanced_detectors: bool,

    /// Enable incremental scanning with caching
    #[arg(long)]
    cache: bool,

    /// Path to cache directory (default: a per-target directory under the user cache
    /// dir, e.g. ~/.cache/41swara — never inside the scanned tree)
    #[arg(long, value_name = "DIR")]
    cache_dir: Option<PathBuf>,

    // ============================================================================
    // NEW CLI OPTIONS (v0.7.0 - Security Researcher Edition)
    // ============================================================================
    /// Only show findings above confidence percentage (0-100)
    #[arg(long, value_name = "PERCENT", value_parser = clap::value_parser!(u8).range(0..=100))]
    confidence_threshold: Option<u8>,

    /// Exclude files matching glob pattern (can be used multiple times)
    #[arg(long, value_name = "GLOB", action = clap::ArgAction::Append)]
    exclude_pattern: Vec<String>,

    /// Only check specific SWC IDs (comma-separated, e.g., SWC-107,SWC-105)
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    include_swc: Vec<String>,

    /// Skip specific SWC IDs (comma-separated)
    #[arg(long, value_name = "IDS", value_delimiter = ',')]
    exclude_swc: Vec<String>,

    /// Compare against baseline results JSON file (suppress known findings)
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Export current results as baseline JSON file
    #[arg(long, value_name = "FILE")]
    export_baseline: Option<PathBuf>,

    /// Disable colored output
    #[arg(long)]
    no_color: bool,

    /// Skip files larger than specified size in MB (default: 10, minimum 1)
    #[arg(long, value_name = "MB", default_value = "10", value_parser = clap::value_parser!(u64).range(1..))]
    max_file_size: u64,

    /// Show full version info including build details
    #[arg(long)]
    version_full: bool,

    /// Show what the tool does - overview for new users
    #[arg(long)]
    about: bool,

    // ============================================================================
    // ADVANCED ANALYSIS OPTIONS (v0.7.0)
    // All features are ENABLED by default for maximum accuracy
    // ============================================================================
    /// Disable all advanced analysis features (fast mode)
    #[arg(long)]
    fast: bool,

    /// Disable logic vulnerability analysis
    #[arg(long)]
    no_logic_analysis: bool,

    /// Disable reachability analysis
    #[arg(long)]
    no_reachability_analysis: bool,

    /// Disable dependency/import analysis
    #[arg(long)]
    no_dependency_analysis: bool,

    /// Disable threat model generation
    #[arg(long)]
    no_threat_model: bool,

    /// Show inline fix suggestions for findings that carry one (few rules do)
    #[arg(long)]
    show_fixes: bool,

    // ============================================================================
    // EIP ANALYSIS & FALSE POSITIVE FILTERING (v0.8.0)
    // Both are ENABLED by default for professional-grade accuracy.
    // Use --no-eip-analysis / --no-fp-filter to disable.
    // ============================================================================
    /// Disable EIP-specific vulnerability analysis
    #[arg(long)]
    no_eip_analysis: bool,

    /// Disable enhanced false positive filtering
    #[arg(long)]
    no_fp_filter: bool,

    /// (Hidden) Legacy alias for --no-eip-analysis=false (kept for backwards compat)
    #[arg(long, hide = true)]
    eip_analysis: bool,

    /// (Hidden) Legacy alias for --no-fp-filter=false (kept for backwards compat)
    #[arg(long, hide = true)]
    strict_filter: bool,

    /// Path to custom rule configuration file (.41swara.toml)
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Show STRIDE threat model findings (hidden by default)
    #[arg(long)]
    show_threat_model: bool,

    /// Show diff against baseline: label every finding [NEW]/[KNOWN] and list
    /// [RESOLVED] baseline entries instead of suppressing known findings
    #[arg(long, requires = "baseline")]
    diff_output: bool,

    // ========================================================================
    // AI review layer (opt-in). No network I/O happens unless --ai is passed.
    // ========================================================================
    /// Enable the AI review layer: verifies findings and cuts false positives
    #[arg(long)]
    ai: bool,

    /// AI provider: anthropic (needs ANTHROPIC_API_KEY) or ollama (local, free)
    #[arg(long, default_value = "anthropic", value_parser = ["anthropic", "claude", "ollama", "local"])]
    provider: String,

    /// Override the AI model (defaults: claude-opus-5, or qwen2.5-coder:7b for ollama)
    #[arg(long, value_name = "MODEL")]
    ai_model: Option<String>,

    /// Also run the AI business-logic pass (slower, costs more)
    #[arg(long)]
    ai_deep: bool,

    /// Scope of the --ai-deep pass: file (one prompt per file) or protocol (every file in one prompt, plus a context pass, --ai-rounds hunting rounds and an AI judge; costs substantially more)
    #[arg(long, value_name = "SCOPE", default_value = "file", value_parser = ["file", "protocol"])]
    ai_scope: String,

    /// Protocol scope: hunting rounds, each told what earlier rounds found (1-10; every round re-sends the whole protocol)
    #[arg(long, value_name = "N", default_value = "1", value_parser = clap::value_parser!(u8).range(1..=10))]
    ai_rounds: u8,

    /// Protocol scope: skip the protocol-context pass that runs before hunting
    #[arg(long)]
    ai_no_context: bool,

    /// Hard spend cap in USD for the AI layer (0 = uncapped; negative is rejected)
    #[arg(
        long,
        value_name = "USD",
        default_value = "1.0",
        allow_negative_numbers = true
    )]
    ai_max_cost: f64,

    /// What to do with findings the model calls false positives
    #[arg(long, value_name = "POLICY", default_value = "downgrade", value_parser = ["drop", "downgrade", "annotate"])]
    ai_fp_policy: String,

    /// Concurrent AI requests
    #[arg(long, value_name = "N", default_value = "4")]
    ai_concurrency: usize,

    /// Override the AI provider endpoint (proxy, or a remote Ollama host)
    #[arg(long, value_name = "URL")]
    ai_base_url: Option<String>,

    /// Disable the AI verdict cache
    #[arg(long)]
    no_ai_cache: bool,

    // ========================================================================
    // On-chain verified-source fetch (opt-in; network only when --fetch is used)
    // ========================================================================
    /// Fetch verified source for a deployed contract address, then scan it
    #[arg(long, value_name = "ADDRESS")]
    fetch: Option<String>,

    /// Chain for --fetch (id or name: ethereum/base/arbitrum/optimism/polygon)
    #[arg(long, value_name = "CHAIN", default_value = "ethereum")]
    chain: String,

    /// Directory to write fetched sources into
    #[arg(long, value_name = "DIR", default_value = "fetched_sources")]
    fetch_out: PathBuf,
}

/// Run the scanner CLI end to end and return the process exit code.
///
/// Both binaries (`41swara` and `41`) are thin wrappers around this function, so
/// CLI behaviour has exactly one implementation. Returns rather than exits so the
/// entry point stays testable.
pub fn run() -> i32 {
    let args = Args::parse();

    // Handle --no-color flag
    if args.no_color {
        colored::control::set_override(false);
    }

    // Handle --version-full flag
    if args.version_full {
        print_version_full();
        return 0;
    }

    // Handle --about flag
    if args.about {
        print_about();
        return 0;
    }

    // Show supported dynamic-analysis tools if requested
    if args.dynamic_list_tools {
        print_dynamic_tool_catalog(args.format == "json");
        return 0;
    }

    // Configure thread pool for parallel scanning
    if args.threads > 0 {
        // `--threads 100000` made rayon try to spawn 100000 OS threads: the process sat
        // there exhausting memory instead of scanning. Nothing here benefits from more
        // workers than a generous multiple of the core count.
        let threads = args.threads.min(MAX_THREADS);
        if threads != args.threads {
            eprintln!(
                "{} --threads {} is capped at {}",
                "Warning:".yellow(),
                args.threads,
                MAX_THREADS
            );
        }
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build_global()
            .unwrap_or_else(|e| eprintln!("Warning: Could not set thread count: {e}"));
    }

    // Show examples if requested
    if args.examples {
        show_examples();
        return 0;
    }

    // A negative spend cap used to be clamped to 0.0, which *means uncapped*: the exact
    // opposite of what `--ai-max-cost -5` asks for.
    if args.ai_max_cost < 0.0 || !args.ai_max_cost.is_finite() {
        eprintln!(
            "{} --ai-max-cost must be >= 0 (0 = uncapped), got {}",
            "Error:".red().bold(),
            args.ai_max_cost
        );
        return EXIT_SCAN_ERROR;
    }

    // Protocol-scope flags only mean something for `--ai --ai-deep --ai-scope protocol`.
    // Accepting them anywhere else would be a flag that silently does nothing.
    if let Some(problem) = ai_scope_flag_problem(&args) {
        eprintln!("{} {problem}", "Error:".red().bold());
        return EXIT_SCAN_ERROR;
    }

    // The legacy aliases are no-ops because both features are on by default now. Say so
    // instead of silently accepting a flag that does nothing.
    for (passed, flag, replacement) in [
        (args.eip_analysis, "--eip-analysis", "--no-eip-analysis"),
        (args.strict_filter, "--strict-filter", "--no-fp-filter"),
    ] {
        if passed {
            eprintln!(
                "{} {flag} is a no-op (the feature is enabled by default); disable it with {replacement}",
                "Warning:".yellow()
            );
        }
    }

    // Get path (defaults to current directory ".")
    // `--fetch <address>` retrieves verified on-chain source first, then scans the
    // directory it was written to. This is the only code path in the tool that performs
    // network I/O for static analysis; without the flag nothing is contacted.
    let path = match fetch_onchain_source(&args) {
        Ok(dir) => dir,
        Err(0) => args.path.clone(), // no --fetch: scan the given path
        Err(code) => return code,
    };

    // Print scanner header (unless quiet mode)
    if !args.quiet && args.format != "json" && args.format != "sarif" {
        println!(
            "{}",
            format!(
                "41Swara Smart Contract Scanner v{}",
                env!("CARGO_PKG_VERSION")
            )
            .bright_blue()
            .bold()
        );
        println!("{}", "Security Researcher Edition".bright_cyan());
        println!(
            "{}",
            "High-performance security analysis for Ethereum & Base".bright_blue()
        );
        println!("{}", "=".repeat(55).bright_blue());
    }

    // These modes print their own human-readable report. Say so rather than silently
    // handing prose to a consumer that asked for JSON/SARIF.
    if machine_format(&args) && (args.report || args.audit || args.project_analysis) {
        eprintln!(
            "{} --report/--audit/--project-analysis produce a text report; --format {} is ignored",
            "Warning:".yellow(),
            args.format
        );
    }

    // Validate path exists
    if !path.exists() {
        eprintln!(
            "{} Path does not exist: {}",
            "Error:".red().bold(),
            path.display()
        );
        return 10;
    }

    let start_time = Instant::now();

    // Everything that used to be re-derived per scan phase - the TOML config (loaded
    // three to four times, announced twice), the compiled exclude globs, the override
    // table, the baseline - is resolved exactly once here, and any problem with it is
    // fatal before a single file is read.
    let ctx = match ScanContext::build(&args, &path) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };

    // Process based on path type. Per-file scanning contains its own panics; this outer
    // guard covers everything else (report/audit/project modes, reporters), so an internal
    // bug always ends in one clear message and the scan-error exit code rather than a raw
    // panic trace and Rust's generic 101.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if path.is_file() {
            process_file(&args, &ctx, &path)
        } else if path.is_dir() {
            process_directory(&args, &ctx, &path)
        } else {
            eprintln!("{} Invalid path type", "Error:".red().bold());
            EXIT_SCAN_ERROR
        }
    }));
    let exit_code = match outcome {
        Ok(code) => code,
        Err(_) => {
            eprintln!(
                "{} internal scanner error (details above); the scan did not complete. \
                 Please report this with the input that triggered it.",
                "Error:".red().bold()
            );
            EXIT_SCAN_ERROR
        }
    };

    // Show performance stats
    if args.stats && !args.quiet {
        let elapsed = start_time.elapsed();
        eprintln!("\n{}", "Performance Statistics".bright_cyan().bold());
        eprintln!("  Total time: {:.3}s", elapsed.as_secs_f64());
        eprintln!("  Threads: {}", rayon::current_num_threads());
    }

    exit_code
}

/// Create a scanner with configuration based on CLI arguments
/// All advanced features are enabled by default - use --fast or --no-* flags to disable
fn create_scanner(args: &Args, ctx: &ScanContext) -> ContractScanner {
    // If --fast is set, disable all advanced features for faster scanning
    // Otherwise, each feature is enabled unless its specific --no-* flag is set
    let config = if args.fast {
        ScannerConfig {
            enable_logic_analysis: false,
            enable_reachability_analysis: false,
            enable_dependency_analysis: false,
            enable_threat_model: false,
            enable_defi_analysis: args.defi_analysis,
            enable_phase6_analysis: args.advanced_detectors,
            enable_eip_analysis: false,
            // `--fast` selects *analyzers*, not accuracy: turning the false-positive
            // filter off made it report MORE findings than a default scan (18 vs 8 on
            // the audit fixture), which is the opposite of what a quick pass is for.
            enable_strict_filter: !args.no_fp_filter,
            max_file_size_bytes: args.max_file_size.saturating_mul(1024 * 1024),
        }
    } else {
        ScannerConfig {
            enable_logic_analysis: !args.no_logic_analysis,
            enable_reachability_analysis: !args.no_reachability_analysis,
            enable_dependency_analysis: !args.no_dependency_analysis,
            enable_threat_model: !args.no_threat_model,
            enable_defi_analysis: true,
            enable_phase6_analysis: true,
            // v0.8.0: enabled by default; --no-eip-analysis disables
            enable_eip_analysis: !args.no_eip_analysis,
            // v0.8.0: enabled by default; --no-fp-filter disables
            enable_strict_filter: !args.no_fp_filter,
            max_file_size_bytes: args.max_file_size.saturating_mul(1024 * 1024),
        }
    };

    // The scanner's verbose progress goes to stdout. With `-f json|sarif` stdout *is* the
    // document, so `-v` used to interleave "Analyzing ..." lines with the JSON and make it
    // unparseable. Verbose scanner chatter is therefore a text-format feature only.
    let scanner_verbose = args.verbose && !machine_format(args);
    let mut scanner = ContractScanner::with_config(scanner_verbose, config);

    if let Some(cfg) = &ctx.config {
        let custom_rules = cfg.compile_custom_rules();
        if !custom_rules.is_empty() {
            scanner.add_custom_rules(custom_rules);
        }
        // `[settings]` only. `[[overrides]]` are applied to the finished finding list by
        // `apply_filters`, because analyzer and version-specific findings never pass
        // through the rule table at all.
        scanner.apply_scan_settings(cfg);
    }

    scanner
}

/// Everything derived from the CLI arguments and the TOML config that the whole run
/// shares: loaded once in [`run`], then passed down.
struct ScanContext {
    /// The TOML config, if one was given or discovered.
    config: Option<config::ScanConfig>,
    /// `[[overrides]]`, applied per finding.
    overrides: FindingOverrides,
    /// Identity carried by custom `[[rules]]`, keyed by rule title.
    custom_rules: Vec<config::CustomRuleMeta>,
    /// Compiled `--exclude-pattern` + config `exclude` + built-in defaults.
    exclude: Vec<Pattern>,
    /// Baseline fingerprints from `--baseline`.
    baseline: Baseline,
    /// Inputs the run was told to use but could not: an unreadable or corrupt
    /// `--baseline`, mainly. Reported like a skipped file and carried into the exit code,
    /// because a scan that silently ignored the baseline it was given reports every known
    /// finding as new — and used to do so with exit 0.
    input_errors: Vec<FileScanError>,
    /// The directory scan paths are reported relative to (the scan target, or the
    /// containing directory in single-file mode).
    root: PathBuf,
}

/// The directory `--generate-poc` writes to when `--poc-out` is not given.
const POC_DIR_NAME: &str = "41swara-poc";

/// Paths that are never scanned: this tool's own generated PoC tests, which would
/// otherwise be discovered as sources by the next scan of the same tree.
///
/// This used to be `**/test/poc/**`, which silently hid *hand-written* `test/poc/`
/// sources — a repo whose only contract lives there reported `files_discovered: 0` and
/// exited 0, a silently empty scan indistinguishable from a clean one. PoCs have not been
/// written to `test/poc/` since 0.14.0, so the default now covers only the directory this
/// tool creates itself, and anything the excludes skip is counted and reported.
const DEFAULT_EXCLUDES: [&str; 2] = ["**/41swara-poc/**", "41swara-poc/**"];

impl ScanContext {
    fn build(args: &Args, target: &Path) -> Result<Self, i32> {
        // An explicitly requested `--config` that cannot be loaded is fatal. It used to
        // print the parse error (twice) and then scan without the user's rules,
        // overrides and excludes - results that look authoritative but were produced
        // under the wrong policy.
        let config = if let Some(path) = &args.config {
            match config::ScanConfig::load_from_file(path) {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    eprintln!("{} {}", "Config error:".red().bold(), e);
                    return Err(EXIT_SCAN_ERROR);
                }
            }
        } else if let Some(path) = config::ScanConfig::find_config(&args.path) {
            match config::ScanConfig::load_from_file(&path) {
                Ok(cfg) => {
                    if !args.quiet {
                        eprintln!("{} Using config: {}", "Config:".cyan(), path.display());
                    }
                    Some(cfg)
                }
                Err(e) => {
                    // A policy edited during a watch session must not silently disappear
                    // from the next scan. Leave the session able to retry after the fix.
                    if args.watch {
                        eprintln!("{} {}", "Config error:".red().bold(), e);
                        return Err(EXIT_SCAN_ERROR);
                    }
                    eprintln!("{} {}", "Config warning:".yellow(), e);
                    None
                }
            }
        } else {
            None
        };

        let overrides = config
            .as_ref()
            .map(FindingOverrides::from_config)
            .unwrap_or_default();
        let custom_rules = config
            .as_ref()
            .map(config::ScanConfig::custom_rule_metadata)
            .unwrap_or_default();
        if !args.quiet {
            if !custom_rules.is_empty() {
                eprintln!(
                    "{} Loaded {} custom rules from config",
                    "Config:".cyan(),
                    custom_rules.len()
                );
            }
            if !overrides.is_empty() {
                eprintln!(
                    "{} {} rule override(s) from config",
                    "Config:".cyan(),
                    overrides.len()
                );
            }
        }

        // An unparseable glob used to be a warning, after which the files the user asked
        // to exclude were scanned anyway.
        let mut globs = args.exclude_pattern.clone();
        if let Some(cfg) = &config {
            globs.extend(cfg.settings.exclude.iter().cloned());
        }
        globs.extend(DEFAULT_EXCLUDES.iter().map(|p| (*p).to_string()));
        let mut exclude = Vec::with_capacity(globs.len());
        for glob in &globs {
            match Pattern::new(glob) {
                Ok(pattern) => exclude.push(pattern),
                Err(e) => {
                    eprintln!(
                        "{} invalid exclude pattern '{}': {}",
                        "Error:".red().bold(),
                        glob,
                        e
                    );
                    return Err(EXIT_SCAN_ERROR);
                }
            }
        }

        validate_weakness_ids("--include-swc", &args.include_swc, &custom_rules)?;
        validate_weakness_ids("--exclude-swc", &args.exclude_swc, &custom_rules)?;

        // A baseline that cannot be read or parsed used to warn and then scan without
        // suppression with exit 0, so a CI job pointed at a typo'd path reported every
        // known finding as new and still looked healthy. The scan still runs (the findings
        // are the useful part) but the run is marked incomplete, so the exit code is 10.
        let mut input_errors = Vec::new();
        let baseline = match &args.baseline {
            Some(path) => match Baseline::load(path) {
                Ok(baseline) => baseline,
                Err(e) => {
                    input_errors.push(FileScanError {
                        file: path.to_string_lossy().to_string(),
                        kind: "unreadable",
                        error: e,
                    });
                    Baseline::default()
                }
            },
            None => Baseline::default(),
        };

        let root = if target.is_dir() {
            target.to_path_buf()
        } else {
            target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        };

        Ok(Self {
            config,
            overrides,
            custom_rules,
            exclude,
            baseline,
            input_errors,
            root,
        })
    }
}

/// Official SWC ids run from SWC-100 to SWC-136; 41Swara's own ids are 41S-001..41S-199.
/// A typo used to select nothing at all, so `--include-swc SWC-207` made CI pass with
/// zero findings on a vulnerable tree. Ids declared by custom `[[rules]]` are accepted too.
fn validate_weakness_ids(
    flag: &str,
    ids: &[String],
    custom_rules: &[config::CustomRuleMeta],
) -> Result<(), i32> {
    for raw in ids {
        // `--include-swc "SWC-107, SWC-105"` is a single shell word: without trimming,
        // every id after a comma+space kept its leading blank and matched nothing.
        let id = raw.trim();
        if id.is_empty() {
            continue;
        }
        let known_custom = custom_rules
            .iter()
            .any(|meta| meta.reported_id().eq_ignore_ascii_case(id));
        let ok = known_custom
            || match id.split_once('-') {
                Some((prefix, number)) => {
                    let number: Option<u32> = number.trim().parse().ok();
                    match (prefix.to_ascii_uppercase().as_str(), number) {
                        ("SWC", Some(n)) => (100..=136).contains(&n),
                        ("41S", Some(n)) => (1..=199).contains(&n),
                        _ => false,
                    }
                }
                None => false,
            };
        if !ok {
            eprintln!(
                "{} {flag}: '{id}' is not a known weakness id (expected SWC-100..SWC-136, 41S-001..41S-199, or an id declared by a custom [[rules]] entry)",
                "Error:".red().bold()
            );
            return Err(EXIT_SCAN_ERROR);
        }
    }
    Ok(())
}

/// Fingerprint analysis inputs once per directory scan. The import resolver is
/// shared with the scanner, so cache checks also see excluded/vendored imports,
/// transitive bases, newly installed dependencies, and non-.sol import targets.
/// Any changed input invalidates this scan's cache conservatively.
fn scan_cache_context(
    args: &Args,
    files: &[PathBuf],
    scanner: &ContractScanner,
) -> std::io::Result<String> {
    use std::collections::BTreeSet;

    let mut hasher = blake3::Hasher::new();
    let features = [
        args.fast,
        args.no_logic_analysis,
        args.no_reachability_analysis,
        args.no_dependency_analysis,
        args.no_threat_model,
        args.defi_analysis,
        args.advanced_detectors,
        args.no_eip_analysis,
        args.no_fp_filter,
    ];
    for enabled in features {
        hasher.update(&[u8::from(enabled)]);
    }
    hasher.update(&args.max_file_size.to_le_bytes());

    let config_path = args
        .config
        .clone()
        .or_else(|| config::ScanConfig::find_config(&args.path));
    if let Some(path) = config_path {
        hash_cache_input(&mut hasher, &std::fs::canonicalize(path)?)?;
    } else {
        hasher.update(b"no-scan-config");
    }

    let mut roots = BTreeSet::new();
    let mut inputs = BTreeSet::new();
    for file in files {
        roots.insert(crate::inheritance::root_for(file));
        inputs.extend(scanner.cache_dependency_paths(file));
    }
    for root in roots {
        hash_cache_path(&mut hasher, &root);
        for name in [
            "foundry.toml",
            "remappings.txt",
            "hardhat.config.js",
            "hardhat.config.ts",
            "truffle-config.js",
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        ] {
            let path = root.join(name);
            match std::fs::metadata(&path) {
                Ok(_) => {
                    inputs.insert(path);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
    }
    for path in inputs {
        hash_cache_input(&mut hasher, &path)?;
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn hash_cache_path(hasher: &mut blake3::Hasher, path: &Path) {
    let bytes = path.as_os_str().as_encoded_bytes();
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_cache_input(hasher: &mut blake3::Hasher, path: &Path) -> std::io::Result<()> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("cache input is not a regular file: {}", path.display()),
        ));
    }
    let mut file = std::fs::File::open(path)?;
    hash_cache_path(hasher, path);
    let mut content_hash = blake3::Hasher::new();
    cache::hash_reader(&mut content_hash, &mut file)?;
    hasher.update(content_hash.finalize().as_bytes());
    Ok(())
}

/// `[[overrides]]` from the TOML config, applied to the finished finding list.
#[derive(Default)]
struct FindingOverrides {
    /// `(rule_id, disable?, new severity)` in config order.
    entries: Vec<(String, bool, Option<VulnerabilitySeverity>)>,
}

impl FindingOverrides {
    fn from_config(cfg: &config::ScanConfig) -> Self {
        Self {
            entries: cfg
                .overrides
                .iter()
                .map(|o| {
                    (
                        o.rule_id.trim().to_string(),
                        o.enabled == Some(false),
                        o.severity.as_deref().and_then(config::parse_severity),
                    )
                })
                .filter(|(id, _, _)| !id.is_empty())
                .collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    /// Does `rule_id` name this finding? Primary key is the reported weakness id
    /// (`swc_id.id`); a custom `[[rules]]` id resolved through the title map counts too;
    /// a title substring is the last-resort fallback for hand-written configs.
    fn matches(rule_id: &str, vuln: &Vulnerability, custom_id: Option<&str>) -> bool {
        if let Some(id) = vuln.get_swc_id_str() {
            if id.eq_ignore_ascii_case(rule_id) {
                return true;
            }
        }
        if custom_id.is_some_and(|id| id.eq_ignore_ascii_case(rule_id)) {
            return true;
        }
        vuln.title.to_lowercase().contains(&rule_id.to_lowercase())
    }

    /// Apply every override to `vulns`, recording which ids actually matched something.
    fn apply(
        &self,
        vulns: &mut Vec<Vulnerability>,
        custom_rules: &[config::CustomRuleMeta],
        matched: &mut std::collections::BTreeSet<String>,
    ) {
        if self.entries.is_empty() {
            return;
        }
        let custom_id = |v: &Vulnerability| {
            custom_rules
                .iter()
                .find(|meta| meta.title == v.title)
                .map(|meta| meta.id.clone())
        };

        for (rule_id, disabled, severity) in &self.entries {
            if *disabled {
                let before = vulns.len();
                vulns.retain(|v| !Self::matches(rule_id, v, custom_id(v).as_deref()));
                if vulns.len() != before {
                    matched.insert(rule_id.clone());
                }
                continue;
            }
            if let Some(new_severity) = severity {
                for v in vulns.iter_mut() {
                    if Self::matches(rule_id, v, custom_id(v).as_deref()) {
                        v.severity = new_severity.clone();
                        matched.insert(rule_id.clone());
                        // The CVSS score and vector are derived from the severity, so an
                        // override that did not recompute them left the finding ranked
                        // and sorted as if nothing had changed.
                        crate::cvss::enrich_with_cvss(std::slice::from_mut(v));
                    }
                }
            }
        }
    }

    /// Ids that matched nothing at all, so the user hears about a stale config.
    fn unmatched(&self, matched: &std::collections::BTreeSet<String>) -> Vec<&str> {
        self.entries
            .iter()
            .map(|(id, _, _)| id.as_str())
            .filter(|id| !matched.contains(*id))
            .collect()
    }
}

/// Give findings produced by custom `[[rules]]` the id and confidence the rule declared.
fn apply_custom_rule_identity(
    vulns: &mut [Vulnerability],
    custom_rules: &[config::CustomRuleMeta],
) {
    if custom_rules.is_empty() {
        return;
    }
    for v in vulns.iter_mut() {
        let Some(meta) = custom_rules.iter().find(|meta| meta.title == v.title) else {
            continue;
        };
        v.swc_id = Some(crate::vulnerabilities::SwcId::new(
            meta.reported_id(),
            &meta.title,
            None,
        ));
        if let Some(confidence) = meta.confidence {
            v.confidence_percent = confidence.min(100);
            v.confidence =
                crate::vulnerabilities::VulnerabilityConfidence::from_percent(v.confidence_percent);
        }
    }
}

/// Apply finding policy, then reporting filters, to one file's findings.
///
/// `file` is the scanned path, needed because a baseline fingerprint is per file.
fn apply_filters(
    vulns: &mut Vec<Vulnerability>,
    args: &Args,
    ctx: &ScanContext,
    file: &Path,
    matched_overrides: &mut std::collections::BTreeSet<String>,
) {
    // Custom-rule identity first: `--include-swc PROJ-001` and `[[overrides]]` both key
    // off the reported id.
    apply_custom_rule_identity(vulns, &ctx.custom_rules);
    ctx.overrides
        .apply(vulns, &ctx.custom_rules, matched_overrides);

    apply_reporting_filters(vulns, args, ctx, file);
}

/// Select findings using their final metadata. Kept separate from overrides so an
/// AI downgrade can be filtered without applying a configured severity twice.
fn apply_reporting_filters(
    vulns: &mut Vec<Vulnerability>,
    args: &Args,
    ctx: &ScanContext,
    file: &Path,
) {
    // Overrides must run before this floor: promotions can make a finding visible,
    // and demotions must not leave a finding below the requested severity in a report.
    vulns.retain(|v| args.min_severity.matches(&v.severity));
    if !args.show_threat_model {
        vulns.retain(|v| !v.title.starts_with("[Threat Model]"));
    }

    // Filter by confidence threshold
    if let Some(threshold) = args.confidence_threshold {
        vulns.retain(|v| v.confidence_percent >= threshold);
    }

    // Filter by --include-swc (only keep findings matching these SWC IDs)
    if !args.include_swc.is_empty() {
        vulns.retain(|v| {
            if let Some(ref swc) = v.swc_id {
                args.include_swc
                    .iter()
                    .any(|id| swc.id.eq_ignore_ascii_case(id.trim()))
            } else {
                false // No SWC ID means it doesn't match any include filter
            }
        });
    }

    // Filter by --exclude-swc (remove findings matching these SWC IDs)
    if !args.exclude_swc.is_empty() {
        vulns.retain(|v| {
            if let Some(ref swc) = v.swc_id {
                !args
                    .exclude_swc
                    .iter()
                    .any(|id| swc.id.eq_ignore_ascii_case(id.trim()))
            } else {
                true // No SWC ID means it's not excluded
            }
        });
    }

    // Filter by baseline (suppress previously-known findings). With --diff-output the
    // known findings are kept and labelled instead, so that [KNOWN] and [RESOLVED] can
    // exist at all.
    if !ctx.baseline.is_empty() && !args.diff_output {
        vulns.retain(|v| !ctx.baseline.contains(v, &ctx.root, file));
    }
}

/// Tell the user which `[[overrides]]` ids actually did something. An id that matches
/// nothing is almost always a stale config or a typo, and the old "N rules disabled via
/// config" line counted config entries, not matches.
fn report_override_usage(
    args: &Args,
    ctx: &ScanContext,
    matched: &std::collections::BTreeSet<String>,
) {
    if ctx.overrides.is_empty() {
        return;
    }
    let unmatched = ctx.overrides.unmatched(matched);
    if !args.quiet && !matched.is_empty() {
        eprintln!(
            "{} {} override id(s) applied: {}",
            "Config:".cyan(),
            matched.len(),
            matched.iter().cloned().collect::<Vec<_>>().join(", ")
        );
    }
    if !unmatched.is_empty() {
        eprintln!(
            "{} {} override id(s) matched no finding in this scan: {}",
            "Warning:".yellow(),
            unmatched.len(),
            unmatched.join(", ")
        );
    }
}

/// `--diff-output`: which findings are new, which the baseline already knew, and which
/// baseline entries no longer occur.
struct DiffReport {
    new: Vec<String>,
    known: Vec<String>,
    resolved: Vec<String>,
    /// (file, line, title) -> label, for the terminal renderer.
    labels: Vec<(PathBuf, usize, String, &'static str)>,
}

impl DiffReport {
    fn compute(
        baseline: &Baseline,
        results: &[(PathBuf, Vec<Vulnerability>)],
        root: &Path,
    ) -> Self {
        let mut diff = Self {
            new: Vec::new(),
            known: Vec::new(),
            resolved: Vec::new(),
            labels: Vec::new(),
        };
        let mut seen = std::collections::HashSet::new();
        for (file, vulns) in results {
            for v in vulns {
                let fingerprint = finding_fingerprint(v, root, file);
                seen.insert(fingerprint.clone());
                seen.insert(legacy_fingerprint(v));
                let known = baseline.contains(v, root, file);
                let label = if known { "[KNOWN]" } else { "[NEW]" };
                let line = format!(
                    "{} {} {} ({}:{})",
                    label,
                    v.severity.as_str(),
                    v.title,
                    relative_display(root, file),
                    v.line_number
                );
                if known {
                    diff.known.push(line);
                } else {
                    diff.new.push(line);
                }
                diff.labels
                    .push((file.clone(), v.line_number, v.title.clone(), label));
            }
        }
        diff.resolved = baseline.resolved(&seen);
        diff
    }

    /// Attach the `[NEW]`/`[KNOWN]` labels to the terminal reporter.
    fn label(&self, reporter: &mut VulnerabilityReporter) {
        for (file, line, title, label) in &self.labels {
            reporter.set_diff_label(file, *line, title, label);
        }
    }

    fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "\n{}", "BASELINE DIFF".bright_blue().bold());
        let _ = writeln!(
            out,
            "{} new, {} known, {} resolved",
            self.new.len(),
            self.known.len(),
            self.resolved.len()
        );
        for line in &self.new {
            let _ = writeln!(out, "  {}", line.bright_red());
        }
        for line in &self.known {
            let _ = writeln!(out, "  {}", line.dimmed());
        }
        for fingerprint in &self.resolved {
            let _ = writeln!(out, "  {} {}", "[RESOLVED]".green().bold(), fingerprint);
        }
        out
    }

    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "new": self.new.len(),
            "known": self.known.len(),
            "resolved": self.resolved,
        })
    }
}

/// Baseline fingerprints loaded from `--baseline`.
///
/// Format v2 records the finding's root-relative path, so a baseline entry from `A.sol`
/// no longer suppresses the identical finding in `B.sol`. v1 files (a bare JSON array of
/// path-less fingerprints, as written by every release up to 0.13.0) still load and are
/// matched against the path-less form.
#[derive(Default)]
struct Baseline {
    v2: std::collections::HashSet<String>,
    v1: std::collections::HashSet<String>,
}

/// On-disk shape of a v2 baseline.
#[derive(serde::Serialize, serde::Deserialize)]
struct BaselineDocument {
    version: u32,
    fingerprints: Vec<String>,
}

impl Baseline {
    fn load(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read baseline '{}': {e}", path.display()))?;
        if let Ok(doc) = serde_json::from_str::<BaselineDocument>(&content) {
            if doc.version != 2 {
                return Err(format!(
                    "baseline '{}' has unsupported version {} (this build writes version 2)",
                    path.display(),
                    doc.version
                ));
            }
            return Ok(Self {
                v2: doc.fingerprints.into_iter().collect(),
                v1: std::collections::HashSet::new(),
            });
        }
        match serde_json::from_str::<Vec<String>>(&content) {
            Ok(list) => Ok(Self {
                v2: std::collections::HashSet::new(),
                v1: list.into_iter().collect(),
            }),
            Err(e) => Err(format!("cannot parse baseline '{}': {e}", path.display())),
        }
    }

    fn is_empty(&self) -> bool {
        self.v1.is_empty() && self.v2.is_empty()
    }

    fn contains(&self, v: &Vulnerability, root: &Path, file: &Path) -> bool {
        self.v2.contains(&finding_fingerprint(v, root, file))
            || self.v1.contains(&legacy_fingerprint(v))
    }

    /// Baseline entries that no current finding accounts for: the resolved set.
    fn resolved(&self, seen: &std::collections::HashSet<String>) -> Vec<String> {
        let mut out: Vec<String> = self
            .v2
            .iter()
            .chain(self.v1.iter())
            .filter(|fp| !seen.contains(*fp))
            .cloned()
            .collect();
        out.sort();
        out
    }
}

/// Stable per-finding fingerprint: root-relative path + category + title + line + a hash
/// of the matched code.
fn finding_fingerprint(v: &Vulnerability, root: &Path, file: &Path) -> String {
    format!("{}:{}", relative_display(root, file), legacy_fingerprint(v))
}

/// The pre-0.14 fingerprint, without the file path. Still computed so that baselines
/// exported by older releases keep working.
fn legacy_fingerprint(v: &Vulnerability) -> String {
    let mut h: u64 = 0;
    for b in v.code_snippet.bytes() {
        h = h.wrapping_mul(31).wrapping_add(b as u64);
    }
    format!(
        "{}:{}:{}:{:x}",
        v.category.as_str(),
        v.title,
        v.line_number,
        h
    )
}

/// A path as the report shows it: relative to the scan root when possible.
fn relative_display(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .ok()
        .or_else(|| file.file_name().map(Path::new))
        .unwrap_or(file)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Export vulnerability fingerprints as baseline JSON for future --baseline comparison.
/// Returns an error string on failure; an unwritable path used to exit 0.
fn export_baseline(
    results: &[(PathBuf, Vec<Vulnerability>)],
    path: &Path,
    root: &Path,
    quiet: bool,
) -> Result<(), String> {
    let fingerprints: Vec<String> = results
        .iter()
        .flat_map(|(file, vulns)| {
            vulns
                .iter()
                .map(move |v| finding_fingerprint(v, root, file))
        })
        .collect();
    let count = fingerprints.len();
    let document = BaselineDocument {
        version: 2,
        fingerprints,
    };
    let json = serde_json::to_string_pretty(&document)
        .map_err(|e| format!("cannot serialise baseline: {e}"))?;
    std::fs::write(path, json)
        .map_err(|e| format!("cannot write baseline '{}': {e}", path.display()))?;
    if !quiet {
        eprintln!(
            "{} Baseline exported to: {} ({} findings)",
            "Saved".green().bold(),
            path.display(),
            count
        );
    }
    Ok(())
}

/// Check if a file path should be excluded based on the compiled exclude globs.
///
/// Matched against the walked path *and* the path relative to the scan root: an anchored
/// glob like `test/**` never matched the walker's `./test/T.sol`, so the pattern shipped
/// in `examples/41swara.toml` silently excluded nothing.
fn should_exclude_file(path: &Path, root: &Path, exclude_patterns: &[Pattern]) -> bool {
    if exclude_patterns.is_empty() {
        return false;
    }
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut candidates = vec![raw.clone()];
    if let Some(stripped) = raw.strip_prefix("./") {
        candidates.push(stripped.to_string());
    }
    let relative = relative_display(root, path);
    if !candidates.contains(&relative) {
        candidates.push(relative);
    }
    exclude_patterns
        .iter()
        .any(|pat| candidates.iter().any(|c| pat.matches(c)))
}

/// Upper bound for `--threads`.
const MAX_THREADS: usize = 256;

/// Default `--cache` directory: a per-target directory under the user's cache directory.
///
/// The default used to be `<scanned dir>/.41swara_cache`, i.e. inside the tree being
/// scanned — it turns up in `git status`, in Docker build contexts, and in the next scan's
/// walk. Keyed by the canonical target path so two projects never share entries.
fn default_cache_dir(target: &Path) -> PathBuf {
    let canonical = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    let key = blake3::hash(canonical.to_string_lossy().as_bytes()).to_hex();
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|home| home.join(".cache"))
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join("41swara").join(&key.as_str()[..16])
}

/// Exit code for "the scan itself did not (fully) succeed": unreadable/skipped files, an
/// analyzer panic, an unwritable `--output`, bad git state. Distinct from the finding
/// codes (1 = critical/high, 2 = medium, 3 = low/info) so CI can tell "vulnerable" from
/// "not actually scanned", and never 0.
const EXIT_SCAN_ERROR: i32 = 10;

/// True when stdout (or `--output`) carries a machine-readable document.
fn machine_format(args: &Args) -> bool {
    args.format == "json" || args.format == "sarif"
}

/// One file that was discovered but could not be analysed.
#[derive(Debug, Clone, serde::Serialize)]
struct FileScanError {
    file: String,
    /// `skipped` (oversized / not source text), `unreadable` (I/O error) or `panic`
    /// (an analyzer crashed on this input — a scanner bug, the rest of the scan continued).
    kind: &'static str,
    error: String,
}

/// Scan one file so that nothing it contains can take the whole run down.
///
/// Analyzer code slices strings by regex offsets and indexes by line number; a bug there
/// panics, and inside the rayon pool a panic aborts the entire directory scan and loses
/// every other file's findings. The panic is contained here and turned into a per-file
/// error that is reported on stderr, in the JSON/SARIF document and in the exit code.
fn scan_file_guarded(
    scanner: &ContractScanner,
    path: &Path,
) -> Result<crate::scanner::ScanResult, FileScanError> {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Test-only fault injection so the containment above has a regression test that
        // does not depend on a real analyzer bug staying unfixed.
        if let Ok(marker) = std::env::var("SWARA_TEST_INJECT_PANIC") {
            if !marker.is_empty() && path.to_string_lossy().contains(&marker) {
                panic!("injected test panic for {}", path.display());
            }
        }
        scanner.scan_file(path)
    }));

    let file = path.to_string_lossy().to_string();
    match outcome {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(e)) => Err(FileScanError {
            file,
            kind: if e.kind() == std::io::ErrorKind::InvalidData {
                "skipped"
            } else {
                "unreadable"
            },
            error: e.to_string(),
        }),
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            Err(FileScanError {
                file,
                kind: "panic",
                error: format!("internal scanner error (please report): {message}"),
            })
        }
    }
}

/// Single-file scan, going through the incremental cache when `--cache` is on.
///
/// The cache stores findings only, so the compiler block is re-derived from the source on
/// a hit (a cheap pragma parse): a cached scan must produce the same document as a cold
/// one, which is what makes `--cache` safe to use in CI.
fn scan_file_cached(
    scanner: &ContractScanner,
    path: &Path,
    cache: Option<&cache::ScanCache>,
) -> Result<crate::scanner::ScanResult, FileScanError> {
    if let Some(cache) = cache {
        if let Ok(content) = std::fs::read_to_string(path) {
            let key = path.to_string_lossy().to_string();
            if cache.is_cached(&key, &content) {
                if let Some(vulnerabilities) = cache.get(&key) {
                    return Ok(crate::scanner::ScanResult {
                        vulnerabilities,
                        compiler_info: compiler_info_of(&content),
                    });
                }
            }
        }
    }
    let result = scan_file_guarded(scanner, path)?;
    if let Some(cache) = cache {
        if let Ok(content) = std::fs::read_to_string(path) {
            cache.put(&path.to_string_lossy(), &content, &result.vulnerabilities);
        }
    }
    Ok(result)
}

/// The compiler block for a source file, from its pragma alone.
fn compiler_info_of(content: &str) -> Option<parser::CompilerInfo> {
    parser::SolidityParser::new().extract_compiler_info(content)
}

/// Report files that were not analysed. Always on stderr — including `--quiet` and the
/// machine formats — because a file that silently drops out of a scan is indistinguishable
/// from a clean one, which is the worst possible failure mode for a security tool.
fn report_scan_errors(errors: &[FileScanError], discovered: usize, verbose: bool) {
    if errors.is_empty() {
        return;
    }
    const SHOWN: usize = 20;
    let limit = if verbose { errors.len() } else { SHOWN };
    for e in errors.iter().take(limit) {
        eprintln!(
            "{} [{}] {}: {}",
            "Not scanned".red().bold(),
            e.kind,
            e.file,
            e.error
        );
    }
    if errors.len() > limit {
        eprintln!(
            "  ... and {} more (use --verbose to list all)",
            errors.len() - limit
        );
    }
    eprintln!(
        "{} {} of {} files could not be scanned; results are incomplete",
        "Warning:".yellow().bold(),
        errors.len(),
        discovered
    );
}

/// Deliver a JSON/SARIF document: to `--output` when given, otherwise to stdout.
/// Returns false when the requested output file could not be written.
fn emit_machine_document(args: &Args, document: &str) -> bool {
    match args.output {
        Some(ref path) => match std::fs::write(path, format!("{document}\n")) {
            Ok(()) => {
                if !args.quiet {
                    eprintln!(
                        "{} {} report saved to: {}",
                        "Saved".green().bold(),
                        args.format.to_uppercase(),
                        path.display()
                    );
                }
                true
            }
            Err(e) => {
                eprintln!(
                    "{} Failed to write {} output to {}: {}",
                    "Error:".red().bold(),
                    args.format,
                    path.display(),
                    e
                );
                false
            }
        },
        None => {
            println!("{document}");
            true
        }
    }
}

/// Drop ANSI escape sequences: a report written to a file is read by editors, diff tools
/// and CI log viewers, not by a terminal.
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        // CSI (`ESC [ ... final`) is all `colored` emits; a bare ESC is dropped.
        if chars.next() == Some('[') {
            for byte in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&byte) {
                    break;
                }
            }
        }
    }
    out
}

/// Deliver a human-readable report: to `--output` when given, otherwise to stdout.
///
/// `--audit`, `--report`, `--project-analysis` and `--abi` printed straight to stdout, so
/// `-o` was silently ignored for exactly the modes whose output people archive.
fn emit_text_document(args: &Args, document: &str) -> bool {
    match args.output {
        // Never ANSI-coloured: `--project-analysis`/`--abi` build their report out of
        // `colored` values, so an interactive run (where `colored` sees a tty) wrote a
        // file full of `\x1b[94;1m` escapes. The terminal path keeps its colour.
        Some(ref path) => {
            match std::fs::write(path, format!("{}\n", strip_ansi(document).trim_end())) {
                Ok(()) => {
                    if !args.quiet {
                        eprintln!(
                            "{} report saved to: {}",
                            "Saved".green().bold(),
                            path.display()
                        );
                    }
                    true
                }
                Err(e) => {
                    eprintln!(
                        "{} Failed to write output to {}: {}",
                        "Error:".red().bold(),
                        path.display(),
                        e
                    );
                    false
                }
            }
        }
        None => {
            println!("{document}");
            true
        }
    }
}

/// The one place that turns a finished scan into a process exit code.
///
/// Every mode goes through here, so `--audit`, `--report` and `--project-analysis` can no
/// longer return a hard-coded 0 while sitting on Critical findings.
///
/// - an incomplete scan (any skipped, unreadable or panicking file) is always
///   `EXIT_SCAN_ERROR`, whether or not findings were reported: "nothing at or above the
///   threshold" is only a statement about the files that were actually analysed, and one
///   Low finding used to mask a skipped file behind exit 3;
/// - with `--fail-on`, 1 when a finding reaches the threshold, else 0;
/// - otherwise the most severe finding decides (1 critical/high, 2 medium, 3 low/info);
/// - a dynamic-analysis failure is merged in.
fn exit_code_for(
    findings: &[Vulnerability],
    args: &Args,
    scan_errors: &[FileScanError],
    dynamic: Option<&integrations::dynamic::DynamicAnalysisReport>,
) -> i32 {
    if !scan_errors.is_empty() {
        return EXIT_SCAN_ERROR;
    }
    let static_exit = match args.fail_on {
        Some(gate) => i32::from(findings.iter().any(|v| gate.matches(&v.severity))),
        None => findings
            .iter()
            .map(|v| severity_to_exit_code(&v.severity))
            .min()
            .unwrap_or(0),
    };
    merge_exit_codes(static_exit, dynamic_exit_code(dynamic))
}

/// Emit the JSON/SARIF document for a run that produced no results at all (nothing to
/// scan, or every file failed). No-op for the text format. Returns false if `--output`
/// could not be written.
fn emit_failed_scan_document(
    args: &Args,
    errors: &[FileScanError],
    discovered: usize,
    excluded: usize,
) -> bool {
    if args.format == "json" {
        let json_output = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "report_context": crate::reporting::ReportContext::current(),
            "files_scanned": discovered.saturating_sub(errors.len()),
            "files_discovered": discovered,
            // Skipped on purpose by an exclude pattern: a scan with nothing to do because
            // everything was excluded is not the same as a clean one.
            "files_excluded": excluded,
            "files_with_findings": 0,
            "files_errored": errors.len(),
            "scan_complete": errors.is_empty(),
            "errors": errors,
            "total_vulnerabilities": 0,
            "min_severity_filter": format!("{:?}", args.min_severity),
            "dynamic_analysis": serde_json::Value::Null,
            "results": [],
        });
        emit_machine_document(
            args,
            &serde_json::to_string_pretty(&json_output).unwrap_or_default(),
        )
    } else if args.format == "sarif" {
        let report = SarifReport::with_scan_errors(
            Vec::new(),
            env!("CARGO_PKG_VERSION"),
            &sarif_scan_errors(errors),
        );
        emit_machine_document(
            args,
            &serde_json::to_string_pretty(&report).unwrap_or_default(),
        )
    } else {
        true
    }
}

fn sarif_scan_errors(errors: &[FileScanError]) -> Vec<(PathBuf, String)> {
    errors
        .iter()
        .map(|e| (PathBuf::from(&e.file), format!("[{}] {}", e.kind, e.error)))
        .collect()
}

/// Save the report file for this run and say whether that worked.
///
/// `--output FILE` names the report in the requested `--format`: for json/sarif the
/// document has already been written there by `emit_machine_document` (it used to receive
/// the Markdown report regardless of `--format`, so `-f json -o out.json` produced a
/// Markdown file). A machine format never auto-saves anything else: a CI run of
/// `-f json > out.json` used to leave a Markdown report under `reports/` in the working
/// directory on every invocation. For the text format the file form of the report is
/// Markdown, written to `--output` or auto-saved under `reports/`. An auto-save failure is
/// only a warning; a failure to write an explicitly requested `--output` fails the run.
fn save_report_file(
    args: &Args,
    reporter: &VulnerabilityReporter,
    target_path: &Path,
    machine_written: bool,
) -> bool {
    if machine_format(args) {
        return machine_written;
    }
    let saved = save_markdown_report(reporter, target_path, &args.output, args.quiet);
    saved.is_some() || args.output.is_none()
}

/// Generate an auto-save markdown report from collected scan results.
/// If `--output` is specified, use that path. Otherwise, auto-generate a filename
/// based on the scan target name and current timestamp.
/// Returns the path where the report was saved, or None if saving was skipped/failed.
fn save_markdown_report(
    reporter: &VulnerabilityReporter,
    target_path: &Path,
    output_override: &Option<PathBuf>,
    quiet: bool,
) -> Option<PathBuf> {
    let report_content = reporter.generate_markdown_report();

    // Determine output path
    let output_path = if let Some(ref path) = output_override {
        path.clone()
    } else {
        // Auto-generate filename: 41swara_report_<name>_<timestamp>.md
        let target_name = target_path
            .file_stem()
            .or_else(|| target_path.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("scan");
        // Sanitize: replace non-alphanumeric characters
        let clean_name: String = target_name
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let timestamp = jiff::Timestamp::now().strftime("%Y%m%d_%H%M%S");
        let reports_dir = PathBuf::from("reports");
        if !reports_dir.exists() {
            let _ = std::fs::create_dir_all(&reports_dir);
        }
        reports_dir.join(format!("41swara_report_{clean_name}_{timestamp}.md"))
    };

    // Write the report
    match std::fs::write(&output_path, &report_content) {
        Ok(()) => {
            if !quiet {
                eprintln!(
                    "\n{} Report saved to: {}",
                    "📄".green(),
                    output_path.display().to_string().bright_white().bold()
                );
            }
            Some(output_path)
        }
        Err(e) => {
            eprintln!(
                "{} Failed to save report to {}: {}",
                "Error:".red().bold(),
                output_path.display(),
                e
            );
            None
        }
    }
}

/// Merge Slither findings with 41Swara findings for correlation.
///
/// Boosts confidence of findings confirmed by both tools; adds Slither-only findings
/// **once**, to the file Slither reported them in. This used to be called once per
/// scanned file with the whole document, so every Slither-only finding was duplicated
/// into every file of the scan (n files -> n copies).
fn merge_slither_findings(
    results: &mut Vec<(PathBuf, Vec<Vulnerability>)>,
    slither_path: &Path,
    root: &Path,
    quiet: bool,
) {
    use integrations::slither::{CorrelationType, SlitherIntegration};

    let mut slither = SlitherIntegration::new();
    let count = match slither.load_from_file(slither_path) {
        Ok(count) => count,
        Err(e) => {
            eprintln!("{} Failed to load Slither JSON: {}", "Warning:".yellow(), e);
            return;
        }
    };
    if !quiet {
        eprintln!(
            "{} Loaded {} Slither findings for correlation",
            "Slither:".cyan(),
            count
        );
    }

    // Slither's paths are relative to its own working directory, so compare on the file
    // name plus as much of the tail as both sides share.
    let belongs_to = |finding_file: Option<&str>, scanned: &Path| match finding_file {
        Some(name) => same_source_file(name, scanned),
        // A finding with no source mapping cannot be attributed; keep it global.
        None => true,
    };

    let mut boosted = 0usize;
    let mut extra: Vec<(PathBuf, Vulnerability)> = Vec::new();
    let mut claimed: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (path, vulns) in results.iter_mut() {
        let scoped = slither.restricted_to(|f| belongs_to(f.file(), path));
        if scoped.findings().is_empty() {
            continue;
        }
        let correlated = scoped.correlate(vulns);

        // Apply Slither's computed correlation. `correlate()` already derives
        // `adjusted_confidence` and `unified_severity`; this used to throw both away
        // and hardcode `confidence_percent + 15` with no severity unification, and it
        // only considered exact matches. Near matches are corroboration too.
        for cf in &correlated {
            match cf.correlation {
                CorrelationType::BothFound | CorrelationType::Similar => {
                    if let Some(ref swara_f) = cf.swara_finding {
                        for v in vulns.iter_mut() {
                            if v.line_number == swara_f.line_number && v.title == swara_f.title {
                                let pct = (cf.adjusted_confidence * 100.0).round().clamp(0.0, 100.0)
                                    as u8;
                                v.confidence_percent = pct;
                                v.confidence =
                                    crate::vulnerabilities::VulnerabilityConfidence::from_percent(
                                        pct,
                                    );
                                v.severity = cf.unified_severity.clone();
                                boosted += 1;
                                break;
                            }
                        }
                    }
                    if let Some(sf) = &cf.slither_finding {
                        claimed.insert(slither_key(sf));
                    }
                }
                CorrelationType::SlitherOnly => {
                    if let Some(sf) = &cf.slither_finding {
                        let key = slither_key(sf);
                        if claimed.insert(key) {
                            extra.push((path.clone(), scoped.convert_to_vulnerability(sf)));
                        }
                    }
                }
                CorrelationType::SwaraOnly => {}
            }
        }
    }

    // Slither findings in files this scan has no entry for (clean or not scanned) still
    // belong in the report, attributed to their own file.
    for sf in slither.findings() {
        let key = slither_key(sf);
        if claimed.contains(&key) {
            continue;
        }
        let Some(name) = sf.file() else { continue };
        let path = root.join(name.trim_start_matches("./"));
        claimed.insert(key);
        extra.push((path, slither.convert_to_vulnerability(sf)));
    }

    let added = extra.len();
    for (path, vuln) in extra {
        match results.iter_mut().find(|(p, _)| *p == path) {
            Some((_, vulns)) => vulns.push(vuln),
            None => results.push((path, vec![vuln])),
        }
    }

    if !quiet {
        eprintln!(
            "{} {} corroborated (boosted), {} Slither-only added",
            "Slither:".cyan(),
            boosted,
            added
        );
    }
}

/// Does the path a tool reported (`reported`) name the file this scan walked (`scanned`)?
///
/// The two paths are relative to different working directories, so only their shared tail
/// can be compared — but it has to be compared *component by component*. A raw string
/// suffix test (`scanned.ends_with(reported)`) attributes Slither's `Vault.sol` to the
/// scan's `contracts/MyVault.sol`, so the finding is appended to, and the correlation
/// confidence boost lands on, the wrong file (`Token.sol` vs `MockToken.sol` likewise).
fn same_source_file(reported: &str, scanned: &Path) -> bool {
    fn components(path: &str) -> Vec<&str> {
        path.split(['/', '\\'])
            .filter(|c| !c.is_empty() && *c != ".")
            .collect()
    }
    let scanned = scanned.to_string_lossy();
    let reported = components(reported);
    let scanned = components(&scanned);
    if reported.is_empty() || scanned.is_empty() {
        return false;
    }
    // Whichever path is shorter must be a whole-component suffix of the other.
    let shared = reported.len().min(scanned.len());
    reported[reported.len() - shared..] == scanned[scanned.len() - shared..]
}

/// Identity of a Slither finding, so it is only ever merged once.
fn slither_key(finding: &integrations::slither::SlitherFinding) -> String {
    format!(
        "{}|{}|{}",
        finding.check,
        finding.file().unwrap_or(""),
        finding.description
    )
}

/// Where `--generate-poc` writes. Never inside the scanned tree: the generated
/// `*.t.sol` files used to land in `<target>/test/poc/` and be picked up as sources by
/// the next scan (and for a single-file target, `A.sol/test/poc` is an ENOTDIR that was
/// swallowed, so nothing was written and nothing was said).
fn poc_output_dir(args: &Args) -> PathBuf {
    args.poc_out
        .clone()
        // In the working directory, not in the scanned tree: the same place the Markdown
        // report is auto-saved.
        .unwrap_or_else(|| PathBuf::from(POC_DIR_NAME))
}

/// The absolute path `path` denotes, whether or not it exists yet.
///
/// `canonicalize()` fails on a directory that has not been created, and the guard below
/// used to fall back to a lexical `starts_with` that answered "outside the tree" for
/// `41swara-poc` vs `.` — so the first `--generate-poc` run wrote into the scanned tree
/// and the second, with the directory now existing, aborted. Symlinks are resolved for
/// the part of the path that does exist, so both sides compare against the same real
/// root.
fn absolute_path(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = normalized.clone();
    loop {
        if let Ok(real) = cursor.canonicalize() {
            let mut resolved = real;
            for name in tail.iter().rev() {
                resolved.push(name);
            }
            return resolved;
        }
        match cursor.file_name().map(std::ffi::OsStr::to_os_string) {
            Some(name) => tail.push(name),
            None => return normalized,
        }
        if !cursor.pop() {
            return normalized;
        }
    }
}

/// Is this the tool's own PoC artefact directory, the one [`DEFAULT_EXCLUDES`] skips?
///
/// Writing there is safe even inside the scanned tree, because discovery never picks it
/// up; any other directory inside the tree would be scanned as sources next time.
fn is_poc_artifact_dir(out_dir: &Path) -> bool {
    out_dir.file_name().is_some_and(|name| name == POC_DIR_NAME)
}

/// Generate Foundry PoC test files for Critical/High findings.
/// Returns false when something could not be written.
fn generate_foundry_pocs(
    vulnerabilities: &[Vulnerability],
    project_root: &Path,
    out_dir: &Path,
    quiet: bool,
) -> bool {
    use integrations::foundry::FoundryIntegration;

    // Refuse to write inside the tree that was just scanned — unless it is this tool's own
    // `41swara-poc` directory, which discovery always skips. Resolved without requiring
    // the directory to exist: the guard used to fail open on the first run (nothing to
    // canonicalize) and then abort on every run after it.
    let out_abs = absolute_path(out_dir);
    let root_abs = absolute_path(project_root);
    let inside_target = out_abs.starts_with(&root_abs) && out_abs != root_abs;
    if inside_target && !is_poc_artifact_dir(&out_abs) {
        eprintln!(
            "{} --poc-out {} is inside the scanned tree; generated tests would be scanned as sources. Pick a directory outside it, or name it {}.",
            "Error:".red().bold(),
            out_dir.display(),
            POC_DIR_NAME
        );
        return false;
    }

    let foundry =
        FoundryIntegration::with_output_dir(&project_root.to_string_lossy(), out_dir.to_path_buf());
    let generated = foundry.generate_poc_tests(vulnerabilities);

    for error in &generated.errors {
        eprintln!("{} {}", "PoC error:".red().bold(), error);
    }
    if !quiet && !generated.files.is_empty() {
        eprintln!(
            "{} Generated {} PoC test file(s) in {}",
            "Foundry:".cyan(),
            generated.files.len(),
            out_dir.display()
        );
        let index = foundry.generate_test_index(&generated.files);
        eprintln!("{index}");
    }
    if !quiet && generated.files.is_empty() && generated.errors.is_empty() {
        eprintln!(
            "{} no Critical/High findings to generate a PoC for",
            "Foundry:".cyan()
        );
    }
    generated.errors.is_empty()
}

fn dynamic_analysis_requested(args: &Args) -> bool {
    args.dynamic_analysis || !args.dynamic_tool.is_empty()
}

fn parse_dynamic_tools(
    requested: &[String],
) -> Result<Vec<integrations::dynamic::DynamicTool>, String> {
    use integrations::dynamic::DynamicTool;

    if requested.is_empty() {
        return Ok(Vec::new());
    }

    let mut tools = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for raw in requested {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        if raw.eq_ignore_ascii_case("default") {
            for tool in DynamicTool::default_pipeline() {
                if seen.insert(tool) {
                    tools.push(tool);
                }
            }
            continue;
        }
        if raw.eq_ignore_ascii_case("all") {
            for tool in DynamicTool::all() {
                if seen.insert(tool) {
                    tools.push(tool);
                }
            }
            continue;
        }
        let Some(tool) = DynamicTool::from_id(raw) else {
            return Err(format!(
                "Unknown dynamic analysis tool '{raw}'. Run --dynamic-list-tools to see supported ids."
            ));
        };
        if seen.insert(tool) {
            tools.push(tool);
        }
    }

    Ok(tools)
}

fn run_dynamic_analysis(
    target: &Path,
    args: &Args,
) -> Result<integrations::dynamic::DynamicAnalysisReport, String> {
    use integrations::dynamic::{DynamicAnalysisOptions, DynamicAnalysisRunner};

    let options = DynamicAnalysisOptions {
        selected_tools: parse_dynamic_tools(&args.dynamic_tool)?,
        dry_run: args.dynamic_dry_run,
        fork_url: args.dynamic_fork_url.clone(),
        diff_target: args.dynamic_diff_target.clone(),
    };

    Ok(DynamicAnalysisRunner::new(options).run(target))
}

fn dynamic_exit_code(report: Option<&integrations::dynamic::DynamicAnalysisReport>) -> i32 {
    match report {
        Some(report) if report.failed_count() > 0 => 1,
        _ => 0,
    }
}

fn merge_exit_codes(static_exit: i32, dynamic_exit: i32) -> i32 {
    if static_exit == 10 {
        10
    } else if static_exit == 0 {
        dynamic_exit
    } else if dynamic_exit == 0 {
        static_exit
    } else {
        static_exit.min(dynamic_exit)
    }
}

fn print_dynamic_tool_catalog(json: bool) {
    let catalog = integrations::dynamic::tool_catalog();

    if json {
        println!("{}", serde_json::to_string_pretty(&catalog).unwrap());
        return;
    }

    println!("{}", "Dynamic Analysis Tool Catalog".bright_cyan().bold());
    println!(
        "{}",
        "Use --dynamic-analysis --dynamic-tool <id> to run a local tool, or --dynamic-dry-run to inspect commands.".cyan()
    );
    println!();

    for tool in catalog {
        let command = tool.command.unwrap_or("service/API");
        println!(
            "{}  {} ({})",
            tool.id.bright_white().bold(),
            tool.name,
            tool.category
        );
        println!("    command: {command}");
        println!("    {}", tool.summary);
    }
}

fn print_dynamic_analysis_report(report: &integrations::dynamic::DynamicAnalysisReport) {
    println!("\n{}", "Dynamic Analysis Pipeline".bright_cyan().bold());
    println!("{} {}", "Target:".cyan(), report.target);
    if report.dry_run {
        println!(
            "{}",
            "Mode: dry-run (no external commands executed)".yellow()
        );
    }

    for run in &report.runs {
        let status = format!("{:?}", run.status);
        let status = match run.status {
            integrations::dynamic::DynamicRunStatus::Passed => status.green(),
            integrations::dynamic::DynamicRunStatus::Failed
            | integrations::dynamic::DynamicRunStatus::Error => status.red(),
            integrations::dynamic::DynamicRunStatus::Planned => status.cyan(),
            integrations::dynamic::DynamicRunStatus::Skipped
            | integrations::dynamic::DynamicRunStatus::RequiresConfiguration => status.yellow(),
        };

        println!(
            "  [{}] {} - {}",
            status,
            run.tool_name.bright_white(),
            run.message
        );

        if let Some(command) = &run.command {
            let args = if run.args.is_empty() {
                String::new()
            } else {
                format!(" {}", run.args.join(" "))
            };
            println!("      command: {command}{args}");
        }
    }

    println!(
        "{} {} planned, {} skipped/config-needed, {} failed",
        "Summary:".cyan(),
        report.planned_count(),
        report.skipped_count(),
        report.failed_count()
    );
}

/// Process a single file (either .sol or .json ABI).
/// Returns an exit code: 0 = clean, 1 = critical/high, 2 = medium, 3 = low/info, 10 = error.
fn process_file(args: &Args, ctx: &ScanContext, path: &PathBuf) -> i32 {
    let extension = path.extension().and_then(|e| e.to_str());

    match extension {
        Some("sol") => {
            let scanner = create_scanner(args, ctx);

            if args.audit {
                return scan_file_professional_audit(&scanner, path, args, ctx);
            } else if args.report {
                return scan_file_clean_report(&scanner, args, ctx, path);
            }

            // `--cache` used to be a directory-only feature, silently ignored for a
            // single file even though repeated single-file scans are the common
            // edit-rescan loop.
            let single_cache = if args.cache {
                let cache_dir = args
                    .cache_dir
                    .clone()
                    .unwrap_or_else(|| default_cache_dir(path));
                match scan_cache_context(args, std::slice::from_ref(path), &scanner) {
                    Ok(context) => {
                        let cache = cache::ScanCache::persistent_with_context(&cache_dir, &context);
                        cache.prune_expired();
                        Some(cache)
                    }
                    Err(error) => {
                        if !args.quiet {
                            eprintln!(
                                "{} Cache disabled: could not fingerprint analysis inputs: {}",
                                "Warning:".yellow(),
                                error
                            );
                        }
                        None
                    }
                }
            } else {
                None
            };

            // Scan once and reuse results for all output paths
            match scan_file_cached(&scanner, path, single_cache.as_ref()) {
                Ok(scan_result) => {
                    let compiler_info = scan_result.compiler_info;
                    let mut vulnerabilities = scan_result.vulnerabilities;

                    // Print compiler version info (text mode, non-quiet)
                    if !args.quiet && args.format == "text" {
                        print_compiler_info(&compiler_info);
                    }

                    // Slither correlation: merge findings if --slither-json is provided
                    if let Some(ref slither_path) = args.slither_json {
                        let mut one = vec![(path.clone(), std::mem::take(&mut vulnerabilities))];
                        merge_slither_findings(&mut one, slither_path, &ctx.root, args.quiet);
                        vulnerabilities = one.into_iter().flat_map(|(_, v)| v).collect();
                    }

                    // Apply policy before reporting filters, including severity.
                    let mut matched_overrides = std::collections::BTreeSet::new();
                    apply_filters(
                        &mut vulnerabilities,
                        args,
                        ctx,
                        path,
                        &mut matched_overrides,
                    );

                    // AI review (opt-in). Strictly additive: any failure leaves
                    // `vulnerabilities` exactly as the offline scanner produced it.
                    // Runs after the severity filters so hidden findings cost nothing,
                    // and before reporting so downgrades reach --fail-on.
                    if let Some(session) = build_ai_session(args) {
                        if let Ok(source) = std::fs::read_to_string(path) {
                            if !args.quiet {
                                let est = session.estimate_file(path, &source, &vulnerabilities);
                                eprintln!(
                                    "{} ~{} request(s), estimated ${:.4}",
                                    "AI:".cyan().bold(),
                                    est.requests,
                                    est.usd
                                );
                            }
                            let (reviewed, mut ai_report) = review_ai_file(
                                &session,
                                path,
                                &source,
                                vulnerabilities,
                                args,
                                ctx,
                                &mut matched_overrides,
                            );
                            vulnerabilities = reviewed;
                            if session.protocol_scope() {
                                let root = path.parent().unwrap_or_else(|| Path::new("."));
                                let mut one = vec![(path.clone(), vulnerabilities)];
                                let protocol = run_ai_protocol_pass(
                                    &session,
                                    root,
                                    std::slice::from_ref(path),
                                    &mut one,
                                    args,
                                    ctx,
                                    &mut matched_overrides,
                                );
                                ai_report.merge(protocol);
                                vulnerabilities = one.into_iter().flat_map(|(_, v)| v).collect();
                            }
                            session.finish();
                            print_ai_report(&ai_report, args.quiet);
                        }
                    }
                    report_override_usage(args, ctx, &matched_overrides);

                    // Generate Foundry PoC tests if requested
                    if args.foundry_correlate {
                        correlate_foundry_tests(&vulnerabilities, &ctx.root, args.quiet);
                    }
                    let mut poc_ok = true;
                    if args.generate_poc {
                        // Single-file mode used to pass the .sol file itself as the
                        // project root, so the PoC directory was `A.sol/test/poc` -
                        // ENOTDIR, swallowed, nothing written and nothing said.
                        poc_ok = generate_foundry_pocs(
                            &vulnerabilities,
                            &ctx.root,
                            &poc_output_dir(args),
                            args.quiet,
                        );
                    }

                    let dynamic_report = if dynamic_analysis_requested(args) {
                        match run_dynamic_analysis(path, args) {
                            Ok(report) => Some(report),
                            Err(e) => {
                                eprintln!("{} {}", "Dynamic analysis error:".red().bold(), e);
                                return EXIT_SCAN_ERROR;
                            }
                        }
                    } else {
                        None
                    };

                    // Export baseline if requested
                    if let Some(ref export_path) = args.export_baseline {
                        if let Err(e) = export_baseline(
                            &[(path.clone(), vulnerabilities.clone())],
                            export_path,
                            &ctx.root,
                            args.quiet,
                        ) {
                            eprintln!("{} {}", "Error:".red().bold(), e);
                            return EXIT_SCAN_ERROR;
                        }
                    }

                    // Build a reporter for both terminal output and report saving
                    let mut reporter = VulnerabilityReporter::new(&args.format);
                    reporter.set_scan_stats(1, ctx.input_errors.len());
                    reporter.set_show_fixes(args.show_fixes);
                    if let Some(ref info) = compiler_info {
                        reporter.set_compiler_info(path, info.clone());
                    }
                    let diff = if args.diff_output {
                        let one = [(path.clone(), vulnerabilities.clone())];
                        let diff = DiffReport::compute(&ctx.baseline, &one, &ctx.root);
                        diff.label(&mut reporter);
                        Some(diff)
                    } else {
                        None
                    };

                    // Output results based on format (single scan, no double-scan)
                    let mut machine_written = true;
                    if args.format == "json" {
                        let json_output = serde_json::json!({
                            "version": env!("CARGO_PKG_VERSION"),
                            "report_context": crate::reporting::ReportContext::current(),
                            "files_scanned": 1,
                            "files_discovered": 1,
                            "files_with_findings": usize::from(!vulnerabilities.is_empty()),
                            "files_errored": ctx.input_errors.len(),
                            "scan_complete": ctx.input_errors.is_empty(),
                            "errors": &ctx.input_errors,
                            "total_vulnerabilities": vulnerabilities.len(),
                            // Kept at the top level for backward compatibility; also
                            // inside `results[]`, where a directory scan carries it.
                            "compiler_info": compiler_info_to_json(&compiler_info),
                            "min_severity_filter": format!("{:?}", args.min_severity),
                            "results": [{
                                "file": path.to_string_lossy(),
                                "compiler_info": compiler_info_to_json(&compiler_info),
                                "vulnerabilities": crate::reporting::findings_json(&vulnerabilities),
                            }],
                            "diff": diff.as_ref().map(DiffReport::to_json),
                            "dynamic_analysis": dynamic_report.as_ref(),
                        });
                        machine_written = emit_machine_document(
                            args,
                            &serde_json::to_string_pretty(&json_output).unwrap_or_default(),
                        );
                    } else if args.format == "sarif" {
                        let sarif_results = vec![(path.clone(), vulnerabilities.clone())];
                        let sarif_report = SarifReport::with_scan_errors(
                            sarif_results,
                            env!("CARGO_PKG_VERSION"),
                            &sarif_scan_errors(&ctx.input_errors),
                        );
                        machine_written = emit_machine_document(
                            args,
                            &serde_json::to_string_pretty(&sarif_report).unwrap_or_default(),
                        );
                    } else {
                        // Only the text format renders through the reporter (terminal
                        // summary + Markdown file); machine formats serialise `results`
                        // directly, so the copies would be discarded.
                        //
                        // `--quiet` documents itself as "only show summary", so the
                        // per-finding block goes through the silent variant.
                        if args.quiet {
                            reporter.add_file_results_silent(path, vulnerabilities.clone());
                        } else {
                            reporter.add_file_results(path, vulnerabilities.clone());
                        }
                        if let Some(diff) = &diff {
                            print!("{}", diff.render());
                        }
                        reporter.print_summary();
                        if let Some(report) = &dynamic_report {
                            print_dynamic_analysis_report(report);
                        }
                    }

                    // Save the report file (`--output` honours `--format`)
                    if !save_report_file(args, &reporter, path, machine_written) {
                        return EXIT_SCAN_ERROR;
                    }
                    if !poc_ok {
                        return EXIT_SCAN_ERROR;
                    }

                    exit_code_for(
                        &vulnerabilities,
                        args,
                        &ctx.input_errors,
                        dynamic_report.as_ref(),
                    )
                }
                Err(error) => {
                    let mut errors = ctx.input_errors.clone();
                    errors.push(error);
                    report_scan_errors(&errors, 1, args.verbose);
                    // A machine-format consumer still gets a well-formed document that says
                    // what went wrong, instead of empty stdout it cannot parse.
                    emit_failed_scan_document(args, &errors, 1, 0);
                    EXIT_SCAN_ERROR
                }
            }
        }
        Some("json") if args.abi => scan_abi_file(path, args, ctx),
        Some("json") => {
            eprintln!(
                "{} Use --abi flag for JSON ABI files",
                "Error:".red().bold()
            );
            10
        }
        _ => {
            eprintln!(
                "{} Unsupported file type. Supported: .sol, .json (with --abi)",
                "Error:".red().bold()
            );
            10
        }
    }
}

/// Get list of modified .sol files from git diff.
///
/// `Repository::discover` rather than `open`: `--git-diff` used to work only when the
/// current directory *was* the repository root, which is not how anyone runs a scanner in
/// a monorepo. Paths come back relative to the scan target (as `walkdir` produces them in
/// a normal scan), so excludes and the JSON `file` field mean the same thing in both
/// modes, and untracked new `.sol` files are included — a brand-new contract is exactly
/// what a diff scan is for.
fn get_git_modified_files(repo_path: &PathBuf, base_ref: &str) -> Result<Vec<PathBuf>, String> {
    let repo = Repository::discover(repo_path)
        .map_err(|e| format!("Failed to open git repository: {e}"))?;

    // Get the HEAD tree
    let head = repo
        .head()
        .map_err(|e| format!("Failed to get HEAD: {e}"))?;
    let head_tree = head
        .peel_to_tree()
        .map_err(|e| format!("Failed to get HEAD tree: {e}"))?;

    // Get the base reference tree
    let base_obj = repo
        .revparse_single(base_ref)
        .map_err(|e| format!("Failed to resolve '{base_ref}': {e}"))?;
    let base_tree = base_obj
        .peel_to_tree()
        .map_err(|e| format!("Failed to get base tree: {e}"))?;

    // Create diff
    let mut diff_opts = DiffOptions::new();
    let diff = repo
        .diff_tree_to_tree(Some(&base_tree), Some(&head_tree), Some(&mut diff_opts))
        .map_err(|e| format!("Failed to create diff: {e}"))?;

    let mut modified_files = Vec::new();
    let workdir = repo
        .workdir()
        .ok_or_else(|| "Repository has no working directory".to_string())?;

    diff.foreach(
        &mut |delta, _progress| {
            // Only include modified or added files
            match delta.status() {
                Delta::Added | Delta::Modified => {
                    if let Some(new_file) = delta.new_file().path() {
                        if let Some(ext) = new_file.extension() {
                            if ext == "sol" {
                                let full_path = workdir.join(new_file);
                                if full_path.exists() {
                                    modified_files.push(full_path);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            true
        },
        None,
        None,
        None,
    )
    .map_err(|e| format!("Failed to process diff: {e}"))?;

    // Also check for unstaged changes
    let mut diff_opts_workdir = DiffOptions::new();
    let diff_workdir = repo
        .diff_tree_to_workdir_with_index(Some(&head_tree), Some(&mut diff_opts_workdir))
        .map_err(|e| format!("Failed to create workdir diff: {e}"))?;

    diff_workdir
        .foreach(
            &mut |delta, _progress| {
                match delta.status() {
                    Delta::Added | Delta::Modified => {
                        if let Some(new_file) = delta.new_file().path() {
                            if let Some(ext) = new_file.extension() {
                                if ext == "sol" {
                                    let full_path = workdir.join(new_file);
                                    if full_path.exists() && !modified_files.contains(&full_path) {
                                        modified_files.push(full_path);
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
                true
            },
            None,
            None,
            None,
        )
        .map_err(|e| format!("Failed to process workdir diff: {e}"))?;

    // Untracked files: a newly added contract is not in any diff until it is staged, so
    // `--git-diff` silently skipped exactly the files most likely to contain new bugs.
    let mut status_opts = git2::StatusOptions::new();
    status_opts
        .include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(false);
    if let Ok(statuses) = repo.statuses(Some(&mut status_opts)) {
        for entry in statuses.iter() {
            if !entry.status().is_wt_new() {
                continue;
            }
            let Ok(rel) = entry.path().map(Path::new) else {
                continue;
            };
            if rel.extension().is_none_or(|ext| ext != "sol") {
                continue;
            }
            let full_path = workdir.join(rel);
            if full_path.is_file() && !modified_files.contains(&full_path) {
                modified_files.push(full_path);
            }
        }
    }

    // Report paths the way a normal scan does: relative to the scan target when the file
    // lives under it. Absolute paths made `--exclude-pattern` and the JSON `file` field
    // differ between diff mode and a full scan.
    let target_root = repo_path
        .canonicalize()
        .unwrap_or_else(|_| repo_path.clone());
    let mut relocated = Vec::with_capacity(modified_files.len());
    for path in modified_files {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
        match canonical.strip_prefix(&target_root) {
            Ok(rel) => relocated.push(repo_path.join(rel)),
            // Outside the scanned directory: not part of this scan at all.
            Err(_) => continue,
        }
    }
    relocated.sort();
    relocated.dedup();
    Ok(relocated)
}

/// Build metadata and policy files that can change analysis without editing a `.sol`.
fn is_watch_configuration(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some(
            ".41swara.toml"
                | "foundry.toml"
                | "remappings.txt"
                | "hardhat.config.js"
                | "hardhat.config.ts"
                | "truffle-config.js"
                | "package.json"
                | "package-lock.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
        )
    )
}

/// Run watch mode - continuously monitor and rescan on file changes.
fn run_watch_mode(dir: &Path, args: &Args, ctx: &ScanContext) -> i32 {
    use std::time::{Duration, Instant};

    println!("{}", "\n🔍 Watch Mode Activated".bright_green().bold());
    println!("{} {}", "Monitoring directory:".green(), dir.display());
    println!("{}", "Press Ctrl+C to stop watching...".yellow());
    println!("{}", "━".repeat(60).blue());

    let (tx, rx) = channel();
    // `.expect()` on watcher setup turned "inotify limit reached" into a panic, reported as
    // "internal scanner error". It is an ordinary, explainable failure.
    let mut watcher = match notify::recommended_watcher(move |res: NotifyResult<Event>| {
        let _ = tx.send(res);
    }) {
        Ok(watcher) => watcher,
        Err(e) => {
            eprintln!(
                "{} cannot start the file watcher: {e}",
                "Error:".red().bold()
            );
            return EXIT_SCAN_ERROR;
        }
    };

    // Scanning `project/src` still resolves bases in `project/lib`. Watch the same
    // project root as the import resolver, while continuing to scan only `dir`.
    let watch_root = crate::inheritance::root_for(dir);
    if let Err(e) = watcher.watch(&watch_root, RecursiveMode::Recursive) {
        eprintln!(
            "{} cannot watch {}: {e}",
            "Error:".red().bold(),
            watch_root.display()
        );
        return EXIT_SCAN_ERROR;
    }

    // Watch the parent directory so atomic replacement of a policy file does not
    // detach its watch. Explicit policy/baseline paths may live outside the project.
    let mut policy_files = Vec::new();
    let policy_paths = args
        .config
        .clone()
        .or_else(|| config::ScanConfig::find_config(&args.path))
        .into_iter()
        .chain(args.baseline.iter().cloned());
    let mut extra_directories = std::collections::BTreeSet::new();
    for path in policy_paths {
        let path = match std::path::absolute(&path) {
            Ok(path) => path,
            Err(e) => {
                eprintln!(
                    "{} cannot watch {}: {e}",
                    "Error:".red().bold(),
                    path.display()
                );
                return EXIT_SCAN_ERROR;
            }
        };
        // Normalize the parent without requiring a baseline file to exist yet.
        let path = path
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
            .and_then(|parent| path.file_name().map(|name| parent.join(name)))
            .unwrap_or(path);
        if let Some(parent) = path.parent() {
            if !path.starts_with(&watch_root) && extra_directories.insert(parent.to_path_buf()) {
                if let Err(e) = watcher.watch(parent, RecursiveMode::NonRecursive) {
                    eprintln!(
                        "{} cannot watch {}: {e}",
                        "Error:".red().bold(),
                        parent.display()
                    );
                    return EXIT_SCAN_ERROR;
                }
            }
        }
        policy_files.push(path);
    }

    // Perform initial scan
    println!("\n{} Performing initial scan...", "→".bright_blue());
    let mut dependencies = perform_quick_scan(&create_scanner(args, ctx), dir, args, ctx);

    const DEBOUNCE: Duration = Duration::from_millis(400);
    loop {
        let first = match rx.recv() {
            Ok(event) => event,
            Err(e) => {
                eprintln!("{} Watch error: {}", "Error:".red().bold(), e);
                return EXIT_SCAN_ERROR;
            }
        };

        // Coalesce instead of dropping. The old debounce discarded every event that
        // arrived within 500ms of the last scan *and* set `last_scan` after the scan
        // finished, so edits made while a scan was running were never picked up.
        let mut touched: Vec<PathBuf> = Vec::new();
        let mut pending = vec![first];
        let mut settle_until = None;
        loop {
            for result in pending.drain(..) {
                let event = match result {
                    Ok(event) => event,
                    Err(error) => {
                        eprintln!(
                            "{} {error}; watch results are incomplete",
                            "Watch error:".red()
                        );
                        return EXIT_SCAN_ERROR;
                    }
                };
                if event.need_rescan() {
                    touched.push(watch_root.clone());
                    settle_until = Some(Instant::now() + DEBOUNCE);
                }
                if !matches!(
                    event.kind,
                    EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
                ) {
                    continue;
                }
                let structural_change = matches!(
                    event.kind,
                    EventKind::Create(_)
                        | EventKind::Remove(notify::event::RemoveKind::Folder)
                        | EventKind::Modify(notify::event::ModifyKind::Name(_))
                );
                for path in event.paths {
                    // Excluded files can still supply inherited modifiers and state.
                    // Removing/renaming a source or dependency also changes the result.
                    if structural_change
                        || path.is_dir()
                        || path.extension().is_some_and(|ext| ext == "sol")
                        || is_watch_configuration(&path)
                        || dependencies.contains(&path)
                        || policy_files.contains(&path)
                    {
                        settle_until = Some(Instant::now() + DEBOUNCE);
                        if !touched.contains(&path) {
                            touched.push(path);
                        }
                    }
                }
            }
            // Settle: editors that truncate-then-write briefly leave an empty file, which
            // scanned as "no findings". Only relevant changes extend this deadline:
            // logs and file-access events must not postpone a source rescan forever.
            let Some(deadline) = settle_until else {
                break;
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match rx.recv_timeout(remaining) {
                Ok(event) => pending.push(event),
                Err(_) => break,
            }
        }

        if touched.is_empty() {
            continue;
        }
        touched.sort();
        println!(
            "\n{} File changed: {}",
            "⟳".bright_cyan().bold(),
            touched
                .iter()
                .filter_map(|p| p.file_name())
                .map(|n| n.to_string_lossy())
                .collect::<Vec<_>>()
                .join(", ")
        );
        println!("{} Rescanning...", "→".bright_blue());
        let refreshed = match ScanContext::build(args, dir) {
            Ok(ctx) => ctx,
            Err(_) => {
                eprintln!(
                    "Scan incomplete: configuration could not be loaded; waiting for changes."
                );
                println!("{}", "━".repeat(60).blue());
                continue;
            }
        };
        // A scanner's inheritance/import caches describe ONE snapshot of the project.
        // Reusing it here kept old guard bodies and remappings after the file changed.
        // Rebuilding also replaces custom rules and filters when the policy changes.
        let scanner = create_scanner(args, &refreshed);
        // Keep deleted dependencies too, so recreating a non-.sol import is noticed.
        dependencies.extend(perform_quick_scan(&scanner, dir, args, &refreshed));
    }
}

/// Perform a quick scan for watch mode
fn perform_quick_scan(
    scanner: &ContractScanner,
    dir: &Path,
    args: &Args,
    ctx: &ScanContext,
) -> std::collections::BTreeSet<PathBuf> {
    // Honour the run's excludes, exactly like a normal scan.
    let mut discovery_errors = ctx.input_errors.clone();
    let mut excluded = 0usize;
    let sol_files: Vec<PathBuf> =
        discover_sol_files(dir, &ctx.exclude, &mut discovery_errors, &mut excluded);
    if sol_files.is_empty() {
        report_scan_errors(&discovery_errors, 0, args.verbose);
        if discovery_errors.is_empty() {
            println!("No Solidity files found");
        } else {
            println!("Scan incomplete: no files could be scanned");
        }
        println!("{}", "━".repeat(60).blue());
        return std::collections::BTreeSet::new();
    }

    let all_results: SharedResults<(PathBuf, Vec<Vulnerability>)> =
        Arc::new(Mutex::new(Vec::new()));
    let scan_errors = Mutex::new(discovery_errors);

    sol_files.par_iter().for_each(|file_path| {
        // Guarded: a panic inside the rayon pool would otherwise end the watch session.
        let scan_result = match scan_file_guarded(scanner, file_path) {
            Ok(scan_result) => scan_result,
            Err(error) => {
                scan_errors
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(error);
                return;
            }
        };
        {
            let mut vulns = scan_result.vulnerabilities;
            // The same reporting filters as a normal scan (confidence, SWC selection,
            // overrides, baseline, threat-model suppression), so a watch session and a
            // one-shot scan of the same tree agree.
            let mut matched = std::collections::BTreeSet::new();
            apply_filters(&mut vulns, args, ctx, file_path, &mut matched);
            if !vulns.is_empty() {
                all_results
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push((file_path.clone(), vulns));
            }
        }
    });

    let dependencies = sol_files
        .iter()
        .flat_map(|file| scanner.cache_dependency_paths(file))
        .collect();
    let results = all_results.lock().unwrap();
    let total_vulns: usize = results.iter().map(|(_, v)| v.len()).sum();
    let scan_errors = scan_errors.into_inner().unwrap_or_else(|p| p.into_inner());
    report_scan_errors(&scan_errors, sol_files.len(), args.verbose);

    if total_vulns == 0 {
        if scan_errors.is_empty() {
            println!("{} No vulnerabilities found", "✓".green().bold());
        } else {
            println!("Scan incomplete: no findings in the files that were scanned");
        }
    } else {
        println!(
            "{} {} vulnerabilities found",
            "⚠".yellow().bold(),
            total_vulns
        );

        // Show summary by severity
        let mut critical = 0;
        let mut high = 0;
        let mut medium = 0;
        let mut low = 0;
        let mut info = 0;

        for (_, vulns) in results.iter() {
            for vuln in vulns {
                match vuln.severity {
                    VulnerabilitySeverity::Critical => critical += 1,
                    VulnerabilitySeverity::High => high += 1,
                    VulnerabilitySeverity::Medium => medium += 1,
                    VulnerabilitySeverity::Low => low += 1,
                    VulnerabilitySeverity::Info => info += 1,
                }
            }
        }

        if critical > 0 {
            println!("  {} Critical: {}", "🚨".red(), critical);
        }
        if high > 0 {
            println!("  {} High: {}", "⚠".red(), high);
        }
        if medium > 0 {
            println!("  {} Medium: {}", "⚡".yellow(), medium);
        }
        if low > 0 {
            println!("  {} Low: {}", "💡".blue(), low);
        }
        if info > 0 {
            println!("  {} Info: {}", "ℹ".bright_blue(), info);
        }
    }

    println!("{}", "━".repeat(60).blue());
    dependencies
}

/// Collect the `.sol` files under `dir`, sorted, recording anything that could not be
/// inspected instead of dropping it silently (`filter_map(|e| e.ok())` used to hide
/// unreadable sub-directories, and symlinked sources were skipped without a word).
///
/// `excluded` counts the `.sol` files an exclude pattern skipped, so a scan that found
/// nothing can say *why* instead of reporting a silently empty, apparently clean run.
fn discover_sol_files(
    root: &Path,
    exclude_patterns: &[Pattern],
    errors: &mut Vec<FileScanError>,
    excluded: &mut usize,
) -> Vec<PathBuf> {
    let dir = root;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut symlinked: Vec<PathBuf> = Vec::new();

    for entry in WalkDir::new(dir) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                errors.push(FileScanError {
                    file: e
                        .path()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|| dir.to_string_lossy().to_string()),
                    kind: "unreadable",
                    error: format!("could not be traversed: {e}"),
                });
                continue;
            }
        };
        let path = entry.path();
        let is_sol = path.extension().is_some_and(|ext| ext == "sol");
        if !is_sol {
            continue;
        }
        if should_exclude_file(path, root, exclude_patterns) {
            *excluded += 1;
            continue;
        }
        if entry.file_type().is_file() {
            if let Ok(canonical) = std::fs::canonicalize(path) {
                seen.insert(canonical);
            }
            files.push(path.to_path_buf());
        } else if entry.file_type().is_symlink() {
            symlinked.push(path.to_path_buf());
        }
    }

    // A symlink to a regular source file is scanned (once); directory links are not
    // followed, which also rules out symlink loops.
    symlinked.sort();
    for link in symlinked {
        match std::fs::canonicalize(&link) {
            Ok(target) if target.is_file() => {
                if seen.insert(target) {
                    files.push(link);
                }
            }
            Ok(_) => {}
            Err(e) => eprintln!(
                "{} ignoring broken symlink {}: {}",
                "Warning:".yellow(),
                link.display(),
                e
            ),
        }
    }

    files.sort();
    files
}

/// Process a directory of Solidity files using parallel scanning with rayon.
/// Supports git-diff mode, watch mode, project analysis, audit reports, and normal scanning.
/// Returns exit code based on the highest severity finding discovered.
fn process_directory(args: &Args, ctx: &ScanContext, dir: &PathBuf) -> i32 {
    // Status messages must not pollute machine-readable output (json/sarif on stdout)
    if !args.quiet && args.format != "json" && args.format != "sarif" {
        println!("\n{} {}", "Scanning directory:".green(), dir.display());
    }

    // Handle special modes
    if args.project_analysis {
        return run_project_analysis(dir, args, ctx);
    }

    if args.audit {
        return scan_directory_professional_audit(dir, args, ctx);
    }

    if args.report {
        let scanner = create_scanner(args, ctx);
        return scan_directory_clean_report(&scanner, args, ctx, dir);
    }

    // Watch mode - continuous monitoring
    if args.watch {
        return run_watch_mode(dir, args, ctx);
    }

    let exclude_patterns = ctx.exclude.clone();

    // Collect .sol files
    let mut discovery_errors: Vec<FileScanError> = ctx.input_errors.clone();
    // `.sol` files an exclude pattern (the user's, or the built-in PoC directory) skipped.
    let mut files_excluded = 0usize;
    let sol_files: Vec<PathBuf> = if args.git_diff {
        // Git diff mode - only scan modified files
        match get_git_modified_files(dir, &args.git_branch) {
            Ok(files) => {
                let discovered = files.len();
                let files: Vec<PathBuf> = files
                    .into_iter()
                    .filter(|f| !should_exclude_file(f, &ctx.root, &exclude_patterns))
                    .collect();
                files_excluded = discovered - files.len();
                if !args.quiet && args.format != "json" && args.format != "sarif" {
                    println!(
                        "{} {} modified .sol files from git diff",
                        "Found".green(),
                        files.len()
                    );
                }
                files
            }
            Err(e) => {
                eprintln!("{} {}", "Git error:".red().bold(), e);
                eprintln!(
                    "{} Make sure you're in a git repository and the branch exists",
                    "Hint:".yellow()
                );
                // Not 1: that code means "critical/high findings". Nothing was scanned.
                let failure = FileScanError {
                    file: dir.to_string_lossy().to_string(),
                    kind: "unreadable",
                    error: format!("git diff failed: {e}"),
                };
                emit_failed_scan_document(args, &[failure], 0, 0);
                return EXIT_SCAN_ERROR;
            }
        }
    } else {
        // Normal mode - scan all files, applying exclude patterns
        discover_sol_files(
            dir,
            &exclude_patterns,
            &mut discovery_errors,
            &mut files_excluded,
        )
    };
    let compiler_infos: Arc<Mutex<std::collections::HashMap<PathBuf, parser::CompilerInfo>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));

    if sol_files.is_empty() {
        if !args.quiet {
            eprintln!("{}", "No .sol files found in directory".yellow());
            // An empty scan caused by an exclude pattern reported exactly like a clean
            // one; say which it was.
            if files_excluded > 0 {
                eprintln!(
                    "{} {} .sol file(s) matched an exclude pattern and were not scanned",
                    "Note:".yellow(),
                    files_excluded
                );
            }
        }
        report_scan_errors(&discovery_errors, discovery_errors.len(), args.verbose);
        // Machine formats always get a parseable document, even for "nothing to scan".
        let written = emit_failed_scan_document(
            args,
            &discovery_errors,
            discovery_errors.len(),
            files_excluded,
        );
        return if written && discovery_errors.is_empty() {
            0
        } else {
            EXIT_SCAN_ERROR
        };
    }

    if !args.quiet && args.format != "json" && args.format != "sarif" {
        println!(
            "{} {} Solidity files found",
            "Found".green(),
            sol_files.len()
        );
    }

    // Set up progress bar for directory scans
    let show_progress = !args.quiet && args.format == "text" && sol_files.len() > 1;
    let progress = if show_progress {
        let pb = ProgressBar::new(sol_files.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{bar:40.cyan/blue}] {pos}/{len} files ({eta})")
                .unwrap_or_else(|_| ProgressStyle::default_bar())
                .progress_chars("=>-"),
        );
        Some(pb)
    } else {
        None
    };

    // PARALLEL SCANNING with rayon
    let scanner = create_scanner(args, ctx);
    let all_results: SharedResults<(PathBuf, Vec<Vulnerability>)> =
        Arc::new(Mutex::new(Vec::new()));
    let scan_errors: SharedResults<FileScanError> = Arc::new(Mutex::new(discovery_errors));
    let progress_ref = progress.as_ref();

    // Initialize cache if --cache is enabled
    let scan_cache = if args.cache {
        let cache_dir = args
            .cache_dir
            .clone()
            .unwrap_or_else(|| default_cache_dir(dir));
        match scan_cache_context(args, &sol_files, &scanner) {
            Ok(context) => {
                let cache = cache::ScanCache::persistent_with_context(&cache_dir, &context);
                cache.prune_expired();
                if !args.quiet && args.format == "text" {
                    let stats = cache.stats();
                    if stats.total_entries > 0 {
                        eprintln!(
                            "{} Loaded {} cached entries",
                            "Cache:".cyan(),
                            stats.total_entries
                        );
                    }
                }
                Some(Arc::new(cache))
            }
            Err(error) => {
                if !args.quiet {
                    eprintln!(
                        "{} Cache disabled: could not fingerprint analysis inputs: {}",
                        "Warning:".yellow(),
                        error
                    );
                }
                None
            }
        }
    } else {
        None
    };
    let cache_ref = scan_cache.clone();
    let cache_hits = Arc::new(Mutex::new(0usize));
    let cache_hits_ref = cache_hits.clone();

    sol_files.par_iter().for_each(|file_path| {
        // Try cache hit first
        if let Some(ref cache) = cache_ref {
            if let Ok(content) = std::fs::read_to_string(file_path) {
                let path_str = file_path.to_string_lossy().to_string();
                if cache.is_cached(&path_str, &content) {
                    if let Some(vulns) = cache.get(&path_str) {
                        // The cache holds findings only; the compiler block is re-derived
                        // so a warm scan's document matches a cold one exactly.
                        if let Some(info) = compiler_info_of(&content) {
                            compiler_infos
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .insert(file_path.clone(), info);
                        }
                        if !vulns.is_empty() {
                            all_results.lock().unwrap().push((file_path.clone(), vulns));
                        }
                        *cache_hits_ref.lock().unwrap() += 1;
                        if let Some(pb) = progress_ref {
                            pb.inc(1);
                        }
                        return;
                    }
                }
            }
        }

        match scan_file_guarded(&scanner, file_path) {
            Ok(scan_result) => {
                let vulns = scan_result.vulnerabilities;
                if let Some(info) = scan_result.compiler_info {
                    compiler_infos
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .insert(file_path.clone(), info);
                }

                // Store in cache before filtering
                if let Some(ref cache) = cache_ref {
                    if let Ok(content) = std::fs::read_to_string(file_path) {
                        let path_str = file_path.to_string_lossy().to_string();
                        cache.put(&path_str, &content, &vulns);
                    }
                }

                if !vulns.is_empty() {
                    all_results.lock().unwrap().push((file_path.clone(), vulns));
                }
            }
            Err(error) => {
                // Reported after the parallel phase (sorted), not from inside it: the old
                // code only printed these under --verbose, so a skipped file was invisible.
                scan_errors
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(error);
            }
        }
        if let Some(pb) = progress_ref {
            pb.inc(1);
        }
    });

    // Show cache stats
    if args.cache && !args.quiet && args.format == "text" {
        let hits = *cache_hits.lock().unwrap();
        if hits > 0 {
            eprintln!(
                "{} {} cache hits, {} files scanned",
                "Cache:".cyan(),
                hits,
                sol_files.len() - hits
            );
        }
    }

    if let Some(pb) = progress {
        pb.finish_and_clear();
    }

    // Files that were discovered but not analysed, in a stable order.
    let mut scan_errors: Vec<FileScanError> = scan_errors
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    scan_errors.sort_by(|a, b| a.file.cmp(&b.file).then_with(|| a.error.cmp(&b.error)));
    report_scan_errors(&scan_errors, sol_files.len(), args.verbose);
    // Only errors that belong to a discovered source file reduce the scanned count
    // (traversal errors for unreadable directories are not files we would have scanned).
    let failed_files = scan_errors
        .iter()
        .filter(|e| sol_files.iter().any(|f| f.to_string_lossy() == e.file))
        .count();
    let files_scanned = sol_files.len().saturating_sub(failed_files);

    // Apply CLI filters (confidence, SWC, baseline) to all results
    let mut results: Vec<(PathBuf, Vec<Vulnerability>)> = match Arc::try_unwrap(all_results) {
        Ok(mutex) => mutex
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        Err(arc) => arc
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone(),
    };
    // Deterministic output: rayon completes files in arbitrary order, so files are sorted
    // by path here (findings inside a file keep the scanner's risk-ranked order).
    results.sort_by(|(left, _), (right, _)| left.cmp(right));

    // Slither correlation: merge findings if --slither-json is provided
    if let Some(ref slither_path) = args.slither_json {
        merge_slither_findings(&mut results, slither_path, &ctx.root, args.quiet);
        results.sort_by(|(left, _), (right, _)| left.cmp(right));
    }

    let mut matched_overrides = std::collections::BTreeSet::new();
    for (path, vulns) in &mut results {
        apply_filters(vulns, args, ctx, path, &mut matched_overrides);
    }
    // AI review (opt-in). One session for the whole scan, so the spend cap and the
    // verdict cache are shared across every file.
    if let Some(session) = build_ai_session(args) {
        let mut ai_report = AiReport::default();
        for (path, vulns) in &mut results {
            let Ok(source) = std::fs::read_to_string(&path) else {
                continue;
            };
            let (reviewed, report) = review_ai_file(
                &session,
                path,
                &source,
                std::mem::take(vulns),
                args,
                ctx,
                &mut matched_overrides,
            );
            *vulns = reviewed;
            ai_report.merge(report);
        }
        // Protocol scope: one deep pass over every scanned file, after verification, so
        // the hunter's "already reported" list is the verified static set.
        if session.protocol_scope() {
            let scanned: Vec<PathBuf> = sol_files
                .iter()
                .filter(|f| !scan_errors.iter().any(|e| e.file == f.to_string_lossy()))
                .cloned()
                .collect();
            let protocol = run_ai_protocol_pass(
                &session,
                dir,
                &scanned,
                &mut results,
                args,
                ctx,
                &mut matched_overrides,
            );
            ai_report.merge(protocol);
        }
        session.finish();
        print_ai_report(&ai_report, args.quiet);
    }
    report_override_usage(args, ctx, &matched_overrides);

    // Remove files that ended up with no findings after filtering
    results.retain(|(_, vulns)| !vulns.is_empty());

    if args.foundry_correlate {
        let all_vulns: Vec<Vulnerability> = results.iter().flat_map(|(_, vs)| vs.clone()).collect();
        correlate_foundry_tests(&all_vulns, dir, args.quiet);
    }

    // Generate Foundry PoC tests if requested
    let mut poc_ok = true;
    if args.generate_poc {
        let all_vulns: Vec<Vulnerability> = results.iter().flat_map(|(_, vs)| vs.clone()).collect();
        poc_ok = generate_foundry_pocs(&all_vulns, dir, &poc_output_dir(args), args.quiet);
    }

    let dynamic_report = if dynamic_analysis_requested(args) {
        match run_dynamic_analysis(dir, args) {
            Ok(report) => Some(report),
            Err(e) => {
                eprintln!("{} {}", "Dynamic analysis error:".red().bold(), e);
                return EXIT_SCAN_ERROR;
            }
        }
    } else {
        None
    };

    let total_vulns: usize = results.iter().map(|(_, v)| v.len()).sum();

    // Export baseline if requested
    if let Some(ref export_path) = args.export_baseline {
        if let Err(e) = export_baseline(&results, export_path, &ctx.root, args.quiet) {
            eprintln!("{} {}", "Error:".red().bold(), e);
            return EXIT_SCAN_ERROR;
        }
    }

    let compiler_infos = compiler_infos
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();

    // Build a reporter for the text format (terminal output and the Markdown save).
    // Machine formats serialise `results` directly and never read the reporter, so the
    // per-file copies are only made for text.
    let mut reporter = VulnerabilityReporter::new("text");
    reporter.set_scan_stats(files_scanned, scan_errors.len());
    reporter.set_show_fixes(args.show_fixes);
    let diff = if args.diff_output {
        let diff = DiffReport::compute(&ctx.baseline, &results, &ctx.root);
        diff.label(&mut reporter);
        Some(diff)
    } else {
        None
    };
    if args.format == "text" {
        // File-level findings repeated across files (pragma-level) print once, grouped.
        reporter.add_directory_results(&results, args.quiet);
    }

    // Generate terminal output
    let mut machine_written = true;
    if args.format == "json" {
        let json_output = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "report_context": crate::reporting::ReportContext::current(),
            // Files actually analysed (cache hits included). `results` lists only the files
            // that have findings, so `files_scanned - files_with_findings` files were clean.
            "files_scanned": files_scanned,
            "files_discovered": sol_files.len(),
            // Skipped on purpose by an exclude pattern (the user's, or the built-in
            // `41swara-poc` artefact directory).
            "files_excluded": files_excluded,
            "files_with_findings": results.len(),
            "files_errored": scan_errors.len(),
            "scan_complete": scan_errors.is_empty(),
            "errors": &scan_errors,
            "total_vulnerabilities": total_vulns,
            "min_severity_filter": format!("{:?}", args.min_severity),
            "dynamic_analysis": dynamic_report.as_ref(),
            "diff": diff.as_ref().map(DiffReport::to_json),
            "results": results.iter().map(|(path, vulns)| {
                serde_json::json!({
                    "file": path.to_string_lossy(),
                    // Per-file compiler info: a directory scan used to omit it entirely,
                    // so the same finding carried version context in single-file mode and
                    // none in a project scan.
                    "compiler_info": compiler_info_to_json(&compiler_infos.get(path).cloned()),
                    "vulnerabilities": crate::reporting::findings_json(vulns),
                })
            }).collect::<Vec<_>>(),
        });
        machine_written = emit_machine_document(
            args,
            &serde_json::to_string_pretty(&json_output).unwrap_or_default(),
        );
    } else if args.format == "sarif" {
        let sarif_results: Vec<(PathBuf, Vec<Vulnerability>)> = results
            .iter()
            .map(|(path, vulns)| (path.clone(), vulns.clone()))
            .collect();
        let sarif_report = SarifReport::with_scan_errors(
            sarif_results,
            env!("CARGO_PKG_VERSION"),
            &sarif_scan_errors(&scan_errors),
        );
        machine_written = emit_machine_document(
            args,
            &serde_json::to_string_pretty(&sarif_report).unwrap_or_default(),
        );
    } else {
        if let Some(diff) = &diff {
            print!("{}", diff.render());
        }
        reporter.print_summary();
        if let Some(report) = &dynamic_report {
            print_dynamic_analysis_report(report);
        }
    }

    // Save the report file (`--output` honours `--format`)
    if !args.watch && !save_report_file(args, &reporter, dir, machine_written) {
        return EXIT_SCAN_ERROR;
    }
    if !poc_ok {
        return EXIT_SCAN_ERROR;
    }

    let all_findings: Vec<Vulnerability> = results.iter().flat_map(|(_, v)| v.clone()).collect();
    exit_code_for(&all_findings, args, &scan_errors, dynamic_report.as_ref())
}

/// Convert severity to exit code (lower is more severe)
fn severity_to_exit_code(severity: &VulnerabilitySeverity) -> i32 {
    match severity {
        VulnerabilitySeverity::Critical | VulnerabilitySeverity::High => 1,
        VulnerabilitySeverity::Medium => 2,
        VulnerabilitySeverity::Low | VulnerabilitySeverity::Info => 3,
    }
}

/// Print compiler version information to the terminal.
fn print_compiler_info(compiler_info: &Option<parser::CompilerInfo>) {
    use parser::VersionAge;

    match compiler_info {
        Some(info) => {
            let version_color = match info.age {
                VersionAge::Current => "green",
                VersionAge::Recent => "cyan",
                VersionAge::Aging => "yellow",
                VersionAge::Outdated => "red",
                VersionAge::Critical => "bright red",
            };

            let age_icon = match info.age {
                VersionAge::Current => "✅",
                VersionAge::Recent => "🟢",
                VersionAge::Aging => "🟡",
                VersionAge::Outdated => "🟠",
                VersionAge::Critical => "🔴",
            };

            println!("\n{}", "📋 COMPILER VERSION ANALYSIS".bright_cyan().bold());
            println!("{}", "━".repeat(55).bright_cyan());

            println!(
                "  {} {}: {}",
                "📄".bright_white(),
                "Pragma".bright_white().bold(),
                info.pragma_raw.bright_white()
            );

            let version_display = format!("Solidity {}", info.version_string);
            let colored_version = match version_color {
                "green" => version_display.bright_green().bold(),
                "cyan" => version_display.bright_cyan().bold(),
                "yellow" => version_display.bright_yellow().bold(),
                "red" => version_display.bright_red().bold(),
                _ => version_display.bright_red().bold(),
            };
            println!(
                "  {} {}: {}",
                "🔧".bright_white(),
                "Version".bright_white().bold(),
                colored_version
            );

            println!(
                "  {} {}: {}",
                "📌".bright_white(),
                "Constraint".bright_white().bold(),
                format!("{}", info.constraint).bright_white()
            );

            println!(
                "  {} {}: {} {}",
                age_icon,
                "Status".bright_white().bold(),
                format!("{}", info.age).color(version_color).bold(),
                if info.known_cves > 0 {
                    format!(
                        "({} known compiler advisor{})",
                        info.known_cves,
                        if info.known_cves > 1 { "ies" } else { "y" }
                    )
                    .bright_yellow()
                    .to_string()
                } else {
                    "".to_string()
                }
            );

            if info.is_floating {
                println!(
                    "  {} {}: {}",
                    "⚠️ ".bright_yellow(),
                    "Warning".bright_yellow().bold(),
                    "Floating pragma - different compiler versions may produce different bytecode"
                        .bright_yellow()
                );
            }

            // EVM features summary
            let mut features = Vec::new();
            if info.evm_features.overflow_protection {
                features.push("overflow-safe");
            }
            if info.evm_features.custom_errors {
                features.push("custom-errors");
            }
            if info.evm_features.push0_opcode {
                features.push("PUSH0");
            }
            if info.evm_features.transient_storage {
                features.push("transient-storage");
            }
            if !info.evm_features.overflow_protection {
                features.push("NO-overflow-protection");
            }

            println!(
                "  {} {}: {}",
                "⚡".bright_white(),
                "EVM Features".bright_white().bold(),
                features.join(", ").bright_white()
            );

            if info.upgrade_recommended {
                println!(
                    "  {} {}: Upgrade to Solidity {} for latest security fixes",
                    "💡".bright_green(),
                    "Recommendation".bright_green().bold(),
                    info.latest_recommended.bright_green().bold()
                );
            }

            println!("{}", "━".repeat(55).bright_cyan());
        }
        None => {
            println!("\n{}", "📋 COMPILER VERSION ANALYSIS".bright_cyan().bold());
            println!("{}", "━".repeat(55).bright_cyan());
            println!(
                "  {} No pragma solidity statement found",
                "⚠️ ".bright_yellow()
            );
            println!(
                "  {} Add a pragma statement to enable version-specific analysis",
                "💡".bright_green()
            );
            println!("{}", "━".repeat(55).bright_cyan());
        }
    }
}

/// Convert CompilerInfo to a JSON value for structured output.
fn compiler_info_to_json(compiler_info: &Option<parser::CompilerInfo>) -> serde_json::Value {
    match compiler_info {
        Some(info) => serde_json::json!({
            "pragma": info.pragma_raw,
            "version": info.version_string,
            "major": info.major,
            "minor": info.minor,
            "patch": info.patch,
            "constraint": format!("{}", info.constraint),
            "is_floating": info.is_floating,
            "version_is_exact": info.version_is_exact,
            "advisory_database_date": info.advisory_database_date,
            "age": format!("{}", info.age),
            "latest_recommended": info.latest_recommended,
            "upgrade_recommended": info.upgrade_recommended,
            "known_cves": info.known_cves,
            "known_compiler_advisories": info.known_cves,
            "security_note": info.security_note,
            "evm_features": {
                "overflow_protection": info.evm_features.overflow_protection,
                "try_catch": info.evm_features.try_catch,
                "custom_errors": info.evm_features.custom_errors,
                "push0_opcode": info.evm_features.push0_opcode,
                "transient_storage": info.evm_features.transient_storage,
                "immutable_vars": info.evm_features.immutable_vars,
            }
        }),
        None => serde_json::json!(null),
    }
}

/// Run cross-file project-wide analysis for inter-contract vulnerabilities.
///
/// Returns a real exit code: the analysis reports Critical findings like any other mode,
/// and used to return 0 unconditionally.
fn run_project_analysis(dir: &Path, args: &Args, ctx: &ScanContext) -> i32 {
    use crate::project_scanner::ProjectScanner;

    let mut project_scanner =
        ProjectScanner::with_scanner(dir.to_path_buf(), create_scanner(args, ctx))
            .with_options(ctx.exclude.clone(), args.quiet);
    // The same reporting filters as an ordinary scan, so `--min-severity`,
    // `--include-swc`, the baseline and `[[overrides]]` mean the same thing here.
    //
    // They run INSIDE the analysis, between the file scan and the phases derived from it.
    // Applied afterwards -- to a clone that fed only the exit code, with the report already
    // rendered -- they changed nothing a reader sees: `--project-analysis --min-severity
    // critical` printed every Low and Info it had found, and the hotspots, risk score and
    // critical paths were computed over findings the same command had excluded.
    let mut matched_overrides = std::collections::BTreeSet::new();
    let result = match project_scanner.scan_project_with(|path, vulns| {
        apply_filters(vulns, args, ctx, path, &mut matched_overrides);
    }) {
        Ok(result) => result,
        Err(e) => {
            eprintln!("{} during project analysis: {}", "Error".red(), e);
            return EXIT_SCAN_ERROR; // not 1: that means "critical/high findings"
        }
    };

    let document = format!(
        "{}{}",
        scan_error_report_notice(&ctx.input_errors),
        project_scanner.render_analysis_report(&result)
    );
    if !emit_text_document(args, &document) {
        return EXIT_SCAN_ERROR;
    }

    let findings = project_scanner.findings_by_file();
    report_override_usage(args, ctx, &matched_overrides);

    let skipped: Vec<FileScanError> = result
        .skipped_files
        .iter()
        .map(|file| FileScanError {
            file: file.to_string_lossy().to_string(),
            kind: "unreadable",
            error: "not analysed during project analysis".to_string(),
        })
        .collect();
    let mut skipped = skipped;
    skipped.extend(ctx.input_errors.iter().cloned());
    let all: Vec<Vulnerability> = findings.into_iter().flat_map(|(_, v)| v).collect();
    exit_code_for(&all, args, &skipped, None)
}

/// Generate a clean markdown-style report for a single file.
fn scan_file_clean_report(
    scanner: &ContractScanner,
    args: &Args,
    ctx: &ScanContext,
    path: &Path,
) -> i32 {
    // `scan_file` + `process::exit` here skipped the cache `Drop` and the outer
    // `catch_unwind`; the guarded call returns an error instead.
    let scan_result = match scan_file_guarded(scanner, path) {
        Ok(result) => result,
        Err(error) => {
            report_scan_errors(std::slice::from_ref(&error), 1, args.verbose);
            return EXIT_SCAN_ERROR;
        }
    };

    let mut vulnerabilities = scan_result.vulnerabilities;
    let mut matched_overrides = std::collections::BTreeSet::new();
    apply_filters(
        &mut vulnerabilities,
        args,
        ctx,
        path,
        &mut matched_overrides,
    );
    report_override_usage(args, ctx, &matched_overrides);

    let mut reporter = VulnerabilityReporter::new("text");
    reporter.set_show_fixes(args.show_fixes);
    let document = format!(
        "{}{}",
        scan_error_report_notice(&ctx.input_errors),
        reporter.render_clean_report(path, &vulnerabilities)
    );
    if !emit_text_document(args, &document) {
        return EXIT_SCAN_ERROR;
    }
    exit_code_for(&vulnerabilities, args, &ctx.input_errors, None)
}

/// Generate a professional security audit report for a single file with auditor metadata.
fn scan_file_professional_audit(
    scanner: &ContractScanner,
    path: &Path,
    args: &Args,
    ctx: &ScanContext,
) -> i32 {
    let scan_result = match scan_file_guarded(scanner, path) {
        Ok(result) => result,
        Err(error) => {
            report_scan_errors(std::slice::from_ref(&error), 1, args.verbose);
            return EXIT_SCAN_ERROR;
        }
    };

    let mut vulnerabilities = scan_result.vulnerabilities;
    let mut matched_overrides = std::collections::BTreeSet::new();
    apply_filters(
        &mut vulnerabilities,
        args,
        ctx,
        path,
        &mut matched_overrides,
    );
    report_override_usage(args, ctx, &matched_overrides);

    let mut professional_reporter = ProfessionalReporter::new(audit_info(args));
    professional_reporter.add_vulnerabilities(vulnerabilities.clone(), &path.to_string_lossy());
    let document = format!(
        "{}{}",
        scan_error_report_notice(&ctx.input_errors),
        professional_reporter.generate_professional_report()
    );
    if !emit_text_document(args, &document) {
        return EXIT_SCAN_ERROR;
    }
    exit_code_for(&vulnerabilities, args, &ctx.input_errors, None)
}

/// Audit metadata shared by the single-file and directory audit paths.
fn audit_info(args: &Args) -> AuditInfo {
    let project_name = args.project.as_deref().unwrap_or("Smart Contract Project");
    let sponsor = args.sponsor.as_deref().unwrap_or("Unknown Sponsor");
    let today = jiff::Timestamp::now().strftime("%B %d, %Y").to_string();
    AuditInfo {
        project_name: format!("{} - Security Analysis", project_name),
        sponsor: sponsor.to_string(),
        auditor: "41Swara automated scanner".to_string(),
        start_date: today.clone(),
        end_date: today,
        repository_url: None,
        commit_hash: None,
    }
}

/// Generate a professional audit report scanning all .sol files in a directory.
/// Uses parallel scanning with rayon for performance, then assembles the report sequentially.
fn scan_directory_professional_audit(dir: &Path, args: &Args, ctx: &ScanContext) -> i32 {
    let scanner = create_scanner(args, ctx);

    if !args.quiet {
        eprintln!("\n{} {}", "Scanning for audit:".green(), dir.display());
    }

    let mut discovery_errors = ctx.input_errors.clone();
    let mut excluded = 0;
    let sol_files = discover_sol_files(dir, &ctx.exclude, &mut discovery_errors, &mut excluded);

    if !args.quiet {
        eprintln!(
            "{} {} Solidity files found",
            "Found".green(),
            sol_files.len()
        );
    }

    // Progress bar for audit scanning
    let show_progress = !args.quiet && sol_files.len() > 1;
    let progress = if show_progress {
        let pb = ProgressBar::new(sol_files.len() as u64);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{bar:40.cyan/blue}] {pos}/{len} files ({eta})")
                .unwrap_or_else(|_| ProgressStyle::default_bar())
                .progress_chars("=>-"),
        );
        Some(pb)
    } else {
        None
    };

    // Parallel scan: collect (path, vulnerabilities) pairs
    let audit_results: SharedResults<(PathBuf, Vec<Vulnerability>)> =
        Arc::new(Mutex::new(Vec::new()));
    let audit_errors: SharedResults<FileScanError> = Arc::new(Mutex::new(discovery_errors));
    let progress_ref = progress.as_ref();

    sol_files.par_iter().for_each(|path| {
        match scan_file_guarded(&scanner, path) {
            Ok(scan_result) => {
                audit_results
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push((path.clone(), scan_result.vulnerabilities));
            }
            Err(e) => {
                audit_errors
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push(e);
            }
        }
        if let Some(pb) = progress_ref {
            pb.inc(1);
        }
    });

    if let Some(pb) = progress {
        pb.finish_and_clear();
    }

    let mut audit_errors = audit_errors
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    audit_errors.sort_by(|a, b| a.file.cmp(&b.file));
    report_scan_errors(&audit_errors, sol_files.len(), args.verbose);

    // One reporter for the whole audit, so finding ids are unique across files.
    let mut professional_reporter = ProfessionalReporter::new(audit_info(args));

    // Files finish in arbitrary order under rayon; sort so finding numbering (H-01, ...)
    // and section order are identical from run to run.
    let mut results = audit_results
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    results.sort_by(|a, b| a.0.cmp(&b.0));

    // The audit used to render the raw scan results: `--min-severity`, `--include-swc`,
    // the baseline, `[[overrides]]` and the threat-model suppression were all ignored.
    let mut matched_overrides = std::collections::BTreeSet::new();
    for (path, vulns) in &mut results {
        apply_filters(vulns, args, ctx, path, &mut matched_overrides);
    }
    report_override_usage(args, ctx, &matched_overrides);

    for (path, vulnerabilities) in results.iter() {
        let relative = relative_display(dir, path);
        professional_reporter.add_vulnerabilities(vulnerabilities.clone(), &relative);
    }

    let document = format!(
        "{}{}",
        scan_error_report_notice(&audit_errors),
        professional_reporter.generate_professional_report()
    );
    if !emit_text_document(args, &document) {
        return EXIT_SCAN_ERROR;
    }

    let all: Vec<Vulnerability> = results.into_iter().flat_map(|(_, v)| v).collect();
    exit_code_for(&all, args, &audit_errors, None)
}

/// Keep incomplete input visible inside saved reports, even when stdout/stderr
/// and the process exit status are no longer available to the report's reader.
fn scan_error_report_notice(errors: &[FileScanError]) -> String {
    use std::fmt::Write as _;
    if errors.is_empty() {
        return String::new();
    }
    let mut notice = format!(
        "> **Scan incomplete**: {} input or source error(s). Results cover only successfully analyzed inputs.\n\n",
        errors.len()
    );
    for error in errors {
        let _ = writeln!(
            notice,
            "- `{}` [{}]: {}",
            error.file, error.kind, error.error
        );
    }
    notice.push('\n');
    notice
}

/// Generate a combined clean markdown report for all .sol files in a directory.
fn scan_directory_clean_report(
    scanner: &ContractScanner,
    args: &Args,
    ctx: &ScanContext,
    dir: &PathBuf,
) -> i32 {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    if !args.quiet {
        eprintln!("\n{} {}", "Generating report for:".green(), dir.display());
    }

    let mut not_scanned = ctx.input_errors.clone();
    let mut excluded = 0;
    let sol_files = discover_sol_files(dir, &ctx.exclude, &mut not_scanned, &mut excluded);

    // Ordered by path: a HashMap made the section order of this report differ between runs.
    let mut all_vulnerabilities: BTreeMap<PathBuf, Vec<Vulnerability>> = BTreeMap::new();
    for path in &sol_files {
        match scan_file_guarded(scanner, path) {
            Ok(scan_result) => {
                all_vulnerabilities.insert(path.clone(), scan_result.vulnerabilities);
            }
            // Used to be dropped without a word while still counted as "scanned".
            Err(error) => not_scanned.push(error),
        }
    }
    not_scanned.sort_by(|a, b| a.file.cmp(&b.file));
    report_scan_errors(&not_scanned, sol_files.len(), true);

    // Same reporting filters as an ordinary scan.
    let mut matched_overrides = std::collections::BTreeSet::new();
    for (path, vulns) in all_vulnerabilities.iter_mut() {
        apply_filters(vulns, args, ctx, path, &mut matched_overrides);
    }
    report_override_usage(args, ctx, &matched_overrides);

    let mut reporter = VulnerabilityReporter::new("text");
    reporter.set_show_fixes(args.show_fixes);

    let mut document = String::new();
    let _ = writeln!(document, "# Smart Contract Vulnerability Report\n");
    document.push_str(&scan_error_report_notice(&not_scanned));
    let _ = writeln!(document, "**Directory**: `{}`", dir.display());
    let _ = writeln!(document, "**Files scanned**: {}", all_vulnerabilities.len());
    let _ = writeln!(
        document,
        "**Date**: {}\n",
        jiff::Timestamp::now().strftime("%Y-%m-%d %H:%M:%S UTC")
    );

    let total_vulns: usize = all_vulnerabilities.values().map(|v| v.len()).sum();
    let _ = writeln!(document, "**Total vulnerabilities**: {total_vulns}\n");

    for (file_path, vulnerabilities) in &all_vulnerabilities {
        if !vulnerabilities.is_empty() {
            let relative_path = file_path.strip_prefix(dir).unwrap_or(file_path);
            let _ = writeln!(document, "## {}\n", relative_path.display());
            document.push_str(&reporter.render_clean_report(file_path, vulnerabilities));
            document.push('\n');
        }
    }

    if !emit_text_document(args, &document) {
        return EXIT_SCAN_ERROR;
    }

    let all: Vec<Vulnerability> = all_vulnerabilities.into_values().flatten().collect();
    exit_code_for(&all, args, &not_scanned, None)
}

/// Scan an ABI JSON file for interface-level security issues. Returns the process exit code: 0, 1 when `--fail-on` matches a
/// finding, `EXIT_SCAN_ERROR` when the ABI cannot be read or parsed (this used to be
/// `exit(1)`, indistinguishable from "critical findings").
fn scan_abi_file(path: &PathBuf, args: &Args, ctx: &ScanContext) -> i32 {
    // Status lines belong to the text format only; with json/sarif they preceded the
    // document on stdout and made it unparseable.
    let chatty = !machine_format(args) && !args.quiet;
    if chatty {
        println!("\n{} {}", "Scanning ABI:".green(), path.display());
    }

    // The scanner's own verbose output also goes to stdout.
    let abi_scanner = ABIScanner::new(args.verbose && !machine_format(args));

    let abi_content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) => {
            eprintln!("{} Failed to read file: {}", "Error:".red().bold(), e);
            let mut errors = ctx.input_errors.clone();
            errors.push(FileScanError {
                file: path.to_string_lossy().to_string(),
                kind: "unreadable",
                error: format!("Failed to read ABI file: {e}"),
            });
            emit_failed_scan_document(args, &errors, 1, 0);
            return EXIT_SCAN_ERROR;
        }
    };
    let analysis = match abi_scanner.parse_abi(&abi_content) {
        Ok(analysis) => analysis,
        Err(e) => {
            eprintln!("{} Failed to parse ABI: {}", "Error:".red().bold(), e);
            let mut errors = ctx.input_errors.clone();
            errors.push(FileScanError {
                file: path.to_string_lossy().to_string(),
                kind: "parse",
                error: format!("Failed to parse ABI: {e}"),
            });
            emit_failed_scan_document(args, &errors, 1, 0);
            return EXIT_SCAN_ERROR;
        }
    };
    if chatty {
        println!(
            "{} {} functions, {} events",
            "Parsed:".green(),
            analysis.functions.len(),
            analysis.events.len()
        );
    }

    let mut vulnerabilities = abi_scanner.scan_abi(&analysis);
    let mut matched_overrides = std::collections::BTreeSet::new();
    apply_filters(
        &mut vulnerabilities,
        args,
        ctx,
        path,
        &mut matched_overrides,
    );
    report_override_usage(args, ctx, &matched_overrides);

    let written = if args.format == "json" {
        // The same envelope as a source scan, instead of a bare array: a consumer had no
        // way to tell "no findings" from "the scan never ran".
        let json_output = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "report_context": crate::reporting::ReportContext::current(),
            "files_scanned": 1,
            "files_discovered": 1,
            "files_with_findings": usize::from(!vulnerabilities.is_empty()),
            "files_errored": ctx.input_errors.len(),
            "scan_complete": ctx.input_errors.is_empty(),
            "errors": &ctx.input_errors,
            "total_vulnerabilities": vulnerabilities.len(),
            "min_severity_filter": format!("{:?}", args.min_severity),
            "abi": {
                "contract_type": format!("{:?}", analysis.contract_type),
                "functions": analysis.functions.len(),
                "events": analysis.events.len(),
                "security_score": analysis.security_score,
            },
            "results": [{
                "file": path.to_string_lossy(),
                "vulnerabilities": crate::reporting::findings_json(&vulnerabilities),
            }],
        });
        emit_machine_document(
            args,
            &serde_json::to_string_pretty(&json_output).unwrap_or_default(),
        )
    } else if args.format == "sarif" {
        let sarif_results = vec![(path.clone(), vulnerabilities.clone())];
        let sarif_report = SarifReport::with_scan_errors(
            sarif_results,
            env!("CARGO_PKG_VERSION"),
            &sarif_scan_errors(&ctx.input_errors),
        );
        emit_machine_document(
            args,
            &serde_json::to_string_pretty(&sarif_report).unwrap_or_default(),
        )
    } else {
        emit_text_document(
            args,
            &format!(
                "{}{}",
                scan_error_report_notice(&ctx.input_errors),
                render_abi_vulnerabilities(&vulnerabilities, path)
            ),
        )
    };

    if !written {
        return EXIT_SCAN_ERROR;
    }
    // An ABI full of Critical findings used to exit 0 unless `--fail-on` was given.
    exit_code_for(&vulnerabilities, args, &ctx.input_errors, None)
}

/// Render ABI analysis results grouped by vulnerability category (so `-o` can take them).
fn render_abi_vulnerabilities(vulnerabilities: &[Vulnerability], path: &Path) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    macro_rules! line {
        ($($arg:tt)*) => { let _ = writeln!(out, $($arg)*); };
    }

    line!(
        "\n{} ABI ANALYSIS: {}",
        "Results".bright_blue().bold(),
        path.display()
    );
    line!("{}", "=".repeat(70).bright_blue());

    if vulnerabilities.is_empty() {
        line!("{}", "No security issues found!".green().bold());
        return out;
    }

    // Ordered: a HashMap printed the categories in a different order every run.
    let mut categories: std::collections::BTreeMap<String, Vec<&Vulnerability>> =
        std::collections::BTreeMap::new();
    for vuln in vulnerabilities {
        categories
            .entry(vuln.category.as_str().to_string())
            .or_default()
            .push(vuln);
    }

    for (category, vulns) in categories {
        line!("\n{} {}", "Category:".bright_cyan().bold(), category);
        for vuln in vulns {
            let icon = match vuln.severity {
                VulnerabilitySeverity::Critical => "!!",
                VulnerabilitySeverity::High => "! ",
                VulnerabilitySeverity::Medium => "* ",
                VulnerabilitySeverity::Low => "- ",
                VulnerabilitySeverity::Info => "i ",
            };
            line!(
                "  {} {} [{}]",
                icon,
                vuln.title,
                vuln.severity.as_str().color(vuln.severity.color())
            );
            line!("     {}", vuln.description);
        }
    }

    line!("\n{}", "=".repeat(70).bright_blue());
    line!("Total issues: {}", vulnerabilities.len());
    out
}

/// Print comprehensive usage examples for all scanner features.
fn show_examples() {
    println!(
        "{}",
        format!(
            "41Swara Smart Contract Scanner v{} - Usage Examples",
            env!("CARGO_PKG_VERSION")
        )
        .bright_blue()
        .bold()
    );
    println!("{}", "Security Researcher Edition".bright_cyan());
    println!("{}", "=".repeat(60).bright_blue());

    println!("\n{}", "Basic Scanning:".bright_green().bold());
    println!("  {} Scan current directory", "41".bright_white());
    println!(
        "  {} Scan current directory (explicit)",
        "41 .".bright_white()
    );
    println!("  {} Scan single file", "41 Contract.sol".bright_white());
    println!("  {} Scan directory", "41 contracts/".bright_white());
    println!(
        "  {} Scan absolute path",
        "41 /path/to/project".bright_white()
    );

    println!(
        "\n{}",
        "Severity & Confidence Filtering:".bright_green().bold()
    );
    println!(
        "  {} Only critical/high",
        "41 --min-severity high".bright_white()
    );
    println!(
        "  {} Only critical",
        "41 --min-severity critical".bright_white()
    );
    println!(
        "  {} High confidence only (70%+)",
        "41 --confidence-threshold 70".bright_white()
    );

    println!("\n{}", "SWC/CWE ID Filtering:".bright_green().bold());
    println!(
        "  {} Only reentrancy (SWC-107)",
        "41 --include-swc SWC-107".bright_white()
    );
    println!(
        "  {} Multiple SWCs",
        "41 --include-swc SWC-107,SWC-105,SWC-114".bright_white()
    );
    println!(
        "  {} Exclude specific SWCs",
        "41 --exclude-swc SWC-103,SWC-102".bright_white()
    );

    println!("\n{}", "File Filtering:".bright_green().bold());
    println!(
        "  {} Exclude test files",
        "41 --exclude-pattern \"**/test/**\"".bright_white()
    );
    println!(
        "  {} Exclude mocks",
        "41 --exclude-pattern \"**/*Mock*\"".bright_white()
    );
    println!(
        "  {} Skip large files",
        "41 --max-file-size 5".bright_white()
    );

    println!("\n{}", "Performance:".bright_green().bold());
    println!("  {} Use 8 threads", "41 -j 8".bright_white());
    println!("  {} Show stats", "41 --stats".bright_white());

    println!("\n{}", "Baseline Comparison:".bright_green().bold());
    println!(
        "  {} Export baseline",
        "41 --export-baseline baseline.json".bright_white()
    );
    println!(
        "  {} Compare to baseline",
        "41 --baseline baseline.json".bright_white()
    );

    println!("\n{}", "Git Diff Mode (Incremental):".bright_green().bold());
    println!(
        "  {} Scan only modified files",
        "41 --git-diff".bright_white()
    );
    println!(
        "  {} Compare against main",
        "41 --git-diff --git-branch main".bright_white()
    );
    println!(
        "  {} CI: modified files only",
        "41 --git-diff --fail-on high".bright_white()
    );

    println!("\n{}", "Watch Mode (Continuous):".bright_green().bold());
    println!("  {} Monitor for changes", "41 --watch".bright_white());
    println!(
        "  {} Watch with filter",
        "41 --watch --min-severity high".bright_white()
    );

    println!("\n{}", "CI/CD Integration:".bright_green().bold());
    println!(
        "  {} Fail on critical",
        "41 --fail-on critical -q".bright_white()
    );
    println!("  {} JSON output", "41 --format json".bright_white());
    println!(
        "  {} SARIF for GitHub",
        "41 --format sarif -o results.sarif".bright_white()
    );
    println!("  {} No color for logs", "41 --no-color".bright_white());

    println!("\n{}", "Professional Audits:".bright_green().bold());
    println!(
        "  {} Full audit",
        "41 --audit --project MyDApp".bright_white()
    );
    println!(
        "  {} Project analysis",
        "41 --project-analysis".bright_white()
    );

    println!("\n{}", "Dynamic Analysis:".bright_green().bold());
    println!(
        "  {} List supported tools",
        "41 --dynamic-list-tools".bright_white()
    );
    println!(
        "  {} Plan the default pipeline",
        "41 . --dynamic-analysis --dynamic-dry-run".bright_white()
    );
    println!(
        "  {} Run selected fuzz/symbolic tools",
        "41 . --dynamic-analysis --dynamic-tool echidna,forge-fuzz,halmos".bright_white()
    );
    println!(
        "  {} Run fork-based exploit tests",
        "41 . --dynamic-analysis --dynamic-tool forge-fork --dynamic-fork-url $RPC_URL"
            .bright_white()
    );

    println!(
        "\n{}",
        "Detected Vulnerabilities (SWC IDs):".bright_yellow().bold()
    );
    println!(
        "  {} Reentrancy (SWC-107), Access Control (SWC-105), Proxy Admin",
        "CRITICAL".red()
    );
    println!(
        "  {} Oracle Manipulation, Signature Issues (SWC-117), DoS (SWC-128)",
        "HIGH".red()
    );
    println!(
        "  {} Precision Loss, Time Manipulation (SWC-116)",
        "MEDIUM".yellow()
    );
    println!("  {} Gas Optimization, Code Quality", "LOW/INFO".blue());

    println!("\n{}", "Exit Codes:".bright_cyan().bold());
    println!(
        "  {} No findings, every discovered file analysed",
        "0".bright_green()
    );
    println!(
        "  {} Critical/High findings (or any finding at/above --fail-on)",
        "1".bright_red()
    );
    println!("  {} Medium findings only", "2".bright_yellow());
    println!("  {} Low/Info findings only", "3".bright_blue());
    println!(
        "  {} Scan incomplete (skipped/unreadable file, bad config, unwritable output) - wins over every finding code",
        "10".red()
    );
}

/// Print a user-friendly overview of what the tool does, its capabilities, and how to get started.
fn print_about() {
    println!();
    println!(
        "{}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            .bright_blue()
    );
    println!(
        "{}",
        format!(
            "  41Swara Smart Contract Security Scanner v{}",
            env!("CARGO_PKG_VERSION")
        )
        .bright_blue()
        .bold()
    );
    println!("{}", "  Security Researcher Edition".bright_cyan());
    println!(
        "{}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            .bright_blue()
    );
    println!();
    println!();
    println!("  - Offline-first static analysis; optional external dynamic tools on request");
    println!("  - Designed for bug bounty hunters, security auditors, and researchers");
    println!("  - Detects real-world exploit patterns from $3.1B+ in DeFi losses");
    println!();
    println!("{}", "WHAT IT DETECTS".bright_green().bold());
    println!(
        "  {} 150+ vulnerability patterns with CWE/SWC ID mapping",
        "->".bright_yellow()
    );
    println!(
        "  {} Reentrancy, access control, oracle manipulation, flash loans",
        "->".bright_yellow()
    );
    println!(
        "  {} DeFi-specific: AMM, lending, staking, bridge, MEV patterns",
        "->".bright_yellow()
    );
    println!(
        "  {} L2/cross-chain: sequencer downtime, PUSH0 compat, gas oracle",
        "->".bright_yellow()
    );
    println!(
        "  {} Modern Solidity 0.8.20+: transient storage, EIP-4844, permits",
        "->".bright_yellow()
    );
    println!(
        "  {} Real exploits: ERC-777 reentrancy, ERC-4626 inflation, Permit2",
        "->".bright_yellow()
    );
    println!(
        "  {} Business logic bugs, state machine issues, race conditions",
        "->".bright_yellow()
    );
    println!(
        "  {} STRIDE threat model auto-generation per contract",
        "->".bright_yellow()
    );
    println!();
    println!("{}", "HOW IT WORKS".bright_green().bold());
    println!("  1. Parses your Solidity source code");
    println!("  2. Runs 150+ regex rules + advanced analyzers (DeFi, logic, reachability)");
    println!("  3. Filters false positives (90%+ reduction) using context-aware analysis");
    println!("  4. Reports findings with severity, confidence %, and fix recommendations");
    println!();
    println!("{}", "QUICK START".bright_green().bold());
    println!(
        "  {} {}        Scan current directory",
        "$".bright_white(),
        "41swara".bright_cyan().bold()
    );
    println!(
        "  {} {} {}  Scan a contract",
        "$".bright_white(),
        "41swara".bright_cyan().bold(),
        "MyContract.sol".bright_white()
    );
    println!(
        "  {} {} {}    Scan all contracts in a folder",
        "$".bright_white(),
        "41swara".bright_cyan().bold(),
        "contracts/".bright_white()
    );
    println!();
    println!("{}", "KEY FLAGS".bright_green().bold());
    println!(
        "  {}           Only show critical/high findings",
        "--min-severity high".bright_white()
    );
    println!(
        "  {}  Only high-confidence results",
        "--confidence-threshold 70".bright_white()
    );
    println!(
        "  {}         DeFi protocol analysis (AMM, oracle, MEV)",
        "--defi-analysis".bright_white()
    );
    println!(
        "  {}     ERC-4626, Permit2, LayerZero, L2 detectors",
        "--advanced-detectors".bright_white()
    );
    // `--eip-analysis` and `--strict-filter` used to be advertised here although both
    // features are on by default and the flags are hidden no-ops. What a user can
    // actually do is turn them off.
    println!(
        "  {}       Turn off the EIP-specific vulnerability checks",
        "--no-eip-analysis".bright_white()
    );
    println!(
        "  {}          Turn off the false-positive filter",
        "--no-fp-filter".bright_white()
    );
    println!(
        "  {}              Fast mode (regex rules only, no advanced analyzers)",
        "--fast".bright_white()
    );
    println!(
        "  {}          Verbose output with analysis details",
        "-v".bright_white()
    );
    println!(
        "  {}         JSON output for scripting/CI",
        "-f json".bright_white()
    );
    println!(
        "  {}        SARIF output for GitHub Code Scanning",
        "-f sarif".bright_white()
    );
    println!();
    println!("{}", "OUTPUT FORMATS".bright_green().bold());
    println!(
        "  {} Text     Colored terminal output with severity indicators",
        "->".bright_yellow()
    );
    println!(
        "  {} JSON     Structured data for CI/CD pipelines and scripting",
        "->".bright_yellow()
    );
    println!(
        "  {} SARIF    GitHub Code Scanning integration with CWE IDs",
        "->".bright_yellow()
    );
    println!(
        "  {} Report   Auto-saved markdown report for every scan",
        "->".bright_yellow()
    );
    println!();
    println!("{}", "SEVERITY LEVELS".bright_green().bold());
    println!(
        "  {}  CRITICAL  Immediate fund loss, contract compromise",
        "!!".bright_red().bold()
    );
    println!(
        "  {}   HIGH      Significant risk, likely exploitable",
        "!".bright_red()
    );
    println!(
        "  {}   MEDIUM    Conditional risk, specific circumstances",
        "*".bright_yellow()
    );
    println!(
        "  {}   LOW       Best practice violation, minor risk",
        "-".bright_white()
    );
    println!();
    println!("{}", "LEARN MORE".bright_green().bold());
    println!(
        "  {} {}    See all CLI flags",
        "$".bright_white(),
        "41swara --help".bright_cyan()
    );
    println!(
        "  {} {}    See usage examples",
        "$".bright_white(),
        "41swara --examples".bright_cyan()
    );
    println!(
        "  {} {}    Build and feature info",
        "$".bright_white(),
        "41swara --version-full".bright_cyan()
    );
    println!();
    println!("  Homepage:  {}", "41Swara.com".bright_white());
    println!("  License:   MIT | Built by 41Swara Security Team");
    println!();
    println!(
        "{}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            .bright_blue()
    );
    println!(
        "  {}",
        "Detect vulnerabilities before attackers do."
            .bright_cyan()
            .italic()
    );
    println!(
        "{}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
            .bright_blue()
    );
    println!();
}

/// Print detailed version info including build target, features, and SWC coverage.
fn print_version_full() {
    println!("{}", "41Swara Smart Contract Scanner".bright_blue().bold());
    println!("{}", "Security Researcher Edition".bright_cyan());
    println!();
    println!(
        "Version:       {}",
        env!("CARGO_PKG_VERSION").bright_white().bold()
    );
    // `BUILD_TARGET`/`BUILD_RUSTC_VERSION` come from build.rs. The old line printed
    // `CARGO_PKG_RUST_VERSION` — the crate's MSRV, not the compiler that built this
    // binary — and its second `env!` argument was an error message, not a fallback.
    println!("Build Target:  {}", env!("BUILD_TARGET"));
    println!("OS:            {}", std::env::consts::OS);
    println!("Rust Version:  {}", env!("BUILD_RUSTC_VERSION"));
    println!("MSRV:          {}", env!("CARGO_PKG_RUST_VERSION"));
    println!(
        "Advisory data: {} (pinned Solidity bug database)",
        crate::compiler_advisories::DATABASE.checked_at
    );
    println!(
        "Solidity:      {} (latest verified in snapshot)",
        crate::compiler_advisories::DATABASE.latest_solidity
    );
    println!();
    println!("{}", "Features:".bright_green().bold());
    println!("  - 150+ vulnerability patterns");
    println!("  - CWE/SWC ID mapping for compliance");
    println!("  - Confidence scoring (0-100%)");
    println!("  - Modern Solidity 0.8.20+ support");
    println!("  - L2/Base chain patterns");
    println!("  - SARIF 2.1.0 output for CI/CD");
    println!("  - Parallel scanning with rayon");
    println!("License:  MIT");
}

// ============================================================================
// AI review layer (opt-in)
// ============================================================================

/// Build the AI session from CLI args.
///
/// Returns `None` when `--ai` was not passed, and also when the layer cannot start
/// (missing key, bad provider name) — in that case the reason is printed and the scan
/// continues offline. Constructing a session performs no network I/O.
fn build_ai_session(args: &Args) -> Option<AiSession> {
    if !args.ai {
        return None;
    }
    let Some(provider) = ProviderKind::parse(&args.provider) else {
        eprintln!(
            "{} unknown --provider '{}'",
            "AI review disabled:".yellow().bold(),
            args.provider
        );
        return None;
    };
    let config = AiConfig {
        enabled: true,
        provider,
        model: args.ai_model.clone(),
        api_base: args.ai_base_url.clone(),
        deep: args.ai_deep,
        scope: AiScope::parse(&args.ai_scope).unwrap_or(AiScope::File),
        context_pass: !args.ai_no_context,
        rounds: usize::from(args.ai_rounds),
        max_cost_usd: args.ai_max_cost.max(0.0),
        concurrency: args.ai_concurrency.max(1),
        cache: !args.no_ai_cache,
        fp_policy: FpPolicy::parse(&args.ai_fp_policy).unwrap_or(FpPolicy::Downgrade),
        ..AiConfig::default()
    };
    match AiSession::new(config) {
        Ok(session) => {
            if !args.quiet {
                if let Some(notice) = session.disclosure() {
                    eprintln!("{} {}", "AI:".yellow().bold(), notice);
                }
            }
            Some(session)
        }
        Err(e) => {
            eprintln!("{} {e}", "AI review disabled:".yellow().bold());
            None
        }
    }
}

/// Why the protocol-scope flags cannot be honoured as given, if they cannot.
fn ai_scope_flag_problem(args: &Args) -> Option<String> {
    let protocol = args.ai_scope == "protocol";
    if protocol && !(args.ai && args.ai_deep) {
        return Some(
            "--ai-scope protocol configures the deep pass; it needs --ai --ai-deep".to_string(),
        );
    }
    if !protocol && args.ai_rounds != 1 {
        return Some("--ai-rounds only applies to --ai-scope protocol".to_string());
    }
    if !protocol && args.ai_no_context {
        return Some("--ai-no-context only applies to --ai-scope protocol".to_string());
    }
    None
}

/// Review already-filtered findings and apply the same policy to the file deep pass.
fn review_ai_file(
    session: &AiSession,
    path: &Path,
    source: &str,
    vulns: Vec<Vulnerability>,
    args: &Args,
    ctx: &ScanContext,
    matched_overrides: &mut std::collections::BTreeSet<String>,
) -> (Vec<Vulnerability>, AiReport) {
    let (mut reviewed, report) = session.review_file(path, source, vulns);
    // review_file appends its deep-pass findings after the reviewed static findings.
    // Only those new findings still need identity and severity overrides. Reapplying
    // overrides to static findings here could undo the AI's false-positive downgrade.
    let mut new = reviewed.split_off(reviewed.len().saturating_sub(report.ai_findings_added));
    apply_reporting_filters(&mut reviewed, args, ctx, path);
    apply_filters(&mut new, args, ctx, path, matched_overrides);
    reviewed.extend(new);
    (reviewed, report)
}

/// Run the protocol-scope deep pass (context, rounds, judge) over `files` and append the
/// judged AI findings to `results`.
///
/// The offline findings are only read (as the hunter's "already reported" list); new
/// findings are appended, so a failure anywhere leaves `results` exactly as it was.
fn run_ai_protocol_pass(
    session: &AiSession,
    root: &Path,
    files: &[PathBuf],
    results: &mut Vec<(PathBuf, Vec<Vulnerability>)>,
    args: &Args,
    ctx: &ScanContext,
    matched_overrides: &mut std::collections::BTreeSet<String>,
) -> AiReport {
    let mut unreadable = Vec::new();
    let sources: Vec<(PathBuf, String)> = files
        .iter()
        .filter_map(|p| match std::fs::read_to_string(p) {
            Ok(s) => Some((p.clone(), s)),
            Err(e) => {
                unreadable.push(format!(
                    "protocol pass: could not read {}: {e}; excluded from the protocol prompt",
                    p.display()
                ));
                None
            }
        })
        .collect();

    let no_findings: Vec<Vulnerability> = Vec::new();
    let inputs: Vec<ProtocolInput<'_>> = sources
        .iter()
        .map(|(path, source)| ProtocolInput {
            path,
            source,
            existing: results
                .iter()
                .find(|(p, _)| p == path)
                .map(|(_, v)| v.as_slice())
                .unwrap_or(&no_findings),
        })
        .collect();

    if !args.quiet {
        let est = session.estimate_protocol(root, &inputs);
        eprintln!(
            "{} protocol scope: {} file(s), ~{} request(s) (context + {} round(s) + judge, worst case), estimated ${:.4}",
            "AI:".cyan().bold(),
            inputs.len(),
            est.requests,
            args.ai_rounds,
            est.usd
        );
        if args.ai_max_cost > 0.0 && est.usd > args.ai_max_cost {
            eprintln!(
                "{} the estimate exceeds --ai-max-cost ${:.2}; the pass will stop at the cap and report what it finished",
                "AI:".yellow().bold(),
                args.ai_max_cost
            );
        }
    }

    let (found, mut report) = session.review_protocol(root, &inputs);
    drop(inputs);
    report.errors.extend(unreadable);

    for ((path, _), mut new) in sources.iter().zip(found) {
        // AI findings obey the same policy and reporting selectors as static findings.
        apply_filters(&mut new, args, ctx, path, matched_overrides);
        if new.is_empty() {
            continue;
        }
        match results.iter_mut().find(|(p, _)| p == path) {
            Some((_, vulns)) => vulns.extend(new),
            None => results.push((path.clone(), new)),
        }
    }
    results.sort_by(|(left, _), (right, _)| left.cmp(right));
    report
}

/// Print what the AI pass did, including every finding it removed.
///
/// Errors are printed even under `--quiet`: an INCOMPLETE AI pass means findings may have
/// been left un-reviewed, and hiding that made a partial review look like a clean one.
fn print_ai_report(report: &AiReport, quiet: bool) {
    if quiet {
        for e in &report.errors {
            eprintln!("  {} {e}", "[AI-Warning]".yellow());
        }
        return;
    }
    eprintln!("{} {}", "AI:".cyan().bold(), report.summary_line());
    for d in &report.dropped {
        eprintln!(
            "  {} {} {} (line {}) - {}",
            "[AI-Removed]".yellow(),
            d.severity,
            d.title,
            d.line,
            d.reasoning
        );
    }
    for e in &report.errors {
        eprintln!("  {} {e}", "[AI-Warning]".yellow());
    }
}

/// Run `forge test` in the project and correlate results with findings.
///
/// Implements `--foundry-correlate`, which was previously declared in `--help` and
/// silently did nothing.
fn correlate_foundry_tests(vulnerabilities: &[Vulnerability], base_path: &Path, quiet: bool) {
    use integrations::foundry::FoundryIntegration;
    let foundry = FoundryIntegration::new(&base_path.to_string_lossy());
    match foundry.run_tests(None) {
        Ok(results) => {
            let correlations = foundry.correlate_findings(vulnerabilities, &results);
            let confirmed = correlations.iter().filter(|c| c.test_passes).count();
            if !quiet {
                eprintln!(
                    "{} ran {} forge tests; {} finding(s) corroborated by a passing PoC",
                    "Foundry:".cyan(),
                    results.len(),
                    confirmed
                );
                for c in correlations.iter().filter(|c| c.test_exists) {
                    let status = if c.test_passes {
                        "PASS".green()
                    } else if c.test_skipped {
                        // A generated PoC skips until POC_TARGET is set; that is not a
                        // failed reproduction.
                        "skip".cyan()
                    } else {
                        "fail".yellow()
                    };
                    eprintln!(
                        "  {} [{}] {} -> {}",
                        c.finding_id,
                        status,
                        c.finding_title,
                        c.test_name.as_deref().unwrap_or("?")
                    );
                }
            }
        }
        Err(e) => eprintln!("{} foundry correlation skipped: {}", "Warning:".yellow(), e),
    }
}

/// Fetch verified on-chain source into `--fetch-out`, returning the directory to scan.
///
/// Network access happens only on this path, and only because the user passed `--fetch`.
fn fetch_onchain_source(args: &Args) -> Result<PathBuf, i32> {
    use crate::onchain::{Chain, SourceFetcher};
    let Some(addr) = args.fetch.as_deref() else {
        return Err(0);
    };
    let chain = match Chain::parse(&args.chain) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{} {e}", "Error:".red().bold());
            // Not 2: that code means "medium-severity findings".
            return Err(EXIT_SCAN_ERROR);
        }
    };
    // Clear what a previous --fetch wrote here. The directory was never cleaned, so
    // sources from an earlier address stayed behind and were scanned together with the new
    // contract; only files this tool recorded in its own manifest are removed.
    if let Err(e) = clear_previous_fetch(&args.fetch_out) {
        eprintln!("{} {e}", "Error:".red().bold());
        return Err(EXIT_SCAN_ERROR);
    }
    match SourceFetcher::new().fetch_verified_source(chain, addr, &args.fetch_out) {
        Ok(r) => {
            if let Err(e) = write_fetch_manifest(&args.fetch_out, &r.files_written) {
                eprintln!("{} {e}", "Error:".red().bold());
                return Err(EXIT_SCAN_ERROR);
            }
            if !args.quiet {
                eprintln!(
                    "{} {} on {:?} ({}): fetched {} file(s) ({} bytes) via {} into {}",
                    "Fetch:".cyan().bold(),
                    r.address,
                    r.chain,
                    r.chain.chain_id(),
                    r.files_written.len(),
                    r.total_bytes,
                    r.provider,
                    args.fetch_out.display()
                );
            }
            Ok(args.fetch_out.clone())
        }
        Err(e) => {
            eprintln!("{} fetch failed: {e}", "Error:".red().bold());
            // A failed fetch is a failed scan, not "medium findings" (exit 2).
            Err(EXIT_SCAN_ERROR)
        }
    }
}

use crate::onchain::FETCH_MANIFEST;

/// Remove the files a previous `--fetch` wrote into `out_dir`.
///
/// Only paths listed in this tool's own manifest, and only regular files resolving inside
/// the directory, are removed — pointing `--fetch-out` at a directory with other content
/// never deletes that content.
fn clear_previous_fetch(out_dir: &Path) -> Result<(), String> {
    let root = match out_dir.canonicalize() {
        Ok(root) => root,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "cannot resolve --fetch-out {}: {e}",
                out_dir.display()
            ))
        }
    };
    let manifest_path = root.join(FETCH_MANIFEST);
    let metadata = match std::fs::symlink_metadata(&manifest_path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot inspect the fetch manifest: {e}")),
    };
    if !metadata.is_file() {
        return Err("the fetch manifest must be a regular file, not a symlink or directory".into());
    }
    let content = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("cannot read the fetch manifest: {e}"))?;
    let files: Vec<String> = serde_json::from_str(&content)
        .map_err(|e| format!("cannot parse the fetch manifest: {e}"))?;
    for relative in files {
        // The manifest is a file on disk and may have been edited or planted. Every entry
        // must be a plain relative path: `Path::starts_with` compares components LITERALLY,
        // so `root.join("../../etc/passwd")` is still judged to start with `root` and the
        // guard below waved it through -- this loop then deleted it.
        let rel = Path::new(&relative);
        if rel.as_os_str().is_empty()
            || rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            continue;
        }
        let candidate = root.join(rel);
        // `symlink_metadata` only avoids following the FINAL component. Resolve
        // parents first so `link/Old.sol`, where link points outside the root,
        // cannot delete an unrelated regular file. Keep the final component
        // unresolved so a listed symlink is unlinked without touching its target.
        let Some(name) = candidate.file_name() else {
            continue;
        };
        let Some(parent) = candidate.parent().and_then(|p| p.canonicalize().ok()) else {
            continue;
        };
        if !parent.starts_with(&root) {
            continue;
        }
        let candidate = parent.join(name);
        // `symlink_metadata` so a planted symlink is removed, never followed.
        let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() && !meta.file_type().is_symlink() {
            continue;
        }
        std::fs::remove_file(&candidate)
            .map_err(|e| format!("cannot remove fetched source {}: {e}", candidate.display()))?;
        // Prune the directories the removed file leaves empty, up to the root.
        let mut parent = candidate.parent().map(Path::to_path_buf);
        while let Some(dir) = parent {
            if dir == root || !dir.starts_with(&root) {
                break;
            }
            if std::fs::remove_dir(&dir).is_err() {
                break;
            }
            parent = dir.parent().map(Path::to_path_buf);
        }
    }
    std::fs::remove_file(&manifest_path)
        .map_err(|e| format!("cannot remove the fetch manifest: {e}"))?;
    Ok(())
}

/// Record what this fetch wrote, so the next one can clear exactly that.
fn write_fetch_manifest(out_dir: &Path, written: &[PathBuf]) -> Result<(), String> {
    let root = out_dir
        .canonicalize()
        .map_err(|e| format!("cannot resolve --fetch-out {}: {e}", out_dir.display()))?;
    // `written` holds `out_dir.join(..)`, which is RELATIVE whenever `--fetch-out` is --
    // and the default `fetched_sources` is -- while `root` is canonicalised absolute.
    // Stripping the absolute root off a relative path failed for every entry, so the
    // manifest was written as `[]` on every ordinary run and `clear_previous_fetch` had
    // nothing to remove: exactly the staleness this manifest was added to prevent.
    // Resolve each path the same way the root was resolved before comparing them.
    let relative: Vec<String> = written
        .iter()
        .filter_map(|path| {
            let resolved = path.canonicalize().unwrap_or_else(|_| root.join(path));
            resolved.strip_prefix(&root).ok().map(Path::to_path_buf)
        })
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .collect();
    let json = serde_json::to_string_pretty(&relative)
        .map_err(|e| format!("cannot serialise the fetch manifest: {e}"))?;
    // Cleanup removes the previous manifest before a fetch. Exclusive creation
    // prevents a planted symlink (or hard link) from redirecting this write.
    use std::io::Write as _;
    let mut manifest = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join(FETCH_MANIFEST))
        .map_err(|e| format!("cannot create the fetch manifest: {e}"))?;
    manifest
        .write_all(json.as_bytes())
        .map_err(|e| format!("cannot write the fetch manifest: {e}"))
}

#[cfg(test)]
#[path = "cli_reporting_policy_tests.rs"]
mod reporting_policy_tests;

#[cfg(test)]
mod fetch_cleanup_tests {
    use super::{clear_previous_fetch, write_fetch_manifest, FETCH_MANIFEST};
    use crate::cache::tests::TestDirectory;
    use std::{fs, path::Path};

    fn manifest(out: &Path, entries: &[&str]) {
        fs::write(
            out.join(FETCH_MANIFEST),
            serde_json::to_vec(entries).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn fetch_cleanup_removes_only_recorded_files_and_empty_parents() {
        let temp = TestDirectory::new();
        let out = temp.0.join("fetched");
        fs::create_dir_all(out.join("nested/deeper")).unwrap();
        fs::create_dir(out.join("keep-directory")).unwrap();
        fs::write(out.join("nested/deeper/Old.sol"), "old").unwrap();
        fs::write(out.join("Keep.sol"), "keep").unwrap();
        let outside = temp.0.join("outside.sol");
        fs::write(&outside, "outside").unwrap();
        manifest(
            &out,
            &[
                "nested/deeper/Old.sol",
                "nested/deeper/Old.sol",
                "missing/Old.sol",
                "keep-directory",
                "",
                ".",
                "..",
                "../outside.sol",
                "nested/../../outside.sol",
                outside.to_str().unwrap(),
            ],
        );

        clear_previous_fetch(&out).unwrap();
        assert!(out.is_dir());
        assert!(!out.join("nested").exists());
        assert!(out.join("keep-directory").is_dir());
        assert_eq!(fs::read_to_string(out.join("Keep.sol")).unwrap(), "keep");
        assert_eq!(fs::read_to_string(outside).unwrap(), "outside");
        assert!(!out.join(FETCH_MANIFEST).exists());
        clear_previous_fetch(&out).unwrap();
        clear_previous_fetch(&temp.0.join("never-created")).unwrap();
    }

    #[test]
    fn fetch_cleanup_preserves_sources_when_manifest_is_malformed() {
        let temp = TestDirectory::new();
        fs::write(temp.0.join("Old.sol"), "old").unwrap();
        for invalid in ["{", "{}", "null", "[\"Old.sol\", 1]"] {
            fs::write(temp.0.join(FETCH_MANIFEST), invalid).unwrap();
            assert!(clear_previous_fetch(&temp.0).is_err());
            assert_eq!(fs::read_to_string(temp.0.join("Old.sol")).unwrap(), "old");
            assert_eq!(
                fs::read_to_string(temp.0.join(FETCH_MANIFEST)).unwrap(),
                invalid
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn fetch_cleanup_does_not_follow_parent_symlinks_outside_root() {
        let temp = TestDirectory::new();
        let out = temp.0.join("fetched");
        // Sharing a string prefix is not path containment.
        let outside = temp.0.join("fetched-other");
        fs::create_dir(&out).unwrap();
        fs::create_dir_all(outside.join("nested")).unwrap();
        fs::write(outside.join("nested/Victim.sol"), "outside").unwrap();
        fs::write(out.join("Old.sol"), "old").unwrap();
        std::os::unix::fs::symlink(&outside, out.join("link")).unwrap();
        manifest(&out, &["link/nested/Victim.sol", "Old.sol"]);

        clear_previous_fetch(&out).unwrap();
        assert_eq!(
            fs::read_to_string(outside.join("nested/Victim.sol")).unwrap(),
            "outside"
        );
        assert!(outside.join("nested").is_dir());
        assert!(fs::symlink_metadata(out.join("link"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(!out.join("Old.sol").exists());
    }

    #[cfg(unix)]
    #[test]
    fn fetch_cleanup_unlinks_final_symlinks_without_touching_targets() {
        let temp = TestDirectory::new();
        let out = temp.0.join("fetched");
        fs::create_dir(&out).unwrap();
        let outside = temp.0.join("outside.sol");
        fs::write(&outside, "outside").unwrap();
        std::os::unix::fs::symlink(&outside, out.join("link.sol")).unwrap();
        std::os::unix::fs::symlink(temp.0.join("missing.sol"), out.join("dangling.sol")).unwrap();
        std::os::unix::fs::symlink(&temp.0, out.join("directory-link")).unwrap();
        manifest(&out, &["link.sol", "dangling.sol", "directory-link"]);

        clear_previous_fetch(&out).unwrap();
        assert_eq!(fs::read_to_string(outside).unwrap(), "outside");
        for name in ["link.sol", "dangling.sol", "directory-link"] {
            assert!(fs::symlink_metadata(out.join(name)).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn fetch_manifest_never_reads_or_overwrites_a_symlink_target() {
        let temp = TestDirectory::new();
        let out = temp.0.join("fetched");
        fs::create_dir(&out).unwrap();
        let source = out.join("Old.sol");
        fs::write(&source, "old").unwrap();
        let target = temp.0.join("outside.json");
        fs::write(&target, "[\"Old.sol\"]").unwrap();
        std::os::unix::fs::symlink(&target, out.join(FETCH_MANIFEST)).unwrap();

        assert!(clear_previous_fetch(&out).is_err());
        assert!(write_fetch_manifest(&out, std::slice::from_ref(&source)).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "[\"Old.sol\"]");
        assert_eq!(fs::read_to_string(source).unwrap(), "old");

        fs::remove_file(out.join(FETCH_MANIFEST)).unwrap();
        fs::hard_link(&target, out.join(FETCH_MANIFEST)).unwrap();
        assert!(write_fetch_manifest(&out, &[]).is_err());
        assert_eq!(fs::read_to_string(target).unwrap(), "[\"Old.sol\"]");
    }

    #[cfg(unix)]
    #[test]
    fn fetch_manifest_round_trip_accepts_an_explicit_symlinked_output_root() {
        let temp = TestDirectory::new();
        let out = temp.0.join("fetched");
        let alias = temp.0.join("alias");
        fs::create_dir_all(out.join("nested")).unwrap();
        std::os::unix::fs::symlink(&out, &alias).unwrap();
        let source = alias.join("nested/Old.sol");
        fs::write(&source, "old").unwrap();

        write_fetch_manifest(&alias, &[source]).unwrap();
        clear_previous_fetch(&alias).unwrap();
        assert!(out.is_dir());
        assert!(alias.is_dir());
        assert!(!out.join("nested").exists());
        assert!(!out.join(FETCH_MANIFEST).exists());
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    use crate::cache::tests::{complete_finding, TestDirectory};

    /// The manifest is what `clear_previous_fetch` uses to remove the previous run's
    /// sources. `written` holds `out_dir.join(..)`, which is RELATIVE whenever `--fetch-out`
    /// is -- and the default is -- while the root is canonicalised absolute, so stripping
    /// the root off every entry failed and the manifest was written as `[]` on every
    /// ordinary run.
    #[test]
    fn fetch_manifest_records_relatively_specified_outputs() {
        let dir = TestDirectory::new();
        let out = dir.0.join("fetched");
        std::fs::create_dir_all(out.join("nested")).expect("mkdir");
        let a = out.join("A.sol");
        let b = out.join("nested/B.sol");
        std::fs::write(&a, "a").expect("write a");
        std::fs::write(&b, "b").expect("write b");

        write_fetch_manifest(&out, &[a, b]).expect("manifest written");
        let recorded = std::fs::read_to_string(out.join(FETCH_MANIFEST)).expect("read manifest");
        let entries: Vec<String> = serde_json::from_str(&recorded).expect("parse manifest");
        assert_eq!(entries, vec!["A.sol", "nested/B.sol"], "{recorded}");
    }

    /// A manifest is a file on disk and may have been edited or planted. `Path::starts_with`
    /// compares components LITERALLY, so `root.join("../outside.txt")` was still judged to
    /// start with the root and the cleanup deleted a file outside the fetch directory.
    #[test]
    fn fetch_cleanup_refuses_to_escape_the_output_directory() {
        let dir = TestDirectory::new();
        let out = dir.0.join("fetched");
        std::fs::create_dir_all(&out).expect("mkdir");
        let outside = dir.0.join("outside.txt");
        std::fs::write(&outside, "keep me").expect("write outside");
        std::fs::write(out.join("A.sol"), "a").expect("write inside");
        std::fs::write(
            out.join(FETCH_MANIFEST),
            serde_json::to_string(&vec!["../outside.txt", "A.sol"]).expect("serialise"),
        )
        .expect("write manifest");

        clear_previous_fetch(&out).expect("cleanup");
        assert!(
            outside.exists(),
            "a `..` entry must never be followed out of the fetch directory"
        );
        assert!(
            !out.join("A.sol").exists(),
            "an ordinary entry is still removed"
        );
    }

    fn args_for(path: &Path) -> Args {
        Args::parse_from(["41", path.to_str().unwrap(), "--quiet"])
    }

    /// A context with no config, no overrides and no baseline: what the tests below need.
    fn ctx_for(args: &Args, path: &Path) -> ScanContext {
        ScanContext::build(args, path).expect("context")
    }

    fn project() -> (TestDirectory, Args, Vec<PathBuf>) {
        let temp = TestDirectory::new();
        std::fs::write(temp.0.join("foundry.toml"), "[profile.default]\n").unwrap();
        let file = temp.0.join("Vault.sol");
        std::fs::write(
            &file,
            "pragma solidity ^0.8.28;\nimport './Base.sol';\ncontract Vault is Base {}\n",
        )
        .unwrap();
        let args = args_for(&temp.0);
        (temp, args, vec![file])
    }

    #[test]
    fn cached_findings_survive_the_same_confidence_and_weakness_filters() {
        let temp = TestDirectory::new();
        let mut args = args_for(&temp.0);
        args.confidence_threshold = Some(90);
        args.include_swc = vec!["41S-086".into()];
        let finding = complete_finding();
        {
            let cache = cache::ScanCache::persistent_with_context(&temp.0, "fixture");
            cache.put("Delegate.sol", "source", std::slice::from_ref(&finding));
        }
        let cache = cache::ScanCache::persistent_with_context(&temp.0, "fixture");
        let mut warm = cache.get("Delegate.sol").unwrap();
        let mut cold = vec![finding];
        let ctx = ctx_for(&args, &temp.0);
        let file = temp.0.join("Delegate.sol");
        let mut matched = std::collections::BTreeSet::new();
        apply_filters(&mut cold, &args, &ctx, &file, &mut matched);
        apply_filters(&mut warm, &args, &ctx, &file, &mut matched);
        assert_eq!(cold.len(), 1);
        assert_eq!(
            serde_json::to_value(warm).unwrap(),
            serde_json::to_value(cold).unwrap()
        );
    }

    #[test]
    fn cache_context_tracks_features_and_custom_configuration() {
        let (temp, mut args, files) = project();
        let scanner = create_scanner(&args, &ctx_for(&args, &temp.0));
        let initial = scan_cache_context(&args, &files, &scanner).unwrap();
        args.no_eip_analysis = true;
        assert_ne!(
            scan_cache_context(&args, &files, &scanner).unwrap(),
            initial
        );
        args.no_eip_analysis = false;
        // Reporting filters run after cache lookup and need not invalidate analysis.
        args.confidence_threshold = Some(90);
        assert_eq!(
            scan_cache_context(&args, &files, &scanner).unwrap(),
            initial
        );
        let config = temp.0.join(".41swara.toml");
        std::fs::write(&config, "[settings]\nmin_confidence = 80\n").unwrap();
        let configured = scan_cache_context(&args, &files, &scanner).unwrap();
        assert_ne!(configured, initial);
        std::fs::write(&config, "[settings]\nmin_confidence = 90\n").unwrap();
        assert_ne!(
            scan_cache_context(&args, &files, &scanner).unwrap(),
            configured
        );
    }

    #[test]
    fn cache_context_tracks_excluded_transitive_non_solidity_dependencies() {
        let (temp, args, files) = project();
        std::fs::write(
            temp.0.join("Base.sol"),
            "import './Guard.inc';\ncontract Base is Guard {}\n",
        )
        .unwrap();
        let guard = temp.0.join("Guard.inc");
        std::fs::write(&guard, "contract Guard { modifier lock() { _; } }\n").unwrap();
        let scanner = create_scanner(&args, &ctx_for(&args, &temp.0));
        // Only Vault.sol is selected for scanning; both bases still affect results.
        let initial = scan_cache_context(&args, &files, &scanner).unwrap();
        std::fs::write(
            &guard,
            "contract Guard { modifier lock() { require(msg.sender == owner); _; } }\n",
        )
        .unwrap();
        assert_ne!(
            scan_cache_context(&args, &files, &scanner).unwrap(),
            initial
        );
    }

    #[test]
    fn cache_context_tracks_newly_resolved_imports_and_remappings() {
        let (temp, args, files) = project();
        let ctx = ctx_for(&args, &temp.0);
        let initial = scan_cache_context(&args, &files, &create_scanner(&args, &ctx)).unwrap();
        std::fs::write(temp.0.join("Base.sol"), "contract Base {}\n").unwrap();
        let installed = scan_cache_context(&args, &files, &create_scanner(&args, &ctx)).unwrap();
        assert_ne!(installed, initial);
        std::fs::write(temp.0.join("remappings.txt"), "@vendor/=lib/vendor/\n").unwrap();
        assert_ne!(
            scan_cache_context(&args, &files, &create_scanner(&args, &ctx)).unwrap(),
            installed
        );
    }
}
