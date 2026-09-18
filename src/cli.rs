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
use crate::ai::{AiConfig, AiReport, AiSession, FpPolicy, ProviderKind};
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
#[command(name = "solidity-scanner")]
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

    /// Path to cache directory (default: .41swara_cache)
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

    /// Skip files larger than specified size in MB (default: 10)
    #[arg(long, value_name = "MB", default_value = "10")]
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

    /// Show detailed fix suggestions for vulnerabilities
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

    /// Show diff against baseline: [NEW], [KNOWN], [RESOLVED] labels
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

    /// Hard spend cap in USD for the AI layer (0 = uncapped)
    #[arg(long, value_name = "USD", default_value = "1.0")]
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

    // An explicitly requested `--config` that cannot be loaded is fatal. It used to print
    // the parse error (twice) and then scan without the user's rules, overrides and
    // excludes - results that look authoritative but were produced under the wrong policy.
    if let Some(ref config_path) = args.config {
        if let Err(e) = config::ScanConfig::load_from_file(config_path) {
            eprintln!("{} {}", "Config error:".red().bold(), e);
            return EXIT_SCAN_ERROR;
        }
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

    // Process based on path type. Per-file scanning contains its own panics; this outer
    // guard covers everything else (report/audit/project modes, reporters), so an internal
    // bug always ends in one clear message and the scan-error exit code rather than a raw
    // panic trace and Rust's generic 101.
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if path.is_file() {
            process_file(&args, &path)
        } else if path.is_dir() {
            process_directory(&args, &path)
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
fn create_scanner(args: &Args) -> ContractScanner {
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
            enable_strict_filter: false,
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

    // Load TOML configuration (custom rules + overrides)
    let scan_config = load_scan_config(args);
    if let Some(cfg) = scan_config {
        // Add custom rules
        let custom_rules = cfg.compile_custom_rules();
        if !custom_rules.is_empty() {
            if !args.quiet {
                eprintln!(
                    "{} Loaded {} custom rules from config",
                    "Config:".cyan(),
                    custom_rules.len()
                );
            }
            scanner.add_custom_rules(custom_rules);
        }

        // Apply severity overrides and disabled rules
        let disabled = cfg.disabled_rule_ids();
        if !disabled.is_empty() && !args.quiet {
            eprintln!(
                "{} {} rules disabled via config",
                "Config:".cyan(),
                disabled.len()
            );
        }
        scanner.apply_rule_overrides(&cfg);
    }

    scanner
}

/// Load scan configuration from --config flag or auto-discovered .41swara.toml.
fn load_scan_config(args: &Args) -> Option<config::ScanConfig> {
    // Explicit --config flag takes priority
    if let Some(ref config_path) = args.config {
        match config::ScanConfig::load_from_file(config_path) {
            Ok(cfg) => return Some(cfg),
            Err(e) => {
                eprintln!("{} {}", "Config error:".red(), e);
                return None;
            }
        }
    }

    // Auto-discover .41swara.toml from scan directory upward
    if let Some(config_path) = config::ScanConfig::find_config(&args.path) {
        match config::ScanConfig::load_from_file(&config_path) {
            Ok(cfg) => {
                if !args.quiet {
                    eprintln!(
                        "{} Using config: {}",
                        "Config:".cyan(),
                        config_path.display()
                    );
                }
                return Some(cfg);
            }
            Err(e) => {
                eprintln!("{} {}", "Config warning:".yellow(), e);
            }
        }
    }

    None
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

/// Apply CLI filters (confidence threshold, SWC include/exclude, baseline, threat model) to scan results.
/// Mutates the vector in place, removing findings that don't pass the filters.
fn apply_filters(
    vulns: &mut Vec<Vulnerability>,
    args: &Args,
    baseline_ids: &std::collections::HashSet<String>,
) {
    // v0.8.0: Suppress [Threat Model] findings unless --show-threat-model is set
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
                    .any(|id| swc.id.eq_ignore_ascii_case(id))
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
                    .any(|id| swc.id.eq_ignore_ascii_case(id))
            } else {
                true // No SWC ID means it's not excluded
            }
        });
    }

    // Filter by baseline (suppress previously-known findings)
    if !baseline_ids.is_empty() {
        vulns.retain(|v| {
            let fingerprint = make_finding_fingerprint(v);
            !baseline_ids.contains(&fingerprint)
        });
    }
}

/// Create a stable fingerprint for a vulnerability finding (for baseline comparison).
/// Uses category + title + line number + code snippet hash.
fn make_finding_fingerprint(v: &Vulnerability) -> String {
    format!(
        "{}:{}:{}:{:x}",
        v.category.as_str(),
        v.title,
        v.line_number,
        {
            // Simple hash of code snippet for stability
            let mut h: u64 = 0;
            for b in v.code_snippet.bytes() {
                h = h.wrapping_mul(31).wrapping_add(b as u64);
            }
            h
        }
    )
}

/// Load baseline fingerprints from a JSON file exported by --export-baseline.
fn load_baseline(path: &Path) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    if let Ok(content) = std::fs::read_to_string(path) {
        if let Ok(arr) = serde_json::from_str::<Vec<String>>(&content) {
            for id in arr {
                set.insert(id);
            }
        } else {
            eprintln!(
                "{} Failed to parse baseline file: {}",
                "Warning:".yellow(),
                path.display()
            );
        }
    } else {
        eprintln!(
            "{} Failed to read baseline file: {}",
            "Warning:".yellow(),
            path.display()
        );
    }
    set
}

/// Export vulnerability fingerprints as baseline JSON for future --baseline comparison.
fn export_baseline(vulns: &[(PathBuf, Vec<Vulnerability>)], path: &Path) {
    let fingerprints: Vec<String> = vulns
        .iter()
        .flat_map(|(_, vs)| vs.iter().map(make_finding_fingerprint))
        .collect();
    match serde_json::to_string_pretty(&fingerprints) {
        Ok(json) => {
            if let Err(e) = std::fs::write(path, json) {
                eprintln!("{} Failed to write baseline: {}", "Error:".red().bold(), e);
            } else {
                eprintln!(
                    "{} Baseline exported to: {} ({} findings)",
                    "Saved".green().bold(),
                    path.display(),
                    fingerprints.len()
                );
            }
        }
        Err(e) => eprintln!(
            "{} Failed to serialize baseline: {}",
            "Error:".red().bold(),
            e
        ),
    }
}

/// Check if a file path should be excluded based on --exclude-pattern glob patterns.
fn should_exclude_file(path: &std::path::Path, exclude_patterns: &[Pattern]) -> bool {
    if exclude_patterns.is_empty() {
        return false;
    }
    let path_str = path.to_string_lossy();
    exclude_patterns.iter().any(|pat| pat.matches(&path_str))
}

/// Parse --exclude-pattern strings into compiled glob patterns.
fn compile_exclude_patterns(patterns: &[String]) -> Vec<Pattern> {
    patterns
        .iter()
        .filter_map(|p| {
            Pattern::new(p)
                .map_err(|e| {
                    eprintln!(
                        "{} Invalid exclude pattern '{}': {}",
                        "Warning:".yellow(),
                        p,
                        e
                    );
                    e
                })
                .ok()
        })
        .collect()
}

/// Upper bound for `--threads`.
const MAX_THREADS: usize = 256;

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

/// Emit the JSON/SARIF document for a run that produced no results at all (nothing to
/// scan, or every file failed). No-op for the text format. Returns false if `--output`
/// could not be written.
fn emit_failed_scan_document(args: &Args, errors: &[FileScanError], discovered: usize) -> bool {
    if args.format == "json" {
        let json_output = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "files_scanned": discovered.saturating_sub(errors.len()),
            "files_discovered": discovered,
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
        let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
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
/// Boosts confidence of findings confirmed by both tools; adds Slither-only findings.
fn merge_slither_findings(
    vulnerabilities: &mut Vec<Vulnerability>,
    slither_path: &Path,
    quiet: bool,
) {
    use integrations::slither::{CorrelationType, SlitherIntegration};

    let mut slither = SlitherIntegration::new();
    match slither.load_from_file(slither_path) {
        Ok(count) => {
            if !quiet {
                eprintln!(
                    "{} Loaded {} Slither findings for correlation",
                    "Slither:".cyan(),
                    count
                );
            }
            let correlated = slither.correlate(vulnerabilities);

            // Apply Slither's computed correlation. `correlate()` already derives
            // `adjusted_confidence` and `unified_severity`; this used to throw both away
            // and hardcode `confidence_percent + 15` with no severity unification, and it
            // only considered exact matches. Near matches are corroboration too.
            let mut boosted = 0usize;
            for cf in &correlated {
                if cf.correlation == CorrelationType::BothFound
                    || cf.correlation == CorrelationType::Similar
                {
                    if let Some(ref swara_f) = cf.swara_finding {
                        for v in vulnerabilities.iter_mut() {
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
                }
            }

            // Add Slither-only findings
            let mut added = 0usize;
            for cf in &correlated {
                if cf.correlation == CorrelationType::SlitherOnly {
                    if let Some(ref sf) = cf.slither_finding {
                        vulnerabilities.push(slither.convert_to_vulnerability(sf));
                        added += 1;
                    }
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
        Err(e) => {
            eprintln!("{} Failed to load Slither JSON: {}", "Warning:".yellow(), e);
        }
    }
}

/// Generate Foundry PoC test files for Critical/High findings.
fn generate_foundry_pocs(vulnerabilities: &[Vulnerability], base_path: &Path, quiet: bool) {
    use integrations::foundry::FoundryIntegration;

    let foundry = FoundryIntegration::new(&base_path.to_string_lossy());
    let generated_files = foundry.generate_poc_tests(vulnerabilities);

    if !quiet && !generated_files.is_empty() {
        eprintln!(
            "{} Generated {} PoC test files",
            "Foundry:".cyan(),
            generated_files.len()
        );
        let index = foundry.generate_test_index(&generated_files);
        eprintln!("{index}");
    }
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
fn process_file(args: &Args, path: &PathBuf) -> i32 {
    let extension = path.extension().and_then(|e| e.to_str());

    match extension {
        Some("sol") => {
            let scanner = create_scanner(args);

            if args.audit {
                scan_file_professional_audit(path, args);
                return 0; // Audit mode always returns 0
            } else if args.report {
                let reporter = VulnerabilityReporter::new(&args.format);
                scan_file_clean_report(&scanner, &reporter, path);
                return 0; // Report mode always returns 0
            }

            // Load baseline if provided
            let baseline_ids = args
                .baseline
                .as_ref()
                .map(|p| load_baseline(p))
                .unwrap_or_default();

            // Scan once and reuse results for all output paths
            match scan_file_guarded(&scanner, path) {
                Ok(scan_result) => {
                    let compiler_info = scan_result.compiler_info;
                    let mut vulnerabilities = scan_result.vulnerabilities;

                    // Print compiler version info (text mode, non-quiet)
                    if !args.quiet && args.format == "text" {
                        print_compiler_info(&compiler_info);
                    }

                    // Slither correlation: merge findings if --slither-json is provided
                    if let Some(ref slither_path) = args.slither_json {
                        merge_slither_findings(&mut vulnerabilities, slither_path, args.quiet);
                    }

                    // Apply severity filter
                    vulnerabilities.retain(|v| args.min_severity.matches(&v.severity));
                    // Apply CLI filters (confidence, SWC, baseline)
                    apply_filters(&mut vulnerabilities, args, &baseline_ids);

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
                            let (reviewed, ai_report) =
                                session.review_file(path, &source, vulnerabilities);
                            vulnerabilities = reviewed;
                            session.finish();
                            print_ai_report(&ai_report, args.quiet);
                        }
                    }

                    // Generate Foundry PoC tests if requested
                    if args.foundry_correlate {
                        correlate_foundry_tests(&vulnerabilities, path, args.quiet);
                    }
                    if args.generate_poc {
                        generate_foundry_pocs(&vulnerabilities, path, args.quiet);
                    }

                    let dynamic_report = if dynamic_analysis_requested(args) {
                        match run_dynamic_analysis(path, args) {
                            Ok(report) => Some(report),
                            Err(e) => {
                                eprintln!("{} {}", "Dynamic analysis error:".red().bold(), e);
                                return 10;
                            }
                        }
                    } else {
                        None
                    };

                    // Export baseline if requested
                    if let Some(ref export_path) = args.export_baseline {
                        export_baseline(&[(path.clone(), vulnerabilities.clone())], export_path);
                    }

                    // Build a reporter for both terminal output and report saving
                    let mut reporter = VulnerabilityReporter::new(&args.format);
                    reporter.set_scan_stats(1, 0);
                    if let Some(ref info) = compiler_info {
                        reporter.set_compiler_info(path, info.clone());
                    }

                    // Output results based on format (single scan, no double-scan)
                    let mut machine_written = true;
                    if args.format == "json" {
                        let json_output = serde_json::json!({
                            "version": env!("CARGO_PKG_VERSION"),
                            "files_scanned": 1,
                            "files_discovered": 1,
                            "files_with_findings": usize::from(!vulnerabilities.is_empty()),
                            "files_errored": 0,
                            "scan_complete": true,
                            "errors": [],
                            "total_vulnerabilities": vulnerabilities.len(),
                            "compiler_info": compiler_info_to_json(&compiler_info),
                            "min_severity_filter": format!("{:?}", args.min_severity),
                            "results": [{
                                "file": path.to_string_lossy(),
                                "vulnerabilities": &vulnerabilities,
                            }],
                            "dynamic_analysis": dynamic_report.as_ref(),
                        });
                        machine_written = emit_machine_document(
                            args,
                            &serde_json::to_string_pretty(&json_output).unwrap_or_default(),
                        );
                    } else if args.format == "sarif" {
                        let sarif_results = vec![(path.clone(), vulnerabilities.clone())];
                        let sarif_report =
                            SarifReport::new(sarif_results, env!("CARGO_PKG_VERSION"));
                        machine_written = emit_machine_document(
                            args,
                            &serde_json::to_string_pretty(&sarif_report).unwrap_or_default(),
                        );
                    } else {
                        // Only the text format renders through the reporter (terminal
                        // summary + Markdown file); machine formats serialise `results`
                        // directly, so the copies would be discarded.
                        reporter.add_file_results(path, vulnerabilities.clone());
                        reporter.print_summary();
                        if let Some(report) = &dynamic_report {
                            print_dynamic_analysis_report(report);
                        }
                    }

                    // Save the report file (`--output` honours `--format`)
                    if !save_report_file(args, &reporter, path, machine_written) {
                        return EXIT_SCAN_ERROR;
                    }

                    let static_exit = if let Some(ref fail_severity) = args.fail_on {
                        let has_failures = vulnerabilities
                            .iter()
                            .any(|v| fail_severity.matches(&v.severity));
                        if has_failures {
                            1
                        } else {
                            0
                        }
                    } else if vulnerabilities.is_empty() {
                        0
                    } else {
                        vulnerabilities
                            .iter()
                            .map(|v| severity_to_exit_code(&v.severity))
                            .min()
                            .unwrap_or(0)
                    };

                    merge_exit_codes(static_exit, dynamic_exit_code(dynamic_report.as_ref()))
                }
                Err(error) => {
                    report_scan_errors(std::slice::from_ref(&error), 1, args.verbose);
                    // A machine-format consumer still gets a well-formed document that says
                    // what went wrong, instead of empty stdout it cannot parse.
                    emit_failed_scan_document(args, &[error], 1);
                    EXIT_SCAN_ERROR
                }
            }
        }
        Some("json") if args.abi => scan_abi_file(path, args),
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

/// Get list of modified .sol files from git diff
fn get_git_modified_files(repo_path: &PathBuf, base_ref: &str) -> Result<Vec<PathBuf>, String> {
    let repo =
        Repository::open(repo_path).map_err(|e| format!("Failed to open git repository: {e}"))?;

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

    Ok(modified_files)
}

/// Run watch mode - continuously monitor and rescan on file changes
fn run_watch_mode(dir: &PathBuf, args: &Args) -> i32 {
    println!("{}", "\n🔍 Watch Mode Activated".bright_green().bold());
    println!("{} {}", "Monitoring directory:".green(), dir.display());
    println!("{}", "Press Ctrl+C to stop watching...".yellow());
    println!("{}", "━".repeat(60).blue());

    let (tx, rx) = channel();
    let mut watcher = notify::recommended_watcher(move |res: NotifyResult<Event>| {
        if let Ok(event) = res {
            let _ = tx.send(event);
        }
    })
    .expect("Failed to create watcher");

    watcher
        .watch(dir.as_ref(), RecursiveMode::Recursive)
        .expect("Failed to watch directory");

    let scanner = create_scanner(args);

    // Perform initial scan
    println!("\n{} Performing initial scan...", "→".bright_blue());
    perform_quick_scan(&scanner, dir, args);
    let mut last_scan = std::time::SystemTime::now();

    loop {
        match rx.recv() {
            Ok(event) => {
                // Only process file modifications
                match event.kind {
                    EventKind::Modify(_) | EventKind::Create(_) => {
                        // Check if any .sol files were modified
                        let sol_files: Vec<_> = event
                            .paths
                            .iter()
                            .filter(|p| p.extension().is_some_and(|ext| ext == "sol"))
                            .collect();

                        if !sol_files.is_empty() {
                            // Debounce: wait 500ms between scans
                            if let Ok(elapsed) =
                                std::time::SystemTime::now().duration_since(last_scan)
                            {
                                if elapsed.as_millis() < 500 {
                                    continue;
                                }
                            }

                            println!(
                                "\n{} File changed: {}",
                                "⟳".bright_cyan().bold(),
                                sol_files
                                    .iter()
                                    .map(|p| p.file_name().unwrap().to_string_lossy())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            );
                            println!("{} Rescanning...", "→".bright_blue());

                            perform_quick_scan(&scanner, dir, args);
                            last_scan = std::time::SystemTime::now();
                        }
                    }
                    _ => {}
                }
            }
            Err(e) => {
                eprintln!("{} Watch error: {}", "Error:".red().bold(), e);
                return 1;
            }
        }
    }
}

/// Perform a quick scan for watch mode
fn perform_quick_scan(scanner: &ContractScanner, dir: &PathBuf, args: &Args) {
    let sol_files: Vec<PathBuf> = WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sol"))
        .map(|e| e.path().to_path_buf())
        .collect();

    if sol_files.is_empty() {
        return;
    }

    let all_results: SharedResults<(PathBuf, Vec<Vulnerability>)> =
        Arc::new(Mutex::new(Vec::new()));

    sol_files.par_iter().for_each(|file_path| {
        // Guarded: a panic inside the rayon pool would otherwise end the watch session.
        let scan_result = match scan_file_guarded(scanner, file_path) {
            Ok(scan_result) => scan_result,
            Err(error) => {
                eprintln!(
                    "{} [{}] {}: {}",
                    "Not scanned".red(),
                    error.kind,
                    error.file,
                    error.error
                );
                return;
            }
        };
        {
            let mut vulns = scan_result.vulnerabilities;
            vulns.retain(|v| args.min_severity.matches(&v.severity));
            // Suppress threat model findings unless opted-in
            if !args.show_threat_model {
                vulns.retain(|v| !v.title.starts_with("[Threat Model]"));
            }
            if !vulns.is_empty() {
                all_results.lock().unwrap().push((file_path.clone(), vulns));
            }
        }
    });

    let results = all_results.lock().unwrap();
    let total_vulns: usize = results.iter().map(|(_, v)| v.len()).sum();

    if total_vulns == 0 {
        println!("{} No vulnerabilities found", "✓".green().bold());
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
}

/// Collect the `.sol` files under `dir`, sorted, recording anything that could not be
/// inspected instead of dropping it silently (`filter_map(|e| e.ok())` used to hide
/// unreadable sub-directories, and symlinked sources were skipped without a word).
fn discover_sol_files(
    dir: &Path,
    exclude_patterns: &[Pattern],
    errors: &mut Vec<FileScanError>,
) -> Vec<PathBuf> {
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
        if !is_sol || should_exclude_file(path, exclude_patterns) {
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
fn process_directory(args: &Args, dir: &PathBuf) -> i32 {
    // Status messages must not pollute machine-readable output (json/sarif on stdout)
    if !args.quiet && args.format != "json" && args.format != "sarif" {
        println!("\n{} {}", "Scanning directory:".green(), dir.display());
    }

    // Handle special modes
    if args.project_analysis {
        return run_project_analysis(dir, args);
    }

    if args.audit {
        scan_directory_professional_audit(dir, args);
        return 0;
    }

    if args.report {
        let scanner = create_scanner(args);
        let reporter = VulnerabilityReporter::new(&args.format);
        scan_directory_clean_report(&scanner, &reporter, dir);
        return 0;
    }

    // Watch mode - continuous monitoring
    if args.watch {
        return run_watch_mode(dir, args);
    }

    // Compile exclude patterns once
    // `--exclude-pattern` plus the `exclude` list from `.41swara.toml`, which was
    // parsed into `ScanSettings` and then never consulted.
    let mut exclude_globs = args.exclude_pattern.clone();
    if let Some(cfg) = load_scan_config(args) {
        exclude_globs.extend(cfg.settings.exclude.iter().cloned());
    }
    let exclude_patterns = compile_exclude_patterns(&exclude_globs);

    // Load baseline if provided
    let baseline_ids = args
        .baseline
        .as_ref()
        .map(|p| load_baseline(p))
        .unwrap_or_default();

    // Collect .sol files
    let mut discovery_errors: Vec<FileScanError> = Vec::new();
    let sol_files: Vec<PathBuf> = if args.git_diff {
        // Git diff mode - only scan modified files
        match get_git_modified_files(dir, &args.git_branch) {
            Ok(files) => {
                let files: Vec<PathBuf> = files
                    .into_iter()
                    .filter(|f| !should_exclude_file(f, &exclude_patterns))
                    .collect();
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
                emit_failed_scan_document(args, &[failure], 0);
                return EXIT_SCAN_ERROR;
            }
        }
    } else {
        // Normal mode - scan all files, applying exclude patterns
        discover_sol_files(dir, &exclude_patterns, &mut discovery_errors)
    };

    if sol_files.is_empty() {
        if !args.quiet {
            eprintln!("{}", "No .sol files found in directory".yellow());
        }
        report_scan_errors(&discovery_errors, discovery_errors.len(), args.verbose);
        // Machine formats always get a parseable document, even for "nothing to scan".
        let written = emit_failed_scan_document(args, &discovery_errors, discovery_errors.len());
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
    let scanner = create_scanner(args);
    let all_results: SharedResults<(PathBuf, Vec<Vulnerability>)> =
        Arc::new(Mutex::new(Vec::new()));
    let scan_errors: SharedResults<FileScanError> = Arc::new(Mutex::new(discovery_errors));
    let min_severity = args.min_severity;
    let progress_ref = progress.as_ref();

    // Initialize cache if --cache is enabled
    let scan_cache = if args.cache {
        let cache_dir = args
            .cache_dir
            .clone()
            .unwrap_or_else(|| dir.join(".41swara_cache"));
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
                    if let Some(mut vulns) = cache.get(&path_str) {
                        vulns.retain(|v| min_severity.matches(&v.severity));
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
                let mut vulns = scan_result.vulnerabilities;

                // Store in cache before filtering
                if let Some(ref cache) = cache_ref {
                    if let Ok(content) = std::fs::read_to_string(file_path) {
                        let path_str = file_path.to_string_lossy().to_string();
                        cache.put(&path_str, &content, &vulns);
                    }
                }

                // Apply severity filter
                vulns.retain(|v| min_severity.matches(&v.severity));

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
        for (_, vulns) in &mut results {
            merge_slither_findings(vulns, slither_path, args.quiet);
        }
    }

    for (_, vulns) in &mut results {
        apply_filters(vulns, args, &baseline_ids);
    }
    // AI review (opt-in). One session for the whole scan, so the spend cap and the
    // verdict cache are shared across every file.
    if let Some(session) = build_ai_session(args) {
        let mut ai_report = AiReport::default();
        for (path, vulns) in &mut results {
            let Ok(source) = std::fs::read_to_string(&path) else {
                continue;
            };
            let (reviewed, report) = session.review_file(path, &source, std::mem::take(vulns));
            *vulns = reviewed;
            ai_report.merge(report);
        }
        session.finish();
        print_ai_report(&ai_report, args.quiet);
    }

    // Remove files that ended up with no findings after filtering
    results.retain(|(_, vulns)| !vulns.is_empty());

    if args.foundry_correlate {
        let all_vulns: Vec<Vulnerability> = results.iter().flat_map(|(_, vs)| vs.clone()).collect();
        correlate_foundry_tests(&all_vulns, dir, args.quiet);
    }

    // Generate Foundry PoC tests if requested
    if args.generate_poc {
        let all_vulns: Vec<Vulnerability> = results.iter().flat_map(|(_, vs)| vs.clone()).collect();
        if !all_vulns.is_empty() {
            generate_foundry_pocs(&all_vulns, dir, args.quiet);
        }
    }

    let dynamic_report = if dynamic_analysis_requested(args) {
        match run_dynamic_analysis(dir, args) {
            Ok(report) => Some(report),
            Err(e) => {
                eprintln!("{} {}", "Dynamic analysis error:".red().bold(), e);
                return 10;
            }
        }
    } else {
        None
    };

    let total_vulns: usize = results.iter().map(|(_, v)| v.len()).sum();

    // Export baseline if requested
    if let Some(ref export_path) = args.export_baseline {
        export_baseline(&results, export_path);
    }

    // Build a reporter for the text format (terminal output and the Markdown save).
    // Machine formats serialise `results` directly and never read the reporter, so the
    // per-file copies are only made for text.
    let mut reporter = VulnerabilityReporter::new("text");
    reporter.set_scan_stats(files_scanned, scan_errors.len());
    if args.format == "text" {
        for (path, vulns) in results.iter() {
            reporter.add_file_results(path, vulns.clone());
        }
    }

    // Generate terminal output
    let mut machine_written = true;
    if args.format == "json" {
        let json_output = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            // Files actually analysed (cache hits included). `results` lists only the files
            // that have findings, so `files_scanned - files_with_findings` files were clean.
            "files_scanned": files_scanned,
            "files_discovered": sol_files.len(),
            "files_with_findings": results.len(),
            "files_errored": scan_errors.len(),
            "scan_complete": scan_errors.is_empty(),
            "errors": &scan_errors,
            "total_vulnerabilities": total_vulns,
            "min_severity_filter": format!("{:?}", args.min_severity),
            "dynamic_analysis": dynamic_report.as_ref(),
            "results": results.iter().map(|(path, vulns)| {
                serde_json::json!({
                    "file": path.to_string_lossy(),
                    "vulnerabilities": vulns,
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
        reporter.print_summary();
        if let Some(report) = &dynamic_report {
            print_dynamic_analysis_report(report);
        }
    }

    // Save the report file (`--output` honours `--format`)
    if !args.watch && !save_report_file(args, &reporter, dir, machine_written) {
        return EXIT_SCAN_ERROR;
    }

    // Determine exit code based on severity or --fail-on override
    if let Some(ref fail_severity) = args.fail_on {
        let has_failures = results
            .iter()
            .any(|(_, vulns)| vulns.iter().any(|v| fail_severity.matches(&v.severity)));
        if has_failures {
            return merge_exit_codes(1, dynamic_exit_code(dynamic_report.as_ref()));
        }
        // A gate must not pass on a scan that skipped files: "no findings at or above the
        // threshold" is only a meaningful statement about files that were analysed.
        if !scan_errors.is_empty() {
            return EXIT_SCAN_ERROR;
        }
        return dynamic_exit_code(dynamic_report.as_ref());
    }

    // Default exit codes based on max severity
    if !scan_errors.is_empty() && total_vulns == 0 {
        return EXIT_SCAN_ERROR;
    }

    let max_severity = results
        .iter()
        .flat_map(|(_, vulns)| vulns.iter())
        .map(|v| severity_to_exit_code(&v.severity))
        .min()
        .unwrap_or(0);

    merge_exit_codes(max_severity, dynamic_exit_code(dynamic_report.as_ref()))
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
fn run_project_analysis(dir: &Path, args: &Args) -> i32 {
    use crate::project_scanner::ProjectScanner;

    let mut project_scanner = ProjectScanner::new(dir.to_path_buf(), args.verbose);
    match project_scanner.scan_project() {
        Ok(result) => {
            project_scanner.print_analysis_report(&result);
            0
        }
        Err(e) => {
            eprintln!("{} during project analysis: {}", "Error".red(), e);
            EXIT_SCAN_ERROR // not 1: that means "critical/high findings"
        }
    }
}

/// Generate a clean markdown-style report for a single file.
fn scan_file_clean_report(
    scanner: &ContractScanner,
    reporter: &VulnerabilityReporter,
    path: &PathBuf,
) {
    match scanner.scan_file(path) {
        Ok(scan_result) => {
            reporter.generate_clean_report(path, &scan_result.vulnerabilities);
        }
        Err(e) => {
            eprintln!("Error scanning {}: {}", path.display(), e);
            // Not 1 (= "critical/high findings"): the file was never analysed.
            std::process::exit(EXIT_SCAN_ERROR);
        }
    }
}

/// Generate a professional security audit report for a single file with auditor metadata.
fn scan_file_professional_audit(path: &PathBuf, args: &Args) {
    use chrono::Utc;

    let scanner = create_scanner(args);
    let project_name = args.project.as_deref().unwrap_or("Smart Contract Project");
    let sponsor = args.sponsor.as_deref().unwrap_or("Unknown Sponsor");
    let today = Utc::now().format("%B %d, %Y").to_string();

    let audit_info = AuditInfo {
        project_name: format!("{} - Security Analysis", project_name),
        sponsor: sponsor.to_string(),
        auditor: "41Swara Security Team".to_string(),
        start_date: today.clone(),
        end_date: today,
        repository_url: None,
        commit_hash: None,
    };

    let mut professional_reporter = ProfessionalReporter::new(audit_info);

    match scanner.scan_file(path) {
        Ok(scan_result) => {
            let file_path_str = path.to_string_lossy();
            professional_reporter.add_vulnerabilities(scan_result.vulnerabilities, &file_path_str);
            let report = professional_reporter.generate_professional_report();
            println!("{}", report);
        }
        Err(e) => {
            eprintln!("Error scanning {}: {}", path.display(), e);
            // Not 1 (= "critical/high findings"): the file was never analysed.
            std::process::exit(EXIT_SCAN_ERROR);
        }
    }
}

/// Generate a professional audit report scanning all .sol files in a directory.
/// Uses parallel scanning with rayon for performance, then assembles the report sequentially.
fn scan_directory_professional_audit(dir: &PathBuf, args: &Args) {
    use chrono::Utc;

    let scanner = create_scanner(args);

    println!("\n{} {}", "Scanning for audit:".green(), dir.display());

    // `--exclude-pattern` plus the `exclude` list from `.41swara.toml`, which was
    // parsed into `ScanSettings` and then never consulted.
    let mut exclude_globs = args.exclude_pattern.clone();
    if let Some(cfg) = load_scan_config(args) {
        exclude_globs.extend(cfg.settings.exclude.iter().cloned());
    }
    let exclude_patterns = compile_exclude_patterns(&exclude_globs);

    let sol_files: Vec<_> = WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sol"))
        .filter(|e| !should_exclude_file(e.path(), &exclude_patterns))
        .collect();

    if sol_files.is_empty() {
        println!("{}", "No .sol files found in directory".yellow());
        return;
    }

    println!(
        "{} {} Solidity files found",
        "Found".green(),
        sol_files.len()
    );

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

    // Parallel scan: collect (relative_path_string, vulnerabilities) pairs
    let audit_results: SharedResults<(String, Vec<Vulnerability>)> =
        Arc::new(Mutex::new(Vec::new()));
    let progress_ref = progress.as_ref();

    sol_files.par_iter().for_each(|entry| {
        let path = entry.path().to_path_buf();
        let relative_path = path.strip_prefix(dir).unwrap_or(&path);
        let file_path_str = relative_path.to_string_lossy().to_string();

        match scan_file_guarded(&scanner, &path) {
            Ok(scan_result) => {
                audit_results
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .push((file_path_str, scan_result.vulnerabilities));
            }
            Err(e) => {
                eprintln!(
                    "  Error scanning {} [{}]: {}",
                    relative_path.display(),
                    e.kind,
                    e.error
                );
            }
        }
        if let Some(pb) = progress_ref {
            pb.inc(1);
        }
    });

    if let Some(pb) = progress {
        pb.finish_and_clear();
    }

    // Assemble professional report sequentially
    let project_name = args.project.as_deref().unwrap_or("Smart Contract Project");
    let sponsor = args.sponsor.as_deref().unwrap_or("Unknown Sponsor");
    let today = Utc::now().format("%B %d, %Y").to_string();

    let audit_info = AuditInfo {
        project_name: format!("{} - Security Analysis", project_name),
        sponsor: sponsor.to_string(),
        auditor: "41Swara Security Team".to_string(),
        start_date: today.clone(),
        end_date: today,
        repository_url: None,
        commit_hash: None,
    };

    let mut professional_reporter = ProfessionalReporter::new(audit_info);

    // Files finish in arbitrary order under rayon; sort so finding numbering (H-01, ...)
    // and section order are identical from run to run.
    let mut results = audit_results
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    results.sort_by(|a, b| a.0.cmp(&b.0));
    for (file_path_str, vulnerabilities) in results.iter() {
        professional_reporter.add_vulnerabilities(vulnerabilities.clone(), file_path_str);
    }

    let report = professional_reporter.generate_professional_report();
    println!("{}", report);
}

/// Generate a combined clean markdown report for all .sol files in a directory.
fn scan_directory_clean_report(
    scanner: &ContractScanner,
    reporter: &VulnerabilityReporter,
    dir: &PathBuf,
) {
    use std::collections::BTreeMap;

    println!("\n{} {}", "Generating report for:".green(), dir.display());

    let sol_files: Vec<_> = WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "sol"))
        .collect();

    if sol_files.is_empty() {
        println!("{}", "No .sol files found".yellow());
        return;
    }

    // Ordered by path: a HashMap made the section order of this report differ between runs.
    let mut all_vulnerabilities: BTreeMap<PathBuf, Vec<Vulnerability>> = BTreeMap::new();
    let mut not_scanned: Vec<FileScanError> = Vec::new();

    for entry in &sol_files {
        let path = entry.path().to_path_buf();
        match scan_file_guarded(scanner, &path) {
            Ok(scan_result) => {
                all_vulnerabilities.insert(path.clone(), scan_result.vulnerabilities);
            }
            // Used to be dropped without a word while still counted as "scanned".
            Err(error) => not_scanned.push(error),
        }
    }
    not_scanned.sort_by(|a, b| a.file.cmp(&b.file));
    report_scan_errors(&not_scanned, sol_files.len(), true);

    // Generate combined report
    println!("# Smart Contract Vulnerability Report\n");
    println!("**Directory**: `{}`", dir.display());
    println!("**Files scanned**: {}", all_vulnerabilities.len());
    if !not_scanned.is_empty() {
        println!(
            "**Files not scanned**: {} (results are incomplete)",
            not_scanned.len()
        );
    }
    println!(
        "**Date**: {}\n",
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    );

    let total_vulns: usize = all_vulnerabilities.values().map(|v| v.len()).sum();
    println!("**Total vulnerabilities**: {}\n", total_vulns);

    for (file_path, vulnerabilities) in &all_vulnerabilities {
        if !vulnerabilities.is_empty() {
            let relative_path = file_path.strip_prefix(dir).unwrap_or(file_path);
            println!("## {}\n", relative_path.display());
            reporter.generate_clean_report(file_path, vulnerabilities);
            println!();
        }
    }
}

/// Scan an ABI JSON file for interface-level security issues. Returns the process exit code: 0, 1 when `--fail-on` matches a
/// finding, `EXIT_SCAN_ERROR` when the ABI cannot be read or parsed (this used to be
/// `exit(1)`, indistinguishable from "critical findings").
fn scan_abi_file(path: &PathBuf, args: &Args) -> i32 {
    // Status lines belong to the text format only; with json/sarif they preceded the
    // document on stdout and made it unparseable.
    let chatty = !machine_format(args) && !args.quiet;
    if chatty {
        println!("\n{} {}", "Scanning ABI:".green(), path.display());
    }

    // The scanner's own verbose output also goes to stdout.
    let abi_scanner = ABIScanner::new(args.verbose && !machine_format(args));

    let abi_content = match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => {
            eprintln!("{} Failed to read file: {}", "Error:".red().bold(), e);
            return EXIT_SCAN_ERROR;
        }
    };
    let analysis = match abi_scanner.parse_abi(&abi_content) {
        Ok(analysis) => analysis,
        Err(e) => {
            eprintln!("{} Failed to parse ABI: {}", "Error:".red().bold(), e);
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
    vulnerabilities.retain(|v| args.min_severity.matches(&v.severity));
    let gate_failed = args
        .fail_on
        .as_ref()
        .is_some_and(|gate| vulnerabilities.iter().any(|v| gate.matches(&v.severity)));

    let written = if args.format == "json" {
        emit_machine_document(
            args,
            &serde_json::to_string_pretty(&vulnerabilities).unwrap_or_default(),
        )
    } else if args.format == "sarif" {
        let sarif_results = vec![(path.clone(), vulnerabilities)];
        let sarif_report = SarifReport::new(sarif_results, env!("CARGO_PKG_VERSION"));
        emit_machine_document(
            args,
            &serde_json::to_string_pretty(&sarif_report).unwrap_or_default(),
        )
    } else {
        print_abi_vulnerabilities(&vulnerabilities, path);
        true
    };

    if !written {
        EXIT_SCAN_ERROR
    } else if gate_failed {
        1
    } else {
        0
    }
}

/// Pretty-print ABI analysis results grouped by vulnerability category.
fn print_abi_vulnerabilities(vulnerabilities: &[Vulnerability], path: &Path) {
    println!(
        "\n{} ABI ANALYSIS: {}",
        "Results".bright_blue().bold(),
        path.display()
    );
    println!("{}", "=".repeat(70).bright_blue());

    if vulnerabilities.is_empty() {
        println!("{}", "No security issues found!".green().bold());
        return;
    }

    let mut categories: std::collections::HashMap<String, Vec<&Vulnerability>> =
        std::collections::HashMap::new();
    for vuln in vulnerabilities {
        categories
            .entry(vuln.category.as_str().to_string())
            .or_default()
            .push(vuln);
    }

    for (category, vulns) in categories {
        println!("\n{} {}", "Category:".bright_cyan().bold(), category);
        for vuln in vulns {
            let icon = match vuln.severity {
                VulnerabilitySeverity::Critical => "!!",
                VulnerabilitySeverity::High => "! ",
                VulnerabilitySeverity::Medium => "* ",
                VulnerabilitySeverity::Low => "- ",
                VulnerabilitySeverity::Info => "i ",
            };
            println!(
                "  {} {} [{}]",
                icon,
                vuln.title,
                vuln.severity.as_str().color(vuln.severity.color())
            );
            println!("     {}", vuln.description);
        }
    }

    println!("\n{}", "=".repeat(70).bright_blue());
    println!("Total issues: {}", vulnerabilities.len());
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
    println!("  {} No findings", "0".bright_green());
    println!("  {} Critical/High findings", "1".bright_red());
    println!("  {} Medium findings only", "2".bright_yellow());
    println!("  {} Low/Info findings only", "3".bright_blue());
    println!("  {} Scanner error", "10".red());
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
    println!(
        "  {}          EIP-specific vulnerability checks",
        "--eip-analysis".bright_white()
    );
    println!(
        "  {}        Enhanced false positive filtering",
        "--strict-filter".bright_white()
    );
    println!(
        "  {}              Fast mode (regex only, no advanced analysis)",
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
    println!("Build Target:  {}", std::env::consts::ARCH);
    println!("OS:            {}", std::env::consts::OS);
    println!("Rust Version:  {}", env!("CARGO_PKG_RUST_VERSION", "1.70+"));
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

/// Print what the AI pass did, including every finding it removed.
fn print_ai_report(report: &AiReport, quiet: bool) {
    if quiet {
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
            return Err(2);
        }
    };
    match SourceFetcher::new().fetch_verified_source(chain, addr, &args.fetch_out) {
        Ok(r) => {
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
            Err(2)
        }
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    use crate::cache::tests::{complete_finding, TestDirectory};

    fn args_for(path: &Path) -> Args {
        Args::parse_from(["41", path.to_str().unwrap(), "--quiet"])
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
        let baseline = std::collections::HashSet::new();
        apply_filters(&mut cold, &args, &baseline);
        apply_filters(&mut warm, &args, &baseline);
        assert_eq!(cold.len(), 1);
        assert_eq!(
            serde_json::to_value(warm).unwrap(),
            serde_json::to_value(cold).unwrap()
        );
    }

    #[test]
    fn cache_context_tracks_features_and_custom_configuration() {
        let (temp, mut args, files) = project();
        let scanner = create_scanner(&args);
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
        let scanner = create_scanner(&args);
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
        let initial = scan_cache_context(&args, &files, &create_scanner(&args)).unwrap();
        std::fs::write(temp.0.join("Base.sol"), "contract Base {}\n").unwrap();
        let installed = scan_cache_context(&args, &files, &create_scanner(&args)).unwrap();
        assert_ne!(installed, initial);
        std::fs::write(temp.0.join("remappings.txt"), "@vendor/=lib/vendor/\n").unwrap();
        assert_ne!(
            scan_cache_context(&args, &files, &create_scanner(&args)).unwrap(),
            installed
        );
    }
}
