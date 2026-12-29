use crate::scanner::ContractScanner;
use crate::vulnerabilities::{Vulnerability, VulnerabilitySeverity};
use colored::*;
use glob::Pattern;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct ProjectScanner {
    scanner: ContractScanner,
    project_path: PathBuf,
    contracts: BTreeMap<PathBuf, ContractInfo>,
    /// Ordered so the report's "Contract Dependencies" section does not change between
    /// runs (a `HashMap` plus `.iter().take(5)` printed a different five each time).
    dependencies: BTreeMap<String, Vec<String>>,
    total_vulnerabilities: Vec<ProjectVulnerability>,
    /// `--exclude-pattern` / config excludes. The project scanner walked everything,
    /// so `--project-analysis` scanned the vendored libraries an ordinary scan skips.
    exclude: Vec<Pattern>,
    /// Suppress progress chatter (`--quiet`).
    quiet: bool,
}

#[derive(Debug, Clone)]
pub struct ContractInfo {
    pub path: PathBuf,
    pub name: String,
    pub imports: Vec<String>,
    pub functions: Vec<String>,
    pub modifiers: Vec<String>,
    pub state_variables: Vec<String>,
    pub vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Clone)]
pub struct ProjectVulnerability {
    pub file_path: PathBuf,
    pub vulnerability: Vulnerability,
    pub cross_file_impact: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ProjectAnalysisResult {
    /// Files that could not be analysed, so the caller can fail the run instead of
    /// reporting a partial project as clean.
    pub skipped_files: Vec<PathBuf>,
    pub total_files: usize,
    pub total_contracts: usize,
    pub total_vulnerabilities: usize,
    pub critical_paths: Vec<CriticalPath>,
    pub dependency_graph: BTreeMap<String, Vec<String>>,
    pub vulnerability_hotspots: Vec<HotspotInfo>,
    pub risk_score: f64,
}

#[derive(Debug, Clone)]
pub struct CriticalPath {
    pub path: Vec<PathBuf>,
    pub severity: VulnerabilitySeverity,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct HotspotInfo {
    pub file: PathBuf,
    pub vulnerability_count: usize,
    pub severity_score: f64,
}

impl ProjectScanner {
    pub fn new(project_path: PathBuf, verbose: bool) -> Self {
        Self::with_scanner(project_path, ContractScanner::new(verbose))
    }

    /// Use the same configured scanner as the caller's other scan modes.
    ///
    /// Constructing a new default scanner here would lose custom rules, analysis
    /// switches, library-trust settings, and the configured file-size limit.
    pub fn with_scanner(project_path: PathBuf, scanner: ContractScanner) -> Self {
        Self {
            scanner,
            project_path,
            contracts: BTreeMap::new(),
            dependencies: BTreeMap::new(),
            total_vulnerabilities: Vec::new(),
            exclude: Vec::new(),
            quiet: false,
        }
    }

    /// Honour the run's exclude globs and `--quiet`.
    pub fn with_options(mut self, exclude: Vec<Pattern>, quiet: bool) -> Self {
        self.exclude = exclude;
        self.quiet = quiet;
        self
    }

    /// Every finding the project analysis produced, grouped per file, so the caller can
    /// filter it and derive an exit code (`--project-analysis` used to return 0 on a
    /// project full of Criticals).
    pub fn findings_by_file(&self) -> Vec<(PathBuf, Vec<Vulnerability>)> {
        let mut grouped: BTreeMap<PathBuf, Vec<Vulnerability>> = BTreeMap::new();
        for entry in &self.total_vulnerabilities {
            grouped
                .entry(entry.file_path.clone())
                .or_default()
                .push(entry.vulnerability.clone());
        }
        grouped.into_iter().collect()
    }

    /// Run the caller's reporting filters over the findings in place.
    ///
    /// Called at the end of Phase 1, BEFORE the dependency, cross-file and risk phases read
    /// the findings. `cli.rs` used to apply `--min-severity`, `--include-swc`, the baseline
    /// and `[[overrides]]` to a clone that fed only the exit code, and the report had
    /// already been rendered: its counts, hotspots, risk score and critical paths described
    /// findings the reader was told were excluded. The filters both REMOVE findings and
    /// rewrite them (a severity override), so the caller is handed one `Vec` per file --
    /// exactly what it gets for an ordinary scan -- and the result is folded back in.
    fn apply_finding_filter<F>(&mut self, filter: &mut F)
    where
        F: FnMut(&Path, &mut Vec<Vulnerability>),
    {
        let mut by_file: BTreeMap<PathBuf, Vec<Vulnerability>> = BTreeMap::new();
        for entry in &self.total_vulnerabilities {
            by_file
                .entry(entry.file_path.clone())
                .or_default()
                .push(entry.vulnerability.clone());
        }
        for (path, vulns) in by_file.iter_mut() {
            filter(path, vulns);
        }
        // A finding is identified by its line and title, which is what the reporting
        // filters leave untouched; severity and id may have been rewritten by an override.
        let survivor = |kept: &[Vulnerability], v: &Vulnerability| -> Option<Vulnerability> {
            kept.iter()
                .find(|k| k.line_number == v.line_number && k.title == v.title)
                .cloned()
        };
        self.total_vulnerabilities.retain_mut(|entry| {
            match by_file
                .get(&entry.file_path)
                .and_then(|kept| survivor(kept, &entry.vulnerability))
            {
                Some(updated) => {
                    entry.vulnerability = updated;
                    true
                }
                None => false,
            }
        });
        for (path, info) in self.contracts.iter_mut() {
            let kept = by_file.get(path).cloned().unwrap_or_default();
            info.vulnerabilities
                .retain_mut(|v| match survivor(&kept, v) {
                    Some(updated) => {
                        *v = updated;
                        true
                    }
                    None => false,
                });
        }
    }

    /// Analyse the project, applying no reporting filters. See [`Self::scan_project_with`].
    pub fn scan_project(&mut self) -> Result<ProjectAnalysisResult, std::io::Error> {
        self.scan_project_with(|_, _| {})
    }

    /// Analyse the project, running `filter` over each file's findings once the files have
    /// been scanned and before anything is derived from them.
    pub fn scan_project_with<F>(
        &mut self,
        mut filter: F,
    ) -> Result<ProjectAnalysisResult, std::io::Error>
    where
        F: FnMut(&Path, &mut Vec<Vulnerability>),
    {
        self.scan_project_inner(&mut filter)
    }

    fn scan_project_inner<F>(
        &mut self,
        filter: &mut F,
    ) -> Result<ProjectAnalysisResult, std::io::Error>
    where
        F: FnMut(&Path, &mut Vec<Vulnerability>),
    {
        macro_rules! say {
            ($($arg:tt)*) => {{
                if !self.quiet {
                    println!($($arg)*);
                }
            }};
        }

        say!(
            "{}",
            "🔍 Starting Project-Wide Security Analysis"
                .bright_blue()
                .bold()
        );
        say!("{}", "━".repeat(60).bright_blue());

        // Discover all Solidity files
        let sol_files = self.discover_solidity_files()?;

        if sol_files.is_empty() {
            say!("{}", "⚠️ No Solidity files found in project".yellow());
            return Ok(ProjectAnalysisResult {
                skipped_files: Vec::new(),
                total_files: 0,
                total_contracts: 0,
                total_vulnerabilities: 0,
                critical_paths: Vec::new(),
                dependency_graph: BTreeMap::new(),
                vulnerability_hotspots: Vec::new(),
                risk_score: 0.0,
            });
        }

        say!("{} Found {} Solidity files", "✅".green(), sol_files.len());

        // Phase 1: Scan all files and extract information
        say!("\n{}", "📋 Phase 1: File Analysis".bright_cyan().bold());
        // A file the scanner refuses (oversized, unreadable, bad encoding) must not abort the
        // whole project. Report it and carry on, matching how the parallel directory scan in
        // `cli.rs` treats per-file errors; otherwise one bad file hides every finding in the
        // repository behind a non-zero exit.
        let mut skipped = Vec::new();
        for file_path in &sol_files {
            match self.analyze_file(file_path) {
                Ok(note) => {
                    if !note.is_empty() {
                        say!("{note}");
                    }
                }
                Err(e) => {
                    eprintln!("  Error analyzing {}: {}", file_path.display(), e);
                    skipped.push(file_path.clone());
                }
            }
        }
        if !skipped.is_empty() {
            say!(
                "{} Skipped {} of {} files that could not be analyzed",
                "⚠️".yellow(),
                skipped.len(),
                sol_files.len()
            );
        }

        // The caller's reporting filters run here, between the scan and everything derived
        // from it, so the counts, hotspots, risk score and critical paths below describe
        // the findings the reader is actually shown.
        self.apply_finding_filter(filter);

        // Phase 2: Build dependency graph
        say!(
            "\n{}",
            "📋 Phase 2: Dependency Analysis".bright_cyan().bold()
        );
        let deps = self.build_dependency_graph();
        say!("{deps}");

        // Phase 3: Cross-file vulnerability analysis
        say!(
            "\n{}",
            "📋 Phase 3: Cross-File Vulnerability Analysis"
                .bright_cyan()
                .bold()
        );
        let cross = self.analyze_cross_file_vulnerabilities();
        say!("{cross}");

        // Phase 4: Identify critical paths and hotspots
        say!("\n{}", "📋 Phase 4: Risk Assessment".bright_cyan().bold());
        let critical_paths = self.identify_critical_paths();
        let hotspots = self.identify_vulnerability_hotspots();
        let risk_score = self.calculate_project_risk_score();

        // Generate analysis result
        Ok(ProjectAnalysisResult {
            skipped_files: skipped,
            total_files: sol_files.len(),
            total_contracts: self.contracts.len(),
            total_vulnerabilities: self.total_vulnerabilities.len(),
            critical_paths,
            dependency_graph: self.dependencies.clone(),
            vulnerability_hotspots: hotspots,
            risk_score,
        })
    }

    /// Discover the project's `.sol` files.
    ///
    /// `follow_links(true)` with no bookkeeping meant a symlinked directory (common in
    /// monorepos and `lib/` layouts) was walked twice, so its contracts were analysed and
    /// counted twice — or, when a link pointed at an ancestor, until the walk gave up.
    /// Every file is now keyed by its canonical path and must stay inside the project.
    fn discover_solidity_files(&self) -> Result<Vec<PathBuf>, std::io::Error> {
        let mut files = Vec::new();
        let mut seen: HashSet<PathBuf> = HashSet::new();
        let root = self
            .project_path
            .canonicalize()
            .unwrap_or_else(|_| self.project_path.clone());

        for entry in WalkDir::new(&self.project_path)
            .follow_links(true)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "sol") {
                continue;
            }
            if self.is_excluded(path) {
                continue;
            }
            let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            if !canonical.starts_with(&root) {
                continue;
            }
            if seen.insert(canonical) {
                files.push(path.to_path_buf());
            }
        }

        files.sort();
        Ok(files)
    }

    fn is_excluded(&self, path: &Path) -> bool {
        if self.exclude.is_empty() {
            return false;
        }
        let raw = path.to_string_lossy().replace('\\', "/");
        let relative = path
            .strip_prefix(&self.project_path)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        self.exclude
            .iter()
            .any(|pattern| pattern.matches(&raw) || pattern.matches(&relative))
    }

    fn analyze_file(&mut self, file_path: &Path) -> Result<String, std::io::Error> {
        let relative_path = file_path
            .strip_prefix(&self.project_path)
            .unwrap_or(file_path);

        let note = format!("  📝 Analyzing: {}", relative_path.display());

        // Enforce the scanner's input limits before reading and extracting project
        // metadata. An oversized file must be rejected before any full-file parsing.
        let scan_result = self.scanner.scan_file(file_path)?;

        // Read file content
        let raw = std::fs::read_to_string(file_path)?;
        // Declarations are looked for in the comment-masked source: "handles the contract
        // lifecycle" in a doc comment used to name the contract "the", and a
        // commented-out import counted as a dependency. String literals are kept, since
        // import paths live in them.
        let content = crate::parser::strip_comments(&raw);

        // Extract contract information
        let contract_name = self.extract_contract_name(&content, file_path);
        let imports = self.extract_imports(&content);
        let functions = self.extract_functions(&content);
        let modifiers = self.extract_modifiers(&content);
        let state_variables = self.extract_state_variables(&content);

        let vulnerabilities = scan_result.vulnerabilities;

        // Store contract information
        let contract_info = ContractInfo {
            path: file_path.to_path_buf(),
            name: contract_name,
            imports,
            functions,
            modifiers,
            state_variables,
            vulnerabilities: vulnerabilities.clone(),
        };

        // Add vulnerabilities to project list
        for vuln in vulnerabilities {
            self.total_vulnerabilities.push(ProjectVulnerability {
                file_path: file_path.to_path_buf(),
                vulnerability: vuln,
                cross_file_impact: Vec::new(),
            });
        }

        self.contracts
            .insert(file_path.to_path_buf(), contract_info);
        Ok(note)
    }

    /// Name of the first `contract`/`interface`/`library` declared in the (masked)
    /// source. Falls back to the file stem rather than the literal "Unknown", which every
    /// interface-only file shared — and which therefore collapsed them into one node of
    /// the dependency graph.
    fn extract_contract_name(&self, masked: &str, file_path: &Path) -> String {
        static DECL: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
            regex::Regex::new(
                r"(?m)^\s*(?:abstract\s+)?(?:contract|interface|library)\s+([A-Za-z_$][\w$]*)",
            )
            .expect("valid contract declaration regex")
        });
        if let Some(caps) = DECL.captures(masked) {
            if let Some(name) = caps.get(1) {
                return name.as_str().to_string();
            }
        }
        file_path
            .file_stem()
            .map(|stem| stem.to_string_lossy().to_string())
            .unwrap_or_else(|| "Unknown".to_string())
    }

    fn extract_imports(&self, content: &str) -> Vec<String> {
        let mut imports = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("import ") {
                imports.push(trimmed.to_string());
            }
        }
        imports
    }

    fn extract_functions(&self, content: &str) -> Vec<String> {
        let mut functions = Vec::new();
        for line in content.lines() {
            if line.contains("function ") && !line.trim().starts_with("//") {
                if let Some(start) = line.find("function ") {
                    let after_function = &line[start + 9..];
                    if let Some(end) = after_function.find('(') {
                        let function_name = after_function[..end].trim();
                        if !function_name.is_empty() {
                            functions.push(function_name.to_string());
                        }
                    }
                }
            }
        }
        functions
    }

    fn extract_modifiers(&self, content: &str) -> Vec<String> {
        let mut modifiers = Vec::new();
        for line in content.lines() {
            if line.contains("modifier ") && !line.trim().starts_with("//") {
                if let Some(start) = line.find("modifier ") {
                    let after_modifier = &line[start + 9..];
                    if let Some(end) =
                        after_modifier.find(|c: char| c == '(' || c == '{' || c.is_whitespace())
                    {
                        let modifier_name = after_modifier[..end].trim();
                        if !modifier_name.is_empty() {
                            modifiers.push(modifier_name.to_string());
                        }
                    }
                }
            }
        }
        modifiers
    }

    fn extract_state_variables(&self, content: &str) -> Vec<String> {
        let mut variables = Vec::new();
        let mut in_contract = false;
        let mut brace_count = 0;

        for line in content.lines() {
            let trimmed = line.trim();

            // Track when we're inside a contract
            if trimmed.contains("contract ") {
                in_contract = true;
            }

            if in_contract {
                brace_count += line.chars().filter(|&c| c == '{').count();
                brace_count =
                    brace_count.saturating_sub(line.chars().filter(|&c| c == '}').count());

                if brace_count == 0 && line.contains('}') {
                    in_contract = false;
                }

                // Look for state variable declarations
                if brace_count == 1
                    && !trimmed.starts_with("//")
                    && !trimmed.starts_with("function")
                    && !trimmed.starts_with("modifier")
                    && (trimmed.contains("public")
                        || trimmed.contains("private")
                        || trimmed.contains("internal"))
                {
                    variables.push(trimmed.to_string());
                }
            }
        }

        variables
    }

    fn build_dependency_graph(&mut self) -> String {
        for info in self.contracts.values() {
            let mut deps = Vec::new();

            for import in &info.imports {
                // Extract imported contract names
                if let Some(contract_name) = self.extract_imported_contract(import) {
                    deps.push(contract_name);
                }
            }

            // Two files declaring the same contract name are merged rather than one
            // silently replacing the other.
            self.dependencies
                .entry(info.name.clone())
                .or_default()
                .extend(deps);
        }
        for deps in self.dependencies.values_mut() {
            deps.sort();
            deps.dedup();
        }

        format!(
            "  ✅ Dependency graph built with {} contracts",
            self.dependencies.len()
        )
    }

    fn extract_imported_contract(&self, import_statement: &str) -> Option<String> {
        // Handle different import formats
        if import_statement.contains(" from ") {
            if let Some(start) = import_statement.find('{') {
                // Search for the closing brace *after* the opening one. Looking for the
                // first `}` anywhere panicked ("byte range starts at 15 but ends at 7") on
                // malformed input such as `import } from { "x";`.
                let rest = &import_statement[start + 1..];
                if let Some(end) = rest.find('}') {
                    // Return first imported item for simplicity
                    return rest[..end].split(',').next().map(|s| s.trim().to_string());
                }
            }
        } else if import_statement.contains('"') || import_statement.contains("'") {
            // Extract filename from path
            let path = import_statement
                .split('"')
                .nth(1)
                .or_else(|| import_statement.split('\'').nth(1));

            if let Some(path_str) = path {
                if let Some(filename) = Path::new(path_str).file_stem() {
                    return Some(filename.to_string_lossy().to_string());
                }
            }
        }
        None
    }

    fn analyze_cross_file_vulnerabilities(&mut self) -> String {
        let mut impact_count = 0;

        // Check for vulnerabilities that could affect other contracts
        for vuln in &mut self.total_vulnerabilities {
            let mut impacted_files = Vec::new();

            // Check which other contracts import this one
            if let Some(contract_info) = self.contracts.get(&vuln.file_path) {
                let importers = Self::importers_of(&self.contracts, &vuln.file_path, contract_info);
                impact_count += importers.len();
                impacted_files = importers;
            }

            vuln.cross_file_impact = impacted_files;
        }

        format!("  ✅ Found {impact_count} cross-file vulnerability impacts")
    }

    /// Files that import `target`.
    ///
    /// The substring test `import.contains(name)` matched far too much (`Token` is inside
    /// `IToken.sol`, `TokenVault.sol`, `"./mocks/TokenMock.sol"`, ...), so the impact count
    /// and every "critical path" built from it were inflated. Compare the resolved import
    /// path against the target file instead, and fall back to a word-boundary match on the
    /// named-import list.
    fn importers_of(
        contracts: &BTreeMap<PathBuf, ContractInfo>,
        target_path: &Path,
        target: &ContractInfo,
    ) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let target_file = target_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string());
        for (other_path, other_info) in contracts {
            if other_path == target_path {
                continue;
            }
            let imports_target = other_info.imports.iter().any(|import| {
                // `import "..."` path form: compare the resolved file.
                if let Some(path) = import_path(import) {
                    let resolved = other_path
                        .parent()
                        .map(|dir| dir.join(&path))
                        .unwrap_or_else(|| PathBuf::from(&path));
                    let same_by_path = resolved
                        .canonicalize()
                        .ok()
                        .zip(target_path.canonicalize().ok())
                        .map(|(a, b)| a == b)
                        .unwrap_or(false);
                    // Whole last component, not a string suffix: `import
                    // "./mocks/MyToken.sol"` is not an import of `src/Token.sol`, and
                    // counting it as one inflated `cross_file_impact` and every critical
                    // path built from it.
                    let same_by_name = target_file
                        .as_deref()
                        .is_some_and(|name| path.rsplit(['/', '\\']).next() == Some(name));
                    if same_by_path || same_by_name {
                        return true;
                    }
                }
                // `import {A, B} from "..."` symbol form: exact symbol match.
                named_imports(import).iter().any(|sym| sym == &target.name)
            });
            if imports_target {
                out.push(other_path.clone());
            }
        }
        out
    }

    /// Render the analysis report instead of printing it, so `--output` can receive it.
    pub fn render_analysis_report(&self, result: &ProjectAnalysisResult) -> String {
        let mut out = String::new();
        macro_rules! line {
            ($($arg:tt)*) => { let _ = writeln!(out, $($arg)*); };
        }

        line!(
            "\n{}",
            "📊 PROJECT SECURITY ANALYSIS REPORT".bright_blue().bold()
        );
        line!("{}", "━".repeat(60).bright_blue());
        line!(
            "Incident snapshot reviewed: {}",
            crate::reporting::ReportContext::current().incident_snapshot_reviewed_on
        );
        line!("Findings require review; incident references are comparisons, not exploit confirmation.");

        line!("\n{}", "📋 Project Overview".bright_cyan().bold());
        line!("  Total Files Scanned: {}", result.total_files);
        line!("  Total Contracts: {}", result.total_contracts);
        line!("  Total Vulnerabilities: {}", result.total_vulnerabilities);
        line!("  Project Risk Score: {:.1}/100", result.risk_score);
        if !result.skipped_files.is_empty() {
            line!(
                "  Files not analysed: {} (results are incomplete)",
                result.skipped_files.len()
            );
        }

        line!("\n{}", "⚠️ Risk Assessment".bright_yellow().bold());
        let risk_level = match result.risk_score {
            score if score >= 75.0 => "CRITICAL".red().bold(),
            score if score >= 50.0 => "HIGH".bright_red().bold(),
            score if score >= 25.0 => "MEDIUM".yellow().bold(),
            score if score > 0.0 => "LOW".green().bold(),
            _ => "MINIMAL".bright_green().bold(),
        };
        line!("  Overall Risk Level: {}", risk_level);

        if !result.vulnerability_hotspots.is_empty() {
            line!("\n{}", "🔥 Vulnerability Hotspots".bright_red().bold());
            for (idx, hotspot) in result.vulnerability_hotspots.iter().take(5).enumerate() {
                let relative_path = hotspot
                    .file
                    .strip_prefix(&self.project_path)
                    .unwrap_or(&hotspot.file);
                line!(
                    "  {}. {} ({} issues, severity score: {:.1})",
                    idx + 1,
                    relative_path.display(),
                    hotspot.vulnerability_count,
                    hotspot.severity_score
                );
            }
        }

        if !result.critical_paths.is_empty() {
            line!(
                "\n{}",
                "🚨 Critical Vulnerability Paths".bright_red().bold()
            );
            for (idx, path) in result.critical_paths.iter().take(3).enumerate() {
                line!("  Path {}:", idx + 1);
                line!("    Severity: {:?}", path.severity);
                line!("    Description: {}", path.description);
                line!("    Affected files:");
                for file in &path.path {
                    let relative_path = file.strip_prefix(&self.project_path).unwrap_or(file);
                    line!("      - {}", relative_path.display());
                }
            }
        }

        if !result.dependency_graph.is_empty() {
            line!("\n{}", "🔗 Contract Dependencies".bright_cyan().bold());
            // Ordered map: the same five entries, in the same order, every run.
            for (contract, deps) in result.dependency_graph.iter().take(5) {
                if !deps.is_empty() {
                    line!("  {} depends on: {:?}", contract, deps);
                }
            }
        }

        line!("\n{}", "━".repeat(60).bright_blue());
        line!("{}", "✅ Analysis Complete".bright_green().bold());
        out
    }

    fn identify_critical_paths(&self) -> Vec<CriticalPath> {
        let mut critical_paths = Vec::new();

        // Find paths with high-severity vulnerabilities that affect multiple files
        for vuln in &self.total_vulnerabilities {
            if matches!(
                vuln.vulnerability.severity,
                VulnerabilitySeverity::Critical | VulnerabilitySeverity::High
            ) && !vuln.cross_file_impact.is_empty()
            {
                let mut path = vec![vuln.file_path.clone()];
                path.extend(vuln.cross_file_impact.clone());

                critical_paths.push(CriticalPath {
                    path,
                    severity: vuln.vulnerability.severity.clone(),
                    description: format!(
                        "{} - {}",
                        vuln.vulnerability.title, vuln.vulnerability.description
                    ),
                });
            }
        }

        critical_paths
    }

    fn identify_vulnerability_hotspots(&self) -> Vec<HotspotInfo> {
        let mut hotspots = Vec::new();

        for (path, info) in &self.contracts {
            if !info.vulnerabilities.is_empty() {
                let severity_score = info
                    .vulnerabilities
                    .iter()
                    .map(|v| match v.severity {
                        VulnerabilitySeverity::Critical => 10.0,
                        VulnerabilitySeverity::High => 7.0,
                        VulnerabilitySeverity::Medium => 4.0,
                        VulnerabilitySeverity::Low => 2.0,
                        VulnerabilitySeverity::Info => 1.0,
                    })
                    .sum();

                hotspots.push(HotspotInfo {
                    file: path.clone(),
                    vulnerability_count: info.vulnerabilities.len(),
                    severity_score,
                });
            }
        }

        // Sort by severity score (descending)
        // `total_cmp` cannot panic on NaN; the path tie-break keeps the order stable, since
        // `self.contracts` is a HashMap and equal scores otherwise surface in random order.
        hotspots.sort_by(|a, b| {
            b.severity_score
                .total_cmp(&a.severity_score)
                .then_with(|| a.file.cmp(&b.file))
        });

        hotspots
    }

    fn calculate_project_risk_score(&self) -> f64 {
        if self.total_vulnerabilities.is_empty() {
            return 0.0;
        }

        let base_score: f64 = self
            .total_vulnerabilities
            .iter()
            .map(|v| match v.vulnerability.severity {
                VulnerabilitySeverity::Critical => 10.0,
                VulnerabilitySeverity::High => 7.0,
                VulnerabilitySeverity::Medium => 4.0,
                VulnerabilitySeverity::Low => 2.0,
                VulnerabilitySeverity::Info => 1.0,
            })
            .sum();

        // Add multiplier for cross-file impacts
        let impact_multiplier = 1.0
            + (self
                .total_vulnerabilities
                .iter()
                .filter(|v| !v.cross_file_impact.is_empty())
                .count() as f64
                * 0.1);

        // Normalize to 0-100 scale

        (base_score * impact_multiplier).min(100.0)
    }

    /// Print the analysis report (the rendered form is what `--output` receives).
    pub fn print_analysis_report(&self, result: &ProjectAnalysisResult) {
        println!("{}", self.render_analysis_report(result));
    }
}

/// The quoted path of an `import` statement, if it has one.
fn import_path(import: &str) -> Option<String> {
    let after = import
        .split_once('"')
        .map(|(_, rest)| ('"', rest))
        .or_else(|| import.split_once('\'').map(|(_, rest)| ('\'', rest)))?;
    let (quote, rest) = after;
    rest.split(quote).next().map(|s| s.to_string())
}

/// The symbols of an `import {A, B as C} from "..."` statement.
fn named_imports(import: &str) -> Vec<String> {
    let Some(open) = import.find('{') else {
        return Vec::new();
    };
    let rest = &import[open + 1..];
    let Some(close) = rest.find('}') else {
        return Vec::new();
    };
    rest[..close]
        .split(',')
        .map(|part| {
            // `A as B` imports A under the name B; the dependency is on A.
            part.split_whitespace()
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod skip_regression_tests {
    use super::*;

    /// One file the scanner refuses must not abort analysis of the rest of the project.
    #[test]
    fn an_unanalyzable_file_does_not_abort_the_project_scan() {
        let dir = std::env::temp_dir().join(format!(
            "41swara-project-skip-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create project test directory");
        std::fs::write(
            dir.join("small.sol"),
            "pragma solidity ^0.8.20;\ncontract Small { uint256 public x; }\n",
        )
        .expect("write small fixture");
        // Comfortably over the 10 MB default limit so scan_file rejects it.
        std::fs::write(
            dir.join("oversized.sol"),
            format!(
                "pragma solidity ^0.8.20;\ncontract Oversized {{\n{}}}\n",
                "    uint256 public filler;\n".repeat(520_000)
            ),
        )
        .expect("write oversized fixture");

        let result = ProjectScanner::new(dir.clone(), false)
            .scan_project()
            .expect("an oversized file must be skipped, not fatal");

        assert!(
            result.total_files >= 1,
            "the analyzable file should still have been scanned"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod robustness_tests {
    use super::*;

    /// `import } from { "x";` used to panic with "byte range starts at 15 but ends at 7":
    /// the closing brace was searched from the start of the line, not after the opening one.
    #[test]
    fn malformed_import_braces_do_not_panic() {
        let scanner = ProjectScanner::new(PathBuf::from("."), false);
        assert_eq!(
            scanner.extract_imported_contract("import } from { \"./x.sol\";"),
            None
        );
        assert_eq!(
            scanner.extract_imported_contract("import {A, B} from \"./x.sol\";"),
            Some("A".to_string())
        );
        assert_eq!(
            scanner.extract_imported_contract("import { from \"./x.sol\";"),
            None
        );
        assert_eq!(
            scanner.extract_imported_contract("import {日本, B} from \"./x.sol\";"),
            Some("日本".to_string())
        );
    }
}
