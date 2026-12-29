use colored::*;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::parser::CompilerInfo;
use crate::reporting::{FindingReview, ReportContext};
use crate::vulnerabilities::{Vulnerability, VulnerabilityConfidence, VulnerabilitySeverity};

/// One file-level finding that recurs verbatim in several files of a directory scan.
///
/// `pragma solidity ^0.8.24;` draws the same Floating Pragma / PUSH0 / compiler-advisory
/// findings in every file that carries it; a 5-file project listed each of them five
/// times. The human-facing reports (terminal text and Markdown) show such a finding once
/// with the files it affects. JSON/SARIF are untouched: machine consumers and the corpus
/// baseline depend on one finding per file.
pub struct RepeatedFinding {
    /// The finding as reported in the first affected file.
    pub finding: Vulnerability,
    /// Every affected file with the line the finding sits on there.
    pub locations: Vec<(PathBuf, usize)>,
}

/// Grouping key for a FILE-LEVEL finding: one reported on the `pragma` directive, so it
/// describes the file's compiler constraint rather than any code in it. Findings on code
/// are never grouped, even when their text happens to repeat.
fn file_level_key(vuln: &Vulnerability) -> Option<(String, String, String, String)> {
    let snippet = vuln.code_snippet.trim();
    snippet.starts_with("pragma").then(|| {
        (
            vuln.title.clone(),
            vuln.description.clone(),
            vuln.severity.as_str().to_string(),
            snippet.to_string(),
        )
    })
}

/// File-level findings identical (same title, description, severity and pragma line) in
/// at least two files, in first-seen order.
pub fn repeated_file_level_findings<'a>(
    results: impl IntoIterator<Item = (&'a Path, &'a [Vulnerability])>,
) -> Vec<RepeatedFinding> {
    let mut groups: Vec<RepeatedFinding> = Vec::new();
    let mut index: HashMap<(String, String, String, String), usize> = HashMap::new();
    for (path, vulns) in results {
        for vuln in vulns {
            let Some(key) = file_level_key(vuln) else {
                continue;
            };
            match index.get(&key) {
                Some(&i) => {
                    // The same file twice (two identical findings) is not a repeat.
                    if !groups[i].locations.iter().any(|(p, _)| p == path) {
                        groups[i]
                            .locations
                            .push((path.to_path_buf(), vuln.line_number));
                    }
                }
                None => {
                    index.insert(key, groups.len());
                    groups.push(RepeatedFinding {
                        finding: vuln.clone(),
                        locations: vec![(path.to_path_buf(), vuln.line_number)],
                    });
                }
            }
        }
    }
    groups.retain(|g| g.locations.len() > 1);
    groups
}

/// Is `vuln` one of the grouped findings (shown once in the repeated-findings section)?
fn is_grouped(groups: &[RepeatedFinding], vuln: &Vulnerability) -> bool {
    file_level_key(vuln).is_some_and(|key| {
        groups
            .iter()
            .any(|g| file_level_key(&g.finding).as_ref() == Some(&key))
    })
}

pub struct VulnerabilityReporter {
    format: String,
    results: HashMap<PathBuf, Vec<Vulnerability>>,
    compiler_infos: HashMap<PathBuf, CompilerInfo>,
    /// Files actually analysed / not analysable, when the caller knows them. `results`
    /// only holds files that have findings, so its length is not "files scanned".
    files_scanned: Option<usize>,
    files_errored: usize,
    /// Print each finding's `fix_suggestion` when it has one (`--show-fixes`, which was
    /// parsed and then never read).
    show_fixes: bool,
    /// `[NEW]`/`[KNOWN]` labels for `--diff-output`, keyed by (file, line, title).
    diff_labels: HashMap<(PathBuf, usize, String), &'static str>,
}

impl VulnerabilityReporter {
    pub fn new(format: &str) -> Self {
        Self {
            format: format.to_string(),
            results: HashMap::new(),
            compiler_infos: HashMap::new(),
            files_scanned: None,
            files_errored: 0,
            show_fixes: false,
            diff_labels: HashMap::new(),
        }
    }

    /// Print inline fix suggestions (`--show-fixes`).
    pub fn set_show_fixes(&mut self, show_fixes: bool) {
        self.show_fixes = show_fixes;
    }

    /// Label a finding `[NEW]` or `[KNOWN]` in the terminal output (`--diff-output`).
    pub fn set_diff_label(
        &mut self,
        file_path: &Path,
        line: usize,
        title: &str,
        label: &'static str,
    ) {
        self.diff_labels
            .insert((file_path.to_path_buf(), line, title.to_string()), label);
    }

    /// Record how many files were analysed and how many could not be. Without this the
    /// summary reported the number of files *with findings* as "files scanned" (267 for a
    /// 319-file project), hiding both clean files and files that were skipped.
    pub fn set_scan_stats(&mut self, files_scanned: usize, files_errored: usize) {
        self.files_scanned = Some(files_scanned);
        self.files_errored = files_errored;
    }

    /// Store compiler info for a file (call before or after add_file_results).
    pub fn set_compiler_info(&mut self, file_path: &Path, info: CompilerInfo) {
        self.compiler_infos.insert(file_path.to_path_buf(), info);
    }

    /// Print the clean Markdown-style report for one file.
    pub fn generate_clean_report(&self, file_path: &Path, vulnerabilities: &[Vulnerability]) {
        println!("{}", self.render_clean_report(file_path, vulnerabilities));
    }

    /// Render the clean report instead of printing it, so `--output` can receive it
    /// (`--report -o FILE` used to print to stdout and write nothing to FILE).
    pub fn render_clean_report(
        &self,
        file_path: &Path,
        vulnerabilities: &[Vulnerability],
    ) -> String {
        let mut out = String::new();
        macro_rules! line {
            ($($arg:tt)*) => { let _ = writeln!(out, $($arg)*); };
        }

        line!("# Smart Contract Vulnerability Report");
        line!();
        line!("**File**: `{}`", file_path.display());
        line!("**Total Vulnerabilities**: {}", vulnerabilities.len());
        line!(
            "**Analysis Date**: {}",
            jiff::Timestamp::now().strftime("%Y-%m-%d %H:%M:%S UTC")
        );
        line!();
        out.push_str(&ReportContext::current().markdown());
        if vulnerabilities.is_empty() {
            line!("No findings matched the selected checks and reporting filters for this file.");
            return out;
        }

        // Group by severity
        let mut critical = Vec::new();
        let mut high = Vec::new();
        let mut medium = Vec::new();
        let mut low = Vec::new();
        let mut info = Vec::new();

        for vuln in vulnerabilities {
            match vuln.severity {
                VulnerabilitySeverity::Critical => critical.push(vuln),
                VulnerabilitySeverity::High => high.push(vuln),
                VulnerabilitySeverity::Medium => medium.push(vuln),
                VulnerabilitySeverity::Low => low.push(vuln),
                VulnerabilitySeverity::Info => info.push(vuln),
            }
        }

        line!("## Vulnerability Summary");
        line!();
        line!("| Severity | Count |");
        line!("|----------|-------|");
        for (name, group) in [
            ("Critical", &critical),
            ("High", &high),
            ("Medium", &medium),
            ("Low", &low),
            ("Info", &info),
        ] {
            if !group.is_empty() {
                line!("| **{}** | {} |", name, group.len());
            }
        }
        line!();

        for (title, group, emoji) in [
            ("Critical Vulnerabilities", &critical, "\u{1f534}"),
            ("High Severity Vulnerabilities", &high, "\u{1f7e0}"),
            ("Medium Severity Vulnerabilities", &medium, "\u{1f7e1}"),
            ("Low Severity Vulnerabilities", &low, "\u{1f7e2}"),
            ("Informational", &info, "\u{1f535}"),
        ] {
            if !group.is_empty() {
                out.push_str(&self.render_severity_section(title, group, emoji));
            }
        }
        out
    }

    fn render_severity_section(
        &self,
        title: &str,
        vulnerabilities: &[&Vulnerability],
        emoji: &str,
    ) -> String {
        let mut out = String::new();
        macro_rules! line {
            ($($arg:tt)*) => { let _ = writeln!(out, $($arg)*); };
        }
        line!("## {emoji} {title}");
        line!();

        for (index, vuln) in vulnerabilities.iter().enumerate() {
            line!(
                "### {}.{} {} (Line {})",
                emoji,
                index + 1,
                vuln.title,
                vuln.line_number
            );
            line!();
            line!("**Category**: {}", vuln.category.as_str());
            line!();
            if let Some(cvss) = vuln.cvss_score {
                line!(
                    "**CVSS 3.1:** {cvss:.1} (`{}`)",
                    vuln.cvss_vector.as_deref().unwrap_or("unavailable")
                );
                line!();
            }
            let review = FindingReview::from_finding(vuln);
            out.push_str(&review.markdown());
            if review.recent_incidents.is_empty() && !vuln.exploit_references.is_empty() {
                line!(
                    "**Historical pattern references (not proof of this finding):** {}",
                    vuln.exploit_references.join("; ")
                );
                line!();
            }
            line!("**Description**: {}", vuln.description);
            line!();
            line!("**Code Location**:");
            line!("```solidity");
            line!("{}", vuln.code_snippet);
            line!("```");
            line!();
            line!("**Recommendation**: {}", vuln.recommendation);
            if self.show_fixes {
                if let Some(fix) = &vuln.fix_suggestion {
                    line!();
                    line!("**Suggested fix**: {fix}");
                }
            }
            line!();
            line!("---");
            line!();
        }
        out
    }

    pub fn add_file_results(&mut self, file_path: &Path, vulnerabilities: Vec<Vulnerability>) {
        // Print results immediately for better user experience
        if !vulnerabilities.is_empty() {
            match self.format.as_str() {
                "json" => self.print_json_results(file_path, &vulnerabilities),
                _ => self.print_text_results(file_path, &vulnerabilities),
            }
        } else {
            println!(
                "{} No vulnerabilities found in {}",
                "✅".green(),
                file_path.display()
            );
        }

        self.results
            .insert(file_path.to_path_buf(), vulnerabilities);
    }

    /// Add results without printing to stdout.
    /// Used when output format is JSON/SARIF but we still need results for markdown report generation.
    pub fn add_file_results_silent(
        &mut self,
        file_path: &Path,
        vulnerabilities: Vec<Vulnerability>,
    ) {
        self.results
            .insert(file_path.to_path_buf(), vulnerabilities);
    }

    /// Add every file of a directory scan and, unless `quiet`, print them. File-level
    /// findings repeated across files are printed once, after the per-file sections,
    /// listing the affected files. The stored results stay per file, so the summary
    /// counts still match the JSON output.
    pub fn add_directory_results(
        &mut self,
        results: &[(PathBuf, Vec<Vulnerability>)],
        quiet: bool,
    ) {
        let groups =
            repeated_file_level_findings(results.iter().map(|(p, v)| (p.as_path(), v.as_slice())));
        for (path, vulns) in results {
            if !quiet {
                let shown: Vec<Vulnerability> = vulns
                    .iter()
                    .filter(|v| !is_grouped(&groups, v))
                    .cloned()
                    .collect();
                if !shown.is_empty() {
                    self.print_text_results(path, &shown);
                } else if vulns.is_empty() {
                    println!(
                        "{} No vulnerabilities found in {}",
                        "✅".green(),
                        path.display()
                    );
                }
            }
            self.results.insert(path.clone(), vulns.clone());
        }
        if !quiet && !groups.is_empty() {
            self.print_repeated_findings(&groups);
        }
    }

    fn print_repeated_findings(&self, groups: &[RepeatedFinding]) {
        println!(
            "\n{} {}",
            "🔁 FILE-LEVEL FINDINGS REPEATED ACROSS FILES"
                .bold()
                .bright_blue(),
            "(shown once each)".dimmed()
        );
        println!("{}", "━".repeat(80).bright_blue());
        for group in groups {
            let vuln = &group.finding;
            println!(
                "\n  {} {} [{} files]",
                self.get_severity_icon(&vuln.severity),
                vuln.title.color(vuln.severity.color()).bold(),
                group.locations.len()
            );
            println!(
                "     Validation: needs review | Confidence: {}% | Priority: {}",
                vuln.confidence_percent,
                vuln.priority_label()
            );
            println!(
                "     {}: {}",
                "Description".bright_cyan().bold(),
                vuln.description
            );
            println!(
                "     {}: {}",
                "Code".bright_magenta().bold(),
                vuln.code_snippet.trim().bright_white()
            );
            println!(
                "     {}: {}",
                "Recommendation".bright_green().bold(),
                vuln.recommendation
            );
            println!("     {}:", "Affected files".bright_yellow().bold());
            for (path, line) in &group.locations {
                println!("       - {}:{}", path.display(), line);
            }
        }
        println!("\n{}", "━".repeat(80).bright_blue());
    }

    fn print_text_results(&self, file_path: &Path, vulnerabilities: &[Vulnerability]) {
        println!(
            "\n{} {} (Line-by-line Analysis)",
            "🔍 SCAN RESULTS FOR".bold().bright_blue(),
            file_path.display().to_string().bright_white().bold()
        );
        println!("{}", "━".repeat(80).bright_blue());

        let mut current_category = None;

        for vuln in vulnerabilities {
            // Print category header if it's a new category
            if current_category.as_ref() != Some(&vuln.category) {
                println!(
                    "\n{} {}",
                    "📋".bright_yellow(),
                    vuln.category.as_str().bright_yellow().bold()
                );
                current_category = Some(vuln.category.clone());
            }

            // Format location string with line range if applicable
            let location = if let Some(end_line) = vuln.end_line_number {
                if end_line > vuln.line_number {
                    format!("Lines {}-{}", vuln.line_number, end_line)
                } else {
                    format!("Line {}", vuln.line_number)
                }
            } else {
                format!("Line {}", vuln.line_number)
            };

            // Print vulnerability details with confidence indicator
            let confidence_icon = match vuln.confidence {
                VulnerabilityConfidence::High => "●",
                VulnerabilityConfidence::Medium => "◐",
                VulnerabilityConfidence::Low => "○",
            };

            let diff_label = self
                .diff_labels
                .get(&(
                    file_path.to_path_buf(),
                    vuln.line_number,
                    vuln.title.clone(),
                ))
                .map(|label| format!("{label} "))
                .unwrap_or_default();

            println!(
                "\n  {}{} {} {} [{}]",
                diff_label,
                self.get_severity_icon(&vuln.severity),
                confidence_icon.bright_white(),
                vuln.title.color(vuln.severity.color()).bold(),
                location.bright_white().bold()
            );

            println!(
                "     {}: {}",
                "Description".bright_cyan().bold(),
                vuln.description
            );

            // Print context if available
            if let Some(ref context_before) = vuln.context_before {
                println!("     {}:", "Context".bright_blue().bold());
                for (i, line) in context_before.lines().enumerate() {
                    let line_num = vuln
                        .line_number
                        .saturating_sub(context_before.lines().count() - i);
                    println!(
                        "       {} │ {}",
                        format!("{line_num:>4}").dimmed(),
                        line.dimmed()
                    );
                }
            }

            // Print the vulnerable code with line number
            println!("     {}:", "Vulnerable Code".bright_magenta().bold());
            println!(
                "       {} │ {}",
                format!("{:>4}", vuln.line_number).bright_red(),
                vuln.code_snippet.bright_white().bold()
            );

            // Print context after if available
            if let Some(ref context_after) = vuln.context_after {
                for (i, line) in context_after.lines().enumerate() {
                    let line_num = vuln.line_number + 1 + i;
                    println!(
                        "       {} │ {}",
                        format!("{line_num:>4}").dimmed(),
                        line.dimmed()
                    );
                }
            }

            println!(
                "     {}: {}",
                "Recommendation".bright_green().bold(),
                vuln.recommendation
            );

            // CVSS score and priority label.
            // Use the composite Vulnerability::risk_score (CVSS x confidence x
            // exploit history) so the console matches the professional reporter
            // and the documented ranking, rather than a divergent CVSS-only formula.
            let priority_full = vuln.priority_label();
            let priority_label = if priority_full.starts_with("P1") {
                "P1".bright_red().bold()
            } else if priority_full.starts_with("P2") {
                "P2".bright_yellow().bold()
            } else {
                "P3".dimmed().bold()
            };

            let cvss_display = vuln
                .cvss_score
                .map(|s| format!("{s:.1}"))
                .unwrap_or_else(|| "-".to_string());

            println!(
                "     {}: {} | {}: {} | {}: {} | {}: {}",
                "Severity".bright_red().bold(),
                vuln.severity.as_str().color(vuln.severity.color()).bold(),
                "CVSS".bright_cyan().bold(),
                cvss_display.bright_white(),
                "Confidence".bright_yellow().bold(),
                self.get_confidence_str(&vuln.confidence),
                "Priority".bright_magenta().bold(),
                priority_label
            );

            if self.show_fixes {
                match vuln.fix_suggestion.as_deref() {
                    Some(fix) => println!("     {}: {}", "Fix".bright_green().bold(), fix),
                    None => println!(
                        "     {}: no inline fix available for this rule",
                        "Fix".dimmed()
                    ),
                }
            }

            let review = FindingReview::from_finding(vuln);
            println!("     Validation: needs review; no executed reproduction asserted");
            if review.recent_incidents.is_empty() && !vuln.exploit_references.is_empty() {
                println!(
                    "     {}: {}",
                    "Historical pattern references".bright_blue().bold(),
                    vuln.exploit_references.join("; ")
                );
            }
            for incident in &review.recent_incidents {
                println!(
                    "     Incident comparison: {} ({}, {})",
                    incident.name, incident.date, incident.amount
                );
                println!("       Coverage: {}", incident.coverage_note);
                println!("       Sources: {}", incident.sources.join("; "));
            }
            println!("     Verify: {}", review.verification_steps[0]);
        }

        println!("\n{}", "━".repeat(80).bright_blue());
    }

    fn get_confidence_str(&self, confidence: &VulnerabilityConfidence) -> ColoredString {
        match confidence {
            VulnerabilityConfidence::High => "High".bright_red().bold(),
            VulnerabilityConfidence::Medium => "Medium".bright_yellow(),
            VulnerabilityConfidence::Low => "Low".dimmed(),
        }
    }

    fn print_json_results(&self, file_path: &Path, vulnerabilities: &[Vulnerability]) {
        // The new fields (cvss_score, cvss_vector, exploit_references, attack_path)
        // are already included via serde Serialize on the Vulnerability struct
        let json_output = serde_json::json!({
            "file": file_path.to_string_lossy(),
            "scanner_version": env!("CARGO_PKG_VERSION"),
            "report_context": ReportContext::current(),
            "vulnerabilities": crate::reporting::findings_json(vulnerabilities),
            "total_count": vulnerabilities.len()
        });

        println!("{}", serde_json::to_string_pretty(&json_output).unwrap());
    }

    pub fn print_summary(&self) {
        let total_files = self.files_scanned.unwrap_or(self.results.len());
        let total_vulnerabilities: usize = self.results.values().map(|v| v.len()).sum();

        if self.format == "json" {
            let summary = serde_json::json!({
                "summary": {
                    "total_files_scanned": total_files,
                    "total_vulnerabilities": total_vulnerabilities,
                    "severity_breakdown": self.get_severity_breakdown(),
                    "category_breakdown": self.get_category_breakdown()
                }
            });
            println!("\n{}", serde_json::to_string_pretty(&summary).unwrap());
            return;
        }

        // Text format summary
        println!("\n{}", "📊 VULNERABILITY SCAN SUMMARY".bright_blue().bold());
        println!("{}", "━".repeat(50).bright_blue());
        println!(
            "Incident snapshot reviewed: {}",
            ReportContext::current().incident_snapshot_reviewed_on
        );
        println!("Findings require review; incident references are comparisons, not exploit confirmation.");

        println!(
            "📁 Files scanned: {} ({} with findings)",
            total_files.to_string().bright_white().bold(),
            self.results.len()
        );
        if self.files_errored > 0 {
            println!(
                "⛔ Files NOT scanned: {} (see errors above; results are incomplete)",
                self.files_errored.to_string().bright_red().bold()
            );
        }
        println!(
            "🔍 Total issues found: {}",
            if total_vulnerabilities > 0 {
                total_vulnerabilities.to_string().bright_red().bold()
            } else {
                total_vulnerabilities.to_string().bright_green().bold()
            }
        );

        if total_vulnerabilities > 0 {
            println!("\n{}", "🎯 SEVERITY BREAKDOWN".bright_yellow().bold());
            let severity_counts = self.get_severity_breakdown();
            for (severity, count) in [
                (
                    VulnerabilitySeverity::Critical,
                    severity_counts.get("CRITICAL").unwrap_or(&0),
                ),
                (
                    VulnerabilitySeverity::High,
                    severity_counts.get("HIGH").unwrap_or(&0),
                ),
                (
                    VulnerabilitySeverity::Medium,
                    severity_counts.get("MEDIUM").unwrap_or(&0),
                ),
                (
                    VulnerabilitySeverity::Low,
                    severity_counts.get("LOW").unwrap_or(&0),
                ),
                (
                    VulnerabilitySeverity::Info,
                    severity_counts.get("INFO").unwrap_or(&0),
                ),
            ] {
                if *count > 0 {
                    println!(
                        "  {} {}: {}",
                        self.get_severity_icon(&severity),
                        severity.as_str().color(severity.color()).bold(),
                        count.to_string().bright_white().bold()
                    );
                }
            }

            println!("\n{}", "📂 CATEGORY BREAKDOWN".bright_cyan().bold());
            let mut categories: Vec<_> = self.get_category_breakdown().into_iter().collect();
            categories.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0))); // count desc, then name

            for (category, count) in categories.iter().take(10) {
                // Show top 10 categories
                if *count > 0 {
                    println!(
                        "  • {}: {}",
                        category.bright_white(),
                        count.to_string().bright_yellow().bold()
                    );
                }
            }
        }

        println!("\n{}", "━".repeat(50).bright_blue());

        if total_vulnerabilities > 0 {
            println!("⚠️  {}", "Review the issues above and follow the recommendations to improve your smart contract security.".bright_yellow());
        } else {
            println!(
                "✅ {}",
                "Great! No obvious vulnerabilities detected in the scanned contracts."
                    .bright_green()
            );
        }

        println!("{}", "🔒 Remember: This tool provides basic vulnerability detection. Consider professional audits for production contracts.".bright_blue());
        println!();
        println!("{}", "━".repeat(50).bright_blue());
        println!("🌐 For a more in-depth analysis and professional audit of your smart contract");
        println!(
            "   vulnerabilities, visit {} or contact the team directly.",
            "41swara.com".bright_cyan().bold()
        );
        println!("{}", "━".repeat(50).bright_blue());
    }

    fn get_severity_breakdown(&self) -> HashMap<String, usize> {
        let mut breakdown = HashMap::new();

        for vulnerabilities in self.results.values() {
            for vuln in vulnerabilities {
                *breakdown
                    .entry(vuln.severity.as_str().to_string())
                    .or_insert(0) += 1;
            }
        }

        breakdown
    }

    fn get_category_breakdown(&self) -> HashMap<String, usize> {
        let mut breakdown = HashMap::new();

        for vulnerabilities in self.results.values() {
            for vuln in vulnerabilities {
                *breakdown
                    .entry(vuln.category.as_str().to_string())
                    .or_insert(0) += 1;
            }
        }

        breakdown
    }

    fn get_severity_icon(&self, severity: &VulnerabilitySeverity) -> &str {
        match severity {
            VulnerabilitySeverity::Critical => "🚨",
            VulnerabilitySeverity::High => "⚠️ ",
            VulnerabilitySeverity::Medium => "⚡",
            VulnerabilitySeverity::Low => "💡",
            VulnerabilitySeverity::Info => "ℹ️ ",
        }
    }

    /// Generate a full markdown report as a String for saving to a file.
    /// Includes title, scan metadata, severity summary table, per-file findings
    /// with code snippets, and a category breakdown.
    pub fn generate_markdown_report(&self) -> String {
        let mut report = String::new();
        let total_files = self.files_scanned.unwrap_or(self.results.len());
        let total_vulnerabilities: usize = self.results.values().map(|v| v.len()).sum();
        let now = jiff::Timestamp::now().strftime("%Y-%m-%d %H:%M:%S UTC");

        // Header
        report.push_str("# 41Swara Smart Contract Security Report\n\n");
        report.push_str(concat!(
            "**Scanner Version**: ",
            env!("CARGO_PKG_VERSION"),
            "\n"
        ));
        report.push_str(&format!("**Analysis Date**: {now}\n"));
        report.push_str(&format!("**Files Scanned**: {total_files}\n"));
        report.push_str(&format!(
            "**Files With Findings**: {}\n",
            self.results.len()
        ));
        if self.files_errored > 0 {
            report.push_str(&format!(
                "**Files Not Scanned**: {} (unreadable, skipped or analyzer error - results are incomplete)\n",
                self.files_errored
            ));
        }
        report.push_str(&format!(
            "**Total Vulnerabilities**: {total_vulnerabilities}\n\n"
        ));
        report.push_str(&ReportContext::current().markdown());

        // Compiler Version Analysis section
        if !self.compiler_infos.is_empty() {
            report.push_str("## Compiler Version Analysis\n\n");
            report.push_str("| File | Solidity Version | Constraint | Status | Known Issues | Recommendation |\n");
            report.push_str(
                "|------|-----------------|------------|--------|-------------|----------------|\n",
            );
            let mut sorted_infos: Vec<_> = self.compiler_infos.iter().collect();
            sorted_infos.sort_by_key(|(path, _)| (*path).clone());
            for (file_path, info) in &sorted_infos {
                let file_display = file_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown");
                let status_icon = match info.age {
                    crate::parser::VersionAge::Current => "✅ Current",
                    crate::parser::VersionAge::Recent => "🟢 Recent",
                    crate::parser::VersionAge::Aging => "🟡 Aging",
                    crate::parser::VersionAge::Outdated => "🟠 Outdated",
                    crate::parser::VersionAge::Critical => "🔴 Critical",
                };
                let recommendation = if info.upgrade_recommended {
                    format!("Upgrade to {}", info.latest_recommended)
                } else {
                    "Up to date".to_string()
                };
                report.push_str(&format!(
                    "| `{}` | {} | {} | {} | {} | {} |\n",
                    file_display,
                    info.version_string,
                    info.constraint,
                    status_icon,
                    info.known_cves,
                    recommendation,
                ));
            }
            report.push('\n');
        }

        if total_vulnerabilities == 0 {
            report.push_str(if self.files_errored > 0 {
                "Scan incomplete. No findings were reported from the files analyzed; unscanned files remain unassessed.\n\n"
            } else {
                "No findings matched the selected checks and reporting filters.\n\n"
            });
            report.push_str("> **Note**: This is an automated scan. Consider a professional audit for production contracts.\n\n");
            report.push_str("---\n\n");
            report.push_str("## Need a Deeper Analysis?\n\n");
            report.push_str("Even clean automated scans can miss complex logic vulnerabilities. ");
            report.push_str("For a comprehensive, in-depth audit of your smart contracts, ");
            report.push_str("visit **[41swara.com](https://41swara.com)** or contact our security team directly.\n");
            return report;
        }

        // Severity summary table
        let severity_counts = self.get_severity_breakdown();
        report.push_str("## Severity Summary\n\n");
        report.push_str("| Severity | Count |\n");
        report.push_str("|----------|-------|\n");
        for (label, key) in [
            ("🚨 Critical", "CRITICAL"),
            ("⚠️  High", "HIGH"),
            ("⚡ Medium", "MEDIUM"),
            ("💡 Low", "LOW"),
            ("ℹ️  Info", "INFO"),
        ] {
            let count = severity_counts.get(key).unwrap_or(&0);
            if *count > 0 {
                report.push_str(&format!("| **{label}** | {count} |\n"));
            }
        }
        report.push('\n');

        // Category breakdown
        let mut categories: Vec<_> = self.get_category_breakdown().into_iter().collect();
        categories.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        if !categories.is_empty() {
            report.push_str("## Category Breakdown\n\n");
            report.push_str("| Category | Count |\n");
            report.push_str("|----------|-------|\n");
            for (category, count) in &categories {
                report.push_str(&format!("| {category} | {count} |\n"));
            }
            report.push('\n');
        }

        // Per-file detailed findings
        report.push_str("---\n\n");
        report.push_str("## Detailed Findings\n\n");

        // Sort files for deterministic output
        let mut sorted_files: Vec<_> = self.results.iter().collect();
        sorted_files.sort_by_key(|(path, _)| (*path).clone());

        // File-level findings repeated across files are written once, below.
        let groups = repeated_file_level_findings(
            sorted_files
                .iter()
                .map(|(p, v)| (p.as_path(), v.as_slice())),
        );

        for (file_path, vulnerabilities) in &sorted_files {
            let vulnerabilities: Vec<Vulnerability> = vulnerabilities
                .iter()
                .filter(|v| !is_grouped(&groups, v))
                .cloned()
                .collect();
            if vulnerabilities.is_empty() {
                continue;
            }

            report.push_str(&format!("### {}\n\n", file_path.display()));

            // Group vulnerabilities by severity for this file
            let mut by_severity: Vec<(&str, Vec<&Vulnerability>)> = Vec::new();
            for (label, severity) in [
                ("🚨 Critical", VulnerabilitySeverity::Critical),
                ("⚠️  High", VulnerabilitySeverity::High),
                ("⚡ Medium", VulnerabilitySeverity::Medium),
                ("💡 Low", VulnerabilitySeverity::Low),
                ("ℹ️  Info", VulnerabilitySeverity::Info),
            ] {
                let matching: Vec<&Vulnerability> = vulnerabilities
                    .iter()
                    .filter(|v| v.severity == severity)
                    .collect();
                if !matching.is_empty() {
                    by_severity.push((label, matching));
                }
            }

            for (severity_label, vulns) in by_severity {
                report.push_str(&format!("#### {} ({})\n\n", severity_label, vulns.len()));

                for (i, vuln) in vulns.iter().enumerate() {
                    let location = if let Some(end_line) = vuln.end_line_number {
                        if end_line > vuln.line_number {
                            format!("Lines {}-{}", vuln.line_number, end_line)
                        } else {
                            format!("Line {}", vuln.line_number)
                        }
                    } else {
                        format!("Line {}", vuln.line_number)
                    };

                    report.push_str(&format!(
                        "**{}.** {} — `{}`\n\n",
                        i + 1,
                        vuln.title,
                        location
                    ));
                    report.push_str(&format!("- **Category**: {}\n", vuln.category.as_str()));
                    if let Some(cvss) = vuln.cvss_score {
                        report.push_str(&format!(
                            "- **CVSS**: {cvss:.1} (`{}`)\n",
                            vuln.cvss_vector.as_deref().unwrap_or("unavailable")
                        ));
                    }
                    report.push('\n');
                    let review = FindingReview::from_finding(vuln);
                    report.push_str(&review.markdown());
                    if review.recent_incidents.is_empty() && !vuln.exploit_references.is_empty() {
                        report.push_str(&format!(
                            "**Historical pattern references (not proof of this finding):** {}\n\n",
                            vuln.exploit_references.join("; ")
                        ));
                    }
                    report.push_str(&format!("- **Description**: {}\n", vuln.description));
                    report.push_str(&format!("\n```solidity\n{}\n```\n\n", vuln.code_snippet));
                    if let Some(ref attack_path) = vuln.attack_path {
                        report.push_str("**Potential Attack Path (Requires Validation)**:\n");
                        report.push_str(attack_path);
                        report.push_str("\n\n");
                    }
                    report.push_str(&format!("**Recommendation**: {}\n\n", vuln.recommendation));
                    report.push_str("---\n\n");
                }
            }
        }

        if !groups.is_empty() {
            report.push_str("### File-Level Findings Repeated Across Files\n\n");
            for (i, group) in groups.iter().enumerate() {
                let vuln = &group.finding;
                report.push_str(&format!(
                    "**{}.** {} — {} ({} files)\n\n",
                    i + 1,
                    vuln.title,
                    vuln.severity.as_str(),
                    group.locations.len()
                ));
                report.push_str(&format!("- **Category**: {}\n", vuln.category.as_str()));
                report.push_str(&format!("- **Description**: {}\n", vuln.description));
                report.push('\n');
                report.push_str(&FindingReview::from_finding(vuln).markdown());
                report.push_str("- **Affected files**:\n");
                for (path, line) in &group.locations {
                    report.push_str(&format!("  - `{}` (Line {})\n", path.display(), line));
                }
                report.push_str(&format!("\n```solidity\n{}\n```\n\n", vuln.code_snippet));
                report.push_str(&format!("**Recommendation**: {}\n\n", vuln.recommendation));
                report.push_str("---\n\n");
            }
        }

        // Footer
        report.push_str("## Disclaimer\n\n");
        report.push_str(concat!(
            "This report was generated by **41Swara Smart Contract Scanner v",
            env!("CARGO_PKG_VERSION"),
            "**. "
        ));
        report.push_str("Automated scanning provides broad coverage but may produce false positives or miss complex vulnerabilities. ");
        report.push_str("A professional manual audit is recommended for production contracts.\n\n");

        report.push_str("---\n\n");
        report.push_str("## Need a Deeper Analysis?\n\n");
        report.push_str("This automated scan provides a solid foundation, but complex vulnerabilities often require expert human review. ");
        report.push_str(
            "For a comprehensive, in-depth audit of your smart contract vulnerabilities, ",
        );
        report.push_str(
            "visit **[41swara.com](https://41swara.com)** or contact our security team directly.\n",
        );

        report
    }
}
