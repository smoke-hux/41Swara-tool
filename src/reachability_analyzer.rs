//! Reachability Analyzer
//!
//! This module performs reachability analysis on Solidity smart contracts to determine
//! which code paths are reachable from external entry points (public/external functions,
//! constructors, fallback, and receive functions). It builds an intra-contract call graph
//! and uses BFS traversal to find paths from entry points to any given function.
//!
//! The analyzer serves three main purposes in the scanning pipeline:
//! 1. **Filtering**: Removes vulnerabilities found in unreachable (dead) code, reducing
//!    false positives significantly.
//! 2. **Confidence adjustment**: Increases or decreases the confidence score of a
//!    vulnerability based on how many call paths reach the affected code.
//! 3. **Call chain analysis**: Detects nested external calls across function boundaries,
//!    identifying potential reentrancy chains that span multiple functions.
//!
//! The analysis is conservative in two ways, both deliberate:
//!
//! * Contract-level declarations (state variables, pragmas, imports) outside any function
//!   body are always considered reachable.
//! * **Unreachability NEVER deletes a finding.** A regex call graph over one file cannot
//!   see a caller in another file, a `virtual` override, a modifier invocation or a
//!   function selected by a proxy, so "no path found" is an absence of evidence, not
//!   evidence of absence. It is worth -25 confidence and nothing more. This module used to
//!   drop such findings, which took files to zero findings: every finding in a `library`
//!   (a library has no public functions of its own), anything called only from a
//!   `modifier`, anything behind a multi-line function header, and anything in an
//!   `abstract` base whose entry point lives in another file.

use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet, VecDeque};

// Compiled once per process — these run for every scanned file.
/// An internal call: an identifier followed by `(`, not preceded by a `.` (which would
/// make it a member call on another contract).
static CALL_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:^|[^\w.])([a-zA-Z_]\w*)\s*\(").unwrap());
/// A modifier applied in a function header, i.e. a bare or called name sitting between the
/// parameter list and the body.
static MODIFIER_APPLIED_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(only\w+|[a-z]\w*(?:Guard|Lock|Auth|Paused))\b").unwrap());
static MODIFIER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(only\w+|nonReentrant|whenNotPaused|whenPaused|initializer)\b").unwrap()
});
static EXTERNAL_CALL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\.call\{|\.delegatecall\(|\.staticcall\(|\.transfer\(|\.send\(").unwrap()
});

/// Represents a single function (or special function) as a node in the call graph.
///
/// Each node stores the function's visibility, the functions it calls, any
/// access-control modifiers applied to it, and its source span.
#[derive(Debug, Clone)]
pub struct CallGraphNode {
    /// The Solidity visibility specifier (external, public, internal, private).
    pub visibility: Visibility,
    /// Names of other functions called within this function's body.
    pub calls: Vec<String>,
    /// Access-control or state modifiers applied to this function (e.g., "onlyOwner", "nonReentrant").
    pub modifiers: Vec<String>,
    /// The 1-indexed source line where this function is declared.
    pub line: usize,
    /// The 1-indexed source line of the function's closing brace.
    pub end_line: usize,
    /// Whether this function's own body contains an external call
    /// (`.call{`, `.delegatecall(`, `.staticcall(`, `.transfer(`, `.send(`).
    pub makes_external_call: bool,
}

/// Solidity function visibility specifier.
///
/// Determines whether a function is an external entry point that can be called
/// from outside the contract. `External` and `Public` functions are entry points;
/// `Internal` and `Private` functions are not directly callable externally.
#[derive(Debug, Clone, PartialEq)]
pub enum Visibility {
    /// Callable only from outside the contract (not from other internal functions).
    External,
    /// Callable both externally and internally.
    Public,
    /// Callable only from within the contract or derived contracts.
    Internal,
    /// Callable only from within the defining contract.
    Private,
}

/// The complete call graph for a single contract.
///
/// Maps function names to their `CallGraphNode` representations and tracks which
/// functions serve as external entry points.
#[derive(Debug)]
pub struct CallGraph {
    /// All functions in the contract, keyed by function name.
    pub nodes: HashMap<String, CallGraphNode>,
    /// Names of functions that are externally callable entry points
    /// (public, external, constructor, fallback, receive).
    pub entry_points: Vec<String>,
}

/// The result of a reachability query for a specific line or vulnerability.
///
/// Contains whether the target is reachable, the call paths that reach it, and a
/// confidence adjustment value that modifies the vulnerability's confidence score.
#[derive(Debug, Clone)]
pub struct ReachabilityResult {
    /// Whether the target line/function is reachable from any entry point.
    pub is_reachable: bool,
    /// All discovered call paths from entry points to the target function.
    /// Each path is a list of function names (e.g., `["deposit", "internal_transfer", "target"]`).
    pub call_paths: Vec<Vec<String>>,
    /// Confidence adjustment applied to vulnerabilities at this location.
    /// Range: -30 (likely unreachable, reduce confidence) to +30 (highly reachable, boost confidence).
    pub confidence_adjustment: i8,
    /// Human-readable explanation of the reachability determination.
    pub reason: String,
}

/// Performs reachability analysis on Solidity smart contract source code.
///
/// Builds a call graph from the contract source, then uses BFS-based graph
/// traversal to determine which internal functions are reachable from external
/// entry points. This is used to filter out false-positive vulnerabilities in
/// dead code and to adjust confidence scores based on how reachable the
/// vulnerable code is.
pub struct ReachabilityAnalyzer {
    /// When true, prints diagnostic messages about filtered vulnerabilities and call paths.
    verbose: bool,
}

impl ReachabilityAnalyzer {
    /// Creates a new `ReachabilityAnalyzer`.
    ///
    /// # Arguments
    /// * `verbose` - If true, emit diagnostic output when filtering or adjusting vulnerabilities.
    pub fn new(verbose: bool) -> Self {
        Self { verbose }
    }

    /// Build a call graph from contract source code.
    ///
    /// Parses the source line-by-line to identify all functions (regular, constructor,
    /// fallback, receive), extract their visibility, modifiers, and internal calls,
    /// and classify them as entry points or internal-only.
    ///
    /// # Arguments
    /// * `content` - The full Solidity source code of the contract.
    ///
    /// # Returns
    /// A `CallGraph` containing all discovered nodes and entry points.
    pub fn build_call_graph(&self, content: &str) -> CallGraph {
        let mut nodes: HashMap<String, CallGraphNode> = HashMap::new();
        let mut entry_points = Vec::new();

        // Built over the brace-matched index of the MASKED source: a `}` inside a comment
        // or a string literal can no longer truncate a body, and a multi-line function
        // header (`function f(\n    uint256 a\n) external {`) is one callable rather than
        // an unparsed line. `SourceIndex` also gives every callable its real end line, so
        // nothing is cut off at an arbitrary 100-line limit.
        let index = crate::false_positive_filter::SourceIndex::for_source(content);
        let code = index.masked_source();
        let lines: Vec<&str> = code.lines().collect();

        for callable in &index.callables {
            // Up to six lines of declaration (a multi-line parameter list), cut at the
            // opening brace so body text can never be read as a visibility keyword.
            let header_end = (callable.start + 6).min(callable.end);
            let mut header: String = lines
                .get(callable.start.saturating_sub(1)..header_end)
                .unwrap_or(&[])
                .join(" ");
            if let Some(at) = header.find(['{', ';']) {
                header.truncate(at);
            }
            let body = Self::text(&lines, callable.start, callable.end);
            let calls = Self::extract_calls(&body);
            let makes_external_call = EXTERNAL_CALL_RE.is_match(&body);

            // Solidity's default visibility for a function is `public`; a modifier, a
            // constructor and `receive`/`fallback` are reached from outside by definition.
            let (name, visibility, is_entry) = match callable.kind {
                crate::false_positive_filter::CallableKind::Modifier => {
                    // A modifier's body runs on every call to every function that applies
                    // it. Its own name is never "called", so a call-graph walk that ignores
                    // modifiers marks everything they reach as dead code.
                    (callable.name.clone(), Visibility::Public, true)
                }
                crate::false_positive_filter::CallableKind::Special => {
                    // `constructor`, `receive()`, and EVERY `fallback` form -- including
                    // `fallback(bytes calldata) external payable returns (bytes memory)`,
                    // which the old `fallback\s*\(\s*\)` regex could not match.
                    let name = Self::special_name(&header);
                    (name, Visibility::External, true)
                }
                crate::false_positive_filter::CallableKind::Function => {
                    let position = crate::false_positive_filter::modifier_position(&header);
                    let visibility = if position.contains("external") {
                        Visibility::External
                    } else if position.contains("public") {
                        Visibility::Public
                    } else if position.contains("private") {
                        Visibility::Private
                    } else if position.contains("internal") {
                        Visibility::Internal
                    } else {
                        Visibility::Public
                    };
                    // `internal`/`virtual` members of an abstract contract or a library are
                    // entry points as far as THIS file can tell: the caller is in another
                    // file (a derived contract, or a `using L for T` consumer).
                    let inherited_entry =
                        matches!(visibility, Visibility::Internal | Visibility::Private)
                            && (position.contains("virtual")
                                || index.line_is_in_abstract_or_library(callable.start));
                    let is_entry = matches!(visibility, Visibility::External | Visibility::Public)
                        || inherited_entry;
                    (callable.name.clone(), visibility, is_entry)
                }
            };

            if name.is_empty() {
                continue;
            }
            if is_entry && !entry_points.contains(&name) {
                entry_points.push(name.clone());
            }
            let node = CallGraphNode {
                visibility,
                calls,
                modifiers: self.extract_modifiers(&header),
                line: callable.start,
                end_line: callable.end,
                makes_external_call,
            };
            // Overloads and same-named functions in two contracts of one file share a key.
            // Merge instead of overwriting so neither one's callees are lost.
            match nodes.get_mut(&name) {
                Some(existing) => {
                    for callee in node.calls {
                        if !existing.calls.contains(&callee) {
                            existing.calls.push(callee);
                        }
                    }
                    existing.makes_external_call |= node.makes_external_call;
                }
                None => {
                    nodes.insert(name, node);
                }
            }
        }

        CallGraph {
            nodes,
            entry_points,
        }
    }

    /// Lines `[start, end]` (1-based, inclusive) of an already-masked file.
    fn text(lines: &[&str], start: usize, end: usize) -> String {
        let from = start.saturating_sub(1).min(lines.len());
        let to = end.min(lines.len()).max(from);
        lines[from..to].join("\n")
    }

    /// The name of a `constructor` / `receive` / `fallback` declaration.
    fn special_name(header: &str) -> String {
        for candidate in ["constructor", "receive", "fallback"] {
            if header.contains(candidate) {
                return candidate.to_string();
            }
        }
        String::new()
    }

    /// Names invoked from a callable's text: internal calls in the body and the modifiers
    /// named in its header. No line cap -- the text handed in is exactly one callable.
    fn extract_calls(text: &str) -> Vec<String> {
        // Solidity keywords and built-in statements that look like calls but are not.
        let keywords: HashSet<&str> = [
            "if",
            "for",
            "while",
            "require",
            "assert",
            "revert",
            "emit",
            "return",
            "new",
            "delete",
            "mapping",
            "memory",
            "storage",
            "calldata",
            "bytes",
            "string",
            "uint",
            "int",
            "bool",
            "address",
            "function",
            "modifier",
            "constructor",
            "returns",
            "payable",
            "keccak256",
            "abi",
            "type",
            "unchecked",
            "assembly",
            "catch",
            "try",
        ]
        .iter()
        .copied()
        .collect();

        let mut calls = Vec::new();
        for caps in CALL_RE.captures_iter(text) {
            let Some(name) = caps.get(1) else { continue };
            let name = name.as_str();
            if keywords.contains(name) || calls.iter().any(|c: &String| c == name) {
                continue;
            }
            calls.push(name.to_string());
        }
        // A modifier applied to this callable is part of its execution.
        for caps in MODIFIER_APPLIED_RE.captures_iter(text) {
            let Some(name) = caps.get(1) else { continue };
            let name = name.as_str().to_string();
            if !calls.contains(&name) {
                calls.push(name);
            }
        }
        calls
    }

    /// Extract access-control and state modifiers from a function signature line.
    ///
    /// Looks for common modifier patterns like `onlyOwner`, `nonReentrant`,
    /// `whenNotPaused`, `whenPaused`, and `initializer`. These are used later
    /// to determine if a function already has reentrancy protection.
    fn extract_modifiers(&self, line: &str) -> Vec<String> {
        MODIFIER_RE
            .captures_iter(line)
            .filter_map(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .collect()
    }

    /// Compute the reachability result for a named function. This is the
    /// per-function core of `is_line_reachable`; callers that process many
    /// findings memoize it per function name (see `apply_reachability`).
    fn function_reachability(
        &self,
        call_graph: &CallGraph,
        target_func: &str,
    ) -> ReachabilityResult {
        // If the function itself is an entry point, it's directly reachable with high confidence
        if call_graph.entry_points.iter().any(|e| e == target_func) {
            return ReachabilityResult {
                is_reachable: true,
                call_paths: vec![vec![target_func.to_string()]],
                confidence_adjustment: 20, // Boost confidence — directly callable
                reason: "Directly callable external/public function".to_string(),
            };
        }

        // BFS from all entry points to find call paths reaching the target function
        let paths = self.find_all_paths_to(call_graph, target_func);

        if paths.is_empty() {
            // No entry point can reach this function — it's dead code
            return ReachabilityResult {
                is_reachable: false,
                call_paths: vec![],
                confidence_adjustment: -25, // Reduce confidence — likely a false positive
                reason: format!(
                    "Function '{}' is not reachable from any entry point",
                    target_func
                ),
            };
        }

        // Collect distinct entry points that lead to the target
        let entry_points: Vec<String> = paths
            .iter()
            .filter_map(|path| path.first().cloned())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        // More paths means higher confidence the vulnerability is exploitable
        ReachabilityResult {
            is_reachable: true,
            call_paths: paths.clone(),
            confidence_adjustment: if paths.len() > 3 { 15 } else { 10 },
            reason: format!(
                "Reachable via {} path(s) from {} entry point(s)",
                paths.len(),
                entry_points.len()
            ),
        }
    }

    /// Find which function contains a given 1-indexed source line.
    ///
    /// Iterates over all call graph nodes to find the function whose declaration
    /// starts at or before the target line and whose body (ending brace) is at
    /// or after the target line. Returns the closest (innermost) match.
    ///
    /// # Returns
    /// `Some(function_name)` if the line is inside a function, `None` if it's
    /// a contract-level declaration (state variable, pragma, import, etc.).
    fn find_function_at_line(&self, call_graph: &CallGraph, line: usize) -> Option<String> {
        let mut best_match: Option<(String, usize)> = None;

        for (name, node) in &call_graph.nodes {
            if node.line <= line && line <= node.end_line {
                // Keep the function whose declaration starts closest to the target
                // line — that's the innermost enclosing function.
                // Equal start lines are broken by name: `nodes` is a HashMap, so without a
                // tie-break the winner (and with it the confidence adjustment) changed
                // from run to run.
                let better = match &best_match {
                    None => true,
                    Some((best_name, best_line)) => {
                        node.line > *best_line || (node.line == *best_line && name < best_name)
                    }
                };
                if better {
                    best_match = Some((name.clone(), node.line));
                }
            }
        }

        best_match.map(|(name, _)| name)
    }

    /// Find all call paths from any entry point to the target function.
    ///
    /// Iterates over every entry point in the call graph and performs BFS
    /// from each to the target, collecting all discovered paths.
    fn find_all_paths_to(&self, call_graph: &CallGraph, target: &str) -> Vec<Vec<String>> {
        let mut all_paths = Vec::new();

        for entry in &call_graph.entry_points {
            let paths = self.bfs_paths(call_graph, entry, target);
            all_paths.extend(paths);
        }

        all_paths
    }

    /// BFS to find all acyclic paths between two nodes in the call graph.
    ///
    /// Uses a queue of partial paths. For each partial path, extends it by one
    /// step through each callee. Avoids cycles by checking if a node is already
    /// in the current path. Limits path length to 10 to prevent combinatorial
    /// explosion in deeply nested call chains.
    ///
    /// # Arguments
    /// * `call_graph` - The contract's call graph.
    /// * `start` - The entry point function name to start BFS from.
    /// * `target` - The target function name to reach.
    ///
    /// # Returns
    /// A list of paths, where each path is a sequence of function names from
    /// `start` to `target`.
    fn bfs_paths(&self, call_graph: &CallGraph, start: &str, target: &str) -> Vec<Vec<String>> {
        let mut paths = Vec::new();
        let mut queue: VecDeque<Vec<String>> = VecDeque::new();

        // Seed the BFS with a path containing just the start node
        queue.push_back(vec![start.to_string()]);

        while let Some(path) = queue.pop_front() {
            let current = path.last().unwrap();

            // Found target — record this complete path
            if current == target {
                paths.push(path);
                continue;
            }

            // Cap path length at 10 to prevent combinatorial explosion
            if path.len() > 10 {
                continue;
            }

            // Extend the path through each callee of the current function
            if let Some(node) = call_graph.nodes.get(current) {
                for called in &node.calls {
                    // Skip nodes already in the path to avoid cycles
                    if !path.contains(called) {
                        let mut new_path = path.clone();
                        new_path.push(called.clone());
                        queue.push_back(new_path);
                    }
                }
            }
        }

        paths
    }

    /// One-pass reachability processing: builds the call graph a single time and
    /// runs all three analyses against it (unreachable filtering, confidence
    /// adjustment, and external call chain detection). This is what the scanner
    /// calls; the individual `pub` methods remain for direct use but each
    /// rebuilds the graph.
    pub fn process(
        &self,
        vulnerabilities: Vec<Vulnerability>,
        content: &str,
    ) -> Vec<Vulnerability> {
        let call_graph = self.build_call_graph(content);
        // Reachability results only depend on the containing function, so memoize
        // per function name — most contracts have far fewer functions than findings.
        let mut cache: HashMap<String, ReachabilityResult> = HashMap::new();

        let mut kept = vulnerabilities;
        self.report_unreachable(&kept, &call_graph, &mut cache);
        self.adjust_with_graph(&mut kept, &call_graph, &mut cache);
        kept.extend(self.external_call_chains(&call_graph));
        kept
    }

    /// Look up (or compute and cache) the reachability of the function containing
    /// `line`. Contract-level lines (outside any function) are always reachable.
    fn cached_line_reachability<'c>(
        &self,
        call_graph: &CallGraph,
        cache: &'c mut HashMap<String, ReachabilityResult>,
        line: usize,
    ) -> Option<&'c ReachabilityResult> {
        let func = self.find_function_at_line(call_graph, line)?;
        Some(
            cache
                .entry(func.clone())
                .or_insert_with(|| self.function_reachability(call_graph, &func)),
        )
    }

    /// Reachability NEVER removes a finding; see the module docs. Retained as the place
    /// where the diagnostic is emitted, so `--verbose` still says what the call graph
    /// could not see.
    fn report_unreachable(
        &self,
        vulnerabilities: &[Vulnerability],
        call_graph: &CallGraph,
        cache: &mut HashMap<String, ReachabilityResult>,
    ) {
        if !self.verbose {
            return;
        }
        for vuln in vulnerabilities {
            if matches!(vuln.category, VulnerabilityCategory::UnusedCode) {
                continue;
            }
            if let Some(result) = self.cached_line_reachability(call_graph, cache, vuln.line_number)
            {
                if !result.is_reachable {
                    println!(
                        "  \u{2139}\u{fe0f}  Lowering confidence of unreachable finding at line {}: {}",
                        vuln.line_number, result.reason
                    );
                }
            }
        }
    }

    fn adjust_with_graph(
        &self,
        vulnerabilities: &mut [Vulnerability],
        call_graph: &CallGraph,
        cache: &mut HashMap<String, ReachabilityResult>,
    ) {
        for vuln in vulnerabilities.iter_mut() {
            // Dead-code findings are *about* unreachability: penalising them for being
            // unreachable is exactly backwards.
            if matches!(vuln.category, VulnerabilityCategory::UnusedCode) {
                continue;
            }
            let Some(result) = self.cached_line_reachability(call_graph, cache, vuln.line_number)
            else {
                continue; // contract-level line: no adjustment
            };

            // Clamp the adjusted confidence to the valid 0-100 range
            let new_confidence = (vuln.confidence_percent as i16
                + result.confidence_adjustment as i16)
                .clamp(0, 100) as u8;

            vuln.confidence_percent = new_confidence;
            vuln.confidence =
                crate::vulnerabilities::VulnerabilityConfidence::from_percent(new_confidence);

            // In verbose mode, annotate the vulnerability description with the shortest call path
            if self.verbose && result.is_reachable && !result.call_paths.is_empty() {
                let shortest_path = result.call_paths.iter().min_by_key(|p| p.len()).unwrap();
                if !vuln.description.contains("Reachable via") {
                    vuln.description = format!(
                        "{} (Reachable via: {})",
                        vuln.description,
                        shortest_path.join(" -> ")
                    );
                }
            }
        }
    }

    /// Core of `analyze_external_call_chains`, operating on a pre-built graph.
    /// External-call information comes from each node's `makes_external_call`
    /// flag (computed once during graph construction).
    fn external_call_chains(&self, call_graph: &CallGraph) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Walk the graph in source order. `nodes` is a HashMap, whose iteration order is
        // randomly seeded per process; later de-duplication keeps the first finding, so the
        // surviving "Nested External Calls" finding used to differ from run to run.
        let mut ordered: Vec<(&String, &CallGraphNode)> = call_graph.nodes.iter().collect();
        ordered.sort_by(|a, b| a.1.line.cmp(&b.1.line).then_with(|| a.0.cmp(b.0)));

        for &(func_name, node) in &ordered {
            // Check if this function or any function it transitively calls makes an external call
            let makes_external_call = self.check_transitive_external_calls(call_graph, func_name);

            // Only flag if the function lacks nonReentrant protection
            if makes_external_call && !node.modifiers.iter().any(|m| m.contains("nonReentrant")) {
                // Look for callers of this function that also make external calls —
                // this creates a nested external call chain (caller -> callee, both with external calls)
                for &(caller_name, caller_node) in &ordered {
                    // A self-edge (`slash -> slash`) is not a caller/callee chain: it comes from
                    // the function's own header being read as a call, or from plain recursion.
                    if caller_name != func_name && caller_node.calls.contains(func_name) {
                        // Only report if the caller's own body makes an external call
                        // (not the whole contract) and it's externally accessible
                        if caller_node.makes_external_call
                            && matches!(
                                caller_node.visibility,
                                Visibility::External | Visibility::Public
                            )
                        {
                            vulnerabilities.push(Vulnerability::new(
                                crate::vulnerabilities::VulnerabilitySeverity::Medium,
                                crate::vulnerabilities::VulnerabilityCategory::Reentrancy,
                                format!("Nested External Calls: {} -> {}", caller_name, func_name),
                                "External function calls another function that makes external calls - potential reentrancy chain".to_string(),
                                caller_node.line,
                                format!("function {}", caller_name),
                                "Add nonReentrant modifier or ensure CEI pattern throughout call chain".to_string(),
                            ));
                        }
                    }
                }
            }
        }

        vulnerabilities
    }

    /// Check if a function or any function it transitively calls makes external calls.
    ///
    /// Performs iterative DFS through the call graph starting from `func_name`,
    /// consulting each node's precomputed `makes_external_call` flag. Tracks
    /// visited nodes to avoid infinite loops from recursive calls.
    fn check_transitive_external_calls(&self, call_graph: &CallGraph, func_name: &str) -> bool {
        let mut visited = HashSet::new();
        let mut to_check = vec![func_name];

        // Iterative DFS to avoid stack overflow on deep call chains
        while let Some(current) = to_check.pop() {
            if !visited.insert(current) {
                continue;
            }

            if let Some(node) = call_graph.nodes.get(current) {
                if node.makes_external_call {
                    return true;
                }

                // Enqueue all callees for transitive checking
                for callee in &node.calls {
                    if !visited.contains(callee.as_str()) {
                        to_check.push(callee);
                    }
                }
            }
        }

        false
    }
}
