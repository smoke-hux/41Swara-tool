//! Oracle Security Analyzer
//!
//! Detects oracle-related vulnerabilities including Chainlink staleness,
//! L2 sequencer checks, TWAP validation, and multi-oracle fallbacks.

use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
use once_cell::sync::Lazy;
use regex::Regex;

/// Per-call-site regex cache. Each macro expansion creates its own `static Lazy<Regex>`,
/// so the pattern is compiled exactly once for the lifetime of the process — even when
/// the surrounding function runs once per scanned file in a 1,000-file sweep.
///
/// Use only with `'static` string literals. For dynamic patterns (e.g. `format!`-built),
/// fall back to `Regex::new(...)` directly.
macro_rules! re {
    ($pat:expr) => {{
        static RE: Lazy<Regex> = Lazy::new(|| Regex::new($pat).unwrap());
        &*RE
    }};
}

/// Oracle security analyzer
pub struct OracleAnalyzer {
    chainlink_pattern: Regex,
    latest_round_pattern: Regex,
    twap_pattern: Regex,
    uniswap_oracle_pattern: Regex,
}

impl OracleAnalyzer {
    pub fn new() -> Self {
        Self {
            chainlink_pattern: Regex::new(r"AggregatorV3|priceFeed|PriceFeed|Chainlink").unwrap(),
            latest_round_pattern: Regex::new(r"\.\s*latestRoundData\s*\(\s*\)").unwrap(),
            twap_pattern: Regex::new(r"TWAP|twap|timeWeightedAverage|observe\(").unwrap(),
            uniswap_oracle_pattern: Regex::new(r"consult|IUniswapV\dOracle").unwrap(),
        }
    }

    /// Analyze content for oracle-specific vulnerabilities
    pub fn analyze(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Chainlink staleness checks
        vulnerabilities.extend(self.check_chainlink_staleness(content));

        // L2 sequencer uptime checks
        vulnerabilities.extend(self.check_l2_sequencer(content));

        // TWAP window validation
        vulnerabilities.extend(self.check_twap_window(content));

        // Multi-oracle fallback patterns
        vulnerabilities.extend(self.check_oracle_fallback(content));

        // Price deviation checks
        vulnerabilities.extend(self.check_price_deviation(content));

        // Zero price handling
        vulnerabilities.extend(self.check_zero_price(content));

        // Decimal handling
        vulnerabilities.extend(self.check_decimal_handling(content));

        vulnerabilities
    }

    /// Check for Chainlink staleness issues
    fn check_chainlink_staleness(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        if !self.latest_round_pattern.is_match(content) {
            return vulnerabilities;
        }

        let src = crate::detections_2026::Source::new(content, content);
        for func in src.funcs() {
            for call in self.latest_round_pattern.find_iter(&func.body) {
                let start = func.body[..call.start()]
                    .rfind([';', '{', '}'])
                    .map_or(0, |i| i + 1);
                let assignment = &func.body[start..call.start()];
                let tuple = re!(r"\(([^()]*)\)\s*=").captures(assignment);
                let fields = tuple
                    .as_ref()
                    .map(|c| crate::detections_2026::split_params(&c[1]));
                let timestamp = fields
                    .as_ref()
                    .and_then(|f| f.get(3))
                    .and_then(|s| s.split_whitespace().last());
                let answer = fields
                    .as_ref()
                    .and_then(|f| f.get(1))
                    .and_then(|s| s.split_whitespace().last());
                let after = &func.body[call.end()..];
                let line = src.line_of(func.body_off + call.start());
                if !timestamp.is_some_and(|name| validated_oracle_value(after, name, true)) {
                    vulnerabilities.push(Vulnerability::new(
                        VulnerabilitySeverity::High,
                        VulnerabilityCategory::OracleManipulation,
                        "Chainlink Staleness Check Missing".to_string(),
                        "This price read has no recognized freshness check on the timestamp returned by this call. Stale data may affect pricing; verify any delegated validation and the impact at the consumer.".to_string(),
                        line,
                        src.snippet(line),
                        "Validate this call's updatedAt against block.timestamp and a feed-appropriate maximum age before using the price.".to_string(),
                    ));
                }
                if !answer.is_some_and(|name| validated_oracle_value(after, name, false)) {
                    vulnerabilities.push(Vulnerability::new(
                        VulnerabilitySeverity::High,
                        VulnerabilityCategory::OracleManipulation,
                        "Chainlink Zero Price Not Checked".to_string(),
                        "The returned answer has no recognized positive-price check in this function.".to_string(),
                        line,
                        src.snippet(line),
                        "Reject a nonpositive answer before casting it to an unsigned value or using it in pricing.".to_string(),
                    ));
                }
            }
        }

        vulnerabilities
    }

    /// Check for L2 sequencer uptime (Arbitrum, Optimism)
    fn check_l2_sequencer(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Detect if this is for L2
        let is_l2_context = content.contains("Arbitrum")
            || content.contains("Optimism")
            || content.contains("L2")
            || content.contains("rollup");

        if is_l2_context && self.chainlink_pattern.is_match(content) {
            // Check for sequencer uptime feed
            if !content.contains("sequencerUptimeFeed")
                && !content.contains("SEQUENCER")
                && !content.contains("isSequencerUp")
            {
                vulnerabilities.push(Vulnerability::high_confidence(
                    VulnerabilitySeverity::Critical,
                    VulnerabilityCategory::OracleManipulation,
                    "L2 Sequencer Uptime Check Missing".to_string(),
                    "L2 deployment uses Chainlink without sequencer uptime validation".to_string(),
                    1,
                    "Chainlink oracle on L2".to_string(),
                    "Add Chainlink sequencer uptime feed check before using price data".to_string(),
                ));
            }

            // Check for grace period after sequencer comes back up
            if content.contains("sequencer")
                && !content.contains("GRACE_PERIOD")
                && !content.contains("gracePeriod")
            {
                for (idx, line) in content.lines().enumerate() {
                    if line.contains("sequencer") {
                        vulnerabilities.push(Vulnerability::new(
                            VulnerabilitySeverity::High,
                            VulnerabilityCategory::OracleManipulation,
                            "L2 Sequencer Grace Period Missing".to_string(),
                            "No grace period after sequencer comes back online".to_string(),
                            idx + 1,
                            line.to_string(),
                            "Add grace period (e.g., 1 hour) after sequencer restarts before trusting prices".to_string(),
                        ));
                        break;
                    }
                }
            }
        }

        vulnerabilities
    }

    /// Check for TWAP window validation
    fn check_twap_window(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        if self.twap_pattern.is_match(content) {
            for (idx, line) in content.lines().enumerate() {
                if line.contains("observe(") || line.contains("consult(") {
                    let func_context = self.get_function_context(content, idx);

                    // Check for minimum window
                    if !func_context.contains("MIN_TWAP")
                        && !func_context.contains("minWindow")
                        && !func_context.contains("WINDOW")
                    {
                        // Try to find the window value
                        let window_pattern = re!(r"(\d+)\s*(seconds?|minutes?|hours?)");
                        if let Some(caps) = window_pattern.captures(&func_context) {
                            let value: u64 = caps.get(1).unwrap().as_str().parse().unwrap_or(0);
                            let unit = caps.get(2).unwrap().as_str();

                            let seconds = match unit {
                                u if u.starts_with("minute") => value * 60,
                                u if u.starts_with("hour") => value * 3600,
                                _ => value,
                            };

                            if seconds < 1800 {
                                // Less than 30 minutes
                                vulnerabilities.push(Vulnerability::new(
                                    VulnerabilitySeverity::High,
                                    VulnerabilityCategory::OracleManipulation,
                                    "TWAP Window Too Short".to_string(),
                                    format!("TWAP window of {} seconds is too short for security", seconds),
                                    idx + 1,
                                    line.to_string(),
                                    "Use TWAP window of at least 30 minutes for manipulation resistance".to_string(),
                                ));
                            }
                        }
                    }
                }

                // Check for TWAP observation length
                if line.contains("secondsAgo") || line.contains("secondsAgos") {
                    // Check if array has sufficient observations
                    let func_context = self.get_function_context(content, idx);
                    if func_context.contains("[0]") && !func_context.contains("[1]") {
                        vulnerabilities.push(Vulnerability::new(
                            VulnerabilitySeverity::Medium,
                            VulnerabilityCategory::OracleManipulation,
                            "Single TWAP Observation".to_string(),
                            "TWAP only uses single observation point".to_string(),
                            idx + 1,
                            line.to_string(),
                            "Use multiple observation points for more robust TWAP".to_string(),
                        ));
                    }
                }
            }
        }

        vulnerabilities
    }

    /// Check for multi-oracle fallback patterns
    fn check_oracle_fallback(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Count oracle sources
        let mut oracle_count = 0;
        if self.chainlink_pattern.is_match(content) {
            oracle_count += 1;
        }
        if self.twap_pattern.is_match(content) || self.uniswap_oracle_pattern.is_match(content) {
            oracle_count += 1;
        }
        if content.contains("Band") || content.contains("DIA") || content.contains("API3") {
            oracle_count += 1;
        }

        // Single oracle without fallback
        if oracle_count == 1 && !content.contains("fallback") && !content.contains("Fallback") {
            // Check for try-catch around oracle calls
            let has_try_catch = content.contains("try")
                && (content.contains("latestRoundData") || content.contains("getPrice"));

            if !has_try_catch {
                vulnerabilities.push(Vulnerability::new(
                    VulnerabilitySeverity::Medium,
                    VulnerabilityCategory::OracleManipulation,
                    "Single Oracle Without Fallback".to_string(),
                    "Protocol relies on single oracle source without fallback mechanism".to_string(),
                    1,
                    "Oracle usage".to_string(),
                    "Implement fallback oracle (e.g., Chainlink + TWAP) or try-catch with circuit breaker".to_string(),
                ));
            }
        }

        // Check for oracle aggregation without proper weighting
        if oracle_count > 1 {
            if content.contains("average") || content.contains("median") {
                // Good - using aggregation
            } else if !content.contains("primary") && !content.contains("fallback") {
                vulnerabilities.push(Vulnerability::new(
                    VulnerabilitySeverity::Low,
                    VulnerabilityCategory::OracleManipulation,
                    "Multiple Oracles Without Aggregation Strategy".to_string(),
                    "Multiple oracle sources detected but no clear aggregation or fallback strategy".to_string(),
                    1,
                    "Oracle configuration".to_string(),
                    "Implement clear oracle priority or median-based aggregation".to_string(),
                ));
            }
        }

        vulnerabilities
    }

    /// Check for price deviation validation
    fn check_price_deviation(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Check if protocol uses prices for critical operations
        let critical_price_usage = content.contains("liquidat")
            || content.contains("collateral")
            || content.contains("borrow")
            || content.contains("swap")
            || content.contains("exchange");

        if critical_price_usage
            && (self.chainlink_pattern.is_match(content) || self.twap_pattern.is_match(content))
        {
            // Check for deviation circuit breaker
            if !content.contains("deviation")
                && !content.contains("Deviation")
                && !content.contains("priceDiff")
                && !content.contains("circuitBreaker")
                && !content.contains("maxChange")
            {
                vulnerabilities.push(Vulnerability::new(
                    VulnerabilitySeverity::Medium,
                    VulnerabilityCategory::OracleManipulation,
                    "No Price Deviation Circuit Breaker".to_string(),
                    "Critical price operations without deviation checks - vulnerable to oracle failures".to_string(),
                    1,
                    "Price usage in critical operations".to_string(),
                    "Add circuit breaker that pauses on unusual price movements (e.g., >20% change)".to_string(),
                ));
            }
        }

        vulnerabilities
    }

    /// Check for zero/negative price handling
    fn check_zero_price(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Find price variable assignments
        let price_pattern = re!(r"(price|Price|rate|Rate)\s*=");

        for (idx, line) in content.lines().enumerate() {
            if price_pattern.is_match(line) {
                // Check if there's validation nearby
                let func_context = self.get_function_context(content, idx);

                // Look for division by price without zero check
                if (func_context.contains("/ price")
                    || func_context.contains("/price")
                    || func_context.contains("/ rate")
                    || func_context.contains("/rate"))
                    && !func_context.contains("> 0")
                    && !func_context.contains("!= 0")
                    && !func_context.contains(">0")
                    && !func_context.contains("!=0")
                {
                    vulnerabilities.push(Vulnerability::new(
                        VulnerabilitySeverity::High,
                        VulnerabilityCategory::ArithmeticIssues,
                        "Division by Price Without Zero Check".to_string(),
                        "Price used in division without checking for zero".to_string(),
                        idx + 1,
                        line.to_string(),
                        "Add: require(price > 0, 'Invalid price') before division".to_string(),
                    ));
                }
            }
        }

        vulnerabilities
    }

    /// Check for decimal handling in oracle prices
    fn check_decimal_handling(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();

        // Mixed decimal handling.
        //
        // The old check reported a Critical at LINE 1 whenever two different scale literals
        // appeared anywhere in the file -- `1e18` in one contract and `1e6` in another, or a
        // perfectly correct `answer * 1e18 / 1e8` conversion. Co-presence of two scales is
        // the norm in any multi-token protocol and says nothing about a mismatch.
        //
        // Report the actual defect instead: two different scales ADDED or SUBTRACTED in one
        // expression (a conversion uses `*` and `/`, never `+`), and on the offending line.
        let mixed_add_re = re!(
            r"(?:1e18\b|10\s*\*\*\s*18\b)[^;]*[+\-][^;]*(?:1e8\b|1e6\b|10\s*\*\*\s*8\b|10\s*\*\*\s*6\b)|(?:1e8\b|1e6\b|10\s*\*\*\s*8\b|10\s*\*\*\s*6\b)[^;]*[+\-][^;]*(?:1e18\b|10\s*\*\*\s*18\b)"
        );
        let normalizes = content.contains("decimals()")
            || content.contains("_decimals")
            || content.contains("normaliz")
            || content.contains("scale");
        if !normalizes {
            for (idx, line) in content.lines().enumerate() {
                if line.trim_start().starts_with("//") {
                    continue;
                }
                if mixed_add_re.is_match(line) {
                    vulnerabilities.push(Vulnerability::high_confidence(
                        VulnerabilitySeverity::High,
                        VulnerabilityCategory::DecimalPrecisionMismatch,
                        "Mixed Decimals Without Normalization".to_string(),
                        "Two different decimal scales are combined additively in one expression, so the smaller-scale value is off by orders of magnitude"
                            .to_string(),
                        idx + 1,
                        line.trim().to_string(),
                        "Normalize both operands to the same precision (multiply the lower-precision value by 10**(d1-d2)) before adding or subtracting"
                            .to_string(),
                    ));
                }
            }
        }

        // Check for Chainlink decimal handling
        if self.chainlink_pattern.is_match(content)
            && !content.contains("decimals()")
            && !content.contains("PRICE_DECIMALS")
        {
            for (idx, line) in content.lines().enumerate() {
                if self.latest_round_pattern.is_match(line) {
                    vulnerabilities.push(Vulnerability::new(
                        VulnerabilitySeverity::Medium,
                        VulnerabilityCategory::DecimalPrecisionMismatch,
                        "Chainlink Decimals Not Checked".to_string(),
                        "Using Chainlink price without checking feed decimals".to_string(),
                        idx + 1,
                        line.to_string(),
                        "Call priceFeed.decimals() and normalize price accordingly".to_string(),
                    ));
                    break;
                }
            }
        }

        vulnerabilities
    }

    // Helper methods
    fn get_function_context(&self, content: &str, line_idx: usize) -> String {
        let lines: Vec<&str> = content.lines().collect();
        let start = line_idx.saturating_sub(15);
        let end = (line_idx + 15).min(lines.len());
        lines[start..end].join("\n")
    }
}

impl Default for OracleAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// Recognize enforcing checks on the actual tuple variable, not a keyword or
/// an unrelated comparison elsewhere in the file. Nested branches are left for
/// review unless the check is unconditional at this function level.
fn validated_oracle_value(after: &str, name: &str, timestamp: bool) -> bool {
    use crate::detections_2026::{match_delim, split_params};
    let name = regex::escape(name);
    for guard in re!(r"\b(require|assert|if)\s*\(").captures_iter(after) {
        let matched = guard.get(0).unwrap();
        let prefix = &after[..matched.start()];
        if re!(r"(?:^|[;}])\s*return\b").is_match(prefix) {
            continue;
        }
        if crate::advanced_analysis::cached_regex(&format!(r"\b{name}\s*=(?:[^=]|$)"))
            .is_some_and(|re| re.is_match(prefix))
        {
            continue;
        }
        if prefix.bytes().filter(|b| *b == b'{').count()
            != prefix.bytes().filter(|b| *b == b'}').count()
        {
            continue;
        }
        // The read ends before its semicolon; a preceding unbraced condition is
        // not a mandatory guard, even if its body contains require(...).
        if !prefix
            .rsplit([';', '{', '}'])
            .next()
            .unwrap_or("")
            .trim()
            .is_empty()
        {
            continue;
        }
        let Some(close) = match_delim(after.as_bytes(), matched.end() - 1, b'(', b')') else {
            continue;
        };
        let args = split_params(&after[matched.end()..close]);
        let Some(condition) = args.first() else {
            continue;
        };
        let condition: String = condition.chars().filter(|c| !c.is_whitespace()).collect();
        if condition.contains("==") || condition.contains("!=") || condition.contains('?') {
            continue;
        }
        let rejecting = &guard[1] == "if";
        if rejecting {
            let tail = after[close + 1..]
                .trim_start()
                .trim_start_matches('{')
                .trim_start();
            if !tail.starts_with("revert(") && !tail.starts_with("revert ") {
                continue;
            }
        }
        if (rejecting && condition.contains("&&")) || (!rejecting && condition.contains("||")) {
            continue;
        }
        let (less, greater) = if rejecting {
            (">", "<")
        } else {
            ("<=?", ">=?")
        };
        let pattern = if timestamp {
            format!(
                r"^(?:block\.timestamp-{name}{less}.+|block\.timestamp{less}{name}\+.+|{name}\+.+{greater}block\.timestamp|{name}{greater}block\.timestamp-.+)$"
            )
        } else if rejecting {
            format!(r"^(?:{name}<=0|0>={name})$")
        } else {
            format!(r"^(?:{name}>0|0<{name})$")
        };
        let Some(check) = crate::advanced_analysis::cached_regex(&pattern) else {
            continue;
        };
        let separator = if rejecting { "||" } else { "&&" };
        if condition
            .split(separator)
            .any(|s| check.is_match(s.trim_matches(['(', ')'])))
        {
            return true;
        }
    }
    false
}
