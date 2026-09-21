use crate::vulnerabilities::{Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct ABIFunction {
    pub name: String,
    pub state_mutability: String,
    pub inputs: Vec<ABIParameter>,
    pub selector: String,
    /// What this entry actually is. `constructor`, `fallback` and `receive` were parsed as
    /// ordinary functions with an empty name, which produced `Payable Function: ''` at High
    /// on every contract with a `receive()` and gave them a bogus selector.
    pub kind: AbiItemKind,
}

/// The ABI entry kinds that carry code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiItemKind {
    Function,
    Constructor,
    Fallback,
    Receive,
}

impl AbiItemKind {
    fn parse(kind: &str) -> Option<Self> {
        match kind {
            "function" => Some(Self::Function),
            "constructor" => Some(Self::Constructor),
            "fallback" => Some(Self::Fallback),
            "receive" => Some(Self::Receive),
            _ => None,
        }
    }

    /// A real, callable, named function: the only kind the name-based rules apply to.
    fn is_named_function(self) -> bool {
        self == Self::Function
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Constructor => "constructor",
            Self::Fallback => "fallback",
            Self::Receive => "receive",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ABIEvent {
    pub name: String,
    pub inputs: Vec<ABIParameter>,
    pub anonymous: bool,
}

#[derive(Debug, Clone)]
pub struct ABIParameter {
    pub name: String,
    pub param_type: String,
    pub indexed: Option<bool>,
    pub components: Option<Vec<ABIParameter>>,
}

#[derive(Debug)]
pub struct ABIAnalysis {
    pub functions: Vec<ABIFunction>,
    pub events: Vec<ABIEvent>,
    pub contract_type: ContractType,
    pub security_score: u8,
    pub detected_patterns: Vec<PatternType>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ContractType {
    Unknown,
    ERC20,
    ERC721,
    ERC1155,
    ERC4626,
    Proxy,
    Governor,
    Timelock,
    Dex,
    Lending,
    Bridge,
    FlashLoan,
}

#[derive(Debug, Clone, PartialEq)]
pub enum PatternType {
    FlashLoanCapable,
    OracleDependent,
    DexInteraction,
    AccessControlled,
    Pausable,
    Upgradeable,
    CallbackEnabled,
    CrossChainCapable,
    MEVExposed,
    PermitEnabled,
}

pub struct ABIScanner {
    verbose: bool,
}

impl ABIScanner {
    pub fn new(verbose: bool) -> Self {
        Self { verbose }
    }

    pub fn parse_abi(&self, content: &str) -> Result<ABIAnalysis, String> {
        let abi: Value = serde_json::from_str(content).map_err(|e| format!("Invalid JSON: {e}"))?;

        // A bare ABI array, or a Hardhat/Foundry build artifact that wraps it under
        // `abi` (optionally inside `output`). Artifacts are what `artifacts/`/`out/`
        // actually contain, and they used to be rejected outright.
        let items = abi
            .as_array()
            .or_else(|| abi.get("abi").and_then(|v| v.as_array()))
            .or_else(|| {
                abi.get("output")
                    .and_then(|o| o.get("abi"))
                    .and_then(|v| v.as_array())
            })
            .ok_or("ABI must be a JSON array, or an artifact object with an \"abi\" array")?;

        let mut functions = Vec::new();
        let mut events = Vec::new();

        for item in items {
            let kind = item
                .get("type")
                .and_then(|t| t.as_str())
                .unwrap_or("function");
            if kind == "event" {
                if let Some(event) = self.parse_event(item) {
                    events.push(event);
                }
                continue;
            }
            if let Some(kind) = AbiItemKind::parse(kind) {
                if let Some(func) = self.parse_function(item, kind) {
                    functions.push(func);
                }
            }
        }

        let contract_type = self.detect_contract_type(&functions);
        let detected_patterns = self.detect_patterns(&functions);
        let security_score = self.calculate_security_score(&functions, &detected_patterns);

        Ok(ABIAnalysis {
            functions,
            events,
            contract_type,
            security_score,
            detected_patterns,
        })
    }

    fn parse_function(&self, item: &Value, kind: AbiItemKind) -> Option<ABIFunction> {
        let name = item
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_string();
        let state_mutability = item
            .get("stateMutability")
            .and_then(|s| s.as_str())
            .unwrap_or("nonpayable")
            .to_string();
        let inputs = ABIScanner::parse_params(item.get("inputs"));
        // Only named functions have a 4-byte selector.
        let selector = if kind.is_named_function() {
            self.compute_selector(&name, &inputs)
        } else {
            String::new()
        };

        Some(ABIFunction {
            name,
            state_mutability,
            inputs,
            selector,
            kind,
        })
    }

    fn parse_event(&self, item: &Value) -> Option<ABIEvent> {
        let name = item
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("")
            .to_string();
        let anonymous = item
            .get("anonymous")
            .and_then(|a| a.as_bool())
            .unwrap_or(false);
        let inputs = ABIScanner::parse_params(item.get("inputs"));

        Some(ABIEvent {
            name,
            inputs,
            anonymous,
        })
    }

    fn parse_params(params: Option<&Value>) -> Vec<ABIParameter> {
        let Some(arr) = params.and_then(|p| p.as_array()) else {
            return Vec::new();
        };

        arr.iter()
            .map(|p| ABIParameter {
                name: p
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string(),
                param_type: p
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .to_string(),
                indexed: p.get("indexed").and_then(|i| i.as_bool()),
                components: p.get("components").map(|c| Self::parse_params(Some(c))),
            })
            .collect()
    }

    fn compute_selector(&self, name: &str, inputs: &[ABIParameter]) -> String {
        if name.is_empty() {
            return String::new();
        }
        let sig = format!(
            "{}({})",
            name,
            inputs
                .iter()
                .map(|p| self.canonical_type(&p.param_type, &p.components))
                .collect::<Vec<_>>()
                .join(",")
        );
        // The real thing: the first four bytes of keccak256(signature). The previous
        // `*31` string hash is not a selector, so the reported value was meaningless and
        // two unrelated functions could "collide" under it at Critical severity.
        let digest = keccak256(sig.as_bytes());
        format!(
            "0x{:02x}{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2], digest[3]
        )
    }

    fn canonical_type(&self, t: &str, components: &Option<Vec<ABIParameter>>) -> String {
        if t == "tuple" || t.starts_with("tuple[") {
            if let Some(c) = components {
                let inner = c
                    .iter()
                    .map(|p| self.canonical_type(&p.param_type, &p.components))
                    .collect::<Vec<_>>()
                    .join(",");
                return if t.contains('[') {
                    format!("({}){}", inner, &t[5..])
                } else {
                    format!("({})", inner)
                };
            }
        }
        t.to_string()
    }

    fn detect_contract_type(&self, functions: &[ABIFunction]) -> ContractType {
        let names: HashSet<_> = functions.iter().map(|f| f.name.as_str()).collect();

        // ERC-4626 Vault
        let erc4626 = [
            "asset",
            "totalAssets",
            "deposit",
            "withdraw",
            "redeem",
            "mint",
            "convertToShares",
            "convertToAssets",
        ];
        if erc4626.iter().filter(|f| names.contains(*f)).count() >= 6 {
            return ContractType::ERC4626;
        }

        // ERC-1155
        if names.contains("balanceOfBatch") && names.contains("safeBatchTransferFrom") {
            return ContractType::ERC1155;
        }

        // ERC-721
        if names.contains("ownerOf") && names.contains("safeTransferFrom") {
            return ContractType::ERC721;
        }

        // ERC-20
        if names.contains("transfer") && names.contains("approve") && names.contains("balanceOf") {
            return ContractType::ERC20;
        }

        // Proxy
        if names.contains("upgradeTo") || names.contains("implementation") {
            return ContractType::Proxy;
        }

        // Governor
        if names.contains("propose") && names.contains("castVote") {
            return ContractType::Governor;
        }

        // Timelock
        if names.contains("schedule") && names.contains("execute") {
            return ContractType::Timelock;
        }

        // DEX
        if names.contains("swap") || names.contains("addLiquidity") {
            return ContractType::Dex;
        }

        // Lending
        if names.contains("borrow") && names.contains("repay") {
            return ContractType::Lending;
        }

        // Bridge
        if names.contains("bridgeTo") || names.contains("relayMessage") {
            return ContractType::Bridge;
        }

        // Flash Loan
        if names.contains("flashLoan") || names.contains("executeOperation") {
            return ContractType::FlashLoan;
        }

        ContractType::Unknown
    }

    fn detect_patterns(&self, functions: &[ABIFunction]) -> Vec<PatternType> {
        let names: HashSet<_> = functions.iter().map(|f| f.name.as_str()).collect();
        let mut patterns = Vec::new();

        let flash = [
            "flashLoan",
            "executeOperation",
            "onFlashLoan",
            "receiveFlashLoan",
        ];
        if flash.iter().any(|f| names.contains(f)) {
            patterns.push(PatternType::FlashLoanCapable)
        }

        let oracle = ["getPrice", "latestRoundData", "latestAnswer", "getReserves"];
        if oracle.iter().any(|f| names.contains(f)) {
            patterns.push(PatternType::OracleDependent)
        }

        let dex = ["swap", "addLiquidity", "removeLiquidity"];
        if dex.iter().any(|f| names.contains(f)) {
            patterns.push(PatternType::DexInteraction)
        }

        if names.contains("owner") || names.contains("hasRole") {
            patterns.push(PatternType::AccessControlled)
        }
        if names.contains("pause") && names.contains("unpause") {
            patterns.push(PatternType::Pausable)
        }
        if names.contains("upgradeTo") || names.contains("initialize") {
            patterns.push(PatternType::Upgradeable)
        }
        if names.contains("permit") || names.contains("nonces") {
            patterns.push(PatternType::PermitEnabled)
        }

        let callbacks = [
            "onERC721Received",
            "onERC1155Received",
            "executeOperation",
            "uniswapV2Call",
        ];
        if callbacks.iter().any(|f| names.contains(f)) {
            patterns.push(PatternType::CallbackEnabled)
        }

        let bridge = ["bridgeTo", "relayMessage", "ccipReceive", "lzReceive"];
        if bridge.iter().any(|f| names.contains(f)) {
            patterns.push(PatternType::CrossChainCapable)
        }

        if functions.iter().any(|f| {
            f.name.contains("swap") && f.inputs.iter().any(|p| p.name.contains("deadline"))
        }) {
            patterns.push(PatternType::MEVExposed);
        }

        patterns
    }

    fn calculate_security_score(&self, functions: &[ABIFunction], patterns: &[PatternType]) -> u8 {
        let names: HashSet<_> = functions.iter().map(|f| f.name.as_str()).collect();
        let mut score = 50u8;

        if names.contains("owner") || names.contains("hasRole") {
            score += 15
        }
        if names.contains("renounceOwnership") {
            score += 5
        }
        if patterns.contains(&PatternType::Pausable) {
            score += 10
        }
        if patterns.contains(&PatternType::Upgradeable) {
            score = score.saturating_sub(10)
        }
        if patterns.contains(&PatternType::FlashLoanCapable) {
            score = score.saturating_sub(10)
        }
        if patterns.contains(&PatternType::OracleDependent) {
            score = score.saturating_sub(5)
        }

        score.min(100)
    }

    pub fn scan_abi(&self, analysis: &ABIAnalysis) -> Vec<Vulnerability> {
        let mut vulns = Vec::new();

        vulns.extend(self.check_functions(&analysis.functions, &analysis.contract_type));
        vulns.extend(self.check_events(&analysis.events));
        vulns.extend(self.check_patterns(analysis));
        vulns.extend(self.check_selectors(&analysis.functions));
        vulns.extend(self.check_defi_risks(&analysis.functions, &analysis.detected_patterns));
        vulns.extend(self.check_token_compliance(
            &analysis.functions,
            &analysis.events,
            &analysis.contract_type,
        ));

        if self.verbose {
            println!("\n\x1b[1;36mAdvanced ABI Analysis Complete:\x1b[0m");
            println!(
                "   \x1b[36mContract Type:\x1b[0m {:?}",
                analysis.contract_type
            );
            println!(
                "   \x1b[36mSecurity Score:\x1b[0m {}/100",
                analysis.security_score
            );
            println!(
                "   \x1b[36mFunctions:\x1b[0m {}, \x1b[36mEvents:\x1b[0m {}",
                analysis.functions.len(),
                analysis.events.len()
            );
            println!(
                "   \x1b[36mPatterns Detected:\x1b[0m {}",
                analysis.detected_patterns.len()
            );
            println!("   \x1b[33mVulnerabilities Found:\x1b[0m {}", vulns.len());
        }

        vulns
    }

    fn check_functions(
        &self,
        functions: &[ABIFunction],
        contract_type: &ContractType,
    ) -> Vec<Vulnerability> {
        let mut vulns = Vec::new();
        let names: HashSet<_> = functions.iter().map(|f| f.name.as_str()).collect();
        let has_pause = names.contains("pause");
        // Entry points a standard mandates are not "administrative functions": ERC-4626's
        // `withdraw`/`mint`/`redeem` and ERC-20's `transfer` are what the standard is FOR,
        // and substring matching reported all of them Critical.
        let standard_entry_points: &[&str] = match contract_type {
            ContractType::ERC4626 => &[
                "deposit",
                "mint",
                "withdraw",
                "redeem",
                "transfer",
                "transferFrom",
                "approve",
            ],
            ContractType::ERC20 => &["transfer", "transferFrom", "approve"],
            ContractType::ERC721 | ContractType::ERC1155 => {
                &["transferFrom", "safeTransferFrom", "approve"]
            }
            _ => &[],
        };

        let critical_admin = [
            "mint",
            "burn",
            "transferOwnership",
            "grantRole",
            "revokeRole",
            "upgradeTo",
            "upgradeToAndCall",
            "initialize",
            "setOwner",
            "pause",
            "unpause",
            "withdraw",
            "emergencyWithdraw",
            "destroy",
            "kill",
            "selfdestruct",
        ];

        for func in functions {
            let name = func.name.as_str();
            // `constructor`, `fallback` and `receive` have no name; none of the
            // name-driven rules below can say anything about them.
            if !func.kind.is_named_function() {
                continue;
            }
            let is_standard_entry_point = standard_entry_points.contains(&name);
            // Exact names only. `contains()` made ERC-4626 `withdraw`, `maxWithdraw`,
            // OZ `multicall` and anything containing "mint"/"call"/"kill" Critical.
            let is_admin = !is_standard_entry_point && critical_admin.contains(&name);

            // Critical admin functions
            if is_admin && func.state_mutability != "view" && func.state_mutability != "pure" {
                vulns.push(self.vuln(
                        VulnerabilitySeverity::Critical,
                        VulnerabilityCategory::ABIAccessControl,
                        format!("Critical Admin Function: '{}'", name),
                        "Administrative function that modifies contract state. Verify proper access control.".into(),
                        self.sig(func),
                        "Implement onlyOwner, onlyRole, or multi-sig protection.".into(),
                    ));
            }

            // Payable without clear purpose
            if func.state_mutability == "payable"
                && ![
                    "deposit", "fund", "donate", "buy", "purchase", "mint", "swap",
                ]
                .iter()
                .any(|p| name.to_lowercase().contains(p))
            {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::High,
                    VulnerabilityCategory::ABIParameterValidation,
                    format!("Payable Function: '{}'", name),
                    "Accepts ETH without clear deposit purpose. Verify value handling.".into(),
                    self.sig(func),
                    "Validate msg.value and implement proper fund handling.".into(),
                ));
            }

            // Dangerous patterns: a bytes payload plus an execution-shaped name. Matched
            // on word boundaries, so `recall` or `balanceOfCallers` no longer qualify.
            if ["execute", "call", "delegatecall", "multicall", "exec"]
                .iter()
                .any(|p| name_has_word(name, p))
                && func
                    .inputs
                    .iter()
                    .any(|p| p.param_type == "bytes" || p.param_type == "bytes[]")
            {
                vulns.push(
                    self.vuln(
                        VulnerabilitySeverity::Critical,
                        VulnerabilityCategory::ABIArbitraryCall,
                        format!("Arbitrary Execution: '{}'", name),
                        "Accepts bytes data for execution. High risk for arbitrary code execution."
                            .into(),
                        self.sig(func),
                        "Whitelist targets and function selectors. Add strict access control."
                            .into(),
                    ),
                );
            }

            // Self-destruct
            if ["destroy", "kill", "selfdestruct"].contains(&name) {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::Critical,
                    VulnerabilityCategory::ABISelfDestruct,
                    "Self-Destruct Capability".into(),
                    "Contract can be permanently destroyed. All funds will be lost.".into(),
                    self.sig(func),
                    "Remove self-destruct or add timelock with multi-sig.".into(),
                ));
            }

            // Address params in critical functions
            for param in &func.inputs {
                if param.param_type == "address" && is_admin {
                    vulns.push(self.vuln(
                        VulnerabilitySeverity::High,
                        VulnerabilityCategory::ABIParameterValidation,
                        format!("Critical Address Parameter: {}.{}", name, param.name),
                        "Address parameter in administrative function requires validation.".into(),
                        format!("address {}", param.name),
                        "Validate: != address(0), != address(this). Consider whitelist.".into(),
                    ));
                }
            }
        }

        // Missing pause mechanism
        if !has_pause
            && functions
                .iter()
                .any(|f| f.state_mutability == "nonpayable" || f.state_mutability == "payable")
        {
            vulns.push(self.vuln(
                VulnerabilitySeverity::Medium,
                VulnerabilityCategory::ABIEmergencyBypass,
                "Missing Emergency Pause".into(),
                "No pause mechanism detected. Cannot halt operations during exploit.".into(),
                "No pause/unpause functions".into(),
                "Implement OpenZeppelin Pausable pattern.".into(),
            ));
        }

        vulns
    }

    fn check_events(&self, events: &[ABIEvent]) -> Vec<Vulnerability> {
        let mut vulns = Vec::new();

        for event in events {
            // Anonymous events
            if event.anonymous {
                vulns.push(
                    self.vuln(
                        VulnerabilitySeverity::Medium,
                        VulnerabilityCategory::ABIEventSecurity,
                        format!("Anonymous Event: '{}'", event.name),
                        "Anonymous events don't emit signature topic. Harder to filter and index."
                            .into(),
                        format!("event {} anonymous", event.name),
                        "Remove 'anonymous' unless required for gas optimization.".into(),
                    ),
                );
            }

            // Sensitive data in events
            let sensitive = ["password", "secret", "private", "key", "seed", "mnemonic"];
            for param in &event.inputs {
                if sensitive
                    .iter()
                    .any(|s| param.name.to_lowercase().contains(s))
                {
                    vulns.push(self.vuln(
                        VulnerabilitySeverity::Critical,
                        VulnerabilityCategory::ABIEventSecurity,
                        format!("Sensitive Data in Event: {}.{}", event.name, param.name),
                        "Event parameter contains sensitive data. ALL events are publicly visible!".into(),
                        format!("{} {}", param.param_type, param.name),
                        "Never emit secrets. Use off-chain storage or encryption.".into(),
                    ));
                }
            }

            // Too many indexed params
            let indexed = event
                .inputs
                .iter()
                .filter(|p| p.indexed.unwrap_or(false))
                .count();
            if indexed > 3 {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::Low,
                    VulnerabilityCategory::ABIEventSecurity,
                    format!("Excess Indexed Parameters: '{}'", event.name),
                    format!("Event has {} indexed parameters. Maximum is 3.", indexed),
                    format!("event {}", event.name),
                    "Reduce indexed parameters to 3 or fewer.".into(),
                ));
            }
        }

        vulns
    }

    fn check_patterns(&self, analysis: &ABIAnalysis) -> Vec<Vulnerability> {
        let mut vulns = Vec::new();
        let names: HashSet<_> = analysis.functions.iter().map(|f| f.name.as_str()).collect();

        // Upgradeable risks
        if analysis
            .detected_patterns
            .contains(&PatternType::Upgradeable)
        {
            vulns.push(self.vuln(
                VulnerabilitySeverity::High,
                VulnerabilityCategory::ABIUpgradeability,
                "Upgradeable Contract".into(),
                "Contract can be upgraded. Risk of malicious implementation replacement.".into(),
                "upgradeTo/initialize detected".into(),
                "Use timelock, multi-sig. Initialize implementation immediately.".into(),
            ));

            // `initialize()` alone is the OZ upgradeable pattern, not a bug; what makes it
            // reportable is an upgradeable contract with no initializer bookkeeping at all.
            let has_guard = names.contains("reinitialize")
                || names.contains("initialized")
                || names.contains("getInitializedVersion");
            if names.contains("initialize") && !has_guard {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::Critical,
                    VulnerabilityCategory::ABIInitializerVulnerability,
                    "Initializer Without Protection".into(),
                    "Initialize function detected. Vulnerable to re-initialization attacks.".into(),
                    "initialize(...)".into(),
                    "Use OpenZeppelin initializer modifier. Call _disableInitializers() in constructor.".into(),
                ));
            }
        }

        // Permit without nonces
        if names.contains("permit") && !names.contains("nonces") {
            vulns.push(self.vuln(
                VulnerabilitySeverity::Critical,
                VulnerabilityCategory::ABISignatureVulnerability,
                "Permit Without Nonces".into(),
                "Permit function without nonces(). Missing signature replay protection.".into(),
                "permit(...) without nonces()".into(),
                "Implement nonces mapping to prevent signature replay.".into(),
            ));
        }

        // Governance flash loan risk
        if analysis.contract_type == ContractType::Governor
            && names.contains("getVotes")
            && !names.contains("getPastVotes")
        {
            vulns.push(
                self.vuln(
                    VulnerabilitySeverity::Critical,
                    VulnerabilityCategory::ABIGovernanceRisk,
                    "Flash Loan Governance Attack".into(),
                    "Governor uses getVotes() without snapshot. Vulnerable to flash loan voting."
                        .into(),
                    "getVotes() without getPastVotes()".into(),
                    "Use getPastVotes with snapshot at proposal creation block.".into(),
                ),
            );
        }

        // Bridge risks
        if analysis
            .detected_patterns
            .contains(&PatternType::CrossChainCapable)
        {
            vulns.push(self.vuln(
                VulnerabilitySeverity::High,
                VulnerabilityCategory::ABIBridgeVulnerability,
                "Cross-Chain Bridge".into(),
                "Bridge functionality detected. High-value attack target.".into(),
                "Bridge functions detected".into(),
                "Implement rate limiting, message validation, multi-sig validators.".into(),
            ));
        }

        vulns
    }

    fn check_selectors(&self, functions: &[ABIFunction]) -> Vec<Vulnerability> {
        let mut vulns = Vec::new();
        let mut selectors: HashMap<&str, Vec<&str>> = HashMap::new();

        for func in functions {
            if !func.selector.is_empty() {
                selectors
                    .entry(&func.selector)
                    .or_default()
                    .push(&func.name);
            }
        }

        for (sel, names) in selectors {
            if names.len() > 1 {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::Critical,
                    VulnerabilityCategory::ABISelectorCollision,
                    format!("Selector Collision: {}", sel),
                    format!(
                        "Functions share selector: {}. Undefined behavior.",
                        names.join(", ")
                    ),
                    names.join(", "),
                    "Rename functions to generate unique selectors.".into(),
                ));
            }
        }

        vulns
    }

    fn check_defi_risks(
        &self,
        functions: &[ABIFunction],
        patterns: &[PatternType],
    ) -> Vec<Vulnerability> {
        let mut vulns = Vec::new();
        let names: HashSet<_> = functions.iter().map(|f| f.name.as_str()).collect();

        // Flash loan risks
        if patterns.contains(&PatternType::FlashLoanCapable) {
            if names.contains("flashLoan") {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::High,
                    VulnerabilityCategory::ABIFlashLoanRisk,
                    "Flash Loan Provider".into(),
                    "Provides flash loans. Ensure proper fee collection and balance validation.".into(),
                    "flashLoan(...)".into(),
                    "Validate repayment atomically. Implement reentrancy guards.".into(),
                ));
            }
            if names.contains("executeOperation") || names.contains("onFlashLoan") {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::Critical,
                    VulnerabilityCategory::ABIFlashLoanRisk,
                    "Flash Loan Callback".into(),
                    "Flash loan receiver callback. Validate initiator and msg.sender.".into(),
                    "executeOperation/onFlashLoan".into(),
                    "Verify msg.sender is expected lender. Validate initiator parameter.".into(),
                ));
            }
        }

        // Oracle risks
        if patterns.contains(&PatternType::OracleDependent) {
            vulns.push(self.vuln(
                VulnerabilitySeverity::High,
                VulnerabilityCategory::ABIOracleManipulation,
                "Oracle Dependency".into(),
                "Relies on price oracle. Vulnerable to manipulation via flash loans.".into(),
                "Price oracle functions detected".into(),
                "Use TWAP. Check price freshness. Implement circuit breakers.".into(),
            ));

            if names.contains("latestRoundData") {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::Medium,
                    VulnerabilityCategory::ABIOracleManipulation,
                    "Chainlink Oracle".into(),
                    "Uses Chainlink. Verify the staleness (`updatedAt`) and sanity checks on the returned answer.".into(),
                    "latestRoundData()".into(),
                    "Check that `updatedAt` is recent enough for the feed heartbeat and that the answer is positive. (`answeredInRound` is deprecated by Chainlink.)".into(),
                ));
            }
        }

        // DEX risks
        if patterns.contains(&PatternType::DexInteraction) {
            for func in functions.iter().filter(|f| f.name.contains("swap")) {
                let has_slippage = func
                    .inputs
                    .iter()
                    .any(|p| p.name.contains("min") || p.name.contains("Max"));
                let has_deadline = func.inputs.iter().any(|p| p.name.contains("deadline"));

                if !has_slippage {
                    vulns.push(self.vuln(
                        VulnerabilitySeverity::High,
                        VulnerabilityCategory::ABIDEXInteraction,
                        format!("Missing Slippage Protection: '{}'", func.name),
                        "No minAmountOut parameter. Vulnerable to sandwich attacks.".into(),
                        self.sig(func),
                        "Add minAmountOut parameter to prevent MEV extraction.".into(),
                    ));
                }
                if !has_deadline {
                    vulns.push(self.vuln(
                        VulnerabilitySeverity::Medium,
                        VulnerabilityCategory::ABIDEXInteraction,
                        format!("Missing Deadline: '{}'", func.name),
                        "No deadline parameter. Transaction can be delayed and executed at unfavorable price.".into(),
                        self.sig(func),
                        "Add deadline parameter. Validate block.timestamp < deadline.".into(),
                    ));
                }
            }
        }

        // Permit risks
        if patterns.contains(&PatternType::PermitEnabled) {
            vulns.push(self.vuln(
                VulnerabilitySeverity::High,
                VulnerabilityCategory::ABIPermitVulnerability,
                "EIP-2612 Permit".into(),
                "Gasless approval pattern. Check for signature replay and malleability.".into(),
                "permit(...)".into(),
                "Include chainId in domain separator. Validate deadline strictly.".into(),
            ));
        }

        vulns
    }

    fn check_token_compliance(
        &self,
        functions: &[ABIFunction],
        events: &[ABIEvent],
        contract_type: &ContractType,
    ) -> Vec<Vulnerability> {
        let mut vulns = Vec::new();
        let func_names: HashSet<_> = functions.iter().map(|f| f.name.as_str()).collect();
        let event_names: HashSet<_> = events.iter().map(|e| e.name.as_str()).collect();

        match contract_type {
            ContractType::ERC20 => {
                let required = [
                    "totalSupply",
                    "balanceOf",
                    "transfer",
                    "transferFrom",
                    "approve",
                    "allowance",
                ];
                for f in required {
                    if !func_names.contains(f) {
                        vulns.push(self.vuln(
                            VulnerabilitySeverity::High,
                            VulnerabilityCategory::ABITokenStandard,
                            format!("Missing ERC-20: {}", f),
                            "Required ERC-20 function not found.".into(),
                            format!("Missing: {}()", f),
                            "Implement all required ERC-20 functions.".into(),
                        ));
                    }
                }
                for e in ["Transfer", "Approval"] {
                    if !event_names.contains(e) {
                        vulns.push(self.vuln(
                            VulnerabilitySeverity::High,
                            VulnerabilityCategory::ABITokenStandard,
                            format!("Missing ERC-20 Event: {}", e),
                            "Required ERC-20 event not found.".into(),
                            format!("Missing: event {}", e),
                            "Add required ERC-20 events.".into(),
                        ));
                    }
                }
                if func_names.contains("approve") && !func_names.contains("increaseAllowance") {
                    vulns.push(
                        self.vuln(
                            VulnerabilitySeverity::Medium,
                            VulnerabilityCategory::ABITokenStandard,
                            "Approve Race Condition".into(),
                            "No increaseAllowance/decreaseAllowance. Vulnerable to front-running."
                                .into(),
                            "approve() only".into(),
                            "Add increaseAllowance() and decreaseAllowance().".into(),
                        ),
                    );
                }
            }
            ContractType::ERC721 => {
                let required = [
                    "balanceOf",
                    "ownerOf",
                    "safeTransferFrom",
                    "transferFrom",
                    "approve",
                    "setApprovalForAll",
                    "getApproved",
                    "isApprovedForAll",
                ];
                for f in required {
                    if !func_names.contains(f) {
                        vulns.push(self.vuln(
                            VulnerabilitySeverity::High,
                            VulnerabilityCategory::ABITokenStandard,
                            format!("Missing ERC-721: {}", f),
                            "Required ERC-721 function not found.".into(),
                            format!("Missing: {}()", f),
                            "Implement all required ERC-721 functions.".into(),
                        ));
                    }
                }
            }
            ContractType::ERC4626 => {
                vulns.push(self.vuln(
                    VulnerabilitySeverity::High,
                    VulnerabilityCategory::ABITokenStandard,
                    "ERC-4626 Vault".into(),
                    "Tokenized vault detected. Vulnerable to inflation/donation attacks.".into(),
                    "ERC-4626 pattern".into(),
                    "Use virtual shares offset. Initialize with small deposit.".into(),
                ));
            }
            _ => {}
        }

        vulns
    }

    fn vuln(
        &self,
        severity: VulnerabilitySeverity,
        category: VulnerabilityCategory,
        title: String,
        desc: String,
        snippet: String,
        rec: String,
    ) -> Vulnerability {
        Vulnerability::new(severity, category, title, desc, 0, snippet, rec)
    }

    fn sig(&self, func: &ABIFunction) -> String {
        if !func.kind.is_named_function() {
            return format!("{}() {}", func.kind.as_str(), func.state_mutability);
        }
        let params = func
            .inputs
            .iter()
            .map(|p| format!("{} {}", p.param_type, p.name))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "function {}({}) {}",
            func.name, params, func.state_mutability
        )
    }
}

/// Does the camelCase identifier `name` contain `word` as a whole word?
///
/// `"recall".contains("call")` and `"balanceOfCallers".contains("call")` are both true,
/// which is how `--abi` reported Critical arbitrary-execution findings on read-only
/// helpers. A word boundary here is the start/end of the identifier or a case change.
fn name_has_word(name: &str, word: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let word = word.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut from = 0usize;
    while let Some(offset) = lower[from..].find(&word) {
        let start = from + offset;
        let end = start + word.len();
        let before_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric() || {
            // camelCase boundary: `safeExecute` -> `execute` starts a new word.
            name.as_bytes()
                .get(start)
                .is_some_and(|b| b.is_ascii_uppercase())
        };
        let after_ok = end == bytes.len()
            || !bytes[end].is_ascii_alphanumeric()
            || name
                .as_bytes()
                .get(end)
                .is_some_and(|b| b.is_ascii_uppercase());
        if before_ok && after_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Keccak-256, the pre-NIST-padding variant Ethereum uses, needed for real 4-byte
/// function selectors. Implemented here because the crate has no keccak dependency
/// (`detections_2026.rs` carries its own private copy for the ERC-7201 slot formula);
/// verified against published vectors in the tests below.
fn keccak256(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const ROTC: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PILN: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];

    fn permute(state: &mut [u64; 25]) {
        for rc in RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    state[x + 5 * y] ^= d;
                }
            }
            let mut last = state[1];
            for i in 0..24 {
                let j = PILN[i];
                let tmp = state[j];
                state[j] = last.rotate_left(ROTC[i]);
                last = tmp;
            }
            for y in 0..5 {
                let row = [
                    state[5 * y],
                    state[5 * y + 1],
                    state[5 * y + 2],
                    state[5 * y + 3],
                    state[5 * y + 4],
                ];
                for x in 0..5 {
                    state[5 * y + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
                }
            }
            state[0] ^= rc;
        }
    }

    let mut padded = input.to_vec();
    padded.push(0x01);
    // `usize::is_multiple_of` needs Rust 1.87; the crate's MSRV is 1.85.
    while padded.len() % RATE != 0 {
        padded.push(0x00);
    }
    let last = padded.len() - 1;
    padded[last] |= 0x80;

    let mut state = [0u64; 25];
    for block in padded.chunks(RATE) {
        for (i, lane) in block.chunks(8).enumerate() {
            let mut word = [0u8; 8];
            word.copy_from_slice(lane);
            state[i] ^= u64::from_le_bytes(word);
        }
        permute(&mut state);
    }

    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_are_the_real_four_byte_keccak_prefix() {
        let scanner = ABIScanner::new(false);
        let transfer = scanner.compute_selector(
            "transfer",
            &[
                ABIParameter {
                    name: "to".into(),
                    param_type: "address".into(),
                    indexed: None,
                    components: None,
                },
                ABIParameter {
                    name: "amount".into(),
                    param_type: "uint256".into(),
                    indexed: None,
                    components: None,
                },
            ],
        );
        // The canonical ERC-20 selectors.
        assert_eq!(transfer, "0xa9059cbb");
        assert_eq!(scanner.compute_selector("totalSupply", &[]), "0x18160ddd");
    }

    #[test]
    fn artifacts_and_bare_arrays_both_parse() {
        let scanner = ABIScanner::new(false);
        let bare =
            r#"[{"type":"function","name":"totalSupply","inputs":[],"stateMutability":"view"}]"#;
        let artifact = format!(r#"{{"contractName":"T","abi":{bare}}}"#);
        assert_eq!(scanner.parse_abi(bare).unwrap().functions.len(), 1);
        assert_eq!(scanner.parse_abi(&artifact).unwrap().functions.len(), 1);
    }

    #[test]
    fn receive_and_fallback_are_not_reported_as_nameless_payable_functions() {
        let scanner = ABIScanner::new(false);
        let abi = r#"[
            {"type":"receive","stateMutability":"payable"},
            {"type":"fallback","stateMutability":"payable"},
            {"type":"constructor","inputs":[{"name":"o","type":"address"}],"stateMutability":"nonpayable"}
        ]"#;
        let analysis = scanner.parse_abi(abi).unwrap();
        let vulns = scanner.scan_abi(&analysis);
        assert!(
            !vulns.iter().any(|v| v.title.contains("Payable Function")),
            "{:?}",
            vulns.iter().map(|v| &v.title).collect::<Vec<_>>()
        );
    }

    #[test]
    fn standard_vault_entry_points_are_not_admin_functions() {
        let scanner = ABIScanner::new(false);
        let names = [
            "asset",
            "totalAssets",
            "deposit",
            "withdraw",
            "redeem",
            "mint",
            "convertToShares",
            "convertToAssets",
        ];
        let abi: String = format!(
            "[{}]",
            names
                .iter()
                .map(|n| format!(
                    r#"{{"type":"function","name":"{n}","inputs":[],"stateMutability":"nonpayable"}}"#
                ))
                .collect::<Vec<_>>()
                .join(",")
        );
        let analysis = scanner.parse_abi(&abi).unwrap();
        assert_eq!(analysis.contract_type, ContractType::ERC4626);
        let vulns = scanner.scan_abi(&analysis);
        assert!(
            !vulns
                .iter()
                .any(|v| v.title.contains("Critical Admin Function")),
            "{:?}",
            vulns.iter().map(|v| &v.title).collect::<Vec<_>>()
        );
    }

    #[test]
    fn word_boundaries_keep_read_helpers_out_of_arbitrary_execution() {
        assert!(name_has_word("execute", "execute"));
        assert!(name_has_word("safeExecute", "execute"));
        assert!(name_has_word("multicall", "multicall"));
        assert!(!name_has_word("recall", "call"));
        assert!(!name_has_word("balanceOfCallers", "call"));
    }
}
