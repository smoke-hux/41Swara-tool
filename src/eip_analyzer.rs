//! EIP Vulnerability Analyzer
//!
//! Detects Ethereum Improvement Proposals (EIPs) used in smart contracts
//! and identifies known vulnerabilities associated with each EIP implementation.
//!
//! Covers:
//! - Token standards: ERC-20, ERC-721, ERC-777, ERC-1155, ERC-4626
//! - Meta-transactions: ERC-2771, ERC-2612 (Permit)
//! - Account abstraction: ERC-4337
//! - Proxy patterns: ERC-1967, ERC-1822 (UUPS)
//! - Access control: ERC-173 (Ownable)
//! - And many more...

use crate::vulnerabilities::{SwcId, Vulnerability, VulnerabilityCategory, VulnerabilitySeverity};
use once_cell::sync::Lazy;
use regex::Regex;

static CONTRACT_BODY: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b(?:contract|library)\s+[A-Za-z_$][\w$]*[^;{}]*\{").unwrap());
static PLACEHOLDER: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b_\s*;").unwrap());
static TRANSIENT_BOOL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\bbool\s+(?:(?:public|private|internal)\s+)?transient\s+(?:(?:public|private|internal)\s+)?([A-Za-z_$][\w$]*)\s*;").unwrap()
});
static TRANSIENT_SET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\btstore\s*\(\s*([A-Za-z_$][\w$]*|0x[0-9a-fA-F]+|[0-9]+)\s*,\s*(?:1|true)\s*\)")
        .unwrap()
});

/// Mask comments and literals while preserving byte offsets and line numbers.
/// The legacy line-prefix checks missed inline comments and strings containing code.
fn mask_non_code(content: &str) -> String {
    let mut bytes = content.as_bytes().to_vec();
    let mut cursor = 0;
    while cursor < bytes.len() {
        let (end, masked) = match bytes[cursor] {
            b'/' if bytes.get(cursor + 1) == Some(&b'/') => {
                let end = bytes[cursor..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(bytes.len(), |end| cursor + end);
                (end, true)
            }
            b'/' if bytes.get(cursor + 1) == Some(&b'*') => {
                let end = bytes[cursor + 2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")
                    .map_or(bytes.len(), |end| cursor + end + 4);
                (end, true)
            }
            quote @ (b'\'' | b'"') => {
                let mut end = cursor + 1;
                while end < bytes.len() {
                    if bytes[end] == b'\\' {
                        end = (end + 2).min(bytes.len());
                    } else if bytes[end] == quote {
                        end += 1;
                        break;
                    } else {
                        end += 1;
                    }
                }
                (end, true)
            }
            _ => (cursor + 1, false),
        };
        if masked {
            for byte in &mut bytes[cursor..end] {
                if *byte != b'\n' && *byte != b'\r' {
                    *byte = b' ';
                }
            }
        }
        cursor = end;
    }
    // Complete literals/comments are replaced, so surviving UTF-8 is unchanged.
    String::from_utf8(bytes).expect("masking preserves UTF-8")
}

pub(crate) fn closing_delimiter(code: &str, open: usize, left: u8, right: u8) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, &byte) in code.as_bytes().get(open..)?.iter().enumerate() {
        if byte == left {
            depth += 1;
        } else if byte == right {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(open + offset);
            }
        }
    }
    None
}

fn enclosing_contract(code: &str, offset: usize) -> Option<&str> {
    CONTRACT_BODY.find_iter(code).find_map(|declaration| {
        let close = closing_delimiter(code, declaration.end() - 1, b'{', b'}')?;
        (declaration.start() <= offset && offset < close)
            .then(|| &code[declaration.start()..=close])
    })
}

/// Unknown modifiers can validate signatures or callers. These narrow rules only
/// diagnose bodies whose authorization behavior can be established locally.
fn has_unknown_modifiers(header: &str, allow_entry_point: bool) -> bool {
    static NON_MODIFIERS: Lazy<Regex> = Lazy::new(|| {
        Regex::new(r"\b(?:returns|override)\s*\([^)]*\)|\b(?:external|public|internal|private|view|pure|payable|virtual|override)\b").unwrap()
    });
    let Some(open) = header.find('(') else {
        return true;
    };
    let Some(close) = closing_delimiter(header, open, b'(', b')') else {
        return true;
    };
    let qualifiers = NON_MODIFIERS.replace_all(&header[close + 1..], " ");
    qualifiers
        .split_whitespace()
        .any(|word| !(word == "nonReentrant" || allow_entry_point && word == "onlyEntryPoint"))
}

/// An EIP/ERC standard detected in the contract under analysis.
#[derive(Debug, Clone)]
pub struct DetectedEIP {
    pub eip_number: u32,
}

/// Known EIP vulnerability patterns
#[derive(Debug, Clone)]
pub struct EIPVulnerability {
    pub eip_number: u32,
    pub vulnerability_id: String,
    pub title: String,
    pub description: String,
    pub severity: VulnerabilitySeverity,
    pub pattern: Regex,
    pub recommendation: String,
    pub cwe_id: Option<String>,
    pub real_world_exploit: Option<String>,
}

pub struct EIPAnalyzer {
    verbose: bool,
    eip_patterns: Vec<EIPPattern>,
    eip_vulnerabilities: Vec<EIPVulnerability>,
}

#[derive(Debug, Clone)]
struct EIPPattern {
    eip_number: u32,
    detection_patterns: Vec<Regex>,
}

impl EIPAnalyzer {
    pub fn new(verbose: bool) -> Self {
        Self {
            verbose,
            eip_patterns: Self::create_eip_patterns(),
            eip_vulnerabilities: Self::create_eip_vulnerabilities(),
        }
    }

    /// Create patterns to detect EIP implementations
    fn create_eip_patterns() -> Vec<EIPPattern> {
        vec![
            // ERC-20: Fungible Token Standard
            EIPPattern {
                eip_number: 20,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC20|ERC20|is\s+ERC20)").unwrap(),
                    Regex::new(r"function\s+transfer\s*\(\s*address[^,)]*,\s*uint").unwrap(),
                    Regex::new(r"function\s+approve\s*\(\s*address[^,)]*,\s*uint").unwrap(),
                    Regex::new(r"function\s+transferFrom\s*\(").unwrap(),
                ],
            },
            // ERC-721: Non-Fungible Token Standard
            EIPPattern {
                eip_number: 721,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC721|ERC721|is\s+ERC721)").unwrap(),
                    Regex::new(r"function\s+safeTransferFrom\s*\(").unwrap(),
                    Regex::new(r"function\s+ownerOf\s*\(\s*uint").unwrap(),
                    Regex::new(r"onERC721Received").unwrap(),
                ],
            },
            // ERC-777: Advanced Token Standard
            EIPPattern {
                eip_number: 777,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC777|ERC777|is\s+ERC777)").unwrap(),
                    Regex::new(r"tokensReceived").unwrap(),
                    Regex::new(r"tokensToSend").unwrap(),
                    Regex::new(r"function\s+send\s*\(\s*address[^,)]*,\s*uint").unwrap(),
                ],
            },
            // ERC-1155: Multi Token Standard
            EIPPattern {
                eip_number: 1155,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC1155|ERC1155|is\s+ERC1155)").unwrap(),
                    Regex::new(r"function\s+safeTransferFrom\s*\([^)]*uint256\s+id").unwrap(),
                    Regex::new(r"function\s+safeBatchTransferFrom").unwrap(),
                    Regex::new(r"onERC1155Received").unwrap(),
                ],
            },
            // ERC-2612: Permit Extension for ERC-20
            EIPPattern {
                eip_number: 2612,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC2612|ERC20Permit|is\s+ERC20Permit)").unwrap(),
                    Regex::new(r"function\s+permit\s*\(").unwrap(),
                    Regex::new(r"DOMAIN_SEPARATOR").unwrap(),
                    Regex::new(r"nonces\s*\(").unwrap(),
                ],
            },
            // ERC-2771: Meta Transactions
            EIPPattern {
                eip_number: 2771,
                detection_patterns: vec![
                    Regex::new(r"(?i)(ERC2771|is\s+ERC2771Context|trustedForwarder)").unwrap(),
                    Regex::new(r"_msgSender\s*\(\s*\)").unwrap(),
                    Regex::new(r"isTrustedForwarder").unwrap(),
                ],
            },
            // ERC-4626: Tokenized Vault Standard
            EIPPattern {
                eip_number: 4626,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC4626|ERC4626|is\s+ERC4626)").unwrap(),
                    Regex::new(r"function\s+deposit\s*\(\s*uint256[^,)]*,\s*address").unwrap(),
                    Regex::new(
                        r"function\s+withdraw\s*\(\s*uint256[^,)]*,\s*address[^,)]*,\s*address",
                    )
                    .unwrap(),
                    Regex::new(r"function\s+convertToShares").unwrap(),
                    Regex::new(r"function\s+convertToAssets").unwrap(),
                ],
            },
            // ERC-4337: Account Abstraction
            EIPPattern {
                eip_number: 4337,
                detection_patterns: vec![
                    Regex::new(r"\b(?:IAccount|UserOperation|PackedUserOperation|IEntryPoint|EntryPoint|BaseAccount)\b").unwrap(),
                    Regex::new(r"\bfunction\s+validateUserOp\s*\(").unwrap(),
                ],
            },
            // ERC-1967: Proxy Storage Slots
            EIPPattern {
                eip_number: 1967,
                detection_patterns: vec![
                    Regex::new(r"(?i)(ERC1967|_IMPLEMENTATION_SLOT|_ADMIN_SLOT|_BEACON_SLOT)")
                        .unwrap(),
                    Regex::new(
                        r"0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
                    )
                    .unwrap(),
                ],
            },
            // ERC-1822: UUPS Proxy
            EIPPattern {
                eip_number: 1822,
                detection_patterns: vec![Regex::new(
                    r"(?i)(UUPSUpgradeable|proxiableUUID|_authorizeUpgrade)",
                )
                .unwrap()],
            },
            // ERC-173: Contract Ownership
            EIPPattern {
                eip_number: 173,
                detection_patterns: vec![
                    Regex::new(r"(?i)(Ownable|is\s+Ownable|owner\s*\(\s*\))").unwrap(),
                    Regex::new(r"onlyOwner").unwrap(),
                    Regex::new(r"transferOwnership").unwrap(),
                ],
            },
            // EIP-1153: Transient Storage
            EIPPattern {
                eip_number: 1153,
                detection_patterns: vec![
                    Regex::new(r"\b(?:tstore|tload)\s*\(|\btransient\b").unwrap(),
                ],
            },
            // EIP-4844: Blob Transactions
            EIPPattern {
                eip_number: 4844,
                detection_patterns: vec![
                    Regex::new(r"\bblobhash\s*\(|\bblock\s*\.\s*blobbasefee\b|\bblobbasefee\s*\(").unwrap(),
                ],
            },
            // EIP-712: Typed Structured Data Hashing
            EIPPattern {
                eip_number: 712,
                detection_patterns: vec![
                    Regex::new(r"(?i)(EIP712|DOMAIN_SEPARATOR|_hashTypedDataV4)").unwrap(),
                    Regex::new(r"keccak256\s*\(\s*abi\.encode\s*\(").unwrap(),
                ],
            },
            // EIP-165: Interface Detection
            EIPPattern {
                eip_number: 165,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC165|ERC165|supportsInterface)").unwrap(),
                    Regex::new(r"function\s+supportsInterface\s*\(\s*bytes4").unwrap(),
                ],
            },
            // EIP-2981: NFT Royalty Standard
            EIPPattern {
                eip_number: 2981,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC2981|ERC2981|royaltyInfo)").unwrap(),
                    Regex::new(r"function\s+royaltyInfo\s*\(").unwrap(),
                ],
            },
            // EIP-3156: Flash Loans
            EIPPattern {
                eip_number: 3156,
                detection_patterns: vec![
                    Regex::new(r"(?i)(IERC3156|flashLoan|flashBorrow|FlashLender|FlashBorrower)")
                        .unwrap(),
                    Regex::new(r"function\s+flashLoan\s*\(").unwrap(),
                    Regex::new(r"onFlashLoan").unwrap(),
                ],
            },
        ]
    }

    /// Create known EIP vulnerability patterns
    fn create_eip_vulnerabilities() -> Vec<EIPVulnerability> {
        vec![
            // ============================================
            // ERC-20 Vulnerabilities
            // ============================================
            // REMOVED EIP20-001 "ERC-20 Approval Race Condition" (was High/100): the pattern
            // matched the reference `approve()` from the ERC-20 specification itself -- every
            // compliant token, including OpenZeppelin's -- and the same line is already
            // reported by the ApproveRaceCondition detector (41S-015). The approve-then-spend
            // race is a property of the standard, not a defect the author introduced, and
            // increaseAllowance/decreaseAllowance were removed from OpenZeppelin in v5
            // precisely because they do not fix it.
            EIPVulnerability {
                eip_number: 20,
                vulnerability_id: "EIP20-002".to_string(),
                title: "Missing Return Value Check on ERC-20 Transfer".to_string(),
                description: "Some ERC-20 tokens don't return a boolean on transfer/transferFrom (e.g., USDT, BNB). Failing to handle this causes transactions to revert.".to_string(),
                severity: VulnerabilitySeverity::High,
                // `\.transfer\s*\([^)]+\)` also matched `payable(to).transfer(amount)` -- the
                // NATIVE ETH transfer, which returns nothing and has no ERC-20 return value to
                // check. ERC-20 `transfer` takes (to, amount) and `transferFrom` takes
                // (from, to, amount), so require at least one comma at argument level.
                pattern: Regex::new(r"\.transfer\s*\([^,)]+,[^)]*\)\s*;|\.transferFrom\s*\([^,)]+,[^)]*\)\s*;").unwrap(),
                recommendation: "Use OpenZeppelin's SafeERC20 library with safeTransfer() and safeTransferFrom().".to_string(),
                cwe_id: Some("CWE-252".to_string()),
                real_world_exploit: Some("Multiple protocols, including early Uniswap issues".to_string()),
            },
            // NOTE: ERC-20 Double-Spend removed as a standalone finding.
            // In Solidity 0.8+, underflow protection on allowance decrement prevents
            // double-spending. The allowance check (allowed - amount) reverts on underflow.
            // The approval race condition (EIP20-001) covers the residual front-running risk.

            // ============================================
            // ERC-721 Vulnerabilities
            // ============================================
            EIPVulnerability {
                eip_number: 721,
                vulnerability_id: "EIP721-001".to_string(),
                title: "ERC-721 Reentrancy via onERC721Received".to_string(),
                description: "This contract implements the onERC721Received hook, which the token calls MID-transfer. Anyone who can make the token call it re-enters this contract with the transfer half-finished.".to_string(),
                // Downgraded from Critical: the hook is a re-entry SURFACE; exploitability
                // depends on what it writes, which the CEI/dedup pass evaluates.
                severity: VulnerabilitySeverity::High,
                // The `safeTransferFrom.*onERC721Received` alternative is gone: it made any
                // outbound transfer a Critical. The match must start at the hook NAME so that
                // `receiver_hook_is_reentrancy_surface` can classify it (definition vs call
                // site vs `.selector` vs prototype) -- that function now keeps only
                // definitions whose body actually writes state or calls out.
                pattern: Regex::new(r"onERC721Received").unwrap(),
                recommendation: "Verify msg.sender is the expected collection, follow checks-effects-interactions inside the hook, and add a reentrancy guard if it touches shared state.".to_string(),
                cwe_id: Some("CWE-841".to_string()),
                real_world_exploit: Some("Multiple NFT marketplace exploits".to_string()),
            },
            EIPVulnerability {
                eip_number: 721,
                vulnerability_id: "EIP721-002".to_string(),
                title: "Missing Zero Address Check in ERC-721 Mint".to_string(),
                description: "Minting to address(0) will burn the token permanently with no way to recover it.".to_string(),
                severity: VulnerabilitySeverity::Medium,
                pattern: Regex::new(r"function\s+_mint\s*\([^)]*\)").unwrap(),
                recommendation: "Add require(to != address(0), 'ERC721: mint to zero address') at the start of _mint().".to_string(),
                cwe_id: Some("CWE-20".to_string()),
                real_world_exploit: None,
            },

            // ============================================
            // ERC-777 Vulnerabilities (CRITICAL)
            // ============================================
            EIPVulnerability {
                eip_number: 777,
                vulnerability_id: "EIP777-001".to_string(),
                title: "ERC-777 Reentrancy via tokensReceived Hook".to_string(),
                description: "ERC-777 tokens call tokensReceived() hook on the recipient before completing the transfer, enabling reentrancy attacks. This was exploited in the $24M dForce/Lendf.me hack.".to_string(),
                severity: VulnerabilitySeverity::Critical,
                pattern: Regex::new(r"(?i)(ERC777|tokensReceived|tokensToSend|IERC777)").unwrap(),
                recommendation: "CRITICAL: Do not integrate ERC-777 tokens without ReentrancyGuard. Always update state before external calls. Consider blocking ERC-777 tokens entirely.".to_string(),
                cwe_id: Some("CWE-841".to_string()),
                real_world_exploit: Some("dForce/Lendf.me - $24M (April 2020), imBTC on Uniswap V1".to_string()),
            },
            EIPVulnerability {
                eip_number: 777,
                vulnerability_id: "EIP777-002".to_string(),
                title: "ERC-777 tokensToSend Reentrancy".to_string(),
                description: "The tokensToSend hook is called on the sender BEFORE tokens are moved, allowing the sender to re-enter and manipulate state.".to_string(),
                severity: VulnerabilitySeverity::Critical,
                pattern: Regex::new(r"tokensToSend").unwrap(),
                recommendation: "Never trust ERC-777 tokens in DeFi protocols without proper reentrancy protection.".to_string(),
                cwe_id: Some("CWE-841".to_string()),
                real_world_exploit: Some("Multiple DeFi protocols".to_string()),
            },

            // ============================================
            // ERC-1155 Vulnerabilities
            // ============================================
            EIPVulnerability {
                eip_number: 1155,
                vulnerability_id: "EIP1155-001".to_string(),
                title: "ERC-1155 Batch Transfer Reentrancy".to_string(),
                description: "This contract implements an ERC-1155 receiver hook, which the token calls MID-transfer, before the batch has finished settling.".to_string(),
                severity: VulnerabilitySeverity::High,
                // Bare hook names on purpose: `receiver_hook_is_reentrancy_surface` classifies
                // the match (definition / call site / `.selector` / prototype) and keeps only a
                // definition whose body writes state or calls out. Previously ANY mention --
                // the `IERC1155Receiver` interface, a selector-returning receiver -- was
                // reported, because a call site returned "surface" unconditionally.
                pattern: Regex::new(r"onERC1155BatchReceived|onERC1155Received").unwrap(),
                recommendation: "Use ReentrancyGuard and complete all state updates before the batch transfer that triggers the hook.".to_string(),
                cwe_id: Some("CWE-841".to_string()),
                real_world_exploit: None,
            },

            // ============================================
            // ERC-4626 Vulnerabilities (CRITICAL)
            // ============================================
            EIPVulnerability {
                eip_number: 4626,
                vulnerability_id: "EIP4626-001".to_string(),
                title: "ERC-4626 First Depositor Inflation Attack".to_string(),
                description: "The first depositor can inflate the share price by depositing 1 wei, then directly transferring a large amount to the vault. Subsequent depositors receive 0 shares due to rounding.".to_string(),
                severity: VulnerabilitySeverity::Critical,
                pattern: Regex::new(r"function\s+(deposit\s*\(\s*uint256[^,)]*,\s*address|convertToShares\s*\()").unwrap(),
                recommendation: "Implement virtual offset/dead shares: In constructor, mint a small amount of shares to address(0) or use virtual assets/shares. See OpenZeppelin ERC4626 for reference implementation.".to_string(),
                cwe_id: Some("CWE-682".to_string()),
                real_world_exploit: Some("Multiple vault protocols in 2023-2024".to_string()),
            },
            // REMOVED EIP4626-002 "ERC-4626 Share/Asset Rounding Exploit" (was High): dead
            // AND inverted. Dead because `convertToShares\s*\([^)]*\)\s*\{` required the body
            // brace immediately after the parameter list, while every real signature has
            // `public view virtual returns (uint256)` in between. Inverted because a division
            // in convertToShares rounds the share count DOWN, which is the CORRECT direction
            // for a deposit -- the rule's own recommendation says so. Genuine rounding
            // mismatches are reported by detect_inconsistent_rounding (41S-072), which now
            // requires the same quantity to be rounded both ways.

            // ============================================
            // ERC-2612 Permit Vulnerabilities
            // ============================================
            EIPVulnerability {
                eip_number: 2612,
                vulnerability_id: "EIP2612-001".to_string(),
                title: "Permit Signature Replay Attack".to_string(),
                description: "The `permit` function recovers a signer but never consumes a nonce, so the same signature stays valid forever and can be replayed to re-grant the allowance after the owner has revoked or spent it.".to_string(),
                severity: VulnerabilitySeverity::High,
                // Was `function\s+permit\s*\(.*ecrecover|permit.*DOMAIN_SEPARATOR` with no
                // `(?s)`: `.` could not cross a newline, so BOTH alternatives needed their
                // two tokens on one physical line. A conventional ERC-2612 `permit` puts
                // its parameters on seven lines and `ecrecover` a dozen lines further
                // down, so the rule only ever matched a contrived single-line permit.
                //
                // Match the function HEADER up to its opening brace instead (bounded, so
                // it cannot run away across the file), and leave the judgement to
                // `has_actionable_evidence`, which delimits this function's own body with
                // `closing_delimiter` and keeps the finding only when the body recovers a
                // signer and never consumes a nonce. That is what makes a permit safe, so
                // testing for it directly is what keeps correct ERC-2612 tokens quiet --
                // and it is a claim about nonces, not about chain ids, so the finding no
                // longer has to be excused by the `block.chainid` suppression below.
                pattern: Regex::new(r"(?s)function\s+permit\s*\([^)]{0,400}\)[^{;]{0,200}\{").unwrap(),
                recommendation: "Consume a per-owner nonce inside `permit` (hash `nonces[owner]++`, or OpenZeppelin's `_useNonce(owner)`) so each signature is single-use. Also check the deadline and keep block.chainid in DOMAIN_SEPARATOR.".to_string(),
                cwe_id: Some("CWE-294".to_string()),
                real_world_exploit: Some("Multiple protocols after chain forks".to_string()),
            },
            // REMOVED EIP2612-002 "Permit Front-Running Vulnerability": the pattern matched
            // `permit(..); ... transfer` -- a permit followed by the action in ONE call, which
            // is precisely the `permitAndDeposit` shape the rule's own recommendation asks for.
            // It could only ever fire on code that already did the right thing.

            // ============================================
            // ERC-2771 Meta Transaction Vulnerabilities
            // ============================================
            EIPVulnerability {
                eip_number: 2771,
                vulnerability_id: "EIP2771-001".to_string(),
                title: "Trusted Forwarder Bypass".to_string(),
                description: "If the trusted forwarder is compromised or incorrectly validated, attackers can spoof any msg.sender.".to_string(),
                severity: VulnerabilitySeverity::Critical,
                // `\)\s*\{` required the body brace to follow the parameter list directly;
                // the real signature is `isTrustedForwarder(address forwarder) public view
                // virtual returns (bool)`, so the rule never matched anything. Allow the
                // modifier/returns clause in between -- an unconditional `return true` here
                // means any address can spoof msg.sender, which is a genuine Critical.
                pattern: Regex::new(r"isTrustedForwarder\s*\([^)]*\)[^{;]*\{[^}]*return\s+true").unwrap(),
                recommendation: "Use hardcoded forwarder address or implement proper forwarder registry. Never return true unconditionally.".to_string(),
                cwe_id: Some("CWE-345".to_string()),
                real_world_exploit: Some("KiloEx - $7.4M (2024)".to_string()),
            },
            EIPVulnerability {
                eip_number: 2771,
                vulnerability_id: "EIP2771-002".to_string(),
                title: "Meta Transaction _msgSender Confusion".to_string(),
                description: "Mixing msg.sender and _msgSender() in the same contract can lead to authorization bypasses.".to_string(),
                severity: VulnerabilitySeverity::High,
                pattern: Regex::new(r"msg\.sender.*_msgSender|_msgSender.*msg\.sender").unwrap(),
                recommendation: "Always use _msgSender() consistently throughout ERC-2771 compatible contracts. Never mix with msg.sender.".to_string(),
                cwe_id: Some("CWE-284".to_string()),
                real_world_exploit: None,
            },

            // ============================================
            // ERC-4337 Account Abstraction Vulnerabilities
            // ============================================
            EIPVulnerability {
                eip_number: 4337,
                vulnerability_id: "EIP4337-001".to_string(),
                title: "UserOp Validation Unconditionally Returns Success".to_string(),
                description: "This validateUserOp implementation returns successful validation without checking the operation signature. Restricting the caller to EntryPoint does not authenticate the operation's signer. ERC-4337 requires signature validation; EntryPoint manages nonce sequence uniqueness.".to_string(),
                severity: VulnerabilitySeverity::Critical,
                pattern: Regex::new(r"\bfunction\s+validateUserOp\s*\([^;{}]*\)\s*[^;{}]*\{").unwrap(),
                recommendation: "Validate the signature over the EntryPoint-provided userOpHash and return SIG_VALIDATION_FAILED (1) on mismatch. Validate the trusted EntryPoint caller. See https://eips.ethereum.org/EIPS/eip-4337#smart-contract-account-interface.".to_string(),
                cwe_id: Some("CWE-287".to_string()),
                real_world_exploit: None,
            },
            EIPVulnerability {
                eip_number: 4337,
                vulnerability_id: "EIP4337-003".to_string(),
                title: "Account Execution Without Caller Authorization".to_string(),
                description: "An externally callable account execute function forwards arbitrary calls without a caller check or a visible authorization helper. A reentrancy guard alone does not authorize execution.".to_string(),
                severity: VulnerabilitySeverity::Critical,
                pattern: Regex::new(r"\bfunction\s+execute\s*\([^;{}]*\)\s*[^;{}]*\{").unwrap(),
                recommendation: "Authorize account execution through a trusted EntryPoint, account self-call, owner, or validated executor policy before forwarding calls. See https://github.com/eth-infinitism/account-abstraction/blob/develop/contracts/core/BaseAccount.sol.".to_string(),
                cwe_id: Some("CWE-284".to_string()),
                real_world_exploit: None,
            },

            // ============================================
            // ERC-1967/ERC-1822 Proxy Vulnerabilities
            // ============================================
            EIPVulnerability {
                eip_number: 1967,
                vulnerability_id: "EIP1967-001".to_string(),
                title: "Unprotected Proxy Upgrade Function".to_string(),
                description: "The upgradeTo or upgradeToAndCall function lacks access control, allowing anyone to change the implementation.".to_string(),
                severity: VulnerabilitySeverity::Critical,
                pattern: Regex::new(r"function\s+upgradeTo\s*\([^)]*\)\s*(external|public)").unwrap(),
                recommendation: "Add onlyOwner or similar access control to upgrade functions. Use OpenZeppelin's UUPSUpgradeable.".to_string(),
                cwe_id: Some("CWE-284".to_string()),
                real_world_exploit: Some("Multiple proxy exploits including Wormhole incident".to_string()),
            },
            EIPVulnerability {
                eip_number: 1822,
                vulnerability_id: "EIP1822-001".to_string(),
                title: "UUPS Missing _authorizeUpgrade Protection".to_string(),
                description: "UUPS proxies require _authorizeUpgrade to be overridden with access control. Missing or weak implementation allows unauthorized upgrades.".to_string(),
                severity: VulnerabilitySeverity::Critical,
                pattern: Regex::new(r"function\s+_authorizeUpgrade\s*\([^)]*\)[^{]*\{[^}]*\}").unwrap(),
                recommendation: "Override _authorizeUpgrade with onlyOwner modifier. Never leave it empty or with weak checks.".to_string(),
                cwe_id: Some("CWE-284".to_string()),
                real_world_exploit: None,
            },

            // ============================================
            // EIP-1153 Transient Storage Vulnerabilities
            // ============================================
            EIPVulnerability {
                eip_number: 1153,
                vulnerability_id: "EIP1153-002".to_string(),
                title: "Transient Reentrancy Lock Not Cleared After Call".to_string(),
                description: "This modifier checks and sets a transient lock but has no visible reset after the protected call. Transient state survives successful calls until the transaction ends, so a later guarded call in the same transaction may revert. Review whether this transaction-wide restriction is intentional.".to_string(),
                severity: VulnerabilitySeverity::Medium,
                pattern: Regex::new(r"\bmodifier\s+[A-Za-z_$][\w$]*[^;{}]*\{").unwrap(),
                recommendation: "Transient storage is suitable for reentrancy guards on EIP-1153-compatible chains. Reset the same lock after the modifier placeholder to support repeated calls in one transaction. See https://eips.ethereum.org/EIPS/eip-1153#security-considerations.".to_string(),
                cwe_id: Some("CWE-664".to_string()),
                real_world_exploit: None,
            },

            // ============================================
            // EIP-3156 Flash Loan Vulnerabilities
            // ============================================
            // REMOVED EIP3156-001 "Flash Loan Callback Reentrancy" (was Critical): the pattern
            // was `function flashLoan|onFlashLoan`, i.e. the mere presence of the ERC-3156
            // interface, and it was the third Critical emitted for one declaration (alongside
            // two rules in vulnerabilities.rs that are gone too).
            // `AdvancedAnalyzer::detect_flash_loan_patterns` is the single producer and checks
            // the caller and the initiator instead of the name.
            EIPVulnerability {
                eip_number: 3156,
                vulnerability_id: "EIP3156-002".to_string(),
                title: "Flash Loan Unchecked Callback Return".to_string(),
                description: "Flash loan lender doesn't verify the callback return value, allowing attackers to abort repayment.".to_string(),
                severity: VulnerabilitySeverity::High,
                // The pattern matches the CALL, so the ERC-3156 reference check itself --
                // `require(receiver.onFlashLoan(...) == CALLBACK_SUCCESS)`, the very line this
                // rule recommends -- was reported as "unchecked". The call has to appear as a
                // bare statement: no `require`/`if`/comparison, no assignment and no `return`,
                // the shape where the return value really is discarded.
                //
                // An earlier attempt encoded that as `(?m)^\s*receiver\.onFlashLoan\s*\(`, but
                // `(?m)^` re-anchors on every CONTINUATION line, so the canonical lender --
                // which wraps `require(` across lines and starts the next one with the call --
                // still matched. Whether the value is used is a property of the enclosing
                // STATEMENT, not of the line, so it is decided in
                // `flash_loan_callback_return_discarded` instead.
                pattern: Regex::new(r"\b(?:receiver|borrower)\.onFlashLoan\s*\(").unwrap(),
                recommendation: "Always verify onFlashLoan returns keccak256('ERC3156FlashBorrower.onFlashLoan').".to_string(),
                cwe_id: Some("CWE-252".to_string()),
                real_world_exploit: None,
            },

            // ============================================
            // EIP-712 Signature Vulnerabilities
            // ============================================
            EIPVulnerability {
                eip_number: 712,
                vulnerability_id: "EIP712-001".to_string(),
                title: "EIP-712 Signature Malleability".to_string(),
                description: "ECDSA signatures without proper validation can be malleable, allowing signature reuse with modified v value.".to_string(),
                severity: VulnerabilitySeverity::High,
                pattern: Regex::new(r"ecrecover\s*\([^)]+\)").unwrap(),
                recommendation: "Use OpenZeppelin's ECDSA library which validates s is in lower half order and v is 27 or 28.".to_string(),
                cwe_id: Some("CWE-347".to_string()),
                real_world_exploit: None,
            },
            EIPVulnerability {
                eip_number: 712,
                vulnerability_id: "EIP712-002".to_string(),
                title: "Missing Chain ID in Domain Separator".to_string(),
                description: "DOMAIN_SEPARATOR without chainId allows signatures to be replayed on different chains after a fork.".to_string(),
                severity: VulnerabilitySeverity::High,
                pattern: Regex::new(r"DOMAIN_SEPARATOR\s*=\s*keccak256").unwrap(),
                recommendation: "Include block.chainid in DOMAIN_SEPARATOR. Recalculate on chain fork detection.".to_string(),
                cwe_id: Some("CWE-294".to_string()),
                real_world_exploit: Some("Post-merge signature replays".to_string()),
            },
        ]
    }

    /// Detect EIPs in code whose comments and literals have already been masked.
    fn detect_eips(&self, content: &str) -> Vec<DetectedEIP> {
        let mut detected = Vec::new();

        for eip_pattern in &self.eip_patterns {
            if eip_pattern
                .detection_patterns
                .iter()
                .any(|pattern| pattern.is_match(content))
            {
                detected.push(DetectedEIP {
                    eip_number: eip_pattern.eip_number,
                });
            }
        }

        if self.verbose && !detected.is_empty() {
            println!(
                "  📋 Detected EIPs: {}",
                detected
                    .iter()
                    .map(|e| format!("EIP-{}", e.eip_number))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }

        detected
    }

    /// Analyze contract for EIP-specific vulnerabilities
    pub fn analyze(&self, content: &str) -> Vec<Vulnerability> {
        let mut vulnerabilities = Vec::new();
        let code = mask_non_code(content);
        let detected_eips = self.detect_eips(&code);
        let lines: Vec<&str> = content.lines().collect();

        if detected_eips.is_empty() {
            return vulnerabilities;
        }

        if self.verbose {
            println!("  🔒 Scanning for EIP-specific vulnerabilities...");
        }

        // Check each detected EIP for known vulnerabilities
        for detected_eip in &detected_eips {
            for vuln in &self.eip_vulnerabilities {
                if vuln.eip_number == detected_eip.eip_number {
                    // Search for the vulnerability pattern in the content
                    for mat in vuln.pattern.find_iter(&code) {
                        let match_start = mat.start();
                        if !self.has_actionable_evidence(&code, &vuln.vulnerability_id, &mat) {
                            continue;
                        }
                        let line_number = content[..match_start].matches('\n').count() + 1;

                        // Skip matches on import statements or comment lines
                        if line_number > 0 && line_number <= lines.len() {
                            let matched_line = lines[line_number - 1].trim();
                            if matched_line.starts_with("import")
                                || matched_line.starts_with("//")
                                || matched_line.starts_with("*")
                                || matched_line.starts_with("/*")
                            {
                                continue;
                            }
                        }

                        // Suppress cross-chain / chainid findings if block.chainid is used anywhere.
                        //
                        // This used to also match every title containing "Replay", which
                        // in practice meant EIP2612-001 "Permit Signature Replay Attack".
                        // That finding is about a NONCE that is never consumed, and every
                        // real ERC-2612 implementation -- vulnerable ones included --
                        // mixes block.chainid into its domain separator, so the rule was
                        // suppressed unconditionally. A present `block.chainid` only
                        // answers the cross-chain half, which is EIP712-002's claim;
                        // EIP2612-001 carries its own nonce evidence check instead.
                        if vuln.title.contains("Chain ID")
                            && (content.contains("block.chainid") || content.contains("chainId()"))
                        {
                            continue;
                        }

                        // Suppress ERC-4626 inflation findings when a mitigation is present.
                        //
                        // The list used to be an exact-string allow-list of seven constant
                        // NAMES, so any vault that spelled its virtual offset differently --
                        // `virtualShares`, `_virtualAssets`, `DEAD_SHARES`, `offset`, or
                        // OpenZeppelin's own `decimalsOffset()` accessor -- was reported
                        // Critical for a mitigation it does have. Match the concept instead.
                        if vuln.title.contains("First Depositor")
                            || vuln.title.contains("Inflation")
                        {
                            static MITIGATION_RE: Lazy<Regex> = Lazy::new(|| {
                                Regex::new(
                                    r"(?i)MIN_(?:SHARES|ASSETS|DEPOSIT|LIQUIDITY)|INITIAL_(?:DEPOSIT|SHARES|MINT)|decimals_?Offset|virtual_?(?:offset|shares|assets)|dead_?shares|burn_?(?:first|initial)|_?bootstrap(?:Shares|Deposit)",
                                )
                                .unwrap()
                            });
                            if MITIGATION_RE.is_match(content) {
                                continue;
                            }
                        }

                        // Suppress ecrecover validation findings if address(0) check exists nearby
                        if vuln.title.contains("ecrecover") || vuln.vulnerability_id.contains("712")
                        {
                            let start_line = line_number.saturating_sub(10);
                            let end_line = (line_number + 10).min(lines.len());
                            let context: String = lines[start_line..end_line].join("\n");
                            if context.contains("address(0)")
                                && (context.contains("!=") || context.contains("require"))
                            {
                                continue;
                            }
                        }

                        // Get the matching line content
                        let code_snippet = if line_number > 0 && line_number <= lines.len() {
                            lines[line_number - 1].trim().to_string()
                        } else {
                            mat.as_str().chars().take(100).collect::<String>()
                        };

                        // Create vulnerability with enhanced information
                        let mut description = vuln.description.clone();
                        if let Some(ref exploit) = vuln.real_world_exploit {
                            description.push_str(&format!(" Real-world exploit: {}", exploit));
                        }

                        let category =
                            self.map_eip_to_category(vuln.eip_number, &vuln.vulnerability_id);

                        let mut vulnerability = Vulnerability::high_confidence(
                            vuln.severity.clone(),
                            category,
                            format!("[EIP-{}] {}", vuln.eip_number, vuln.title),
                            description,
                            line_number,
                            code_snippet,
                            vuln.recommendation.clone(),
                        );
                        if vuln.vulnerability_id == "EIP1153-002" {
                            vulnerability = vulnerability.with_confidence_percent(75);
                        }

                        // Add SWC/CWE mapping
                        if let Some(ref cwe) = vuln.cwe_id {
                            vulnerability.swc_id =
                                Some(SwcId::new(&vuln.vulnerability_id, &vuln.title, Some(cwe)));
                        }

                        // Extract context
                        let (before, after) =
                            Vulnerability::extract_context(content, line_number, 3);
                        vulnerability = vulnerability.with_context(before, after);

                        vulnerabilities.push(vulnerability);
                    }
                }
            }
        }

        // Remove duplicates based on line number and vulnerability ID
        vulnerabilities.sort_by_key(|v| v.line_number);
        vulnerabilities.dedup_by(|a, b| a.line_number == b.line_number && a.title == b.title);

        if self.verbose && !vulnerabilities.is_empty() {
            println!(
                "  ⚠️ Found {} EIP-specific vulnerabilities",
                vulnerabilities.len()
            );
        }

        vulnerabilities
    }

    /// Modern EVM rules require evidence in the matched function/modifier. Names,
    /// feature usage and a successful return after signature verification are not
    /// evidence of a vulnerability.
    fn has_actionable_evidence(&self, code: &str, rule: &str, mat: &regex::Match<'_>) -> bool {
        if matches!(rule, "EIP721-001" | "EIP1155-001") {
            return Self::receiver_hook_is_reentrancy_surface(code, mat);
        }
        if rule == "EIP1822-001" {
            return Self::authorize_upgrade_hook_is_unguarded(mat.as_str());
        }
        if rule == "EIP3156-002" {
            return Self::flash_loan_callback_return_discarded(code, mat);
        }
        if rule == "EIP2612-001" {
            return Self::permit_body_never_consumes_a_nonce(code, mat);
        }
        if !matches!(rule, "EIP4337-001" | "EIP4337-003" | "EIP1153-002") {
            return true;
        }
        let open = mat.end() - 1;
        let Some(close) = closing_delimiter(code, open, b'{', b'}') else {
            return false;
        };
        let body = &code[open + 1..close];
        let header = &code[mat.start()..open];
        match rule {
            "EIP4337-001" => {
                // Zero is the correct success result. Only diagnose an explicit
                // stub (possibly restricted to EntryPoint) with no verification.
                static SUCCESS_STUB: Lazy<Regex> = Lazy::new(|| {
                    Regex::new(r"(?s)^\s*(?:_requireFromEntryPoint\s*\(\s*\)\s*;\s*)?return\s+(?:0|SIG_VALIDATION_SUCCESS)\s*;\s*$").unwrap()
                });
                static OPERATION: Lazy<Regex> =
                    Lazy::new(|| Regex::new(r"\b(?:PackedUserOperation|UserOperation)\b").unwrap());
                static EXTERNAL: Lazy<Regex> =
                    Lazy::new(|| Regex::new(r"\b(?:external|public)\b").unwrap());
                OPERATION.is_match(header)
                    && EXTERNAL.is_match(header)
                    && !has_unknown_modifiers(header, true)
                    && SUCCESS_STUB.is_match(body)
            }
            "EIP4337-003" => {
                static ACCOUNT: Lazy<Regex> = Lazy::new(|| {
                    Regex::new(r"\b(?:IAccount|BaseAccount|PackedUserOperation|UserOperation|validateUserOp)\b").unwrap()
                });
                static EXTERNAL: Lazy<Regex> =
                    Lazy::new(|| Regex::new(r"\b(?:external|public)\b").unwrap());
                static ADDRESS_PARAM: Lazy<Regex> = Lazy::new(|| {
                    Regex::new(r"\baddress\s+(?:payable\s+)?([A-Za-z_$][\w$]*)").unwrap()
                });
                static CALLS: Lazy<Regex> =
                    Lazy::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*\(").unwrap());
                let Some(contract) = enclosing_contract(code, mat.start()) else {
                    return false;
                };
                if !ACCOUNT.is_match(contract)
                    || !EXTERNAL.is_match(header)
                    || has_unknown_modifiers(header, false)
                    || body.contains("msg.sender")
                    // Unknown helpers may authorize the operation. Leave these
                    // to interprocedural analysis instead of claiming a bypass.
                    || CALLS.captures_iter(body).any(|capture| {
                        !matches!(&capture[1], "call" | "require" | "assert" | "if" | "revert" | "address" | "payable")
                    })
                {
                    return false;
                }
                // Pattern is built per address PARAMETER of every candidate function, so it
                // goes through the memoising cache rather than `Regex::new` (compiling a
                // regex costs far more than running it, and the same parameter names recur
                // in every file of a sweep).
                ADDRESS_PARAM.captures_iter(header).any(|parameter| {
                    crate::advanced_analysis::cached_regex(&format!(
                        r"\b{}\s*\.\s*call\s*(?:\{{[^}}]*\}}\s*)?\(",
                        regex::escape(&parameter[1])
                    ))
                    .is_some_and(|re| re.is_match(body))
                })
            }
            "EIP1153-002" => Self::has_uncleared_transient_lock(code, mat.start(), body),
            _ => true,
        }
    }

    /// Does this `permit` verify a signature without ever consuming a nonce?
    ///
    /// A correct ERC-2612 `permit` hashes and then advances a per-owner nonce
    /// (`nonces[owner]++`, `_useNonce(owner)`, `_nonces[owner] += 1`, ...), which is
    /// exactly what makes the signature single-use. The finding is worth reporting only
    /// when the function's OWN body recovers a signer and no nonce is consumed anywhere
    /// in it; a `permit` that merely reads `nonces[owner]` into the digest without
    /// advancing it is the replayable shape. Bodyless declarations (interfaces, abstract
    /// contracts) and inherited implementations say nothing either way and are dropped.
    fn permit_body_never_consumes_a_nonce(code: &str, mat: &regex::Match<'_>) -> bool {
        let open = mat.end() - 1;
        let Some(close) = closing_delimiter(code, open, b'{', b'}') else {
            return false;
        };
        let body = &code[open + 1..close];

        static RECOVERS: Lazy<Regex> =
            Lazy::new(|| Regex::new(r"\becrecover\s*\(|\brecover\s*\(|\btryRecover\s*\(").unwrap());
        // Any write that ADVANCES a nonce: `nonces[owner]++`, `++_nonces[owner]`, a bare
        // `nonce++` on a local copy that is written back, `nonces[owner] += 1`,
        // `nonces[owner] = current + 1`, OpenZeppelin's `_useNonce(owner)`, or the OZ 3.x
        // `Counters` form `_nonces[owner].increment()` (draft-ERC20Permit). A plain
        // assignment is only accepted when the target is INDEXED (`nonces[owner] = ..`):
        // `uint256 nonce = nonces[owner];` merely reads the value into the digest, which
        // is exactly the replayable shape this rule is looking for.
        static CONSUMES_NONCE: Lazy<Regex> = Lazy::new(|| {
            Regex::new(
                r"(?i)_?use_?nonce\s*\(|\+\+\s*_?nonces?\b|\b_?nonces?\s*(?:\[[^\]]*\])?\s*\+\+|\b_?nonces?\s*\[[^\]]*\]\s*(?:\+=|=[^=])|\b_?nonces?\s*(?:\[[^\]]*\])?\s*\.\s*increment\s*\(",
            )
            .unwrap()
        });

        RECOVERS.is_match(body) && !CONSUMES_NONCE.is_match(body)
    }

    /// Is the `onFlashLoan` return value actually thrown away?
    ///
    /// ERC-3156 requires the lender to compare the callback's return value with
    /// `keccak256("ERC3156FlashBorrower.onFlashLoan")`, and the canonical lender writes that
    /// check as a `require(...)` wrapped over several lines. Whether the value is used is a
    /// property of the enclosing STATEMENT, so the statement is delimited here -- back to the
    /// previous `;`/`{`/`}` and forward past the call's own parentheses to its terminating
    /// `;` -- and the finding is kept only when nothing in it consumes the result.
    fn flash_loan_callback_return_discarded(code: &str, mat: &regex::Match<'_>) -> bool {
        let start = code[..mat.start()]
            .rfind([';', '{', '}'])
            .map_or(0, |idx| idx + 1);
        let open = mat.end() - 1;
        let Some(close) = closing_delimiter(code, open, b'(', b')') else {
            return false;
        };
        let end = code[close..]
            .find(';')
            .map_or(code.len(), |idx| close + idx);
        let statement = &code[start..end];
        static CONSUMES_RESULT: Lazy<Regex> =
            Lazy::new(|| Regex::new(r"\b(?:require|assert|if|while|return|revert)\b|=").unwrap());
        !CONSUMES_RESULT.is_match(statement)
    }

    /// The UUPS rule matches `function _authorizeUpgrade(..) <anything> { .. }` over the
    /// whole file, which is wrong in two ways that only local evidence can settle:
    ///
    /// * `function _authorizeUpgrade(address) internal virtual;` -- the abstract hook in
    ///   `UUPSUpgradeable` itself. `<anything>` (`[^{]*`) runs over the `;` and on to the
    ///   next function's brace. A body-less declaration cannot be unguarded; it is what
    ///   FORCES every inheritor to write the guard.
    /// * a hook that IS guarded -- a modifier on its header, or a caller check in its body.
    ///
    /// What remains is the real bug: a hook with a body and no authorization in it,
    /// e.g. `function _authorizeUpgrade(address) internal override {}`.
    fn authorize_upgrade_hook_is_unguarded(matched: &str) -> bool {
        let Some(open) = matched.find('{') else {
            return false;
        };
        let (header, body) = matched.split_at(open);
        if header.contains(';') {
            return false; // prototype; the brace belongs to a later function
        }
        // Anything on the header after the parameter list that is not a Solidity keyword
        // is a modifier invocation (`onlyOwner`, `onlyRole(UPGRADER)`, `requiresAuth`...),
        // whether it is defined in this file or inherited.
        let after_params = header.find(')').map_or("", |close| &header[close + 1..]);
        static OVERRIDE_LIST: Lazy<Regex> =
            Lazy::new(|| Regex::new(r"\boverride\s*\([^)]*\)").unwrap());
        let after_params = OVERRIDE_LIST.replace_all(after_params, " ");
        let has_modifier = after_params
            .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
            .filter(|t| !t.is_empty() && !t.chars().next().is_some_and(|c| c.is_ascii_digit()))
            .any(|t| {
                !matches!(
                    t,
                    "internal"
                        | "private"
                        | "public"
                        | "external"
                        | "virtual"
                        | "override"
                        | "view"
                        | "pure"
                        | "payable"
                        | "returns"
                )
            });
        if has_modifier {
            return false;
        }
        static CALLER_CHECK: Lazy<Regex> = Lazy::new(|| {
            Regex::new(r"msg\.sender|_msgSender\s*\(|_check\w*\s*\(|\bhasRole\s*\(|\brequire\s*\(|\brevert\b|\bonly\w+\s*\(").unwrap()
        });
        !CALLER_CHECK.is_match(body)
    }

    /// The ERC-721/1155 callback rules match the bare identifier `onERC721Received` /
    /// `onERC1155[Batch]Received`, which appears in three very different shapes:
    ///
    /// 1. `this.onERC721Received.selector` -- a constant. Nothing is called.
    /// 2. `function onERC721Received(...) { ... }` -- this contract is the RECEIVER. The
    ///    hook is a reentrancy surface only if it does something when invoked. A hook
    ///    that merely guards and returns the selector (OpenZeppelin `ERC721Holder`,
    ///    `ERC1155Holder`, `Governor`) has no state to corrupt and makes no calls.
    /// 3. `IERC721Receiver(to).onERC721Received(...)` -- this contract calls OUT to an
    ///    untrusted receiver. That is the surface the rule exists for; always kept.
    ///
    /// A hook that writes state or makes an external call (NFT staking via the receive
    /// hook, wrappers that mint on receipt) is kept: that is exactly where a malicious
    /// token contract can drive the receiver.
    fn receiver_hook_is_reentrancy_surface(code: &str, mat: &regex::Match<'_>) -> bool {
        // Defensive: the rule's pattern is the bare hook name, so a match always starts at
        // `on…`. Anything else is not a hook reference this function can classify.
        if !mat.as_str().starts_with("on") {
            return false;
        }
        if code[mat.end()..].trim_start().starts_with(".selector") {
            return false;
        }
        let before = code[..mat.start()].trim_end();
        let is_definition = before.ends_with("function")
            && before[..before.len() - "function".len()]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if !is_definition {
            // A CALL to the hook (`IERC721Receiver(to).onERC721Received(..)`) is not this
            // contract's re-entry surface: whether the caller is exposed depends on what it
            // does AFTER the call, which the CEI / CallbackReentrancy detectors judge. Treating
            // a call site as a finding reported Critical on OpenZeppelin's own
            // `_checkOnERC721Received` -- the reference-SAFE `try … catch` shape.
            return false;
        }
        let rest = &code[mat.end()..];
        let Some(terminator) = rest.find(['{', ';']) else {
            return false;
        };
        if rest.as_bytes()[terminator] == b';' {
            // Interface / abstract prototype: no body, nothing to re-enter.
            return false;
        }
        let open = mat.end() + terminator;
        let Some(close) = closing_delimiter(code, open, b'{', b'}') else {
            return true;
        };
        let body = &code[open + 1..close];

        static STATE_WRITE: Lazy<Regex> = Lazy::new(|| {
            // `=` that is not part of `==`, `!=`, `<=`, `>=`; compound forms (`+=`) count.
            Regex::new(r"(?:^|[^=!<>])=(?:[^=]|$)|\+\+|--|\bdelete\b|\.\s*(?:push|pop)\s*\(")
                .unwrap()
        });
        // Any call other than the guard vocabulary: internal helpers may write state,
        // member calls hand control elsewhere. `_executor()`-style getters inside a guard
        // condition are calls too, so only statements outside `if`/`require` are judged.
        static CALL: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Za-z_$][\w$]*\s*\(").unwrap());

        for statement in body.split(';') {
            let statement = statement.trim().trim_start_matches(['}', '{']).trim();
            if statement.is_empty() {
                continue;
            }
            if STATE_WRITE.is_match(statement) {
                return true;
            }
            let is_guard_or_exit = ["return", "revert", "require", "assert", "if", "emit"]
                .iter()
                .any(|kw| {
                    statement.starts_with(kw)
                        && statement[kw.len()..]
                            .chars()
                            .next()
                            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
                });
            if !is_guard_or_exit && CALL.is_match(statement) {
                return true;
            }
            // `if (cond) doSomething()` -- a call hidden behind a guard keyword.
            if statement.starts_with("if") {
                let after_condition = statement
                    .find('(')
                    .and_then(|open| closing_delimiter(statement, open, b'(', b')'))
                    .map_or("", |close| &statement[close + 1..]);
                let tail = after_condition.trim().trim_start_matches('{').trim();
                if !tail.is_empty()
                    && !tail.starts_with("revert")
                    && !tail.starts_with("return")
                    && CALL.is_match(tail)
                {
                    return true;
                }
            }
        }
        false
    }

    fn has_uncleared_transient_lock(code: &str, offset: usize, body: &str) -> bool {
        let Some(placeholder) = PLACEHOLDER.find(body) else {
            return false;
        };
        let before = &body[..placeholder.start()];
        let after = &body[placeholder.end()..];
        // A postlude helper may clear the lock; don't infer that it is missing.
        static CALLS: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*\(").unwrap());
        if CALLS.captures_iter(after).any(|capture| {
            !matches!(
                &capture[1],
                "assembly" | "tstore" | "if" | "iszero" | "tload"
            )
        }) {
            return false;
        }
        // Yul locks: require a guard read and a set of the same slot, then check
        // the reset of that slot, not unrelated transient writes in the file.
        for set in TRANSIENT_SET.captures_iter(before) {
            let slot = regex::escape(&set[1]);
            // Per-slot patterns: memoised (see `advanced_analysis::cached_regex`).
            let Some(guard) = crate::advanced_analysis::cached_regex(&format!(
                r"\bif\s*tload\s*\(\s*{slot}\s*\)\s*\{{\s*revert\s*\("
            )) else {
                continue;
            };
            let Some(reset) = crate::advanced_analysis::cached_regex(&format!(
                r"\btstore\s*\(\s*{slot}\s*,\s*(?:0|false|0x0+)\s*\)"
            )) else {
                continue;
            };
            if guard.is_match(&before[..set.get(0).unwrap().start()]) && !reset.is_match(after) {
                return true;
            }
        }
        // Solidity >=0.8.28 high-level transient bool syntax, scoped to this
        // contract. A transient variable used as ordinary transaction state is
        // intentionally not reported.
        let Some(contract) = enclosing_contract(code, offset) else {
            return false;
        };
        for variable in TRANSIENT_BOOL.captures_iter(contract) {
            let name = regex::escape(&variable[1]);
            // Per-variable patterns: memoised (see `advanced_analysis::cached_regex`).
            let Some(guard) = crate::advanced_analysis::cached_regex(&format!(
                r"\b(?:require\s*\(\s*!\s*{name}\s*[,)]|if\s*\(\s*{name}\s*\)\s*\{{?\s*revert\b)"
            )) else {
                continue;
            };
            let Some(set) =
                crate::advanced_analysis::cached_regex(&format!(r"\b{name}\s*=\s*true\s*;"))
            else {
                continue;
            };
            let Some(reset) = crate::advanced_analysis::cached_regex(&format!(
                r"\b(?:{name}\s*=\s*false\s*;|delete\s+{name}\s*;)"
            )) else {
                continue;
            };
            if let Some(set) = set.find(before) {
                if guard.is_match(&before[..set.start()]) && !reset.is_match(after) {
                    // Dedup against 41S-103 (TransientStateNotCleared): when the variable is
                    // never reset ANYWHERE in the contract, that detector already reports it
                    // -- with the variable name, its type and a lock/value distinction -- and
                    // both findings said the same thing about the same line. This rule keeps
                    // only the case 41S-103 cannot see: the contract DOES reset the lock
                    // somewhere, but this particular modifier forgets to.
                    if !reset.is_match(contract) {
                        continue;
                    }
                    return true;
                }
            }
        }
        false
    }

    /// Map EIP vulnerability to appropriate category
    fn map_eip_to_category(&self, eip_number: u32, vuln_id: &str) -> VulnerabilityCategory {
        match eip_number {
            20 => {
                if vuln_id.contains("001") {
                    VulnerabilityCategory::FrontRunning
                } else {
                    VulnerabilityCategory::UncheckedReturnValues
                }
            }
            721 | 777 | 1155 => VulnerabilityCategory::CallbackReentrancy,
            4626 => VulnerabilityCategory::ERC4626Inflation,
            2612 => VulnerabilityCategory::Permit2SignatureReuse,
            2771 => VulnerabilityCategory::TrustedForwarderBypass,
            4337 if vuln_id == "EIP4337-001" => VulnerabilityCategory::SignatureVerificationBypass,
            4337 => VulnerabilityCategory::ArbitraryExternalCall,
            1967 | 1822 => VulnerabilityCategory::UnprotectedProxyUpgrade,
            // An uncleared lock is a composition/liveness issue, not evidence of
            // exploitable reentrancy (and must not be suppressed by a guard).
            1153 => VulnerabilityCategory::LogicError,
            3156 => VulnerabilityCategory::FlashLoanAttack,
            712 => VulnerabilityCategory::SignatureVulnerabilities,
            _ => VulnerabilityCategory::LogicError,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_scanner_keeps_proven_account_failures_with_unrelated_guards() {
        let source = r#"
            pragma solidity 0.8.28;
            import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
            contract Wallet is IAccount {
                address public entryPoint;
                bool transient locked;
                modifier onlyEntryPoint() {
                    require(msg.sender == entryPoint);
                    _;
                }
                modifier nonReentrant() {
                    require(!locked);
                    locked = true;
                    _;
                }
                // A second guarded modifier that DOES release the lock. Without it the
                // variable is never reset anywhere and 41S-103 owns the finding, so
                // EIP1153-002 (which reports the per-modifier omission above) stands down.
                modifier alsoGuarded() {
                    require(!locked);
                    locked = true;
                    _;
                    locked = false;
                }
                function validateUserOp(PackedUserOperation calldata, bytes32, uint256)
                    external onlyEntryPoint returns (uint256) {
                    return 0;
                }
                function execute(address target, uint256 value, bytes calldata data)
                    external nonReentrant {
                    (bool success,) = target.call{value: value}(data);
                    require(success);
                }
            }
        "#;
        let result = crate::scanner::ContractScanner::new(false).scan_content(source);
        for rule in ["EIP4337-001", "EIP4337-003", "EIP1153-002"] {
            assert!(
                result
                    .vulnerabilities
                    .iter()
                    .any(|finding| finding.swc_id.as_ref().is_some_and(|id| id.id == rule)),
                "normal scanner dropped {rule}: {:?}",
                result
                    .vulnerabilities
                    .iter()
                    .map(|finding| (&finding.title, &finding.swc_id))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn normal_scanner_does_not_flag_the_erc4337_interface_or_reset_transient_guard() {
        let source = r#"
            pragma solidity 0.8.28;
            contract Wallet is IAccount {
                address public entryPoint;
                bool transient locked;
                modifier onlyEntryPoint() {
                    require(msg.sender == entryPoint);
                    _;
                }
                modifier nonReentrant() {
                    require(!locked);
                    locked = true;
                    _;
                    locked = false;
                }
                function validateUserOp(PackedUserOperation calldata op, bytes32 hash, uint256)
                    external onlyEntryPoint returns (uint256) {
                    require(_validateSignature(op, hash));
                    return 0;
                }
                function execute(address target, uint256 value, bytes calldata data)
                    external onlyEntryPoint nonReentrant {
                    (bool success,) = target.call{value: value}(data);
                    require(success);
                }
            }
        "#;
        let result = crate::scanner::ContractScanner::new(false).scan_content(source);
        assert!(!result.vulnerabilities.iter().any(|finding| {
            finding.title == "EIP-4337 validateUserOp Exposure"
                || finding.swc_id.as_ref().is_some_and(|id| {
                    matches!(
                        id.id.as_str(),
                        "EIP4337-001" | "EIP4337-003" | "EIP1153-002"
                    )
                })
        }));
    }

    fn findings_for(source: &str, rule: &str) -> Vec<Vulnerability> {
        EIPAnalyzer::new(false)
            .analyze(source)
            .into_iter()
            .filter(|finding| finding.swc_id.as_ref().is_some_and(|id| id.id == rule))
            .collect()
    }

    #[test]
    fn uups_hook_is_reported_only_when_it_has_a_body_and_no_guard() {
        use super::EIPAnalyzer;
        // The abstract hook: no body. The pattern's `[^{]*` used to run over the `;` to
        // the next function's brace and report the declaration.
        assert!(!EIPAnalyzer::authorize_upgrade_hook_is_unguarded(
            "function _authorizeUpgrade(address newImplementation) internal virtual;\n\n    function _checkProxy() internal view virtual {\n        x;\n    }"
        ));
        // Guarded by a modifier (in-file or inherited), with or without an override list.
        for guarded in [
            "function _authorizeUpgrade(address) internal override onlyOwner {}",
            "function _authorizeUpgrade(address impl) internal virtual override(UUPSUpgradeable) onlyRole(UPGRADER_ROLE) {}",
            "function _authorizeUpgrade(address) internal override requiresAuth {}",
            "function _authorizeUpgrade(address) internal override {\n require(msg.sender == admin);\n}",
            "function _authorizeUpgrade(address) internal view override {\n _checkOwner();\n}",
        ] {
            assert!(!EIPAnalyzer::authorize_upgrade_hook_is_unguarded(guarded), "{guarded}");
        }
        // The canonical bug.
        for open in [
            "function _authorizeUpgrade(address) internal override {}",
            "function _authorizeUpgrade(address newImplementation) internal virtual override(UUPSUpgradeable) {\n emit Upgrading(newImplementation);\n}",
        ] {
            assert!(EIPAnalyzer::authorize_upgrade_hook_is_unguarded(open), "{open}");
        }
    }

    #[test]
    fn erc4337_success_stub_is_not_hidden_by_a_valid_neighbor() {
        let source = r#"
            contract Wallet is IAccount {
                function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256)
                    external onlyEntryPoint returns (uint256) {
                    require(_validateSignature(userOp, userOpHash));
                    return 0;
                }
            }
            contract UnauthenticatedWallet is IAccount {
                function validateUserOp(PackedUserOperation calldata, bytes32, uint256)
                    external onlyEntryPoint returns (uint256) {
                    return 0;
                }
            }
        "#;
        let findings = findings_for(source, "EIP4337-001");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line_number, 10);
        assert_eq!(findings[0].severity, VulnerabilitySeverity::Critical);
    }

    #[test]
    fn erc4337_reference_validation_and_authorized_execution_are_quiet() {
        // The reference BaseAccount delegates validation and uses EntryPoint nonce
        // management. Neither return 0 after validation nor an external call is
        // sufficient evidence of a vulnerability.
        let source = r#"
            abstract contract Wallet is BaseAccount {
                function validateUserOp(PackedUserOperation calldata userOp, bytes32 hash, uint256 funds)
                    external returns (uint256 validationData) {
                    _requireFromEntryPoint();
                    validationData = _validateSignature(userOp, hash);
                    _validateNonce(userOp.nonce);
                    _payPrefund(funds);
                }
                function execute(address target, uint256 value, bytes calldata data) external {
                    _requireForExecute();
                    (bool success,) = target.call{value: value}(data);
                    require(success);
                }
            }
        "#;
        assert!(findings_for(source, "EIP4337-001").is_empty());
        assert!(findings_for(source, "EIP4337-003").is_empty());
    }

    #[test]
    fn erc4337_only_entrypoint_does_not_replace_signature_validation() {
        let source = r#"
            contract Wallet is IAccount {
                function validateUserOp(PackedUserOperation calldata, bytes32, uint256)
                    external returns (uint256) {
                    _requireFromEntryPoint();
                    return 0;
                }
            }
        "#;
        assert_eq!(findings_for(source, "EIP4337-001").len(), 1);
    }

    #[test]
    fn erc4337_custom_signature_modifier_is_not_assumed_unsafe() {
        let source = r#"
            contract Wallet is IAccount {
                function validateUserOp(PackedUserOperation calldata op, bytes32 hash, uint256)
                    external validateSignature(op, hash) returns (uint256) {
                    return 0;
                }
            }
        "#;
        assert!(findings_for(source, "EIP4337-001").is_empty());
    }

    #[test]
    fn erc4337_unguarded_execution_is_scoped_to_the_account() {
        let source = r#"
            contract Forwarder {
                function execute(address target, uint256 value, bytes calldata data) external {
                    (bool success,) = target.call{value: value}(data);
                    require(success);
                }
            }
            contract Wallet is IAccount {
                function execute(address target, uint256 value, bytes calldata data)
                    external nonReentrant {
                    (bool success,) = target.call{value: value}(data);
                    require(success);
                }
            }
        "#;
        let findings = findings_for(source, "EIP4337-003");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line_number, 9);
    }

    #[test]
    fn modern_feature_names_in_comments_and_strings_do_not_create_findings() {
        let source = r#"
            contract Notes {
                string constant NOTE = "function validateUserOp() external { return 0; }";
                /* bool transient locked; modifier nonReentrant() {
                    require(!locked); locked = true; _;
                } */
                uint256 transientCounter;
                function execute(address target, uint256 value, bytes calldata data) external {
                    (bool success,) = target.call{value: value}(data);
                    require(success);
                }
            }
        "#;
        let analyzer = EIPAnalyzer::new(false);
        assert!(analyzer.detect_eips(&mask_non_code(source)).is_empty());
        assert!(analyzer.analyze(source).is_empty());
    }

    #[test]
    fn transient_yul_lock_requires_same_slot_reset() {
        let source = r#"
            contract Wallet {
                modifier nonReentrant() {
                    assembly ("memory-safe") {
                        if tload(LOCK_SLOT) { revert(0, 0) }
                        tstore(LOCK_SLOT, 1)
                    }
                    _;
                    assembly { tstore(OTHER_SLOT, 0) }
                }
            }
        "#;
        let findings = findings_for(source, "EIP1153-002");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, VulnerabilitySeverity::Medium);
        assert_eq!(findings[0].confidence_percent, 75);
        assert_eq!(findings[0].category, VulnerabilityCategory::LogicError);
        assert!(findings_for(
            &source.replace("tstore(OTHER_SLOT, 0)", "tstore(LOCK_SLOT, 0)"),
            "EIP1153-002"
        )
        .is_empty());
    }

    #[test]
    fn transient_high_level_lock_reset_is_scoped_to_its_modifier() {
        let source = r#"
            contract Wallet {
                bool transient locked;
                modifier guarded() {
                    require(!locked, "reentered");
                    locked = true;
                    _;
                    locked = false;
                }
                modifier alsoGuarded() {
                    if (locked) revert Reentered();
                    locked = true;
                    _;
                }
            }
        "#;
        let findings = findings_for(source, "EIP1153-002");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line_number, 10);
        assert!(findings_for(
            &source.replace(
                "                    _;",
                "                    _; delete locked;"
            ),
            "EIP1153-002"
        )
        .is_empty());
    }

    #[test]
    fn transient_usage_and_reset_helpers_are_not_reported_as_reentrancy() {
        let source = r#"
            contract Wallet {
                bool transient locked;
                modifier guarded() {
                    require(!locked);
                    locked = true;
                    _;
                    _clearTransientLock();
                }
                function setTransactionContext(uint256 context) external {
                    assembly { tstore(0, context) }
                }
                function readTransactionContext() external view returns (uint256 context) {
                    assembly { context := tload(0) }
                }
            }
        "#;
        assert!(findings_for(source, "EIP1153-002").is_empty());
    }

    #[test]
    fn code_mask_preserves_unicode_offsets_and_escaped_literal_boundaries() {
        let source = "// λ 🔒\ncontract Wallet is IAccount {\nstring note = \"\\\"{return 0;}\";\nfunction validateUserOp(PackedUserOperation calldata, bytes32, uint256) external returns (uint256) { return 0; }\n}";
        let masked = mask_non_code(source);
        assert_eq!(masked.len(), source.len());
        assert_eq!(masked.matches('\n').count(), source.matches('\n').count());
        let findings = findings_for(source, "EIP4337-001");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line_number, 4);
        assert!(findings[0]
            .code_snippet
            .starts_with("function validateUserOp"));
    }

    #[test]
    fn packed_user_operation_interface_is_detected_across_lines() {
        let source = "interface IWallet { function\nvalidateUserOp(PackedUserOperation calldata, bytes32, uint256) external returns (uint256); }";
        let analyzer = EIPAnalyzer::new(false);
        assert!(analyzer
            .detect_eips(&mask_non_code(source))
            .iter()
            .any(|eip| eip.eip_number == 4337));
        assert!(analyzer.analyze(source).is_empty());
    }
}
