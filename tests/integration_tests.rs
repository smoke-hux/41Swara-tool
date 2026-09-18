//! Integration tests for 41Swara Smart Contract Scanner
//!
//! Tests detection accuracy and false positive rates across contract categories.
//! These tests run the actual scanner binary on test contracts and verify the JSON output.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

fn scanner_bin() -> &'static Path {
    static SCANNER_BIN: OnceLock<PathBuf> = OnceLock::new();

    SCANNER_BIN
        .get_or_init(|| {
            option_env!("CARGO_BIN_EXE_41swara")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("CARGO_BIN_EXE_41swara").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("target/debug/41swara"))
        })
        .as_path()
}

fn generated_fixture_root() -> &'static Path {
    static GENERATED_FIXTURE_ROOT: OnceLock<PathBuf> = OnceLock::new();

    GENERATED_FIXTURE_ROOT
        .get_or_init(|| {
            let root = std::env::temp_dir()
                .join(format!("41swara-generated-fixtures-{}", std::process::id()));
            fs::create_dir_all(&root).expect("Failed to create generated fixture root");
            root
        })
        .as_path()
}

fn generated_fixture_source(path: &str) -> Option<&'static str> {
    match path {
        "tests/contracts/defi/erc4626_slash_liability_drift.sol" => Some(
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20Like {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

contract ERC4626SlashLiabilityDrift {
    IERC20Like public asset;
    uint256 public totalSupply;
    uint256 public weeklyRevenue;

    constructor(IERC20Like asset_) {
        asset = asset_;
    }

    function buyDbr(uint256 amount) external {
        weeklyRevenue += amount;
    }

    function slash(address receiver, uint256 amount) external {
        require(asset.transfer(receiver, amount), "transfer failed");
    }

    function totalAssets() public view returns (uint256) {
        uint256 assets = asset.balanceOf(address(this));
        return assets - weeklyRevenue;
    }

    function convertToShares(uint256 assets) external view returns (uint256) {
        if (totalSupply == 0) {
            return assets;
        }

        return assets * totalSupply / totalAssets();
    }
}
"#,
        ),
        "tests/contracts/modern/phase6_modern_vulnerabilities.sol" => Some(
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Permit2 string is intentionally present to trigger the dedicated analyzer.
contract VulnerablePermit2Consumer {
    function permitTransferFrom(bytes calldata permit, bytes calldata signature) external {
        bytes memory data = abi.encode(permit, signature);
        require(data.length > 0, "empty");
    }
}

// LayerZero string is intentionally present to trigger the dedicated analyzer.
contract VulnerableLayerZeroReceiver {
    function lzReceive(
        uint16 _srcChainId,
        bytes calldata _srcAddress,
        uint64 nonce,
        bytes calldata _payload
    ) external {
        (address to, uint256 amount) = abi.decode(_payload, (address, uint256));
        if (to == address(0)) {
            amount;
            nonce;
            _srcChainId;
            _srcAddress;
        }
    }
}

contract VulnerableCreate2Factory {
    function deploy(bytes32 salt, bytes memory code) external returns (address deployed) {
        assembly {
            deployed := create2(0, add(code, 0x20), mload(code), salt)
        }
    }

    function destroy() external {
        selfdestruct(payable(msg.sender));
    }
}

library MerkleProof {
    function verify(bytes32[] calldata proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
        return proof.length >= 0 && root != bytes32(0) && leaf != bytes32(0);
    }
}

contract VulnerableMerkleDistributor {
    bytes32 public merkleRoot;

    function claim(bytes32[] calldata proof, uint256 amount, string calldata memo, bytes calldata extra) external {
        bytes32 leaf = keccak256(abi.encodePacked(memo, extra));
        require(MerkleProof.verify(proof, merkleRoot, leaf), "invalid");
        require(amount > 0, "zero");
    }
}
"#,
        ),
        "tests/contracts/false_positives/fp_defi_custom_guards.sol" => Some(
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title DeFi flows with custom pause, slippage, and deadline protection
contract SafeLiquidityRouter {
    bool public emergencyShutdown;

    modifier whenActive() {
        require(!emergencyShutdown, "paused");
        _;
    }

    function setEmergencyShutdown(bool status) external {
        emergencyShutdown = status;
    }

    function swapExactTokens(
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 minReceived,
        uint256 expiry
    ) external whenActive returns (uint256 amountOut) {
        require(block.timestamp <= expiry, "expired");
        amountOut = quote(tokenIn, tokenOut, amountIn);
        require(amountOut >= minReceived, "slippage");
    }

    function addLiquidity(
        address token,
        uint256 amount,
        uint256 minSharesOut,
        uint256 validUntil
    ) external whenActive returns (uint256 shares) {
        require(token != address(0), "zero token");
        require(block.timestamp <= validUntil, "expired");
        shares = amount;
        require(shares >= minSharesOut, "slippage");
    }

    function quote(address, address, uint256 amountIn) internal pure returns (uint256) {
        return amountIn;
    }
}
"#,
        ),
        "tests/contracts/false_positives/fp_erc4626_slash_liability_sync.sol" => Some(
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20LiabilitySync {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
}

contract ERC4626SlashLiabilitySync {
    IERC20LiabilitySync public asset;
    uint256 public totalSupply;
    uint256 public weeklyRevenue;

    constructor(IERC20LiabilitySync asset_) {
        asset = asset_;
    }

    function buyDbr(uint256 amount) external {
        weeklyRevenue += amount;
    }

    function slash(address receiver, uint256 amount) external {
        if (weeklyRevenue >= amount) {
            weeklyRevenue -= amount;
        } else {
            weeklyRevenue = 0;
        }

        require(asset.transfer(receiver, amount), "transfer failed");
    }

    function totalAssets() public view returns (uint256) {
        uint256 assets = asset.balanceOf(address(this));
        if (assets <= weeklyRevenue) {
            return 0;
        }

        return assets - weeklyRevenue;
    }

    function convertToShares(uint256 assets) external view returns (uint256) {
        if (totalSupply == 0) {
            return assets;
        }

        return assets * totalSupply / totalAssets();
    }
}
"#,
        ),
        "tests/contracts/false_positives/fp_input_validation_helpers.sol" => Some(
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Safe input handling patterns that should not trigger validation findings
contract SafeInputValidationHelpers {
    function processPayload(bytes calldata payload) external {
        require(payload.length == 64, "invalid payload");
        (address recipient, uint256 amount) = abi.decode(payload, (address, uint256));
        require(recipient != address(0), "zero recipient");
        require(amount > 0, "zero amount");
    }

    function batchUpdate(address[] calldata users, uint256[] calldata amounts) external pure returns (uint256) {
        require(users.length == amounts.length, "length mismatch");
        require(users.length > 0 && users.length <= 100, "invalid length");
        return users.length;
    }

    function _isContract(address account) internal view returns (bool) {
        return account.code.length > 0;
    }
}
"#,
        ),
        "tests/contracts/false_positives/fp_meta_tx_safe.sol" => Some(
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Safe forwarder pattern with verification, deadline, and nonce usage
contract SafeTrustedForwarder {
    struct ForwardRequest {
        address from;
        address to;
        uint256 value;
        uint256 gas;
        uint256 nonce;
        uint256 deadline;
        bytes data;
    }

    address private _owner;
    address public trustedForwarder;
    mapping(address => uint256) private _nonces;

    modifier onlyOwner() {
        require(msg.sender == _owner, "not owner");
        _;
    }

    constructor(address initialForwarder) {
        _owner = msg.sender;
        trustedForwarder = initialForwarder;
    }

    function setTrustedForwarder(address newForwarder) external onlyOwner {
        require(newForwarder != address(0), "zero forwarder");
        trustedForwarder = newForwarder;
    }

    function execute(ForwardRequest calldata req, bytes calldata signature)
        external
        returns (bool, bytes memory)
    {
        require(_verify(req, signature), "bad sig");
        require(block.timestamp <= req.deadline, "expired");
        _useNonce(req.from);
        return (true, req.data);
    }

    function _verify(ForwardRequest calldata req, bytes calldata signature) internal view returns (bool) {
        return signature.length > 0 && req.to != address(0) && req.nonce == _nonces[req.from];
    }

    function _useNonce(address from) internal {
        _nonces[from] = _nonces[from] + 1;
    }
}
"#,
        ),
        "tests/contracts/false_positives/fp_permit_safe.sol" => Some(
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Permit flow with deadline, domain separation, and nonce invalidation
contract SafePermitFlow {
    mapping(address => uint256) public nonces;
    bytes32 public immutable DOMAIN_SEPARATOR;

    constructor() {
        DOMAIN_SEPARATOR = keccak256(abi.encode(block.chainid, address(this)));
    }

    function permit(
        address owner,
        address spender,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        require(block.timestamp <= deadline, "expired");
        bytes32 digest = keccak256(
            abi.encode(DOMAIN_SEPARATOR, owner, spender, value, nonces[owner], deadline)
        );
        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0), "invalid sig");
        require(recovered == owner, "bad sig");
        nonces[owner] = nonces[owner] + 1;
    }
}
"#,
        ),
        "tests/contracts/false_positives/fp_proxy_upgrade_safe.sol" => Some(
            r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Upgrade/admin functions protected by internal owner checks
contract SafeProxyUpgrade {
    address private _owner;
    address public implementation;

    constructor() {
        _owner = msg.sender;
    }

    function _checkOwner() internal view {
        require(msg.sender == _owner, "not owner");
    }

    function transferOwnership(address newOwner) public {
        _checkOwner();
        require(newOwner != address(0), "zero owner");
        _owner = newOwner;
    }

    function upgradeTo(address newImplementation) public {
        _checkOwner();
        require(newImplementation != address(0), "zero implementation");
        implementation = newImplementation;
    }

    function setImplementation(address newImplementation) public {
        _checkOwner();
        require(newImplementation != address(0), "zero implementation");
        implementation = newImplementation;
    }
}
"#,
        ),
        _ => None,
    }
}

fn resolve_test_path(path: &str) -> PathBuf {
    if let Some(source) = generated_fixture_source(path) {
        let generated_path = generated_fixture_root().join(path);
        if !generated_path.exists() {
            if let Some(parent) = generated_path.parent() {
                fs::create_dir_all(parent).expect("Failed to create generated fixture parent");
            }
            fs::write(&generated_path, source).expect("Failed to write generated fixture");
        }
        return generated_path;
    }

    let original = PathBuf::from(path);
    assert!(original.exists(), "Missing test fixture: {path}");
    original
}

/// Run the scanner on a file and return the JSON stdout.
fn scan_file(path: &str) -> String {
    scan_file_with_args(path, &[])
}

/// Run the scanner on a file with extra CLI arguments and return the JSON stdout.
fn scan_file_with_args(path: &str, extra_args: &[&str]) -> String {
    let resolved_path = resolve_test_path(path);

    let output = Command::new(scanner_bin())
        .arg(&resolved_path)
        .args(["--format", "json", "--min-severity", "info"])
        .args(extra_args)
        .output()
        .expect("Failed to run scanner");

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    assert!(
        matches!(output.status.code(), Some(0..=3)),
        "Scanner command failed for {path}\nstatus: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );

    assert!(
        !stdout.trim().is_empty(),
        "Scanner command produced no stdout for {path}\nstatus: {}\nstderr:\n{}",
        output.status,
        stderr
    );

    stdout
}

fn fake_tool_path(tool_name: &str) -> PathBuf {
    let fake_bin = generated_fixture_root().join("fake-bin");
    fs::create_dir_all(&fake_bin).expect("Failed to create fake tool dir");
    fs::write(fake_bin.join(tool_name), "#!/bin/sh\nexit 0\n").expect("Failed to write fake tool");
    fake_bin
}

/// Count findings of a given severity in JSON output.
fn count_severity(json: &str, severity: &str) -> usize {
    let parsed: serde_json::Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(_) => return 0,
    };
    parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .filter(|v| v["severity"].as_str() == Some(severity))
                .count()
        })
        .unwrap_or(0)
}

/// Check if any finding contains a specific string (category, title, etc.).
fn has_finding_containing(json: &str, needle: &str) -> bool {
    let needle_lower = needle.to_lowercase();
    json.to_lowercase().contains(&needle_lower)
}

/// Count how many expected strings appear in the scan output.
fn count_matching_needles(json: &str, needles: &[&str]) -> usize {
    needles
        .iter()
        .filter(|needle| has_finding_containing(json, needle))
        .count()
}

/// Check if a finding with an exact title exists.
fn has_finding_title(json: &str, title: &str) -> bool {
    let parsed: serde_json::Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(_) => return false,
    };
    parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .any(|v| v["title"].as_str() == Some(title))
        })
        .unwrap_or(false)
}

/// Check if a finding with an exact title exists at a specific line.
fn has_finding_title_at_line(json: &str, title: &str, line: u64) -> bool {
    let parsed: serde_json::Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(_) => return false,
    };
    parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .any(|v| {
                    v["title"].as_str() == Some(title) && v["line_number"].as_u64() == Some(line)
                })
        })
        .unwrap_or(false)
}

/// Get total vulnerability count from JSON output.
fn total_findings(json: &str) -> usize {
    let parsed: serde_json::Value = match serde_json::from_str(json) {
        Ok(v) => v,
        Err(_) => return 0,
    };
    parsed["total_vulnerabilities"].as_u64().unwrap_or(0) as usize
}

// =========================================================================
// Reentrancy Detection
// =========================================================================

#[test]
fn test_detects_classic_reentrancy() {
    let output = scan_file("tests/contracts/reentrancy/classic_reentrancy.sol");
    assert!(
        has_finding_containing(&output, "Reentrancy")
            || has_finding_containing(&output, "reentrancy")
            || has_finding_containing(&output, "external call"),
        "Expected reentrancy detection in classic_reentrancy.sol.\nOutput: {}",
        &output[..output.len().min(500)]
    );
}

#[test]
fn test_no_critical_reentrancy_with_guard() {
    let output = scan_file("tests/contracts/reentrancy/safe_reentrancy.sol");
    let critical = count_severity(&output, "Critical");
    assert_eq!(
        critical, 0,
        "False positive: safe_reentrancy.sol with nonReentrant guard should have 0 Critical, got {critical}"
    );
}

// =========================================================================
// Access Control Detection
// =========================================================================

#[test]
fn test_detects_unprotected_admin() {
    let output = scan_file("tests/contracts/access_control/unprotected_admin.sol");
    let total = total_findings(&output);
    assert!(
        total > 0,
        "Expected findings in unprotected_admin.sol, got 0"
    );
    assert!(
        has_finding_containing(&output, "access")
            || has_finding_containing(&output, "control")
            || has_finding_containing(&output, "withdraw")
            || has_finding_containing(&output, "setFee"),
        "Expected access control detection in unprotected_admin.sol"
    );
}

#[test]
fn test_no_critical_with_ownable() {
    let output = scan_file("tests/contracts/access_control/ownable_safe.sol");
    let critical = count_severity(&output, "Critical");
    assert_eq!(
        critical, 0,
        "False positive: ownable_safe.sol with onlyOwner should have 0 Critical, got {critical}"
    );
}

// =========================================================================
// DeFi Vulnerability Detection
// =========================================================================

#[test]
fn test_detects_defi_vulnerabilities() {
    let output = scan_file("tests/contracts/defi/vulnerable_vault.sol");
    let total = total_findings(&output);
    assert!(
        total > 0,
        "Expected findings in vulnerable_vault.sol, got 0"
    );
}

#[test]
fn test_detects_erc4626_slash_liability_drift() {
    let output = scan_file("tests/contracts/defi/erc4626_slash_liability_drift.sol");
    assert!(
        has_finding_containing(&output, "ERC4626 Liability Drift After Slash"),
        "Expected cross-function slash/liability drift detection.\nOutput: {}",
        &output[..output.len().min(800)]
    );
}

#[test]
fn test_detects_phase6_modern_vulnerabilities() {
    let output = scan_file("tests/contracts/modern/phase6_modern_vulnerabilities.sol");
    let needles = [
        "Permit2 Missing Deadline Check",
        "LayerZero Missing Chain ID Validation",
        "User-Controlled CREATE2 Salt",
        "CRITICAL: Merkle Proof Without Address Binding",
    ];
    let hits = count_matching_needles(&output, &needles);
    assert!(
        hits == needles.len(),
        "Expected modern Phase 6 coverage across Permit2/LayerZero/CREATE2/Merkle detector families, got {hits} hits.\nOutput: {}",
        &output[..output.len().min(1200)]
    );
}

#[test]
fn test_fast_mode_with_advanced_detectors_flag_runs_phase6_suite() {
    let fast_output = scan_file_with_args(
        "tests/contracts/modern/phase6_modern_vulnerabilities.sol",
        &["--fast"],
    );
    let advanced_output = scan_file_with_args(
        "tests/contracts/modern/phase6_modern_vulnerabilities.sol",
        &["--fast", "--advanced-detectors"],
    );

    assert!(
        !has_finding_containing(&fast_output, "Permit2 Missing Deadline Check"),
        "Fast mode without --advanced-detectors should not run the Phase 6 suite"
    );
    assert!(
        has_finding_containing(&advanced_output, "Permit2 Missing Deadline Check"),
        "Expected --fast --advanced-detectors to run the Phase 6 detector suite"
    );
}

#[test]
fn test_detects_2025_exploit_corpus() {
    let output = scan_file("test_contracts/test_2025_exploits.sol");
    let needles = [
        "Flash Loan Attack Vector Detected",
        "ERC-4626 Vault Logic - Zero Supply Risk",
        "DAO Attack Pattern Detected",
        "Missing Access Control on State-Changing Function",
        "Bridge Proof Verification",
        "Missing Initializer Modifier",
        "First Depositor Attack Vector",
    ];
    let hits = count_matching_needles(&output, &needles);
    assert!(
        hits >= 6,
        "Expected broad coverage across the bundled 2025 exploit corpus, got {hits} hits.\nOutput: {}",
        &output[..output.len().min(1200)]
    );
}

#[test]
fn test_detects_2026_exploit_corpus() {
    let output = scan_file("test_contracts/test_2026_exploits.sol");
    let needles = [
        "MulticallStateReset",
        "EIP7702TxOriginBypass",
        "ReadOnlyReentrancy",
        "ERC2771MulticallSpoofing",
        "MulticallMsgValueReuse",
        "AVSSlashingRisk",
        "CLMMMathOverflow",
        "DonationAttackVector",
        "IsContractPostPectra",
        "UnsafeMulticallDelegatecall",
    ];
    let hits = count_matching_needles(&output, &needles);
    assert!(
        hits >= 7,
        "Expected broad coverage across the bundled 2026 exploit corpus, got {hits} hits.\nOutput: {}",
        &output[..output.len().min(1200)]
    );
}

#[test]
fn test_detects_false_negative_return_bomb_pattern() {
    let output = scan_file("test_contracts/FalseNegativeTest.sol");
    assert!(
        has_finding_title(&output, "Return Bomb Risk - Unbounded Return Data"),
        "Expected return bomb detection in FalseNegativeTest.sol.\nOutput: {}",
        &output[..output.len().min(1200)]
    );
}

#[test]
fn test_detects_false_negative_is_contract_bypass_pattern() {
    let output = scan_file("test_contracts/FalseNegativeTest.sol");
    assert!(
        has_finding_title(&output, "Contract Check Bypassable During Construction")
            || has_finding_title(&output, "extcodesize/isContract Unreliable Post-EIP-7702"),
        "Expected isContract/code.length bypass detection in FalseNegativeTest.sol.\nOutput: {}",
        &output[..output.len().min(1200)]
    );
}

#[test]
fn test_detects_false_negative_signature_malleability_pattern() {
    let output = scan_file("test_contracts/FalseNegativeTest.sol");
    assert!(
        has_finding_containing(&output, "Signature Malleability"),
        "Expected signature malleability detection in FalseNegativeTest.sol.\nOutput: {}",
        &output[..output.len().min(1200)]
    );
}

#[test]
fn test_interface_signatures_do_not_trigger_access_control_findings() {
    let output = scan_file("test_contracts/FalseNegativeTest.sol");
    assert!(
        !has_finding_title_at_line(
            &output,
            "Missing Access Control on State-Changing Function",
            47
        ),
        "Interface declarations should not be treated as vulnerable implementations.\nOutput: {}",
        &output[..output.len().min(1200)]
    );
}

// =========================================================================
// False Positive Regression
// =========================================================================

#[test]
fn test_no_critical_false_positives_safe_erc20() {
    let output = scan_file("tests/contracts/false_positives/safe_erc20_usage.sol");
    let critical = count_severity(&output, "Critical");
    assert_eq!(
        critical, 0,
        "False positive: safe_erc20_usage.sol should have 0 Critical findings, got {critical}"
    );
}

// =========================================================================
// v0.7.0 Exploit Pattern Detection
// =========================================================================

#[test]
fn test_detects_multicall_msg_value() {
    let output = scan_file("tests/contracts/v07_exploits/multicall_msg_value.sol");
    assert!(
        has_finding_containing(&output, "multicall")
            || has_finding_containing(&output, "delegatecall")
            || has_finding_containing(&output, "msg.value"),
        "Expected multicall/delegatecall/msg.value detection"
    );
}

#[test]
fn test_detects_cross_chain_vulnerability() {
    let output = scan_file("tests/contracts/v07_exploits/cross_chain_unvalidated.sol");
    let total = total_findings(&output);
    assert!(
        total > 0,
        "Expected findings in cross_chain_unvalidated.sol, got 0"
    );
}

// =========================================================================
// Output Format Validation
// =========================================================================

#[test]
fn test_json_output_is_valid() {
    let output = scan_file("tests/contracts/reentrancy/classic_reentrancy.sol");
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(&output);
    assert!(
        parsed.is_ok(),
        "JSON output should be valid JSON: {}",
        &output[..output.len().min(200)]
    );
    let json = parsed.unwrap();
    assert!(
        json["version"].is_string(),
        "JSON should have version field"
    );
    assert!(
        json["files_scanned"].is_number(),
        "JSON should have files_scanned field"
    );
    assert!(json["results"].is_array(), "JSON should have results array");
}

#[test]
fn test_sarif_output_is_valid() {
    let output = Command::new("cargo")
        .args([
            "run",
            "--bin",
            "41swara",
            "--quiet",
            "--",
            "tests/contracts/reentrancy/classic_reentrancy.sol",
            "--format",
            "sarif",
        ])
        .output()
        .expect("Failed to run scanner");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(&stdout);
    assert!(parsed.is_ok(), "SARIF output should be valid JSON");
    let sarif = parsed.unwrap();
    assert!(sarif["$schema"].is_string(), "SARIF should have $schema");
    assert!(sarif["runs"].is_array(), "SARIF should have runs array");
}

#[test]
fn test_dynamic_tool_catalog_json() {
    let output = Command::new(scanner_bin())
        .args(["--dynamic-list-tools", "--format", "json"])
        .output()
        .expect("Failed to run scanner");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "dynamic tool catalog failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let catalog: serde_json::Value =
        serde_json::from_str(&stdout).expect("catalog should be valid JSON");
    let ids: Vec<&str> = catalog
        .as_array()
        .expect("catalog should be a JSON array")
        .iter()
        .filter_map(|tool| tool["id"].as_str())
        .collect();

    for expected in ["echidna", "forge-fuzz", "halmos", "certora", "forta"] {
        assert!(ids.contains(&expected), "missing dynamic tool {expected}");
    }
}

#[test]
fn test_dynamic_dry_run_json_output() {
    let resolved_path = resolve_test_path("tests/contracts/reentrancy/classic_reentrancy.sol");
    let fake_bin = fake_tool_path("echidna-test");
    let path = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    let output = Command::new(scanner_bin())
        .arg(&resolved_path)
        .args([
            "--format",
            "json",
            "--min-severity",
            "info",
            "--dynamic-analysis",
            "--dynamic-dry-run",
            "--dynamic-tool",
            "echidna",
        ])
        .env("PATH", path)
        .output()
        .expect("Failed to run scanner");

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        matches!(output.status.code(), Some(0..=3)),
        "dynamic dry-run failed\nstatus: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).expect("dynamic dry-run output should be valid JSON");
    let run = &parsed["dynamic_analysis"]["runs"][0];
    assert_eq!(run["tool_id"].as_str(), Some("echidna"));
    assert_eq!(run["status"].as_str(), Some("Planned"));
    assert_eq!(run["command"].as_str(), Some("echidna-test"));
}

// =========================================================================
// v0.8.0 False Positive Regression Tests
// =========================================================================

#[test]
fn test_fp_reentrancy_guard_no_critical() {
    let output = scan_file("tests/contracts/false_positives/fp_reentrancy_guard.sol");
    let critical = count_severity(&output, "Critical");
    let high = count_severity(&output, "High");
    assert_eq!(
        critical, 0,
        "FP regression: fp_reentrancy_guard.sol with nonReentrant should have 0 Critical, got {critical}"
    );
    assert_eq!(
        high, 0,
        "FP regression: fp_reentrancy_guard.sol with nonReentrant should have 0 High, got {high}"
    );
}

#[test]
fn test_fp_ownable_functions_no_critical() {
    let output = scan_file("tests/contracts/false_positives/fp_ownable_functions.sol");
    let critical = count_severity(&output, "Critical");
    assert_eq!(
        critical, 0,
        "FP regression: fp_ownable_functions.sol with onlyOwner should have 0 Critical, got {critical}"
    );
}

#[test]
fn test_fp_safemath_0_8_no_arithmetic() {
    let output = scan_file("tests/contracts/false_positives/fp_safemath_0_8.sol");
    assert!(
        !has_finding_containing(&output, "ArithmeticIssues"),
        "FP regression: Solidity 0.8+ should not flag arithmetic overflow/underflow"
    );
}

#[test]
fn test_fp_view_functions_no_state_warnings() {
    let output = scan_file("tests/contracts/false_positives/fp_view_functions.sol");
    let critical = count_severity(&output, "Critical");
    let high = count_severity(&output, "High");
    assert_eq!(
        critical, 0,
        "FP regression: view/pure contract should have 0 Critical, got {critical}"
    );
    assert_eq!(
        high, 0,
        "FP regression: view/pure contract should have 0 High, got {high}"
    );
}

#[test]
fn test_fp_transfer_2300_gas_no_reentrancy() {
    let output = scan_file("tests/contracts/false_positives/fp_transfer_2300_gas.sol");
    let critical = count_severity(&output, "Critical");
    assert_eq!(
        critical, 0,
        "FP regression: .transfer()/.send() with 2300 gas should have 0 Critical reentrancy, got {critical}"
    );
}

#[test]
fn test_fp_input_validation_helpers_no_input_validation_findings() {
    let output = scan_file("tests/contracts/false_positives/fp_input_validation_helpers.sol");
    assert!(
        !has_finding_containing(&output, "Array Parameter Detected"),
        "FP regression: validated array inputs should not trigger array parameter findings"
    );
    assert!(
        !has_finding_containing(&output, "Unchecked Raw Calldata"),
        "FP regression: validated bytes calldata should not trigger raw calldata findings"
    );
    assert!(
        !has_finding_containing(&output, "Contract Check Bypassable During Construction"),
        "FP regression: internal isContract helper should not trigger constructor bypass finding"
    );
    assert!(
        !has_finding_containing(&output, "Cross-Chain Receiver Without Source Validation"),
        "FP regression: generic payload handlers should not be treated as cross-chain receivers without bridge context"
    );
}

#[test]
fn test_fp_proxy_upgrade_safe_no_proxy_admin_findings() {
    let output = scan_file("tests/contracts/false_positives/fp_proxy_upgrade_safe.sol");
    assert!(
        !has_finding_containing(&output, "Proxy Upgrade Function Detected"),
        "FP regression: upgrade function protected by _checkOwner() should not trigger proxy-upgrade finding"
    );
    assert!(
        !has_finding_containing(&output, "Unprotected Proxy Admin Function"),
        "FP regression: transferOwnership protected by _checkOwner() should not trigger proxy-admin finding"
    );
    assert!(
        !has_finding_containing(&output, "Aevo-Pattern Proxy Vulnerability"),
        "FP regression: protected proxy admin functions should not match Aevo-pattern finding"
    );
}

#[test]
fn test_fp_defi_custom_guards_no_pause_or_slippage_findings() {
    let output = scan_file("tests/contracts/false_positives/fp_defi_custom_guards.sol");
    assert!(
        !has_finding_containing(&output, "Missing Emergency Stop"),
        "FP regression: custom pause guards should satisfy emergency-stop detection"
    );
    assert!(
        !has_finding_containing(&output, "Missing Slippage Protection"),
        "FP regression: minReceived/minSharesOut validation should satisfy slippage detection"
    );
    assert!(
        !has_finding_containing(&output, "Sandwich Attack Vulnerable Swap"),
        "FP regression: swap with minReceived and expiry should not be flagged as sandwich vulnerable"
    );
}

#[test]
fn test_fp_meta_tx_safe_no_meta_tx_findings() {
    let output = scan_file("tests/contracts/false_positives/fp_meta_tx_safe.sol");
    assert!(
        !has_finding_containing(&output, "MinimalForwarder Pattern"),
        "FP regression: forwarder with verification and nonce invalidation should not trigger generic forwarder finding"
    );
    assert!(
        !has_finding_containing(&output, "Meta-Transaction Replay Risk"),
        "FP regression: _useNonce() pattern should suppress meta-tx replay finding"
    );
    assert!(
        !has_finding_containing(&output, "Mutable Trusted Forwarder"),
        "FP regression: owner-gated trusted-forwarder setter should not be flagged"
    );
}

#[test]
fn test_fp_erc4626_slash_liability_sync_no_drift_finding() {
    let output = scan_file("tests/contracts/false_positives/fp_erc4626_slash_liability_sync.sol");
    assert!(
        !has_finding_containing(&output, "ERC4626 Liability Drift After Slash"),
        "FP regression: slash paths that update liability accounting should not trigger drift finding"
    );
}

#[test]
fn test_fp_permit_safe_no_signature_replay_findings() {
    let output = scan_file("tests/contracts/false_positives/fp_permit_safe.sol");
    assert!(
        !has_finding_containing(&output, "Missing Signature Deadline"),
        "FP regression: permit with explicit deadline check should not trigger deadline finding"
    );
    assert!(
        !has_finding_containing(&output, "ERC-2612 Permit Implementation"),
        "FP regression: safe permit flow should not trigger generic permit warning"
    );
    assert!(
        !has_finding_containing(&output, "Permit Signature Replay Attack"),
        "FP regression: nonce + domain-separator protected permit should not trigger replay finding"
    );
    assert!(
        !has_finding_containing(&output, "ecrecover Usage Detected"),
        "FP regression: ecrecover with explicit zero-address and signer validation should not trigger bypass finding"
    );
}

// =========================================================================
// v0.8.0 Finding Quality: Bounds & Consolidation
// =========================================================================

#[test]
fn test_classic_reentrancy_bounded_findings() {
    let output = scan_file("tests/contracts/reentrancy/classic_reentrancy.sol");
    let total = total_findings(&output);
    assert!(
        total <= 10,
        "Finding flood: classic_reentrancy.sol should have ≤10 findings after dedup, got {total}"
    );
}

#[test]
fn test_compiler_findings_consolidated() {
    let output = scan_file("tests/contracts/reentrancy/classic_reentrancy.sol");
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap_or_default();
    let compiler_count = parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .filter(|v| v["category"].as_str() == Some("CompilerBug"))
                .count()
        })
        .unwrap_or(0);
    assert!(
        compiler_count <= 1,
        "Compiler findings should be consolidated to ≤1, got {compiler_count}"
    );
}

// =========================================================================
// v0.8.0 CVSS Enrichment Validation
// =========================================================================

#[test]
fn test_cvss_present_in_json_output() {
    let output = scan_file("tests/contracts/reentrancy/classic_reentrancy.sol");
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap_or_default();
    let vulns: Vec<&serde_json::Value> = parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .collect()
        })
        .unwrap_or_default();

    assert!(!vulns.is_empty(), "Should have findings to test CVSS on");

    let with_cvss = vulns.iter().filter(|v| v["cvss_score"].is_f64()).count();
    assert!(
        with_cvss > 0,
        "At least some findings should have cvss_score in JSON output, got 0 out of {}",
        vulns.len()
    );
}

#[test]
fn test_cvss_vector_format() {
    let output = scan_file("tests/contracts/reentrancy/classic_reentrancy.sol");
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap_or_default();
    let vulns: Vec<&serde_json::Value> = parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .collect()
        })
        .unwrap_or_default();

    for v in &vulns {
        if let Some(vector) = v["cvss_vector"].as_str() {
            assert!(
                vector.starts_with("CVSS:3.1/"),
                "CVSS vector should start with 'CVSS:3.1/', got: {vector}"
            );
        }
    }
}

// =========================================================================
// v0.9.0 Version Validation
// =========================================================================

#[test]
fn test_json_output_version_matches_crate() {
    let output = scan_file("tests/contracts/reentrancy/classic_reentrancy.sol");
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap_or_default();
    let version = parsed["version"].as_str().unwrap_or("");
    let expected = env!("CARGO_PKG_VERSION");
    assert_eq!(
        version, expected,
        "Scanner version in JSON should be {expected}, got '{version}'"
    );
}

// =========================================================================
// v0.10.0 Mid-2026 Exploit Detections (41S-085 .. 41S-089)
// =========================================================================

/// Collect every finding title across all results in the JSON output.
fn finding_titles(output: &str) -> Vec<String> {
    let parsed: serde_json::Value = serde_json::from_str(output).unwrap_or_default();
    parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .filter_map(|v| v["title"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn test_2026_midyear_exploits_detected() {
    let output = scan_file("test_contracts/test_2026_midyear_exploits.sol");
    let titles = finding_titles(&output);
    let joined = titles.join("\n");

    for needle in [
        "Transient Storage Clearing Bug",               // 41S-085
        "EIP-7702 Delegate Uses Raw Storage Slots",     // 41S-086
        "LayerZero Single Required DVN",                // 41S-087
        "fill() Decodes originData Without Validation", // 41S-088
        "V4 Flash Accounting take() to Caller-Controlled Recipient", // 41S-089
    ] {
        assert!(
            joined.contains(needle),
            "Expected a mid-2026 finding containing {needle:?}; got:\n{joined}"
        );
    }
}

#[test]
fn test_2026_midyear_mitigations_suppressed() {
    let output = scan_file("tests/contracts/modern/safe_2026_mitigated.sol");
    let joined = finding_titles(&output).join("\n");

    // ERC-7201 namespaced storage mitigates 41S-086.
    assert!(
        !joined.contains("EIP-7702 Delegate Uses Raw Storage Slots"),
        "ERC-7201 namespaced delegate should suppress 41S-086; got:\n{joined}"
    );
    // orderId binding + filled-order tracking mitigates 41S-088.
    assert!(
        !joined.contains("fill() Decodes originData Without Validation"),
        "Validated settler should suppress 41S-088; got:\n{joined}"
    );
}

// =========================================================================
// v0.11.0 Late-2026 Smart-Account Execution Surface (41S-090 .. 41S-092)
// =========================================================================

#[test]
fn test_2026_smart_account_exploits_detected() {
    let output = scan_file("test_contracts/test_2026_smart_account.sol");
    let joined = finding_titles(&output).join("\n");

    for needle in [
        "Module (Un)Installation Without Access Control", // 41S-090
        "Batch execute() Without Caller Restriction",     // 41S-091
        "executeFromExecutor() Without Installed-Module Gate", // 41S-092
    ] {
        assert!(
            joined.contains(needle),
            "Expected a late-2026 smart-account finding containing {needle:?}; got:\n{joined}"
        );
    }
}

#[test]
fn test_2026_smart_account_mitigations_suppressed() {
    let output = scan_file("tests/contracts/modern/safe_2026_mitigated.sol");
    let joined = finding_titles(&output).join("\n");

    // onlyEntryPointOrSelf on module lifecycle mitigates 41S-090.
    assert!(
        !joined.contains("Module (Un)Installation Without Access Control"),
        "Gated module lifecycle should suppress 41S-090; got:\n{joined}"
    );
    // entryPoint/self restriction on execute() mitigates 41S-091.
    assert!(
        !joined.contains("Batch execute() Without Caller Restriction"),
        "Restricted ERC-7821 execute() should suppress 41S-091; got:\n{joined}"
    );
    // isModuleInstalled gate mitigates 41S-092.
    assert!(
        !joined.contains("executeFromExecutor() Without Installed-Module Gate"),
        "Gated executeFromExecutor() should suppress 41S-092; got:\n{joined}"
    );
}

// =========================================================================
// detections_2026: September-2026 modern-standard detections (41S-095 .. 41S-104)
//
// One vulnerable fixture and one safe twin per rule, under
// tests/contracts/modern/d2026/. Every rule is asserted in both directions, and the
// assertions are on (category, severity) pairs rather than titles so a reworded
// title cannot silently turn a test into a no-op.
// =========================================================================

/// `(category, severity)` of every finding in a JSON scan result.
fn d2026_findings(output: &str) -> Vec<(String, String)> {
    let parsed: serde_json::Value = serde_json::from_str(output).unwrap_or_default();
    parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .filter_map(|v| {
                    Some((
                        v["category"].as_str()?.to_string(),
                        v["severity"].as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

const D2026_CATEGORIES: [&str; 10] = [
    "UniswapV4UnlockCallbackUnprotected",
    "P256PrecompileUncheckedResult",
    "PythUnsafePriceRead",
    "PermitFrontRunDoS",
    "LayerZeroComposeUnvalidated",
    "ERC7540UnauthorizedRequest",
    "ERC1363CallbackUnauthenticated",
    "ERC7201NamespaceMismatch",
    "TransientStateNotCleared",
    "EIP7825GasCapExceeded",
];

/// Asserts the fixture yields exactly `expected` findings (as severities, in any
/// order) in `category`, and nothing in any *other* detections_2026 category.
fn assert_d2026(fixture: &str, category: &str, expected: &[&str]) {
    let path = format!("tests/contracts/modern/d2026/{fixture}");
    let findings = d2026_findings(&scan_file(&path));

    let mut got: Vec<&str> = findings
        .iter()
        .filter(|(cat, _)| cat == category)
        .map(|(_, sev)| sev.as_str())
        .collect();
    got.sort_unstable();
    let mut want = expected.to_vec();
    want.sort_unstable();
    assert_eq!(
        got, want,
        "{fixture}: unexpected {category} findings; all findings: {findings:?}"
    );

    let strays: Vec<&(String, String)> = findings
        .iter()
        .filter(|(cat, _)| cat != category && D2026_CATEGORIES.contains(&cat.as_str()))
        .collect();
    assert!(
        strays.is_empty(),
        "{fixture}: other detections_2026 rules fired: {strays:?}"
    );
}

#[test]
fn test_d2026_095_v4_unlock_callback() {
    let cat = "UniswapV4UnlockCallbackUnprotected";
    assert_d2026("095_unlock_callback_vuln.sol", cat, &["Critical"]);
    // In-file `onlyPoolManager` modifier, and a guard factored into a helper.
    assert_d2026("095_unlock_callback_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_096_p256_precompile_result() {
    let cat = "P256PrecompileUncheckedResult";
    // One Solidity-level and one Yul call site.
    assert_d2026(
        "096_p256_precompile_vuln.sol",
        cat,
        &["Critical", "Critical"],
    );
    // Includes a modexp call that uses 0x100 as a memory offset, not a target.
    assert_d2026("096_p256_precompile_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_097_pyth_unsafe_price() {
    let cat = "PythUnsafePriceRead";
    assert_d2026("097_pyth_unsafe_vuln.sol", cat, &["High"]);
    assert_d2026("097_pyth_conf_vuln.sol", cat, &["Medium"]);
    // getPriceUnsafe WITH a publishTime bound and a conf bound.
    assert_d2026("097_pyth_unsafe_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_098_permit_front_run_dos() {
    let cat = "PermitFrontRunDoS";
    assert_d2026("098_permit_dos_vuln.sol", cat, &["Medium"]);
    // try/catch, and the allowance-fallback variant.
    assert_d2026("098_permit_dos_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_099_lz_compose() {
    let cat = "LayerZeroComposeUnvalidated";
    // No check at all (Critical) + endpoint-only, `_from` never read (High).
    assert_d2026("099_lz_compose_vuln.sol", cat, &["Critical", "High"]);
    assert_d2026("099_lz_compose_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_100_erc7540_request() {
    let cat = "ERC7540UnauthorizedRequest";
    assert_d2026(
        "100_erc7540_request_vuln.sol",
        cat,
        &["Critical", "Critical"],
    );
    // Inline owner/operator check, and a check inside a helper whose parameter
    // is not called `owner`.
    assert_d2026("100_erc7540_request_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_101_erc1363_callback() {
    let cat = "ERC1363CallbackUnauthenticated";
    assert_d2026("101_erc1363_callback_vuln.sol", cat, &["High"]);
    // require(msg.sender == token); credit keyed by msg.sender; log-only; ack-only.
    assert_d2026("101_erc1363_callback_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_102_erc7201_namespace() {
    let cat = "ERC7201NamespaceMismatch";
    // Wrong literal (High) + formula without the mask (Medium).
    assert_d2026("102_erc7201_mismatch_vuln.sol", cat, &["High", "Medium"]);
    // Correct literals (ERC-7201 reference vector, OZ Initializable), a complete
    // formula, and an annotation followed only by a role id and a typehash.
    assert_d2026("102_erc7201_mismatch_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_103_transient_not_cleared() {
    let cat = "TransientStateNotCleared";
    assert_d2026(
        "103_transient_not_cleared_vuln.sol",
        cat,
        &["Medium", "Medium"],
    );
    // Reset after `_;`, `delete`, `= 0`, and the save/restore nested-context pattern.
    assert_d2026("103_transient_not_cleared_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_104_eip7825_gas_cap() {
    let cat = "EIP7825GasCapExceeded";
    // Unsatisfiable gasleft() guard via a constant (High) + 25e6 forward (Low).
    assert_d2026("104_gas_cap_vuln.sol", cat, &["High", "Low"]);
    // Thresholds under the cap; a 50M constant that is not a gas amount.
    assert_d2026("104_gas_cap_safe.sol", cat, &[]);
}

#[test]
fn test_d2026_rule_ids_are_stable() {
    let output = scan_file("tests/contracts/modern/d2026/095_unlock_callback_vuln.sol");
    let parsed: serde_json::Value = serde_json::from_str(&output).unwrap_or_default();
    let ids: Vec<String> = parsed["results"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|r| r["vulnerabilities"].as_array())
        .flatten()
        .filter(|v| v["category"] == "UniswapV4UnlockCallbackUnprotected")
        .filter_map(|v| v["swc_id"]["id"].as_str().map(str::to_string))
        .collect();
    assert_eq!(ids, vec!["41S-095".to_string()], "output: {output}");
}

#[test]
fn test_d2026_corpus_twins() {
    // The four classics promoted to the benchmark corpus: the vulnerable file must
    // report its EXPECT category, the clean twin must report no detections_2026
    // category at all.
    for (vuln, clean, category) in [
        (
            "16_v4_unlock_callback.sol",
            "20_v4_safe_callback.sol",
            "UniswapV4UnlockCallbackUnprotected",
        ),
        (
            "17_p256_precompile_unchecked.sol",
            "21_p256_result_validated.sol",
            "P256PrecompileUncheckedResult",
        ),
        (
            "18_lz_compose_unvalidated.sol",
            "22_lz_composer_validated.sol",
            "LayerZeroComposeUnvalidated",
        ),
        (
            "19_erc7540_unauthorized_request.sol",
            "23_erc7540_authorized_request.sol",
            "ERC7540UnauthorizedRequest",
        ),
    ] {
        let vuln_path = format!("tests/corpus/vuln/{vuln}");
        let source = fs::read_to_string(&vuln_path).expect("corpus file");
        assert!(
            source.contains(&format!("// EXPECT: {category}")),
            "{vuln} must declare its expectation"
        );
        let found = d2026_findings(&scan_file(&vuln_path));
        assert!(
            found.iter().any(|(cat, _)| cat == category),
            "{vuln}: expected {category}; got {found:?}"
        );

        let clean_found = d2026_findings(&scan_file(&format!("tests/corpus/clean/{clean}")));
        let strays: Vec<_> = clean_found
            .iter()
            .filter(|(cat, _)| D2026_CATEGORIES.contains(&cat.as_str()))
            .collect();
        assert!(strays.is_empty(), "{clean}: false positives {strays:?}");
    }
}

// =========================================================================
// v0.13 accuracy pass: structural false-positive reduction
//
// Every suppression below is paired with the vulnerable counterpart that must keep
// firing. Safe shapes live in tests/corpus/clean/15..19; the over-suppression guards live
// in tests/contracts/false_positives/guard_*.sol.
// =========================================================================

/// `(severity, category, title, line)` for every finding in a JSON report.
fn finding_rows(output: &str) -> Vec<(String, String, String, u64)> {
    let parsed: serde_json::Value = serde_json::from_str(output).unwrap_or_default();
    parsed["results"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .flat_map(|r| r["vulnerabilities"].as_array())
                .flatten()
                .map(|v| {
                    (
                        v["severity"].as_str().unwrap_or("").to_string(),
                        v["category"].as_str().unwrap_or("").to_string(),
                        v["title"].as_str().unwrap_or("").to_string(),
                        v["line_number"].as_u64().unwrap_or(0),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn describe(rows: &[(String, String, String, u64)]) -> String {
    rows.iter()
        .map(|(sev, cat, title, line)| format!("  {sev:8} L{line:<4} {cat}: {title}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn test_accuracy_new_clean_corpus_cases_have_no_critical_or_high() {
    for path in [
        "tests/corpus/clean/15_erc7201_namespaced_storage.sol",
        "tests/corpus/clean/16_token_self_service_entrypoints.sol",
        "tests/corpus/clean/17_nft_receiver_hooks.sol",
        "tests/corpus/clean/18_signature_primitive_and_permit.sol",
        "tests/corpus/clean/19_reusable_base_floating_pragma.sol",
    ] {
        let rows = finding_rows(&scan_file(path));
        let severe: Vec<_> = rows
            .iter()
            .filter(|(sev, ..)| sev == "Critical" || sev == "High")
            .cloned()
            .collect();
        assert!(
            severe.is_empty(),
            "{path} is known-good code; Critical/High findings on it are false positives:\n{}",
            describe(&severe)
        );
    }
}

#[test]
fn test_accuracy_caller_as_beneficiary_is_still_missing_access_control() {
    // Line of each `function` declaration in the guard fixture, and why it is a bug.
    let expected = [
        (17, "free mint: _mint(msg.sender, ..) credits the caller"),
        (32, "open drain: payable(msg.sender).transfer(balance)"),
        (42, "takeover: _transferOwnership(msg.sender)"),
        (56, "self-grant: admins[msg.sender] = true"),
        (67, "caller appears only in the event"),
        (78, "delegates to an INTERNAL helper with no guard"),
        (91, "require(msg.sender != address(0)) authorizes nobody"),
    ];
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_caller_is_beneficiary.sol",
    ));
    for (line, why) in expected {
        assert!(
            rows.iter().any(|(sev, cat, _, l)| *l == line
                && sev == "Critical"
                && (cat == "AccessControl" || cat == "RoleBasedAccessControl")),
            "line {line} must stay a Critical access-control finding ({why}); got:\n{}",
            describe(&rows)
        );
    }
}

#[test]
fn test_accuracy_replay_obligation_follows_the_state_changing_caller() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_signed_action_view_helper.sol",
    ));
    let replay: Vec<_> = rows
        .iter()
        .filter(|(_, cat, ..)| cat == "SignatureReplay")
        .cloned()
        .collect();
    // `redeem` (line 24) acts on a recovered signer and consumes nothing.
    assert!(
        replay
            .iter()
            .any(|(sev, _, _, line)| sev == "Critical" && *line == 24),
        "redeem() must be reported for missing replay protection; got:\n{}",
        describe(&rows)
    );
    // Neither view helper (17, 39) nor the fixed `redeemOnce` (44) may be reported.
    assert_eq!(
        replay.len(),
        1,
        "only the unprotected caller is a replay finding; got:\n{}",
        describe(&replay)
    );
}

#[test]
fn test_accuracy_receiver_hook_that_acts_is_still_a_callback_surface() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_receiver_hook_acts.sol",
    ));
    assert!(
        rows.iter()
            .any(|(_, cat, title, line)| cat == "CallbackReentrancy"
                && title.contains("onERC721Received")
                && *line == 32),
        "a hook that writes state and calls out must stay reported; got:\n{}",
        describe(&rows)
    );

    // ...while hooks that only acknowledge receipt are quiet.
    let holders = finding_rows(&scan_file("tests/corpus/clean/17_nft_receiver_hooks.sol"));
    assert!(
        !holders
            .iter()
            .any(|(_, cat, ..)| cat == "CallbackReentrancy"),
        "selector-only receiver hooks are not a reentrancy surface; got:\n{}",
        describe(&holders)
    );
}

#[test]
fn test_accuracy_upgradeable_layout_needs_sequential_state_and_no_gap() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_upgradeable_sequential_state.sol",
    ));
    let layout = |line: u64| {
        rows.iter().any(|(_, cat, _, l)| {
            *l == line && (cat == "MissingStorageGap" || cat == "StateVariable")
        })
    };
    // TreasuryV1 (line 20): sequential state, no gap. The file's header COMMENT mentions
    // `__gap`, which must not count as one.
    assert!(
        layout(20),
        "TreasuryV1 must be reported; got:\n{}",
        describe(&rows)
    );
    // StatelessModule (line 32): constants and immutables only.
    assert!(
        !layout(32),
        "StatelessModule has no storage; got:\n{}",
        describe(&rows)
    );

    // ERC-7201 namespaced storage declares no sequential state at all.
    let namespaced = finding_rows(&scan_file(
        "tests/corpus/clean/15_erc7201_namespaced_storage.sol",
    ));
    assert!(
        !namespaced
            .iter()
            .any(|(_, cat, ..)| cat == "MissingStorageGap" || cat == "StateVariable"),
        "namespaced storage cannot collide; got:\n{}",
        describe(&namespaced)
    );
}

#[test]
fn test_accuracy_floating_pragma_only_for_deployable_units() {
    let reusable = finding_rows(&scan_file(
        "tests/corpus/clean/19_reusable_base_floating_pragma.sol",
    ));
    assert!(
        !reusable.iter().any(|(_, cat, ..)| {
            cat == "PragmaIssues" || cat == "Push0Compatibility" || cat == "CompilerBug"
        }),
        "an interface/library/abstract-only file is not a deployable unit; got:\n{}",
        describe(&reusable)
    );
    assert!(
        !reusable.iter().any(|(_, cat, ..)| cat == "GreedyContract"),
        "a payable prototype / abstract base cannot be judged greedy; got:\n{}",
        describe(&reusable)
    );

    // A concrete contract with a caret pragma is still reported (vuln corpus EXPECT).
    let deployable = scan_file("tests/corpus/vuln/08_floating_pragma.sol");
    assert!(
        has_finding_title(&deployable, "Floating Pragma"),
        "Floating Pragma must still fire on a deployable contract"
    );
}

#[test]
fn test_accuracy_prototype_anchored_whole_file_findings_survive() {
    // RektNewsPatterns declares the Chainlink interface and its consumer in one file.
    let output = scan_file("test_contracts/RektNewsPatterns.sol");
    // Whole-file claim anchored on the prototype: kept.
    assert!(
        has_finding_title(&output, "Chainlink Decimals Not Checked"),
        "a whole-file finding anchored on an interface prototype must not be dropped"
    );
    // Per-call-site claim: reported on the call, not on the body-less prototype.
    assert!(
        has_finding_title(&output, "Chainlink Staleness Check Missing"),
        "staleness must still be reported at the call site"
    );
    assert!(
        !has_finding_title_at_line(&output, "Chainlink Staleness Check Missing", 206),
        "the prototype at line 206 has no body to be stale in"
    );
}

#[test]
fn test_accuracy_adjacent_functions_are_not_merged_by_dedup() {
    // `initialize()` (175) and the tx.origin check in `transferAll()` (184) are two bugs
    // in two functions; a line-distance merge used to drop one of them.
    let rows = finding_rows(&scan_file("test_contracts/test_2025_exploits.sol"));
    assert!(
        rows.iter()
            .any(|(_, _, title, line)| *line == 184 && title.contains("tx.origin Authentication")),
        "tx.origin phishing finding at 184 must survive; got:\n{}",
        describe(&rows)
    );
    assert!(
        rows.iter()
            .any(|(_, cat, _, line)| *line == 175 && cat == "AccessControl"),
        "unprotected initialize() at 175 must be reported on its own; got:\n{}",
        describe(&rows)
    );
}

// =========================================================================
// v0.13 accuracy pass, part 2: safe patterns need evidence LOCAL to the finding
//
// "Five setters carry onlyOwner, the sixth forgot it." A guard anywhere in the file used
// to drop every finding of its category in that file, so the carefully guarded neighbours
// were exactly what hid the unguarded function.
// =========================================================================

#[test]
fn test_accuracy_one_function_forgot_its_modifier_is_reported() {
    let path = "tests/contracts/false_positives/guard_one_function_forgot_modifier.sol";
    let rows = finding_rows(&scan_file(path));
    let severe_at = |line: u64, categories: &[&str]| {
        rows.iter().any(|(sev, cat, _, l)| {
            *l == line && (sev == "Critical" || sev == "High") && categories.contains(&cat.as_str())
        })
    };

    // The three twins that forgot. Each sits beside correctly guarded siblings.
    assert!(
        severe_at(88, &["AccessControl", "RoleBasedAccessControl"]),
        "setFeeRecipient() (line 88) has no guard while four sibling setters do; got:\n{}",
        describe(&rows)
    );
    assert!(
        (110..=114).any(|line| severe_at(line, &["Reentrancy"])),
        "withdrawUnlocked() (lines 110-114) repeats withdrawLocked() without nonReentrant; got:\n{}",
        describe(&rows)
    );
    assert!(
        severe_at(127, &["UncheckedReturnValues", "UnusedReturnValues"]),
        "sweepRaw() (line 127) drops transfer()'s result although the contract uses SafeERC20; got:\n{}",
        describe(&rows)
    );

    // The guarded siblings stay quiet: header modifier (66), role modifier (71), inline
    // check through an in-file helper (76), inline caller comparison (82).
    for guarded in [66_u64, 71, 76, 82] {
        assert!(
            !rows.iter().any(|(_, cat, _, l)| *l == guarded
                && (cat == "AccessControl" || cat == "RoleBasedAccessControl")),
            "line {guarded} is guarded and must not be an access-control finding; got:\n{}",
            describe(&rows)
        );
    }
    // withdrawLocked() (102-107) carries nonReentrant; sweepSafe() (122) uses the wrapper.
    assert!(
        !rows
            .iter()
            .any(|(_, cat, _, l)| (102..=107).contains(l) && cat == "Reentrancy"),
        "withdrawLocked() is nonReentrant; got:\n{}",
        describe(&rows)
    );
    assert!(
        !rows.iter().any(|(_, cat, _, l)| (121..=123).contains(l)
            && (cat == "UncheckedReturnValues" || cat == "UnusedReturnValues")),
        "sweepSafe() goes through safeTransfer; got:\n{}",
        describe(&rows)
    );
}

#[test]
fn test_accuracy_guarded_neighbours_no_longer_hide_anything_in_existing_fixtures() {
    // Local evidence must not cost precision on the fixtures that were quiet before.
    for (path, category) in [
        (
            "tests/contracts/false_positives/fp_ownable_functions.sol",
            "AccessControl",
        ),
        (
            "tests/contracts/false_positives/fp_reentrancy_guard.sol",
            "Reentrancy",
        ),
        (
            "tests/contracts/false_positives/safe_erc20_usage.sol",
            "UncheckedReturnValues",
        ),
        (
            "tests/corpus/clean/01_ownable_two_step.sol",
            "AccessControl",
        ),
        (
            "tests/corpus/clean/02_access_control_roles.sol",
            "AccessControl",
        ),
        ("tests/corpus/clean/03_reentrancy_guard.sol", "Reentrancy"),
        (
            "tests/corpus/clean/04_safe_erc20.sol",
            "UncheckedReturnValues",
        ),
    ] {
        let rows = finding_rows(&scan_file(path));
        let hits: Vec<_> = rows
            .iter()
            .filter(|(sev, cat, ..)| cat == category && (sev == "Critical" || sev == "High"))
            .cloned()
            .collect();
        assert!(
            hits.is_empty(),
            "{path}: every function here is guarded locally, so {category} must stay quiet:\n{}",
            describe(&hits)
        );
    }
}

// =========================================================================
// v0.13 accuracy pass, part 3: review regressions of the local-evidence code
//
// Each fixture reproduces a case the reviewer verified against v0.12.0. The planted bug
// MUST be reported; the safe counterpart in the same file must not.
// =========================================================================

fn severe_at(rows: &[(String, String, String, u64)], line: u64, categories: &[&str]) -> bool {
    rows.iter().any(|(sev, cat, _, l)| {
        *l == line && (sev == "Critical" || sev == "High") && categories.contains(&cat.as_str())
    })
}

fn category_at(rows: &[(String, String, String, u64)], line: u64, categories: &[&str]) -> bool {
    rows.iter()
        .any(|(_, cat, _, l)| *l == line && categories.contains(&cat.as_str()))
}

const ACCESS: &[&str] = &["AccessControl", "RoleBasedAccessControl"];
const RETURNS: &[&str] = &["UncheckedReturnValues", "UnusedReturnValues"];

#[test]
fn test_review_1_recipient_first_argument_is_not_self_service() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_review_1_recipient_first_arg.sol",
    ));
    assert!(
        severe_at(&rows, 12, ACCESS),
        "withdraw() -> _withdraw(msg.sender, a) pays the caller; got:\n{}",
        describe(&rows)
    );
    assert!(
        !category_at(&rows, 36, ACCESS),
        "SelfServiceVault.withdraw() debits the caller through _withdraw; got:\n{}",
        describe(&rows)
    );
}

#[test]
fn test_review_2_wrapper_over_internal_overload_is_reported() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_review_2_internal_overload.sol",
    ));
    assert!(
        severe_at(&rows, 11, ACCESS),
        "withdraw() forwards to an INTERNAL drain; got:\n{}",
        describe(&rows)
    );
}

#[test]
fn test_review_3_brace_in_string_literal_does_not_hide_the_setter() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_review_3_brace_in_string.sol",
    ));
    assert!(
        severe_at(&rows, 25, ACCESS),
        "setPrice() is unguarded; emit Log(\"{{\") must not unbalance its block; got:\n{}",
        describe(&rows)
    );
    assert!(
        !category_at(&rows, 21, ACCESS),
        "setBase() is onlyOwner; got:\n{}",
        describe(&rows)
    );
    assert!(
        !rows
            .iter()
            .any(|(_, _, title, _)| title.starts_with("Nested External Calls")),
        "a mis-closed block used to produce a bogus nested-call finding; got:\n{}",
        describe(&rows)
    );
}

#[test]
fn test_review_4_parameter_named_lock_is_not_a_guard() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_review_4_param_named_lock.sol",
    ));
    assert!(
        (24..=30).any(|line| severe_at(&rows, line, &["Reentrancy"])),
        "release(bool lock, Lock memory mutex) has no guard; got:\n{}",
        describe(&rows)
    );
}

#[test]
fn test_review_5_parameter_named_auth_is_not_a_modifier() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_review_5_param_named_auth.sol",
    ));
    for (line, why) in [
        (12, "setAdmin(address auth)"),
        (17, "setRestricted(address restricted)"),
        (22, "setOnlyOwnerTarget(address onlyOwnerTarget_)"),
    ] {
        assert!(
            severe_at(&rows, line, ACCESS),
            "{why} at line {line} is unguarded; the parameter name is not a modifier; got:\n{}",
            describe(&rows)
        );
    }
}

#[test]
fn test_review_6_captured_but_unread_return_value_is_reported() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_review_6_captured_unread.sol",
    ));
    assert!(
        category_at(&rows, 23, RETURNS),
        "`bool sent = token.transferFrom(..)` with `sent` never read; got:\n{}",
        describe(&rows)
    );
    for (line, why) in [
        (29, "required afterwards"),
        (36, "read in a boolean expression"),
    ] {
        assert!(
            !category_at(&rows, line, RETURNS),
            "line {line}: `sent` is {why}; got:\n{}",
            describe(&rows)
        );
    }
}

#[test]
fn test_review_7_indexed_receiver_is_still_an_external_allowance_spend() {
    let rows = finding_rows(&scan_file(
        "tests/contracts/false_positives/guard_review_7_indexed_receiver.sol",
    ));
    let source_findings = |line: u64| {
        rows.iter()
            .any(|(_, _, title, l)| *l == line && title == "Caller-Controlled Token Source")
    };
    assert!(
        source_findings(18),
        "tokens[i].transferFrom(from, ..); got:\n{}",
        describe(&rows)
    );
    assert!(
        source_findings(23),
        "pools[id].token.transferFrom(from, ..); got:\n{}",
        describe(&rows)
    );
    assert!(
        !source_findings(29),
        "bound to msg.sender; got:\n{}",
        describe(&rows)
    );
}
