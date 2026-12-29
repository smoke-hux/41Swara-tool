//! Full pipeline regressions for approval-flow candidates derived from Immunefi.
use solidity_scanner::{ContractScanner, ScannerConfig, VulnerabilityCategory};

fn scan(source: &str) -> Vec<solidity_scanner::Vulnerability> {
    ContractScanner::with_config(false, ScannerConfig::default())
        .scan_content(source)
        .vulnerabilities
}

fn approval_count(source: &str) -> usize {
    scan(source)
        .iter()
        .filter(|v| v.category == VulnerabilityCategory::ArbitraryTokenApprovalSpend)
        .count()
}

fn wrapper(body: &str, header: &str) -> String {
    format!(
        r#"pragma solidity 0.8.30;
interface IERC20 {{ function transferFrom(address, address, uint256) external returns (bool); }}
contract Router {{
    IERC20 token;
    address admin;
    modifier nonReentrant() {{ _; }}
    modifier onlyOwner() {{ require(msg.sender == admin); _; }}
    function route(address from, address to, uint256 amount) external {header} {{
        {body}
    }}
}}"#
    )
}

#[test]
fn arbitrary_owner_transfer_is_reported_with_rule_id_and_reference() {
    let source = wrapper(
        "require(token.transferFrom(from, to, amount));",
        "nonReentrant",
    );
    let rows = scan(&source);
    let v = rows
        .iter()
        .find(|v| v.category == VulnerabilityCategory::ArbitraryTokenApprovalSpend)
        .expect("missing approval theft");
    assert_eq!(v.get_swc_id_str(), Some("41S-108"));
    assert!(v.description.contains("immunefi.com"));
    assert!(v.code_snippet.contains("token.transferFrom"));
    assert_eq!(v.line_number, 9);
}

#[test]
fn safeerc20_does_not_authorize_the_owner() {
    let source = wrapper("token.safeTransferFrom(from, msg.sender, amount);", "");
    assert_eq!(approval_count(&source), 1);
}

#[test]
fn owner_binding_and_privileged_guards_are_respected() {
    for guard in [
        "require(from == msg.sender);",
        "require(msg.sender == from, \"owner\");",
        "require(_msgSender() == from);",
        "require(from == _msgSender());",
        "if (from != msg.sender) revert Unauthorized();",
        "if (msg.sender != from) { revert(); }",
        "require(msg.sender == admin);",
    ] {
        assert_eq!(
            approval_count(&wrapper(
                &format!("{guard} token.transferFrom(from, to, amount);"),
                ""
            )),
            0,
            "{guard}"
        );
    }
    assert_eq!(
        approval_count(&wrapper(
            "token.transferFrom(from, to, amount);",
            "onlyOwner"
        )),
        0
    );
}

#[test]
fn legitimate_caller_transfers_and_self_transfers_are_not_candidates() {
    for body in [
        "token.transferFrom(msg.sender, to, amount);",
        "token.transferFrom(_msgSender(), to, amount);",
        "token.transferFrom(from, from, amount);",
        "token.transferFrom(from, address(this), amount);",
        "token.transferFrom(from, to, 0);",
    ] {
        assert_eq!(approval_count(&wrapper(body, "")), 0, "{body}");
    }
}

#[test]
fn library_primitives_need_caller_context_before_reporting() {
    let source = r#"pragma solidity 0.8.30;
library TokenMoves {
    function move(IERC20 token, address from, address to, uint256 amount) public {
        token.transferFrom(from, to, amount);
    }
}"#;
    assert_eq!(approval_count(source), 0);
}

#[test]
fn non_authorizing_checks_do_not_hide_approval_theft() {
    for guard in [
        "require(from != address(0));",
        "require(msg.sender != address(0));",
        "require(msg.sender == to);",
        "require(token.allowance(from, address(this)) >= amount);",
        "if (amount > 1 ether) { require(from == msg.sender); }",
        "if (amount > 1 ether) require(from == msg.sender);",
        "bool ok = from == msg.sender;",
        "require(from == msg.sender || amount > 0);",
        "if (from != msg.sender && amount > 1 ether) revert Unauthorized();",
        "// require(from == msg.sender);\n",
        "string memory note = \"require(from == msg.sender);\";",
    ] {
        assert_eq!(
            approval_count(&wrapper(
                &format!("{guard} token.transferFrom(from, to, amount);"),
                ""
            )),
            1,
            "{guard}"
        );
    }
}

#[test]
fn rewriting_the_checked_owner_does_not_authorize_the_new_owner() {
    let source = wrapper(
        "require(from == msg.sender); from = victim; token.transferFrom(from, to, amount);",
        "",
    )
    .replace(
        "function route(address from, address to, uint256 amount)",
        "function route(address from, address to, address victim, uint256 amount)",
    );
    assert_eq!(approval_count(&source), 1);
}

#[test]
fn unrelated_contract_and_neighbor_guard_do_not_suppress() {
    let source = r#"pragma solidity 0.8.30;
contract Safe { address admin; modifier onlyOwner() { require(msg.sender == admin); _; } }
contract Router {
    IERC20 token;
    modifier onlyOwner() { _; }
    function route(address from, address to, uint256 amount) external onlyOwner {
        token.transferFrom(from, to, amount);
    }
    function safe(address from, address to, uint256 amount) external {
        require(from == msg.sender);
        token.transferFrom(from, to, amount);
    }
}"#;
    assert_eq!(approval_count(source), 1);
}

#[test]
fn multiline_transfer_and_unicode_keep_original_line_numbers() {
    let source = "// 🦀\npragma solidity 0.8.30;\ncontract Router {\nIERC20 token;\nfunction route(address from, address to, uint256 amount) external {\ntoken.\ntransferFrom(\nfrom,\nto,\namount\n);\n}\n}";
    let rows = scan(source);
    let v = rows
        .iter()
        .find(|v| v.category == VulnerabilityCategory::ArbitraryTokenApprovalSpend)
        .unwrap();
    assert_eq!(v.line_number, 6);
}

#[test]
fn checked_call_wrappers_and_call_options_keep_untrusted_payload_visible() {
    for call in [
        "target.functionCall(payload)",
        "target.functionCallWithValue(payload, 0)",
        "Address.functionCall(target, payload)",
        "Address.functionCallWithValue(target, payload, 0)",
        "target.call{value: 0}(payload)",
        "target.call{gas: 100000}(payload)",
    ] {
        let source = format!("pragma solidity 0.8.30;\ncontract Router {{\nfunction route(address target, bytes calldata payload) external {{\n{call};\n}}\n}}");
        assert!(
            scan(&source)
                .iter()
                .any(|v| v.title.starts_with("Caller-Controlled Calldata")),
            "{call}"
        );
    }
}

#[test]
fn typed_calldata_and_privileged_wrappers_are_not_new_candidates() {
    for body in [
        "target.functionCall(abi.encodeWithSelector(IERC20.transfer.selector, msg.sender, 1));",
        "require(msg.sender == admin); target.functionCall(payload);",
        "target.staticcall(payload);",
        "// target.functionCall(payload);\n",
    ] {
        let source = format!("pragma solidity 0.8.30;\ncontract Router {{\naddress admin;\nfunction route(address target, bytes calldata payload) external {{\n{body}\n}}\n}}");
        assert!(
            !scan(&source)
                .iter()
                .any(|v| v.title.starts_with("Caller-Controlled Calldata")),
            "{body}"
        );
    }
}
