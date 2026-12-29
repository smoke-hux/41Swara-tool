//! Paired regressions: safe shapes must be quiet, their vulnerable twins must fire.
use solidity_scanner::{
    ContractScanner, ScannerConfig, Vulnerability, VulnerabilityCategory as Cat,
};

fn scan(source: &str) -> Vec<Vulnerability> {
    ContractScanner::with_config(false, ScannerConfig::default())
        .scan_content(source)
        .vulnerabilities
}

fn router(body: &str) -> String {
    format!("pragma solidity 0.8.30;\ncontract Router {{\naddress admin; IERC20 token;\nfunction route(address from, address to, uint256 amount, bytes calldata payload) external {{\n{body}\n}}\n}}")
}

fn has(source: &str, category: Cat) -> bool {
    scan(source).iter().any(|v| v.category == category)
}

#[test]
fn plain_calls_require_an_untrusted_payload_and_an_unrestricted_entrypoint() {
    for body in [
        "require(msg.sender == admin); (bool ok,) = to.call(payload); require(ok);",
        "bytes memory data = abi.encodeWithSignature(\"ping()\"); (bool ok,) = to.call(data); require(ok);",
        "payload = abi.encodeWithSignature(\"ping()\"); (bool ok,) = to.call(payload); require(ok);",
    ] {
        assert!(!has(&router(body), Cat::ArbitraryExternalCall), "safe body: {body}");
    }
    for body in [
        "(bool ok,) = to.call(payload); require(ok);",
        "bytes memory forwarded = payload; (bool ok,) = to.call(forwarded); require(ok);",
        "require(to != address(0)); (bool ok,) = to.call(payload); require(ok);",
    ] {
        assert!(
            has(&router(body), Cat::ArbitraryExternalCall),
            "unsafe body: {body}"
        );
    }
}

#[test]
fn bytes_are_not_vulnerabilities_without_a_dangerous_use() {
    let source = "pragma solidity 0.8.30;\ncontract Notes {\nbytes public note;\nfunction save(bytes calldata data) external { note = data; }\nfunction digest(bytes calldata data) external pure returns(bytes32) { return keccak256(data); }\n}";
    assert!(!scan(source)
        .iter()
        .any(|v| v.title.contains("Unchecked Raw Calldata")));
}

#[test]
fn aliases_preserve_owner_binding_and_reassignment_invalidates_it() {
    for body in [
        "address payer = msg.sender; token.transferFrom(payer, to, amount);",
        "from = msg.sender; token.transferFrom(from, to, amount);",
        "address payer = from; require(payer == msg.sender); token.transferFrom(from, to, amount);",
    ] {
        assert!(
            !has(&router(body), Cat::ArbitraryTokenApprovalSpend),
            "safe body: {body}"
        );
    }
    for body in [
        "address payer = from; token.transferFrom(payer, to, amount);",
        "address owner = msg.sender; require(msg.sender == owner); token.transferFrom(from, to, amount);",
        "require(from == msg.sender); from = address(uint160(uint256(keccak256(payload)))); token.transferFrom(from, to, amount);",
    ] {
        assert!(has(&router(body), Cat::ArbitraryTokenApprovalSpend), "unsafe body: {body}");
    }
}

#[test]
fn guards_apply_to_the_path_that_reaches_the_transfer() {
    for body in [
        "if (from == msg.sender) { token.transferFrom(from, to, amount); }",
        "if (from != msg.sender) return; token.transferFrom(from, to, amount);",
        "require((from == msg.sender)); token.transferFrom(from, to, amount);",
        "require(!(from != msg.sender)); token.transferFrom(from, to, amount);",
        "if (amount > 0) { require(from == msg.sender); token.transferFrom(from, to, amount); }",
        "if (from != msg.sender || amount == 0) revert Unauthorized(); token.transferFrom(from, to, amount);",
    ] {
        assert!(!has(&router(body), Cat::ArbitraryTokenApprovalSpend), "safe body: {body}");
    }
    for body in [
        "if (from == msg.sender) {} token.transferFrom(from, to, amount);",
        "require(from == msg.sender || amount > 0); token.transferFrom(from, to, amount);",
        "if (from != msg.sender) { emit Rejected(from); } token.transferFrom(from, to, amount);",
    ] {
        assert!(
            has(&router(body), Cat::ArbitraryTokenApprovalSpend),
            "unsafe body: {body}"
        );
    }
}

#[test]
fn helper_and_modifier_guards_must_check_the_right_argument() {
    let template = "pragma solidity 0.8.30;\ncontract Router {\nIERC20 token;\nmodifier authorized(address payer) { require(payer == msg.sender); _; }\nfunction check(address payer) internal view { require(payer == msg.sender); }\nfunction route(address from, address to, uint256 amount) external HEADER { BODY token.transferFrom(from, to, amount); }\n}";
    for (header, body, expected) in [
        ("authorized(from)", "", false),
        ("authorized(to)", "", true),
        ("", "check(from);", false),
        ("", "check(to);", true),
    ] {
        let source = template.replace("HEADER", header).replace("BODY", body);
        assert_eq!(
            has(&source, Cat::ArbitraryTokenApprovalSpend),
            expected,
            "{header} / {body}"
        );
    }
}

#[test]
fn oracle_prototypes_are_not_price_reads() {
    let source = include_str!("corpus/clean/07_twap_oracle.sol");
    assert!(!scan(source)
        .iter()
        .any(|v| v.title == "Chainlink Staleness Check Missing"));
    let unsafe_source = source.replace(
        "if (block.timestamp - updatedAt > maxStaleness) revert StalePrice(updatedAt);",
        "",
    );
    assert!(scan(&unsafe_source)
        .iter()
        .any(|v| v.title == "Chainlink Staleness Check Missing" && v.line_number > 50));
}

#[test]
fn pull_payments_are_quiet_but_late_or_conditional_debits_are_reported() {
    let source = include_str!("corpus/clean/06_pull_payment.sol");
    assert!(!has(source, Cat::Reentrancy));
    let late = source.replace("withdrawable[msg.sender] = 0;", "").replace(
        "require(ok, \"withdraw failed\");",
        "require(ok, \"withdraw failed\"); withdrawable[msg.sender] = 0;",
    );
    assert!(has(&late, Cat::Reentrancy));
    let conditional = source.replace(
        "withdrawable[msg.sender] = 0;",
        "if (amount > 1 ether) { withdrawable[msg.sender] = 0; }",
    );
    assert!(has(&conditional, Cat::Reentrancy));
}

#[test]
fn low_level_library_primitive_is_not_an_unrestricted_entrypoint() {
    assert!(!has(
        include_str!("corpus/clean/04_safe_erc20.sol"),
        Cat::ArbitraryExternalCall
    ));
}

#[test]
fn inherited_guard_bodies_are_checked_instead_of_trusting_their_names() {
    let template = "pragma solidity 0.8.30;\ncontract Base { address admin; modifier onlyOwner() { GUARD _; } }\ncontract Router is Base {\nIERC20 token;\nfunction route(address from, address to, uint256 amount) external onlyOwner { token.transferFrom(from, to, amount); }\n}";
    assert!(!has(
        &template.replace("GUARD", "require(msg.sender == admin);"),
        Cat::ArbitraryTokenApprovalSpend
    ));
    assert!(has(
        &template.replace("GUARD", ""),
        Cat::ArbitraryTokenApprovalSpend
    ));
}

#[test]
fn helper_calls_carry_input_and_authorization_from_the_entrypoint() {
    let template = "pragma solidity 0.8.30;\ncontract Router { address admin;\nfunction route(address target, bytes calldata payload) external { GUARD forward(target, DATA); }\nfunction forward(address destination, bytes memory data) internal { (bool ok,) = destination.call(data); require(ok); }\n}";
    for (guard, data, expected) in [
        ("", "payload", true),
        ("require(msg.sender == admin);", "payload", false),
        ("", "abi.encodeWithSignature(\"ping()\")", false),
    ] {
        assert_eq!(
            has(
                &template.replace("GUARD", guard).replace("DATA", data),
                Cat::ArbitraryExternalCall
            ),
            expected
        );
    }
}

#[test]
fn early_return_and_mutating_helpers_cannot_prove_authorization() {
    for helper in [
        "function check(address payer) internal view { if (payer != msg.sender) return; require(payer == msg.sender); }",
        "function check(address payer) internal { admin = msg.sender; }",
    ] {
        let source = router("check(from); token.transferFrom(from, to, amount);");
        let end = source.rfind('}').unwrap();
        let source = format!("{}\n{helper}\n}}", &source[..end]);
        assert!(has(&source, Cat::ArbitraryTokenApprovalSpend), "{helper}");
    }
    let source = "pragma solidity 0.8.30;\ncontract Router { address admin; IERC20 token;\nfunction becomeAdmin() internal { admin = msg.sender; }\nfunction route(address from, address to, uint256 amount) external { becomeAdmin(); require(msg.sender == admin); token.transferFrom(from, to, amount); }\n}";
    assert!(has(source, Cat::ArbitraryTokenApprovalSpend));
}

#[test]
fn branch_merges_do_not_reuse_an_earlier_owner_proof() {
    let body = "address payer = from; if (amount > 1) { payer = to; } require(payer == msg.sender); payer = from; if (amount > 2) { payer = to; } token.transferFrom(payer, msg.sender, amount);";
    assert!(has(&router(body), Cat::ArbitraryTokenApprovalSpend));
}

#[test]
fn actual_timestamp_variable_and_guard_direction_matter() {
    let template = "pragma solidity 0.8.30;\ncontract FeedConsumer { IOracle feed;\nfunction price() external view returns(int256) { (,int256 value,,uint256 fetched,) = feed.latestRoundData(); require(value > 0); GUARD return value; }\n}";
    for (guard, expected) in [
        ("require(block.timestamp - fetched <= 1 hours);", false),
        (
            "if (block.timestamp - fetched > 1 hours) revert Stale();",
            false,
        ),
        ("require(block.timestamp - fetched > 1 hours);", true),
        (
            "require((block.timestamp - fetched <= 1 hours) == false);",
            true,
        ),
        (
            "return value; require(block.timestamp - fetched <= 1 hours);",
            true,
        ),
        ("uint256 updatedAt = block.timestamp;", true),
        (
            "fetched = block.timestamp; require(block.timestamp - fetched <= 1 hours);",
            true,
        ),
    ] {
        assert_eq!(
            scan(&template.replace("GUARD", guard))
                .iter()
                .any(|v| v.title == "Chainlink Staleness Check Missing"),
            expected,
            "{guard}"
        );
    }
}

#[test]
fn trusted_getters_are_distinguished_from_caller_aliases() {
    let template = "pragma solidity 0.8.30;\ncontract Router { address admin; IERC20 token;\nfunction owner() public view returns(address) { return VALUE; }\nfunction route(address from, address to, uint256 amount) external { require(msg.sender == owner()); token.transferFrom(from, to, amount); }\n}";
    assert!(!has(
        &template.replace("VALUE", "admin"),
        Cat::ArbitraryTokenApprovalSpend
    ));
    assert!(has(
        &template.replace("VALUE", "msg.sender"),
        Cat::ArbitraryTokenApprovalSpend
    ));
}

#[test]
fn formatting_and_same_line_contracts_do_not_change_guard_evidence() {
    let source = router("address payer =\nfrom;\nrequire((payer == msg.sender));\ntoken.\ntransferFrom(payer, to, amount);");
    assert!(!has(&source, Cat::ArbitraryTokenApprovalSpend));
    let one_line = "pragma solidity 0.8.30; contract Safe { address admin; modifier onlyOwner() { require(msg.sender == admin); _; } } contract Router { IERC20 token; modifier onlyOwner() { _; } function route(address from,address to,uint256 amount) external onlyOwner { token.transferFrom(from,to,amount); } }";
    assert!(has(one_line, Cat::ArbitraryTokenApprovalSpend));
}

#[test]
fn authorized_execution_and_library_helpers_do_not_get_duplicate_taint_warnings() {
    for source in [
        include_str!("corpus/clean/04_safe_erc20.sol"),
        include_str!("corpus/clean/13_timelock.sol"),
    ] {
        assert!(!scan(source)
            .iter()
            .any(|v| v.title == "Taint Flow: User Input to External Call"));
    }
    let rows = scan(&router("(bool ok,) = to.call(payload); require(ok);"));
    assert!(rows
        .iter()
        .any(|v| v.category == Cat::ArbitraryExternalCall));
}

#[test]
fn unrelated_debits_and_late_writes_do_not_look_like_safe_pull_payments() {
    let source = include_str!("corpus/clean/06_pull_payment.sol");
    for replacement in [
        "withdrawable[seller] = 0;",
        "if (amount > 1 ether) withdrawable[msg.sender] = 0;",
    ] {
        assert!(has(
            &source.replace("withdrawable[msg.sender] = 0;", replacement),
            Cat::Reentrancy
        ));
    }
    let extra_write = source.replace(
        "require(ok, \"withdraw failed\");",
        "require(ok, \"withdraw failed\"); highestBid = 0;",
    );
    assert!(has(&extra_write, Cat::Reentrancy));
}
