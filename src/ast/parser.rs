//! Solidity AST Parser
//!
//! Provides AST-like parsing for Solidity contracts using regex-based extraction.
//! A parse produces the contracts in a file, each with its state variables and its
//! functions; a function body is reduced to a *flat*, line-ordered list of
//! `Statement`s (see `parse_statements` — no nested blocks are ever produced).
//!
//! This parser deliberately covers only what the CFG (`super::cfg`) and taint
//! (`super::dataflow`) analyses consume. Compiler/pragma version handling lives in
//! `crate::parser`, not here.

use once_cell::sync::Lazy;
use regex::Regex;

// Compiled once per process — parse_functions runs for every contract in every
// scanned file.
static CONSTRUCTOR_DEF_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"constructor\s*\((?P<params>[^)]*)\)\s*(?P<modifiers>[^{]*)?\{").unwrap()
});
static FALLBACK_DEF_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"fallback\s*\(\)\s*(?P<modifiers>[^{]*)?\{").unwrap());
static RECEIVE_DEF_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"receive\s*\(\)\s*(?P<modifiers>[^{]*)?\{").unwrap());

/// Represents a parsed Solidity source file
#[derive(Debug, Clone)]
pub struct SolidityAST {
    pub contracts: Vec<ContractDefinition>,
}

/// Contract definition including interfaces, libraries, and abstract contracts
#[derive(Debug, Clone)]
pub struct ContractDefinition {
    pub state_variables: Vec<StateVariable>,
    pub functions: Vec<FunctionDefinition>,
}

/// State variable definition
#[derive(Debug, Clone)]
pub struct StateVariable {
    pub name: String,
    pub visibility: Visibility,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Visibility {
    Public,
    Private,
    Internal,
    External,
}

/// Function definition
#[derive(Debug, Clone)]
pub struct FunctionDefinition {
    pub name: String,
    pub parameters: Vec<Parameter>,
    pub body: Option<FunctionBody>,
}

/// Function parameter
#[derive(Debug, Clone)]
pub struct Parameter {
    pub name: String,
}

/// Function body as a flat, line-ordered statement list
#[derive(Debug, Clone)]
pub struct FunctionBody {
    pub statements: Vec<Statement>,
    /// Names DECLARED inside this body, including the components of a tuple declaration
    /// (`(bool ok, bytes memory data) = target.call(...)`). Assigning to one of these is
    /// never a state write, so the CFG must not read `ok = false` after a low-level call as
    /// a checks-effects-interactions violation.
    pub declared_locals: std::collections::HashSet<String>,
}

/// Statement kinds recognised by `parse_statements`.
///
/// Every variant is produced by a single-line regex match, so the list is flat:
/// control-flow constructs (`if`/`for`/`while`/`try`) are not represented and their
/// bodies appear as ordinary sibling statements.
#[derive(Debug, Clone)]
pub enum Statement {
    Assignment {
        target: String,
        value: String,
        /// `uint256 x = f()` declares a LOCAL: it can never be a state write, and treating
        /// it as one made every `(bool ok, ) = ...; uint256 amt = ...` line after an
        /// external call a CEI violation.
        declares_local: bool,
        line: usize,
    },
    ExternalCall {
        target: String,
        function: String,
        value_transfer: bool,
        line: usize,
    },
    Return {
        line: usize,
    },
    Require {
        condition: String,
        line: usize,
    },
    Revert {
        line: usize,
    },
    Emit {
        line: usize,
    },
    Assembly {
        content: String,
        line: usize,
    },
    UncheckedBlock {
        statements: Vec<Statement>,
        line: usize,
    },
    Expression {
        line: usize,
    },
}

/// AST Parser for Solidity
pub struct ASTParser {
    // Compiled regex patterns for efficiency
    contract_pattern: Regex,
    function_pattern: Regex,
    state_var_pattern: Regex,
    external_call_pattern: Regex,
    require_pattern: Regex,
    emit_pattern: Regex,
    assignment_pattern: Regex,
    /// `delete x`, `x++`, `--x`, `a.push(..)`, `a.pop()`: state mutations that are not
    /// assignments and were therefore invisible as writes.
    mutation_pattern: Regex,
}

impl ASTParser {
    pub fn new() -> Self {
        Self {
            contract_pattern: Regex::new(
                r"(?P<type>contract|interface|library|abstract\s+contract)\s+(?P<name>\w+)(?:\s+is\s+(?P<inheritance>[^{]+))?\s*\{"
            ).unwrap(),
            function_pattern: Regex::new(
                r"function\s+(?P<name>\w+)\s*\((?P<params>[^)]*)\)\s*(?P<modifiers>[^{;]*)(?:\{|;)"
            ).unwrap(),
            state_var_pattern: Regex::new(
                r"(?P<type>mapping\([^)]+\)|\w+(?:\[\])?)(?:\s+(?P<visibility>public|private|internal|external))?(?:\s+(?P<mutability>immutable|constant))?\s+(?P<name>\w+)(?:\s*=\s*(?P<value>[^;]+))?;"
            ).unwrap(),
            // The target may be a cast rather than a plain identifier:
            // `payable(msg.sender).call{value: v}("")` and `address(t).call(data)` have no
            // `\w` immediately before the `.`, so requiring one made the two most common
            // shapes of a low-level call invisible to the CFG and the taint analysis.
            external_call_pattern: Regex::new(
                r"(?P<target>[A-Za-z_][\w.\[\]]*\s*\([^()]*\)|[A-Za-z_][\w.\[\]]*)\s*\.\s*(?P<method>call|delegatecall|staticcall|transfer|send)\s*(?:\{[^}]*\})?\s*\("
            ).unwrap(),
            require_pattern: Regex::new(
                r"require\s*\(\s*(?P<condition>[^,)]+)(?:,\s*(?P<message>[^)]+))?\s*\)"
            ).unwrap(),
            emit_pattern: Regex::new(
                r"emit\s+(?P<event>\w+)\s*\((?P<args>[^)]*)\)"
            ).unwrap(),
            // Struct fields and nested indexes are state writes too:
            // `s.balance = x`, `m[a][b] += y`.
            assignment_pattern: Regex::new(
                r"(?P<target>[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])*)\s*(?P<op>[+\-*/%|&^]?=)\s*(?P<value>[^;]+)"
            ).unwrap(),
            mutation_pattern: Regex::new(
                r"(?:\bdelete\s+(?P<deleted>[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])*)|(?P<pre>[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])*)\s*(?:\+\+|--)|(?:\+\+|--)\s*(?P<post>[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])*)|(?P<pushed>[A-Za-z_]\w*(?:\.\w+|\[[^\]]*\])*)\s*\.\s*(?:push|pop)\s*\()"
            ).unwrap(),
        }
    }

    /// Parse a Solidity source file into an AST
    pub fn parse(&self, content: &str) -> SolidityAST {
        SolidityAST {
            contracts: self.parse_contracts(content),
        }
    }

    fn parse_contracts(&self, content: &str) -> Vec<ContractDefinition> {
        let mut contracts = Vec::new();

        // Newline offsets are collected once per file; every line-number lookup below is
        // then a binary search instead of a re-count from the start of the text.
        let line_index = LineIndex::new(content);

        // Comments and string literals blanked out (same byte length), so that braces and
        // `contract Foo {` text inside them cannot open, close or fake a contract.
        let masked = mask_comments_and_strings(content);

        for captures in self.contract_pattern.captures_iter(content) {
            let Some(whole) = captures.get(0) else {
                continue;
            };
            let match_start = whole.start();
            // A declaration that only exists inside a comment or string is not code.
            if masked[match_start] != content.as_bytes()[match_start] {
                continue;
            }
            let start_line = line_index.newlines_before(match_start) + 1;
            // The pattern ends with the contract's opening `{`. The contract is the text up
            // to the matching `}`. It used to be "everything to the end of the file", which
            // attributed every later contract's functions and state variables to this one
            // as well and made parsing quadratic in the number of contracts per file.
            let open_brace = whole.end() - 1;
            let contract_end = matching_brace_end(&masked, open_brace).unwrap_or(content.len());
            let contract_content = &content[match_start..contract_end];

            contracts.push(ContractDefinition {
                state_variables: self.parse_state_variables(contract_content),
                functions: self.parse_functions(
                    contract_content,
                    start_line,
                    &line_index,
                    match_start,
                ),
            });
        }

        contracts
    }

    fn parse_state_variables(&self, content: &str) -> Vec<StateVariable> {
        let mut variables = Vec::new();

        for captures in self.state_var_pattern.captures_iter(content) {
            let name = captures
                .name("name")
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            let visibility = match captures.name("visibility").map(|m| m.as_str()) {
                Some("public") => Visibility::Public,
                Some("private") => Visibility::Private,
                Some("external") => Visibility::External,
                _ => Visibility::Internal,
            };

            variables.push(StateVariable { name, visibility });
        }

        variables
    }

    /// `content` is the slice of the file starting at byte `content_offset`; `line_index`
    /// indexes the whole file.
    fn parse_functions(
        &self,
        content: &str,
        base_line: usize,
        line_index: &LineIndex,
        content_offset: usize,
    ) -> Vec<FunctionDefinition> {
        let mut functions = Vec::new();
        // Masked once per contract and shared by every body extraction below: masking per
        // function would be quadratic in the size of the contract.
        let masked = mask_comments_and_strings(content);

        // Also check for constructor, fallback, and receive
        let special_patterns: [(&Regex, &str); 3] = [
            (&CONSTRUCTOR_DEF_RE, "constructor"),
            (&FALLBACK_DEF_RE, "fallback"),
            (&RECEIVE_DEF_RE, "receive"),
        ];

        for (pattern, name) in special_patterns {
            for captures in pattern.captures_iter(content) {
                let match_start = captures.get(0).map(|m| m.start()).unwrap_or(0);

                let parameters = captures
                    .name("params")
                    .map(|m| self.parse_parameters(m.as_str()))
                    .unwrap_or_default();

                let body = self.extract_function_body(
                    content,
                    &masked,
                    match_start,
                    base_line,
                    line_index,
                    content_offset,
                );

                functions.push(FunctionDefinition {
                    name: name.to_string(),
                    parameters,
                    body,
                });
            }
        }

        // Regular functions
        for captures in self.function_pattern.captures_iter(content) {
            let name = captures
                .name("name")
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            let params_str = captures.name("params").map(|m| m.as_str()).unwrap_or("");

            let match_start = captures.get(0).map(|m| m.start()).unwrap_or(0);

            let parameters = self.parse_parameters(params_str);
            let body = self.extract_function_body(
                content,
                &masked,
                match_start,
                base_line,
                line_index,
                content_offset,
            );

            functions.push(FunctionDefinition {
                name,
                parameters,
                body,
            });
        }

        functions
    }

    fn parse_parameters(&self, params_str: &str) -> Vec<Parameter> {
        let mut parameters = Vec::new();

        if params_str.trim().is_empty() {
            return parameters;
        }

        for param in params_str.split(',') {
            let parts: Vec<&str> = param.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }

            let name = parts
                .last()
                .filter(|&&n| n != "memory" && n != "storage" && n != "calldata")
                .map(|&s| s.to_string())
                .unwrap_or_default();

            parameters.push(Parameter { name });
        }

        parameters
    }

    fn extract_function_body(
        &self,
        content: &str,
        masked: &[u8],
        start: usize,
        base_line: usize,
        line_index: &LineIndex,
        content_offset: usize,
    ) -> Option<FunctionBody> {
        // Braces are matched on the MASKED text (comments and string contents blanked, byte
        // offsets preserved). On the raw text a single `}` in a comment -- `// ends here }`
        // -- closed the body early, and every statement after it, including the state write
        // that makes a CEI violation, vanished from the CFG.
        let brace_start = masked[start..].iter().position(|&b| b == b'{')?;
        let body_start = start + brace_start + 1;

        // Find matching closing brace
        let mut brace_count = 1;
        let mut body_end = body_start;

        for (i, c) in masked[body_start..].iter().enumerate() {
            match c {
                b'{' => brace_count += 1,
                b'}' => {
                    brace_count -= 1;
                    if brace_count == 0 {
                        body_end = body_start + i;
                        break;
                    }
                }
                _ => {}
            }
        }

        let raw_content = &content[body_start..body_end];
        // Compute file-level line number for the body start:
        // base_line is the contract's start line (1-based), plus newlines from
        // the contract start to the body opening brace.
        // (Newlines in `content[..body_start]`, looked up instead of re-counted.)
        let body_base_line = base_line
            + (line_index.newlines_before(content_offset + body_start)
                - line_index.newlines_before(content_offset));

        Some(FunctionBody {
            declared_locals: collect_declared_locals(raw_content),
            statements: self.parse_statements(raw_content, body_base_line),
        })
    }

    /// Split a function body into a flat list of statements, one per source line.
    ///
    /// This is a line-oriented regex scan, not a recursive-descent parse: braces are
    /// ignored, so `if`/`for`/`while`/`try` headers fall through to
    /// `Statement::Expression` and the statements inside their blocks are emitted as
    /// ordinary siblings. Nothing here ever produces a nested statement list, so
    /// downstream consumers see straight-line code only.
    fn parse_statements(&self, content: &str, base_line: usize) -> Vec<Statement> {
        let mut statements = Vec::new();

        for (line_idx, line) in content.lines().enumerate() {
            // `content` starts right after the body's `{`, so index 0 is the rest of the
            // brace line itself: `base_line` is already that line's 1-based number.
            let line_num = base_line + line_idx;
            let trimmed = line.trim();

            // Skip empty lines and comments
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("*") {
                continue;
            }

            // External calls
            if let Some(captures) = self.external_call_pattern.captures(trimmed) {
                let target = captures
                    .name("target")
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
                let method = captures.name("method").map(|m| m.as_str()).unwrap_or("");
                let value_transfer = method == "call" && trimmed.contains("value:");

                statements.push(Statement::ExternalCall {
                    target,
                    function: method.to_string(),
                    value_transfer,
                    line: line_num,
                });
            }
            // Require statements
            else if let Some(captures) = self.require_pattern.captures(trimmed) {
                let condition = captures
                    .name("condition")
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();

                statements.push(Statement::Require {
                    condition,
                    line: line_num,
                });
            }
            // Emit statements
            else if self.emit_pattern.is_match(trimmed) {
                statements.push(Statement::Emit { line: line_num });
            }
            // Return statements
            else if trimmed.starts_with("return") {
                statements.push(Statement::Return { line: line_num });
            }
            // Revert statements
            else if trimmed.starts_with("revert") {
                statements.push(Statement::Revert { line: line_num });
            }
            // Assembly blocks
            else if trimmed.starts_with("assembly") {
                statements.push(Statement::Assembly {
                    content: trimmed.to_string(),
                    line: line_num,
                });
            }
            // Unchecked blocks
            else if trimmed.starts_with("unchecked") {
                statements.push(Statement::UncheckedBlock {
                    statements: vec![],
                    line: line_num,
                });
            }
            // Mutations that are not assignments: `delete x;`, `x++;`, `a.push(v);`.
            else if let Some(captures) = self.mutation_pattern.captures(trimmed) {
                let target = ["deleted", "pre", "post", "pushed"]
                    .iter()
                    .find_map(|n| captures.name(n))
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
                statements.push(Statement::Assignment {
                    target,
                    value: String::new(),
                    declares_local: false,
                    line: line_num,
                });
            }
            // Assignments
            else if let Some(captures) = self.assignment_pattern.captures(trimmed) {
                let target = captures
                    .name("target")
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
                let value = captures
                    .name("value")
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();

                statements.push(Statement::Assignment {
                    target,
                    value,
                    declares_local: declares_local(trimmed),
                    line: line_num,
                });
            }
            // Generic expressions
            else if !trimmed.starts_with('{') && !trimmed.starts_with('}') {
                statements.push(Statement::Expression { line: line_num });
            }
        }

        statements
    }
}

/// Every name declared in a function body (see [`FunctionBody::declared_locals`]).
fn collect_declared_locals(body: &str) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for line in body.lines() {
        let stmt = line.trim();
        // Tuple declaration: each component that names a type declares a local.
        if stmt.starts_with('(') {
            if let Some(close) = stmt.find(')') {
                for part in stmt[1..close].split(',') {
                    let words: Vec<&str> = part.split_whitespace().collect();
                    if words.len() >= 2 {
                        out.insert(words[words.len() - 1].to_string());
                    }
                }
            }
            continue;
        }
        if !declares_local(stmt) {
            continue;
        }
        // `<type> <name>` possibly followed by a location keyword: the name is the last
        // word before the `=` or the `;`.
        let head = &stmt[..stmt.find('=').unwrap_or(stmt.len())];
        if let Some(name) = head.trim_end_matches(';').split_whitespace().next_back() {
            out.insert(name.to_string());
        }
    }
    out
}

/// Does this statement DECLARE its target rather than assign to existing state?
///
/// A declaration begins with a type: an elementary type, a `mapping`, a user-defined name
/// followed by a location keyword, or a tuple destructuring (`(bool ok, bytes memory d) =`).
fn declares_local(stmt: &str) -> bool {
    let head = stmt.trim_start();
    if head.starts_with('(') {
        // `(bool ok, ) = target.call(...)` declares locals; `(a, b) = (b, a)` does not, but
        // a tuple swap of state is rare enough that the safe direction is "declaration".
        return head[..head.find('=').unwrap_or(head.len())].contains(' ');
    }
    let first: String = head
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '[' || *c == ']')
        .collect();
    let rest = head[first.len()..].trim_start();
    // A second identifier before the `=` means `<type> <name> =`.
    let declares_named = rest
        .chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_');
    if !declares_named {
        return false;
    }
    let base = first.trim_end_matches("[]");
    base == "mapping"
        || base == "bool"
        || base == "address"
        || base == "string"
        || base == "bytes"
        || base.starts_with("uint")
        || base.starts_with("int")
        || base.starts_with("bytes")
        || rest.starts_with("memory")
        || rest.starts_with("storage")
        || rest.starts_with("calldata")
        // `MyStruct s = ...` / `IERC20 token = ...`: a capitalised type name.
        || base.chars().next().is_some_and(|c| c.is_uppercase())
}

/// Copy of `content` as bytes with every comment and string literal replaced by spaces
/// (newlines are kept), so byte offsets and line structure are unchanged.
fn mask_comments_and_strings(content: &str) -> Vec<u8> {
    let mut out = content.as_bytes().to_vec();
    let len = out.len();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for b in &mut out[from..to] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    };
    let mut i = 0;
    while i < len {
        match out[i] {
            b'/' if i + 1 < len && out[i + 1] == b'/' => {
                let end = out[i..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(len, |p| i + p);
                blank(&mut out, i, end);
                i = end;
            }
            b'/' if i + 1 < len && out[i + 1] == b'*' => {
                let end = out[i + 2..]
                    .windows(2)
                    .position(|w| w == b"*/")
                    .map_or(len, |p| i + 2 + p + 2);
                blank(&mut out, i, end);
                i = end;
            }
            quote @ (b'"' | b'\'') => {
                let mut j = i + 1;
                // String literals cannot span lines; an unterminated one ends at the newline.
                while j < len && out[j] != quote && out[j] != b'\n' {
                    j += if out[j] == b'\\' { 2 } else { 1 };
                }
                let end = (j + 1).min(len);
                blank(&mut out, i, end);
                i = end;
            }
            _ => i += 1,
        }
    }
    out
}

/// Offset one past the `}` that closes the `{` at `open_brace`, scanning masked text.
/// `None` when the braces never balance (truncated source).
fn matching_brace_end(masked: &[u8], open_brace: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, &b) in masked.iter().enumerate().skip(open_brace) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Byte offsets of every `\n` in a text, for O(log n) line-number lookups.
struct LineIndex {
    newline_offsets: Vec<usize>,
}

impl LineIndex {
    fn new(text: &str) -> Self {
        Self {
            newline_offsets: text
                .bytes()
                .enumerate()
                .filter(|&(_, b)| b == b'\n')
                .map(|(i, _)| i)
                .collect(),
        }
    }

    /// Number of `\n` bytes in `text[..offset]`.
    fn newlines_before(&self, offset: usize) -> usize {
        self.newline_offsets.partition_point(|&nl| nl < offset)
    }
}

impl Default for ASTParser {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function_names(contract: &ContractDefinition) -> Vec<&str> {
        contract.functions.iter().map(|f| f.name.as_str()).collect()
    }

    #[test]
    fn functions_and_state_belong_to_their_own_contract_only() {
        let src = "pragma solidity ^0.8.20;\n\
                   contract A {\n    uint256 public a;\n    function fa() external { a = 1; }\n}\n\
                   contract B {\n    uint256 public b;\n    constructor() {}\n    function fb() external { b = 2; }\n}\n";
        let ast = ASTParser::new().parse(src);
        assert_eq!(ast.contracts.len(), 2);
        assert_eq!(function_names(&ast.contracts[0]), ["fa"]);
        assert_eq!(function_names(&ast.contracts[1]), ["constructor", "fb"]);
        let vars = |c: &ContractDefinition| -> Vec<String> {
            c.state_variables.iter().map(|v| v.name.clone()).collect()
        };
        assert!(vars(&ast.contracts[0]).contains(&"a".to_string()));
        assert!(!vars(&ast.contracts[0]).contains(&"b".to_string()));
        assert!(vars(&ast.contracts[1]).contains(&"b".to_string()));
    }

    #[test]
    fn braces_in_comments_and_strings_do_not_end_a_contract() {
        let src = "contract A {\n    // stray } brace\n    string s = \"}}}\";\n    /* } */\n    function fa() external { x = 1; }\n}\n\
                   // contract Ghost {\ncontract B { function fb() external {} }\n";
        let ast = ASTParser::new().parse(src);
        assert_eq!(
            ast.contracts.len(),
            2,
            "commented-out declaration is not a contract"
        );
        assert_eq!(function_names(&ast.contracts[0]), ["fa"]);
        assert_eq!(function_names(&ast.contracts[1]), ["fb"]);
    }

    #[test]
    fn statement_lines_are_real_source_lines() {
        // A statement's line is its 1-based source line (it used to come out one too
        // high, so CFG/taint findings pointed at the line after the external call).
        let src = "\n\ncontract A {\n    function f() external {\n        x = 1;\n        y = 2;\n    }\n}\n";
        let ast = ASTParser::new().parse(src);
        let body = ast.contracts[0].functions[0].body.as_ref().unwrap();
        let lines: Vec<usize> = body
            .statements
            .iter()
            .map(|s| match s {
                Statement::Assignment { line, .. } => *line,
                _ => 0,
            })
            .collect();
        let brace_line = 4; // 1-based line of `function f() external {`
        assert_eq!(lines, [brace_line + 1, brace_line + 2]);
    }

    #[test]
    fn unterminated_contract_still_parses_to_end_of_file() {
        let src = "contract A {\n    function fa() external { x = 1; }\n";
        let ast = ASTParser::new().parse(src);
        assert_eq!(function_names(&ast.contracts[0]), ["fa"]);
    }

    #[test]
    fn many_contracts_parse_in_linear_time() {
        let mut src = String::from("pragma solidity ^0.8.20;\n");
        for i in 0..3000 {
            src.push_str(&format!(
                "contract C{i} {{ function f{i}() external {{}} }}\n"
            ));
        }
        let started = std::time::Instant::now();
        let ast = ASTParser::new().parse(&src);
        assert_eq!(ast.contracts.len(), 3000);
        assert!(ast.contracts.iter().all(|c| c.functions.len() == 1));
        // The quadratic version needed minutes here even in release builds.
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }
}
