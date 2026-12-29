//! Bounded local flow evidence. This is deliberately smaller than a Solidity
//! compiler: unsupported syntax loses proof, rather than proving authorization.
use super::{compact, Source};
use crate::detections_2026::{has_word, match_delim, modifier_names, split_params, Func};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

static IDENT: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z_$][\w$]*").unwrap());
static ASSIGN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?s)^\s*(?:(?:address(?:\s+payable)?|bytes\d*|string|bool|u?int\d*)(?:\s+(?:memory|calldata))?\s+)?([A-Za-z_$][\w$]*)\s*=\s*([^=].*);?$").unwrap()
});
static ADDRESS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\baddress\s+(?:(?:public|private|internal|immutable|constant|payable)\s+)*([A-Za-z_$][\w$]*)\s*(?:;|=)").unwrap()
});
static MODIFIER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\bmodifier\s+([A-Za-z_$][\w$]*)\s*(?:\(([^)]*)\))?[^;{}]*\{").unwrap()
});
static GETTER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*return\s+([A-Za-z_$][\w$]*)\s*;\s*$").unwrap());

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum Value {
    Caller,
    Input(String),
    Authority(String),
    Fixed(String),
}

impl Value {
    pub(super) fn user_controlled(&self) -> bool {
        matches!(self, Self::Input(_) | Self::Caller)
    }
}

#[derive(Clone)]
pub(super) struct Facts {
    values: HashMap<String, Value>,
    owners: HashSet<Value>,
    pub(super) privileged: bool,
    pub(super) reachable: bool,
}

impl Facts {
    fn initial(src: &Source<'_>, func: &Func) -> Self {
        let mut values = HashMap::new();
        for c in ADDRESS.captures_iter(&src.code) {
            let off = c.get(0).unwrap().start();
            if !src
                .funcs()
                .iter()
                .any(|f| f.body_off <= off && off < f.body_off + f.body.len())
            {
                values.insert(c[1].to_string(), Value::Authority(c[1].to_string()));
            }
        }
        let mut getters = HashSet::new();
        for getter in src
            .funcs()
            .iter()
            .filter(|f| f.params.trim().is_empty() && has_word(&f.header, "view"))
        {
            if !getters.insert(&getter.name) {
                continue;
            }
            if let Some(c) = GETTER.captures(&getter.body) {
                if let Some(value @ Value::Authority(_)) = values.get(&c[1]).cloned() {
                    values.insert(format!("{}()", getter.name), value);
                }
            }
        }
        for name in param_names(&func.params) {
            values.remove(&format!("{name}()"));
            values.insert(name.clone(), Value::Input(name));
        }
        Self {
            values,
            owners: HashSet::new(),
            privileged: false,
            reachable: true,
        }
    }

    pub(super) fn value(&self, expr: &str) -> Value {
        if expr.len() > 4096 {
            return Value::Input(format!(
                "complex:{}",
                blake3::hash(expr.as_bytes()).to_hex()
            ));
        }
        let expr = compact(expr);
        let expr = unparen(&expr);
        if matches!(expr, "msg.sender" | "_msgSender()") {
            return Value::Caller;
        }
        if let Some(value) = self.values.get(expr) {
            return value.clone();
        }
        // Address casts preserve identity, including payable(msg.sender).
        for cast in ["address", "payable"] {
            if let Some(inner) = expr
                .strip_prefix(cast)
                .and_then(|s| s.strip_prefix('('))
                .and_then(|s| s.strip_suffix(')'))
            {
                return self.value(inner);
            }
        }
        // Typed encoding fixes the action's selector. Dynamic selectors/signatures
        // remain caller-controlled; ordinary dynamic arguments are not raw calldata.
        for encoder in [
            "abi.encodeCall(",
            "abi.encodeWithSelector(",
            "abi.encodeWithSignature(",
        ] {
            if let Some(inner) = expr.strip_prefix(encoder).and_then(|s| s.strip_suffix(')')) {
                let first = split_params(inner).first().copied().unwrap_or("");
                return if matches!(self.value(first), Value::Input(_)) {
                    Value::Input(expr.to_string())
                } else {
                    Value::Fixed(expr.to_string())
                };
            }
        }
        if IDENT
            .find_iter(expr)
            .any(|m| matches!(self.values.get(m.as_str()), Some(Value::Input(_))))
        {
            Value::Input(expr.to_string())
        } else {
            Value::Fixed(expr.to_string())
        }
    }

    pub(super) fn authorizes(&self, owner: &Value) -> bool {
        !self.reachable || self.privileged || *owner == Value::Caller || self.owners.contains(owner)
    }

    fn assume(&mut self, expression: &str, truth: bool) {
        if expression.len() > 4096
            || expression
                .bytes()
                .filter(|b| matches!(b, b'!' | b'&' | b'|'))
                .count()
                > 96
        {
            return;
        }
        let expression = compact(expression);
        let expression = unparen(&expression);
        if let Some((a, b)) = split_operator(expression, "||") {
            if !truth {
                self.assume(a, false);
                self.assume(b, false);
            } else {
                let mut left = self.clone();
                left.assume(a, true);
                let mut right = self.clone();
                right.assume(b, true);
                *self = merge(left, right, "condition");
            }
        } else if let Some((a, b)) = split_operator(expression, "&&") {
            if truth {
                self.assume(a, true);
                self.assume(b, true);
            } else {
                let mut left = self.clone();
                left.assume(a, false);
                let mut right = self.clone();
                right.assume(b, false);
                *self = merge(left, right, "condition");
            }
        } else if let Some(rest) = expression.strip_prefix('!') {
            self.assume(rest, !truth);
        } else {
            let equality = split_operator(expression, if truth { "==" } else { "!=" });
            if let Some((a, b)) = equality {
                let a = self.value(a);
                let b = self.value(b);
                let other = if a == Value::Caller {
                    Some(b)
                } else if b == Value::Caller {
                    Some(a)
                } else {
                    None
                };
                if let Some(other) = other {
                    if matches!(other, Value::Authority(_)) {
                        self.privileged = true;
                    }
                    self.owners.insert(other);
                }
            }
        }
    }
}

fn merge(a: Facts, b: Facts, site: &str) -> Facts {
    if !a.reachable {
        return b;
    }
    if !b.reachable {
        return a;
    }
    let mut values = a.values.clone();
    for (key, value) in &b.values {
        if values.get(key) != Some(value) {
            // A changed value must not inherit the earlier value's authorization.
            values.insert(key.clone(), Value::Input(format!("branch:{site}:{key}")));
        }
    }
    for key in a.values.keys().filter(|k| !b.values.contains_key(*k)) {
        values.insert(key.clone(), Value::Input(format!("branch:{site}:{key}")));
    }
    Facts {
        values,
        owners: a.owners.intersection(&b.owners).cloned().collect(),
        privileged: a.privileged && b.privileged,
        reachable: true,
    }
}

fn unparen(mut text: &str) -> &str {
    while text.starts_with('(')
        && match_delim(text.as_bytes(), 0, b'(', b')') == Some(text.len() - 1)
    {
        text = &text[1..text.len() - 1];
    }
    text
}

fn split_operator<'a>(text: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0i32;
    for (i, byte) in text.bytes().enumerate() {
        match byte {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ => {}
        }
        if depth == 0 && text.as_bytes()[i..].starts_with(op.as_bytes()) {
            return Some((&text[..i], &text[i + op.len()..]));
        }
    }
    None
}

fn param_names(params: &str) -> Vec<String> {
    split_params(params)
        .iter()
        .filter_map(|p| p.split_whitespace().last().map(str::to_string))
        .collect()
}

#[derive(Clone)]
pub(super) struct Statement {
    pub(super) span: Range<usize>,
    kind: Kind,
}
#[derive(Clone)]
enum Kind {
    Simple,
    Block(Vec<Statement>),
    If(Range<usize>, Vec<Statement>, Vec<Statement>),
    Opaque,
}

fn ws(bytes: &[u8], mut i: usize) -> usize {
    while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// Balanced statements, including unbraced if/else. Calls with `{value: ...}`
/// remain one statement. Loops/assembly/try are intentionally opaque.
pub(super) fn statements(code: &str) -> Vec<Statement> {
    parse_block(code, 0, code.len(), 0)
}
fn parse_block(code: &str, mut i: usize, end: usize, depth: usize) -> Vec<Statement> {
    let mut out = Vec::new();
    while ws(code.as_bytes(), i) < end && out.len() < 4096 {
        let Some(s) = parse_one(code, ws(code.as_bytes(), i), end, depth) else {
            break;
        };
        if s.span.end <= i {
            break;
        }
        i = s.span.end;
        out.push(s);
    }
    if i < end && !code[i..end].trim().is_empty() {
        out.push(Statement {
            span: i..end,
            kind: Kind::Opaque,
        });
    }
    out
}

fn parse_one(code: &str, start: usize, end: usize, depth: usize) -> Option<Statement> {
    let bytes = code.as_bytes();
    if depth > 48 {
        return Some(Statement {
            span: start..end,
            kind: Kind::Opaque,
        });
    }
    if bytes.get(start) == Some(&b'{') {
        let close = match_delim(bytes, start, b'{', b'}')?;
        return Some(Statement {
            span: start..close + 1,
            kind: Kind::Block(parse_block(code, start + 1, close, depth + 1)),
        });
    }
    let keyword = IDENT
        .find(&code[start..end])
        .filter(|m| m.start() == 0)
        .map(|m| m.as_str())
        .unwrap_or("");
    if keyword == "if" {
        let open = ws(bytes, start + 2);
        if bytes.get(open) != Some(&b'(') {
            return None;
        }
        let close = match_delim(bytes, open, b'(', b')')?;
        let yes = parse_one(code, ws(bytes, close + 1), end, depth + 1)?;
        let mut stop = yes.span.end;
        let mut no = Vec::new();
        let next = ws(bytes, stop);
        if code[next..end].starts_with("else")
            && !bytes
                .get(next + 4)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            let other = parse_one(code, ws(bytes, next + 4), end, depth + 1)?;
            stop = other.span.end;
            no.push(other);
        }
        return Some(Statement {
            span: start..stop,
            kind: Kind::If(open + 1..close, vec![yes], no),
        });
    }
    let opaque = matches!(
        keyword,
        "for" | "while" | "do" | "assembly" | "try" | "unchecked"
    );
    let mut i = start;
    while i < end {
        match bytes[i] {
            b'(' | b'[' | b'{' => {
                let close_byte = match bytes[i] {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                let close = match_delim(bytes, i, bytes[i], close_byte)?;
                if opaque && bytes[i] == b'{' {
                    return Some(Statement {
                        span: start..close + 1,
                        kind: Kind::Opaque,
                    });
                }
                i = close + 1;
            }
            b';' => {
                return Some(Statement {
                    span: start..i + 1,
                    kind: if opaque { Kind::Opaque } else { Kind::Simple },
                })
            }
            _ => i += 1,
        }
    }
    Some(Statement {
        span: start..end,
        kind: Kind::Opaque,
    })
}

pub(super) fn before(src: &Source<'_>, func: &Func, offset: usize) -> Facts {
    before_with(src, func, offset, None)
}

pub(super) fn for_call(src: &Source<'_>, parent: &Facts, func: &Func, args: &[&str]) -> Facts {
    let mut seed = Facts::initial(src, func);
    seed.owners = parent.owners.clone();
    seed.privileged = parent.privileged;
    seed.reachable = parent.reachable;
    for (name, arg) in param_names(&func.params).iter().zip(args) {
        seed.values.insert(name.clone(), parent.value(arg));
    }
    seed
}

pub(super) fn before_with(
    src: &Source<'_>,
    func: &Func,
    offset: usize,
    seed: Option<Facts>,
) -> Facts {
    let mut facts = seed.unwrap_or_else(|| Facts::initial(src, func));
    for name in modifier_names(&func.header) {
        if let Some(c) = MODIFIER.captures_iter(&src.code).find(|c| c[1] == name) {
            let open = c.get(0).unwrap().end() - 1;
            let Some(close) = match_delim(src.code.as_bytes(), open, b'{', b'}') else {
                continue;
            };
            let body = &src.code[open + 1..close];
            let placeholders: Vec<_> = IDENT
                .find_iter(body)
                .filter(|m| m.as_str() == "_")
                .collect();
            if placeholders.len() != 1 {
                continue;
            }
            let args = call_args(&func.header, &name).unwrap_or_default();
            let child = bind(&facts, c.get(2).map_or("", |m| m.as_str()), &args);
            let child = walk(
                src,
                body,
                &statements(body),
                child,
                Some(placeholders[0].start()),
                1,
            );
            facts.owners.extend(child.owners);
            facts.privileged |= child.privileged;
        } else if [
            "onlyOwner",
            "onlyAdmin",
            "onlyRole",
            "requiresAuth",
            "restricted",
        ]
        .contains(&name.as_str())
        {
            // Existing convention for unresolved imported access modifiers.
            facts.privileged = true;
        }
    }
    walk(
        src,
        &func.body,
        &statements(&func.body),
        facts,
        Some(offset),
        0,
    )
}

fn bind(parent: &Facts, params: &str, args: &[&str]) -> Facts {
    let mut child = parent.clone();
    for (name, arg) in param_names(params).iter().zip(args) {
        child.values.insert(name.clone(), parent.value(arg));
    }
    child
}

fn call_args<'a>(text: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let at = IDENT.find_iter(text).find(|m| m.as_str() == name)?.end();
    let open = ws(text.as_bytes(), at);
    if text.as_bytes().get(open) != Some(&b'(') {
        return Some(Vec::new());
    }
    let close = match_delim(text.as_bytes(), open, b'(', b')')?;
    Some(split_params(&text[open + 1..close]))
}

fn walk(
    src: &Source<'_>,
    code: &str,
    stmts: &[Statement],
    mut facts: Facts,
    target: Option<usize>,
    depth: usize,
) -> Facts {
    for stmt in stmts {
        if !facts.reachable || target.is_some_and(|t| t < stmt.span.start) {
            break;
        }
        let inside = target.is_some_and(|t| stmt.span.contains(&t));
        match &stmt.kind {
            Kind::Simple => {
                if inside {
                    return facts;
                }
                process(src, &code[stmt.span.clone()], &mut facts, depth);
            }
            Kind::Block(body) => {
                facts = walk(src, code, body, facts, target, depth);
                if inside {
                    return facts;
                }
            }
            Kind::If(condition, yes, no) => {
                if target.is_some_and(|t| condition.contains(&t)) {
                    return facts;
                }
                let mut a = facts.clone();
                a.assume(&code[condition.clone()], true);
                let mut b = facts.clone();
                b.assume(&code[condition.clone()], false);
                if inside {
                    if yes
                        .iter()
                        .any(|s| target.is_some_and(|t| s.span.contains(&t)))
                    {
                        return walk(src, code, yes, a, target, depth);
                    }
                    return walk(src, code, no, b, target, depth);
                }
                facts = merge(
                    walk(src, code, yes, a, None, depth),
                    walk(src, code, no, b, None, depth),
                    &format!(
                        "{}:{}",
                        blake3::hash(code.as_bytes()).to_hex(),
                        stmt.span.start
                    ),
                );
            }
            Kind::Opaque => {
                // No control-flow proof for assembly/loops/try: invalidate local
                // assumptions. Keep parameters tainted so unsupported code is visible.
                facts.owners.clear();
                facts.privileged = false;
                for (name, value) in &mut facts.values {
                    *value = Value::Input(format!("opaque:{name}"));
                }
                if inside {
                    return facts;
                }
            }
        }
    }
    facts
}

fn process(src: &Source<'_>, text: &str, facts: &mut Facts, depth: usize) {
    let text = text.trim().trim_end_matches(';').trim();
    for name in ["require", "assert"] {
        if text.starts_with(name) && IDENT.find(text).is_some_and(|m| m.as_str() == name) {
            if let Some(args) = call_args(text, name) {
                if let Some(condition) = args.first() {
                    facts.assume(condition, true);
                }
            }
            return;
        }
    }
    if IDENT
        .find(text)
        .is_some_and(|m| m.start() == 0 && matches!(m.as_str(), "return" | "revert"))
    {
        facts.reachable = false;
        return;
    }
    if let Some(c) = ASSIGN.captures(text) {
        facts.values.insert(c[1].to_string(), facts.value(&c[2]));
        return;
    }
    if depth >= 3 {
        return;
    }
    let Some(name) = IDENT.find(text).filter(|m| m.start() == 0) else {
        return;
    };
    // Internal calls only, never token.check(...) or other member calls.
    if !text[name.end()..].trim_start().starts_with('(') {
        return;
    }
    let Some(args) = call_args(text, name.as_str()) else {
        return;
    };
    let matches: Vec<_> = src
        .funcs()
        .iter()
        .filter(|f| f.name == name.as_str() && split_params(&f.params).len() == args.len())
        .collect();
    if matches.len() != 1 {
        return;
    } // overload ambiguity cannot prove a guard
    let func = matches[0];
    if has_word(&func.header, "external") {
        return;
    }
    if !has_word(&func.header, "view") && !has_word(&func.header, "pure") {
        // A mutating helper can change the authority read by a later check.
        // Do not borrow an old storage identity as proof of that later check.
        for (name, value) in &mut facts.values {
            if matches!(value, Value::Authority(_)) {
                *value = Value::Input(format!("after-helper:{name}"));
            }
        }
        return;
    }
    // A normal return in a guard helper may bypass later checks. This limited
    // summary only proves guards in helpers without successful early exits.
    if has_word(&func.body, "return") {
        return;
    }
    let child = bind(facts, &func.params, &args);
    let child = walk(
        src,
        &func.body,
        &statements(&func.body),
        child,
        None,
        depth + 1,
    );
    // A helper may return normally: its return exits that helper, not its caller.
    // Only fall-through guards are exported; early returns cannot prove a guard.
    if child.reachable {
        facts.owners.extend(child.owners);
        facts.privileged |= child.privileged;
    }
}
