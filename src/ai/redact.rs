//! Secret redaction applied to every byte of source before it leaves the process.
//!
//! `.sol` files and the fixtures next to them routinely carry deployment private keys,
//! mnemonics and API tokens. The AI layer strips them *before* the prompt is built, so
//! a secret can never reach a remote provider even if the user did not notice it.
//!
//! The redaction is deliberately aggressive: it will occasionally blank a `bytes32`
//! storage-slot constant that merely looks like a 64-hex private key. Losing a constant
//! costs nothing for review quality; leaking a key is unrecoverable.

use once_cell::sync::Lazy;
use regex::Regex;

/// A single class of secret that was found and removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecretKind {
    /// 64 hex characters: an secp256k1 private key (or a look-alike constant).
    Hex64,
    /// A BIP-39 style seed phrase in a string literal.
    Mnemonic,
    /// A provider API token (Anthropic, OpenAI, AWS, GitHub, ...).
    ApiKey,
    /// A `key = "..."` / `password: '...'` style assignment.
    Assignment,
    /// A bearer token, JWT, or a URL carrying a credential query parameter.
    Credential,
    /// A PEM private-key block.
    PemBlock,
    /// A filesystem path under the user's home directory.
    HomePath,
}

impl SecretKind {
    /// Placeholder substituted into the outgoing text.
    fn placeholder(self) -> &'static str {
        match self {
            SecretKind::Hex64 => "0x<REDACTED_HEX64>",
            SecretKind::Mnemonic => "\"<REDACTED_MNEMONIC>\"",
            SecretKind::ApiKey => "<REDACTED_API_KEY>",
            SecretKind::Assignment => "<REDACTED_SECRET>",
            SecretKind::Credential => "<REDACTED_CREDENTIAL>",
            SecretKind::PemBlock => "<REDACTED_PEM_BLOCK>",
            SecretKind::HomePath => "<HOME>",
        }
    }

    /// Label used in the scan report.
    pub fn label(self) -> &'static str {
        match self {
            SecretKind::Hex64 => "private-key-shaped 64-hex literal",
            SecretKind::Mnemonic => "seed phrase",
            SecretKind::ApiKey => "API token",
            SecretKind::Assignment => "secret assignment",
            SecretKind::Credential => "bearer token, JWT or credentialed URL",
            SecretKind::PemBlock => "PEM private key block",
            SecretKind::HomePath => "home-directory path",
        }
    }
}

/// Result of scrubbing a chunk of source.
#[derive(Debug, Clone, PartialEq)]
pub struct Redacted {
    /// The text that is safe to transmit.
    pub text: String,
    /// Which classes of secret were removed, deduplicated and sorted.
    pub kinds: Vec<SecretKind>,
    /// How many individual substitutions were made.
    pub count: usize,
}

static HEX64: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b(?:0x)?[0-9a-f]{64}\b").expect("HEX64 regex"));

// 12+ lowercase words separated by single spaces inside a quoted string: the shape of a
// BIP-39 mnemonic. Requires quotes so ordinary English prose in a comment is untouched.
static MNEMONIC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"["']([a-z]{3,8}(?: [a-z]{3,8}){11,23})["']"#).expect("MNEMONIC regex")
});

static API_KEY: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?x)
        sk-ant-[A-Za-z0-9_\-]{16,}
      | sk-[A-Za-z0-9_\-]{24,}
      | AKIA[0-9A-Z]{16}
      | gh[pousr]_[A-Za-z0-9]{20,}
      | github_pat_[A-Za-z0-9_]{20,}
      | xox[baprs]-[A-Za-z0-9\-]{10,}
      | AIza[0-9A-Za-z_\-]{30,}
    ",
    )
    .expect("API_KEY regex")
});

// `PRIVATE_KEY = "…"`, `mnemonic: '…'`, `apiKey="…"` and friends.
static ASSIGNMENT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)((?:private[_\-]?key|secret[_\-]?key|api[_\-]?key|access[_\-]?token|auth[_\-]?token|passphrase|mnemonic|seed[_\-]?phrase|password)\s*[:=]\s*)["'][^"'\n]{8,}["']"#,
    )
    .expect("ASSIGNMENT regex")
});

/// `Bearer <token>`, a JWT, or a URL with a credential in the query string. All three
/// turn up in comments, test fixtures and RPC endpoint constants.
static CREDENTIAL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(?:bearer\s+[A-Za-z0-9._~+/=-]{12,})|(?:\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})|(?:[?&](?:api[_-]?key|apikey|access[_-]?token|auth|token|key|projectid|project[_-]?id)=[^\s&"'<>]{6,})"#,
    )
    .expect("CREDENTIAL regex")
});

/// A PEM block of any private-key flavour, including its body.
static PEM_BLOCK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----")
        .expect("PEM_BLOCK regex")
});

/// Replace the user's home directory prefix wherever it appears.
///
/// Absolute scan paths reach the prompt ("File under audit: ..."), and on a normal desktop
/// that path carries the account name. The home prefix is read from the environment at
/// call time so a build never bakes it in.
fn redact_home_paths(text: &mut String, kinds: &mut Vec<SecretKind>, count: &mut usize) {
    let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) else {
        return;
    };
    let home = home.to_string_lossy().trim_end_matches('/').to_string();
    if home.is_empty() || home == "/" || !text.contains(&home) {
        return;
    }
    *count += text.matches(&home).count();
    if !kinds.contains(&SecretKind::HomePath) {
        kinds.push(SecretKind::HomePath);
    }
    *text = text.replace(&home, SecretKind::HomePath.placeholder());
}

/// Apply one rule in place, recording what it removed.
fn apply_rule(
    text: &mut String,
    re: &Regex,
    replacement: &str,
    kind: SecretKind,
    kinds: &mut Vec<SecretKind>,
    count: &mut usize,
) {
    let hits = re.find_iter(text.as_str()).count();
    if hits == 0 {
        return;
    }
    *count += hits;
    if !kinds.contains(&kind) {
        kinds.push(kind);
    }
    *text = re.replace_all(text.as_str(), replacement).into_owned();
}

/// Strip every secret-shaped literal from `input`.
///
/// Order matters: the narrow, high-signal patterns run first so that a mnemonic is
/// labelled as a mnemonic rather than being partially eaten by a broader rule. The
/// assignment rule keeps the left-hand side, so a reviewer still sees that a key was
/// configured here; only the value is destroyed.
pub fn redact(input: &str) -> Redacted {
    let mut text = input.to_string();
    let mut kinds: Vec<SecretKind> = Vec::new();
    let mut count = 0usize;

    let rules: [(&Regex, &str, SecretKind); 6] = [
        (
            &PEM_BLOCK,
            SecretKind::PemBlock.placeholder(),
            SecretKind::PemBlock,
        ),
        (
            &CREDENTIAL,
            SecretKind::Credential.placeholder(),
            SecretKind::Credential,
        ),
        (
            &MNEMONIC,
            SecretKind::Mnemonic.placeholder(),
            SecretKind::Mnemonic,
        ),
        (
            &API_KEY,
            SecretKind::ApiKey.placeholder(),
            SecretKind::ApiKey,
        ),
        (
            &ASSIGNMENT,
            "${1}\"<REDACTED_SECRET>\"",
            SecretKind::Assignment,
        ),
        (&HEX64, SecretKind::Hex64.placeholder(), SecretKind::Hex64),
    ];
    for (re, replacement, kind) in rules {
        apply_rule(&mut text, re, replacement, kind, &mut kinds, &mut count);
    }
    redact_home_paths(&mut text, &mut kinds, &mut count);

    kinds.sort();
    Redacted { text, kinds, count }
}

#[cfg(test)]
mod tests {

    // Build deliberately unsigned, synthetic shapes at runtime. These fixtures
    // exercise the redactor without copying credentials or complete token literals
    // into repository history. The JWT-shaped header is not valid JSON and its
    // signature is intentionally too short to be an HS256 signature.
    #[test]
    fn removes_bearer_tokens_jwts_and_credentialed_urls() {
        let key = format!("fixture_{}", "x".repeat(32));
        let jwt = format!(
            "{}{}.{}.{}",
            "eyJ",
            "A".repeat(12),
            "B".repeat(16),
            "C".repeat(8)
        );
        let project = format!("project_fixture_{}", "x".repeat(12));
        let src = format!(
            "// curl -H 'Authorization: Bearer {key}' https://example.invalid\n\
             // token {jwt}\n\
             string constant RPC = \"https://example.invalid/rpc?projectId={project}\";\n"
        );
        let out = redact(&src);
        assert!(!out.text.contains(&key));
        assert!(!out.text.contains(&jwt));
        assert!(!out.text.contains(&project));
        assert_eq!(out.count, 3);
        assert_eq!(out.kinds, vec![SecretKind::Credential]);
        assert_eq!(out.text.matches("<REDACTED_CREDENTIAL>").count(), 3);
    }

    #[test]
    fn removes_complete_scoped_provider_tokens_in_plain_text() {
        // No secret assignment or Bearer header: the provider-token rule must
        // remove the whole value, including hyphens and underscores in the body.
        for prefix in ["sk-proj-", "sk-svcacct-", "github_pat_"] {
            let token = format!("{prefix}{}_{}", "a".repeat(24), "b".repeat(24));
            let out = redact(&format!("// deployment credential: {token}\nuint x;"));
            assert_eq!(
                out.text,
                "// deployment credential: <REDACTED_API_KEY>\nuint x;"
            );
            assert_eq!(out.kinds, vec![SecretKind::ApiKey]);
            assert_eq!(out.count, 1);
        }
    }

    #[test]
    fn credential_redaction_handles_case_and_multiple_url_parameters() {
        let token = format!("fixture_{}+/=", "x".repeat(20));
        let query = format!("fixture_{}", "y".repeat(20));
        let src = format!(
            "authorization: bEaReR {token}\nhttps://example.invalid/rpc?API_KEY={query}&network=main&access_token={query}"
        );
        let out = redact(&src);
        assert!(!out.text.contains(&token));
        assert!(!out.text.contains(&query));
        assert!(out.text.contains("&network=main"));
        assert_eq!(out.count, 3);
        assert_eq!(out.kinds, vec![SecretKind::Credential]);
        // Redaction placeholders must remain stable if a prompt is scrubbed twice.
        let repeated = redact(&out.text);
        assert_eq!(repeated.text, out.text);
        assert_eq!(repeated.count, 0);
    }

    #[test]
    fn removes_a_pem_private_key_block() {
        let begin = concat!("-----BEGIN EC PRIVATE", " KEY-----");
        let end = concat!("-----END EC PRIVATE", " KEY-----");
        let src = format!("/*\n{begin}\nMHcCAQEEIBu5\n{end}\n*/\nuint x;");
        let out = redact(&src);
        assert!(!out.text.contains("MHcCAQEEIBu5"), "{}", out.text);
        assert!(out.kinds.contains(&SecretKind::PemBlock));
        assert!(out.text.contains("uint x;"));
    }

    #[test]
    fn replaces_the_home_directory_prefix() {
        // The scan path reaches the prompt, and on a desktop it carries the account name.
        let home = std::env::var("HOME").unwrap_or_default();
        if home.is_empty() || home == "/" {
            return;
        }
        let src = format!("File under audit: {home}/work/contracts/Vault.sol");
        let out = redact(&src);
        assert!(!out.text.contains(&home), "{}", out.text);
        assert!(
            out.text.contains("<HOME>/work/contracts/Vault.sol"),
            "{}",
            out.text
        );
        assert!(out.kinds.contains(&SecretKind::HomePath));
    }
    use super::*;

    #[test]
    fn removes_a_raw_private_key() {
        let src = "// deploy key: 0x4c0883a69102937d6231471b5dbb6204fe5129617082790f4b4b7f8b2c5c2b1a\nuint x;";
        let out = redact(src);
        assert!(!out.text.contains("4c0883a69102937d"));
        assert!(out.text.contains("0x<REDACTED_HEX64>"));
        assert_eq!(out.kinds, vec![SecretKind::Hex64]);
        assert_eq!(out.count, 1);
    }

    #[test]
    fn removes_a_mnemonic() {
        let src = r#"const m = "legal winner thank year wave sausage worth useful legal winner thank yellow";"#;
        let out = redact(src);
        assert!(!out.text.contains("sausage"));
        assert!(out.text.contains("<REDACTED_MNEMONIC>"));
        assert_eq!(out.kinds, vec![SecretKind::Mnemonic]);
    }

    #[test]
    fn removes_api_tokens_of_several_shapes() {
        let src = "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA\nAKIAIOSFODNN7EXAMPLE\nghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let out = redact(src);
        assert!(!out.text.contains("sk-ant-api03"));
        assert!(!out.text.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!out.text.contains("ghp_"));
        assert_eq!(out.count, 3);
    }

    #[test]
    fn removes_assignment_values_but_keeps_the_name() {
        let src = "PRIVATE_KEY = \"hunter2hunter2hunter2\"\nmnemonic: 'this is not a real seed'";
        let out = redact(src);
        assert!(out.text.contains("PRIVATE_KEY ="));
        assert!(!out.text.contains("hunter2"));
        assert!(!out.text.contains("this is not a real seed"));
        assert!(out.kinds.contains(&SecretKind::Assignment));
    }

    #[test]
    fn ordinary_solidity_is_untouched() {
        let src = "function withdraw(uint256 amount) external {\n    balances[msg.sender] -= amount;\n    (bool ok, ) = msg.sender.call{value: amount}(\"\");\n    require(ok);\n}";
        let out = redact(src);
        assert_eq!(out.count, 0);
        assert_eq!(out.text, src);
    }

    #[test]
    fn addresses_survive_because_they_are_public_data() {
        let src = "address owner = 0x5B38Da6a701c568545dCfcB03FcB875f56beddC4;";
        let out = redact(src);
        assert_eq!(out.count, 0);
        assert!(out
            .text
            .contains("0x5B38Da6a701c568545dCfcB03FcB875f56beddC4"));
    }
}
