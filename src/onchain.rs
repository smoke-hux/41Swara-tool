//! On-chain verified-source retrieval.
//!
//! Opt-in only: nothing here performs network I/O unless the caller explicitly invokes
//! a `fetch_*` method. `new()` and every constructor are pure — there are no lazy
//! statics that dial out, and importing this module contacts nothing. Offline is the
//! runtime default.
//!
//! Two providers are supported:
//!   * **Sourcify V2** — no API key. Verified sources are served with their file content
//!     inline, so multi-file projects come back complete.
//!   * **Etherscan-family V2 API** — one multichain endpoint keyed by `chainid`. The
//!     key is read from `ETHERSCAN_API_KEY` (never hardcoded, never logged).
//!
//! # Security model
//!
//! Every byte fetched here is **untrusted remote input** and is treated strictly as
//! data — nothing is ever executed. Verified-source responses routinely embed relative
//! import paths, and a malicious one can embed `../../../../etc/passwd`, absolute paths,
//! Windows separators, or NUL bytes. [`sanitize_relative_path`] rejects all of those and
//! guarantees writes stay inside the caller's target directory. Total bytes and file
//! count are capped, and every network call carries a timeout.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Hard limits applied to any fetched source bundle.
const MAX_FILES: usize = 512;
const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);

/// Scanner-owned cleanup metadata. Provider source paths must never occupy it.
pub(crate) const FETCH_MANIFEST: &str = ".41swara-fetch.json";

fn reject_fetch_metadata_path(root: &Path, path: &Path) -> Result<(), OnchainError> {
    let reserved = path
        .strip_prefix(root)
        .ok()
        .and_then(|relative| relative.components().next())
        .and_then(|component| component.as_os_str().to_str())
        .is_some_and(|name| {
            // Reserve the aliases Windows resolves to the same filename too,
            // so a bundle cannot become dangerous when used on another platform.
            name.trim_end_matches(['.', ' '])
                .eq_ignore_ascii_case(FETCH_MANIFEST)
        });
    if reserved {
        return Err(OnchainError::UnsafePath(format!(
            "{} occupies reserved scanner metadata {FETCH_MANIFEST}",
            path.display()
        )));
    }
    Ok(())
}

/// Supported chains for verified-source lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Ethereum,
    Base,
    Arbitrum,
    Optimism,
    Polygon,
}

impl Chain {
    /// EVM chain id used by both Sourcify and the Etherscan V2 API.
    pub fn chain_id(&self) -> u64 {
        match self {
            Chain::Ethereum => 1,
            Chain::Base => 8453,
            Chain::Arbitrum => 42161,
            Chain::Optimism => 10,
            Chain::Polygon => 137,
        }
    }

    /// Parse a chain from an id or a human name (case-insensitive).
    pub fn parse(s: &str) -> Result<Chain, OnchainError> {
        let t = s.trim().to_lowercase();
        let chain = match t.as_str() {
            "1" | "eth" | "ethereum" | "mainnet" => Chain::Ethereum,
            "8453" | "base" => Chain::Base,
            "42161" | "arb" | "arbitrum" | "arbitrum-one" => Chain::Arbitrum,
            "10" | "op" | "optimism" => Chain::Optimism,
            "137" | "polygon" | "matic" => Chain::Polygon,
            _ => return Err(OnchainError::UnknownChain(s.to_string())),
        };
        Ok(chain)
    }
}

/// Typed, actionable errors. Nothing here panics or `unwrap()`s a network result.
#[derive(Debug)]
pub enum OnchainError {
    /// Chain id/name not recognised.
    UnknownChain(String),
    /// Address is not a 0x-prefixed 40-hex-char value.
    BadAddress(String),
    /// The contract is not verified on the chosen provider.
    Unverified {
        address: String,
        provider: &'static str,
    },
    /// Provider rate-limited the request.
    RateLimited(&'static str),
    /// The Etherscan API key env var is missing.
    MissingApiKey(&'static str),
    /// Network layer failed (DNS, TLS, connection refused, timeout, ...).
    NetworkUnreachable(String),
    /// Provider returned a response we could not parse.
    MalformedResponse(String),
    /// The provider itself is unavailable (5xx). Distinct from a malformed answer so the
    /// fetch can fall back to the next provider instead of giving up.
    ProviderUnavailable { provider: &'static str, status: u16 },
    /// A source path in the response tried to escape the target directory, or was
    /// otherwise unsafe (absolute, `..`, NUL, empty).
    UnsafePath(String),
    /// The bundle exceeded the file-count or total-byte cap.
    TooLarge(String),
    /// Local filesystem error while writing sources.
    Io(String),
}

/// Remove query-string secrets from a string that may reach a log or the terminal.
///
/// The Etherscan V2 API takes the key as a query parameter, and `ureq`'s transport errors
/// embed the full request URL, so `t.to_string()` used to carry `apikey=<secret>` straight
/// to stderr. Anything that can be displayed goes through here first.
pub(crate) fn scrub_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    // Case-insensitive search for each secret-bearing parameter name.
    //
    // ASCII-only lowering, because every needle is ASCII and, unlike `to_lowercase`, it is
    // BYTE-LENGTH PRESERVING: offsets found here are valid in `text`. Unicode lowercasing is
    // not -- Turkish `İ` (2 bytes) becomes `i` + combining dot (3 bytes) -- so the two
    // strings drifted apart on any non-ASCII input and the redaction landed at the wrong
    // offset, leaking the front of the key (`apikey=S<redacted>`) or panicking mid-character.
    let lower = text.to_ascii_lowercase();
    let mut cursor = 0usize;
    loop {
        let next = ["apikey=", "api_key=", "key=", "token=", "access_token="]
            .iter()
            .filter_map(|needle| {
                lower[cursor..]
                    .find(needle)
                    .map(|at| (cursor + at, needle.len()))
            })
            .min_by_key(|(at, _)| *at);
        let Some((at, name_len)) = next else { break };
        let value_start = at + name_len;
        let value_end = text[value_start..]
            .find(|c: char| c == '&' || c == '"' || c == '\'' || c.is_whitespace())
            .map_or(text.len(), |off| value_start + off);
        out.push_str(&text[cursor..value_start]);
        out.push_str("<redacted>");
        cursor = value_end;
        rest = &text[cursor..];
        if cursor >= text.len() {
            break;
        }
    }
    out.push_str(rest);
    if out.is_empty() {
        text.to_string()
    } else {
        out
    }
}

impl std::fmt::Display for OnchainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OnchainError::UnknownChain(c) => write!(
                f,
                "unknown chain '{c}' (try: ethereum, base, arbitrum, optimism, polygon)"
            ),
            OnchainError::BadAddress(a) => write!(
                f,
                "invalid contract address '{a}' (expected 0x + 40 hex chars)"
            ),
            OnchainError::Unverified { address, provider } => {
                write!(f, "contract {address} is not verified on {provider}")
            }
            OnchainError::RateLimited(p) => write!(f, "{p} rate-limited the request; retry later"),
            OnchainError::MissingApiKey(var) => {
                write!(f, "missing API key: set the {var} environment variable")
            }
            OnchainError::NetworkUnreachable(e) => {
                write!(f, "network error: {}", scrub_secrets(e))
            }
            OnchainError::MalformedResponse(e) => {
                write!(f, "malformed provider response: {}", scrub_secrets(e))
            }
            OnchainError::ProviderUnavailable { provider, status } => {
                write!(f, "{provider} is unavailable (HTTP {status}); retry later")
            }
            OnchainError::UnsafePath(p) => {
                write!(f, "refused unsafe source path from remote response: '{p}'")
            }
            OnchainError::TooLarge(e) => write!(f, "verified-source bundle too large: {e}"),
            OnchainError::Io(e) => write!(f, "filesystem error: {e}"),
        }
    }
}

impl std::error::Error for OnchainError {}

/// One verified source file: a relative path plus its content.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceFile {
    pub path: String,
    pub content: String,
}

/// What a successful fetch produced.
#[derive(Debug)]
pub struct FetchReport {
    pub provider: &'static str,
    pub chain: Chain,
    pub address: String,
    pub files_written: Vec<PathBuf>,
    pub total_bytes: usize,
}

/// Validate a checksum-agnostic EVM address (0x + 40 hex). Returns the lowercased form.
pub fn validate_address(address: &str) -> Result<String, OnchainError> {
    let a = address.trim();
    let hex = a.strip_prefix("0x").or_else(|| a.strip_prefix("0X"));
    match hex {
        Some(h) if h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(format!("0x{}", h.to_lowercase()))
        }
        _ => Err(OnchainError::BadAddress(address.to_string())),
    }
}

/// Sanitise an untrusted relative path from a remote response and resolve it *lexically*
/// under `base`, guaranteeing the result stays inside `base`.
///
/// Rejects: empty paths, absolute paths (Unix `/` or Windows `C:\`), any `..` component,
/// bare `.`-only paths, NUL bytes, and Windows drive/UNC prefixes. Backslashes are
/// normalised to `/` first so `..\..\x` cannot slip through. No filesystem access and no
/// symlink following: containment is purely lexical, so a not-yet-created `base` is fine.
pub fn sanitize_relative_path(base: &Path, untrusted: &str) -> Result<PathBuf, OnchainError> {
    if untrusted.is_empty() {
        return Err(OnchainError::UnsafePath("<empty>".to_string()));
    }
    if untrusted.contains('\0') {
        return Err(OnchainError::UnsafePath(untrusted.to_string()));
    }

    // Normalise Windows separators so backslash traversal is caught by the same checks.
    let normalised = untrusted.replace('\\', "/");

    // Reject absolute Unix paths and Windows drive prefixes (e.g. "C:/", "C:foo").
    if normalised.starts_with('/') {
        return Err(OnchainError::UnsafePath(untrusted.to_string()));
    }
    let looks_like_drive = normalised
        .as_bytes()
        .get(1)
        .map(|&b| b == b':')
        .unwrap_or(false);
    if looks_like_drive {
        return Err(OnchainError::UnsafePath(untrusted.to_string()));
    }

    let mut safe = PathBuf::new();
    for comp in Path::new(&normalised).components() {
        match comp {
            Component::Normal(seg) => {
                // Defend against embedded NULs surfacing per-segment on odd platforms.
                if seg.to_string_lossy().contains('\0') {
                    return Err(OnchainError::UnsafePath(untrusted.to_string()));
                }
                safe.push(seg);
            }
            // Drop harmless "./" segments.
            Component::CurDir => {}
            // Anything that could escape: reject the whole path.
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(OnchainError::UnsafePath(untrusted.to_string()));
            }
        }
    }

    if safe.as_os_str().is_empty() {
        // e.g. the path was just "." or "./".
        return Err(OnchainError::UnsafePath(untrusted.to_string()));
    }

    Ok(base.join(safe))
}

/// Parse a verified-source payload into concrete files, handling the three real shapes:
///
/// 1. **Flat source** — a single Solidity file as a raw string (not JSON). Returned under
///    `default_name`.
/// 2. **Standard JSON input** — `{"language":"Solidity","sources":{"<path>":{"content":"..."}}}`,
///    including Etherscan's double-brace `{{ ... }}` wrapping quirk.
/// 3. **Multi-file map** — `{"<path>": {"content":"..."}}` or `{"<path>": "<source>"}`.
///
/// Paths inside the payload are returned verbatim here; they are sanitised at write time
/// by [`sanitize_relative_path`].
pub fn parse_verified_sources(
    raw: &str,
    default_name: &str,
) -> Result<Vec<SourceFile>, OnchainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OnchainError::MalformedResponse(
            "empty source payload".to_string(),
        ));
    }

    // Etherscan wraps standard-json-input in an extra pair of braces: "{{ ... }}".
    let unwrapped = if trimmed.starts_with("{{") && trimmed.ends_with("}}") {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };

    // Try to parse as JSON; if it is not JSON at all, it is a flat single source file.
    let value: serde_json::Value = match serde_json::from_str(unwrapped) {
        Ok(v) => v,
        Err(_) => {
            return Ok(vec![SourceFile {
                path: default_name.to_string(),
                content: raw.to_string(),
            }]);
        }
    };

    let obj = match value.as_object() {
        Some(o) => o,
        // Valid JSON but not an object (e.g. a JSON string literal) -> treat as flat.
        None => {
            let content = value
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| raw.to_string());
            return Ok(vec![SourceFile {
                path: default_name.to_string(),
                content,
            }]);
        }
    };

    // Shape 2: standard-json-input has a top-level "sources" map.
    let sources_map = if let Some(sources) = obj.get("sources").and_then(|s| s.as_object()) {
        sources
    } else {
        // Shape 3: the object itself is the file map.
        obj
    };

    let mut files = Vec::new();
    for (path, entry) in sources_map {
        let content = if let Some(c) = entry.get("content").and_then(|c| c.as_str()) {
            c.to_string()
        } else if let Some(s) = entry.as_str() {
            s.to_string()
        } else {
            // Skip entries with no inline content (e.g. keccak/urls-only metadata refs).
            continue;
        };
        files.push(SourceFile {
            path: path.clone(),
            content,
        });
    }

    if files.is_empty() {
        return Err(OnchainError::MalformedResponse(
            "no inline source content found in payload".to_string(),
        ));
    }
    Ok(files)
}

/// Verified-source fetcher. Construction is pure; no I/O happens until a `fetch_*` call.
pub struct SourceFetcher {
    timeout: Duration,
    max_files: usize,
    max_total_bytes: usize,
}

impl Default for SourceFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl SourceFetcher {
    /// Create a fetcher with default limits. Performs no I/O.
    pub fn new() -> Self {
        Self {
            timeout: NETWORK_TIMEOUT,
            max_files: MAX_FILES,
            max_total_bytes: MAX_TOTAL_BYTES,
        }
    }

    /// Write a set of parsed sources under `out_dir`, enforcing path safety and caps.
    ///
    /// Every path is run through [`sanitize_relative_path`]; the total file count and byte
    /// count are checked against the fetcher's caps *before* anything is written past the
    /// limit. Parent directories are created as needed, all inside `out_dir`.
    pub fn write_sources(
        &self,
        out_dir: &Path,
        files: &[SourceFile],
    ) -> Result<Vec<PathBuf>, OnchainError> {
        if files.len() > self.max_files {
            return Err(OnchainError::TooLarge(format!(
                "{} files exceeds cap of {}",
                files.len(),
                self.max_files
            )));
        }

        // Pre-validate paths and size before touching the filesystem.
        let mut total = 0usize;
        let mut resolved = Vec::with_capacity(files.len());
        for f in files {
            total = total.saturating_add(f.content.len());
            if total > self.max_total_bytes {
                return Err(OnchainError::TooLarge(format!(
                    "total bytes exceed cap of {}",
                    self.max_total_bytes
                )));
            }
            let dest = sanitize_relative_path(Path::new(""), &f.path)?;
            reject_fetch_metadata_path(Path::new(""), &dest)?;
            resolved.push((dest, &f.content));
        }

        // `sanitize_relative_path` rejects `..`/absolute/drive paths LEXICALLY, which is
        // not enough on its own: a symlinked directory already present inside `out_dir`
        // would be followed and the write would land outside it. So the root is resolved
        // once and parents are resolved ONE component at a time. Calling
        // `create_dir_all` before checking containment can create new directories
        // through an existing symlink outside the root. The file itself is created
        // with `create_new` so an existing symlink is never followed.
        std::fs::create_dir_all(out_dir).map_err(|e| OnchainError::Io(e.to_string()))?;
        let root = out_dir
            .canonicalize()
            .map_err(|e| OnchainError::Io(e.to_string()))?;

        let mut written = Vec::with_capacity(resolved.len());
        for (relative, content) in resolved {
            let mut parent = root.clone();
            if let Some(dirs) = relative.parent() {
                for component in dirs.components() {
                    let next = parent.join(component.as_os_str());
                    // An internal directory alias can resolve back to the root.
                    // Check before creating a directory in the manifest's place.
                    reject_fetch_metadata_path(&root, &next)?;
                    match std::fs::create_dir(&next) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(OnchainError::Io(e.to_string())),
                    }
                    parent = next
                        .canonicalize()
                        .map_err(|e| OnchainError::Io(e.to_string()))?;
                    if !parent.starts_with(&root) {
                        return Err(OnchainError::UnsafePath(format!(
                            "{} resolves outside {}",
                            next.display(),
                            root.display()
                        )));
                    }
                }
            }
            // Sanitisation guarantees a final normal component and no traversal.
            let dest = parent.join(relative.file_name().expect("sanitised source filename"));
            reject_fetch_metadata_path(&root, &dest)?;
            let mut handle = match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
            {
                Ok(h) => h,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Something is already at `dest`. A *regular file* is this tool's own
                    // leftover (a fetch that failed part-way writes files but no manifest,
                    // and a same-named file may simply already be there): unlink it and
                    // create the destination fresh, so a partial fetch is recoverable
                    // without the user deleting the directory by hand.
                    //
                    // Anything else — a symlink above all, but also a directory or a fifo
                    // — is refused. `symlink_metadata` does not follow, the unlink removes
                    // the name rather than the target, and the re-open still uses
                    // `create_new`, so a symlink planted between the two calls fails the
                    // open instead of being written through.
                    let meta = std::fs::symlink_metadata(&dest)
                        .map_err(|e| OnchainError::Io(e.to_string()))?;
                    if !meta.file_type().is_file() {
                        return Err(OnchainError::UnsafePath(format!(
                            "{} already exists and is not a regular file; remove it and retry",
                            dest.display()
                        )));
                    }
                    std::fs::remove_file(&dest).map_err(|e| OnchainError::Io(e.to_string()))?;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&dest)
                        .map_err(|e| OnchainError::Io(e.to_string()))?
                }
                Err(e) => return Err(OnchainError::Io(e.to_string())),
            };
            use std::io::Write as _;
            handle
                .write_all(content.as_bytes())
                .map_err(|e| OnchainError::Io(e.to_string()))?;
            written.push(dest);
        }
        Ok(written)
    }

    /// Fetch verified source for `address` on `chain`, writing it under `out_dir`.
    ///
    /// Tries Sourcify first (no key needed); if the contract is not on Sourcify and an
    /// `ETHERSCAN_API_KEY` is set, falls back to the Etherscan V2 API. Returns a typed
    /// error otherwise. Explicitly invoking this is the only way the module touches the
    /// network.
    pub fn fetch_verified_source(
        &self,
        chain: Chain,
        address: &str,
        out_dir: &Path,
    ) -> Result<FetchReport, OnchainError> {
        let addr = validate_address(address)?;

        // Provider 1: Sourcify.
        let mut sourcify_outage = None;
        match self.fetch_sourcify(chain, &addr) {
            Ok(files) => return self.finish(chain, addr, "sourcify", files, out_dir),
            Err(OnchainError::Unverified { .. }) => { /* fall through to Etherscan */ }
            Err(e @ OnchainError::ProviderUnavailable { .. }) => sourcify_outage = Some(e),
            Err(e) => return Err(e),
        }

        // Provider 2: Etherscan V2 (optional, key-gated).
        let files = match self.fetch_etherscan(chain, &addr) {
            Ok(files) => files,
            // Without a key there is no fallback, so report why the *first* provider
            // failed rather than blaming a missing key for a Sourcify outage.
            Err(e) => return Err(sourcify_outage.unwrap_or(e)),
        };
        self.finish(chain, addr, "etherscan", files, out_dir)
    }

    fn finish(
        &self,
        chain: Chain,
        address: String,
        provider: &'static str,
        files: Vec<SourceFile>,
        out_dir: &Path,
    ) -> Result<FetchReport, OnchainError> {
        let total_bytes = files.iter().map(|f| f.content.len()).sum();
        let files_written = self.write_sources(out_dir, &files)?;
        Ok(FetchReport {
            provider,
            chain,
            address,
            files_written,
            total_bytes,
        })
    }

    /// Read a response body with an explicit size cap.
    ///
    /// `Response::into_string()` has its own 10 MiB limit and reports going over it as a
    /// plain `io::Error`, which this module turned into `NetworkUnreachable` - "network
    /// error" for a verified-source bundle that is simply large. The cap is the fetcher's
    /// own byte budget and going over it is reported as such.
    fn read_body(
        &self,
        resp: ureq::Response,
        provider: &'static str,
    ) -> Result<String, OnchainError> {
        use std::io::Read as _;
        let cap = self.max_total_bytes;
        let mut buf = Vec::new();
        let mut reader = resp.into_reader().take(cap as u64 + 1);
        reader
            .read_to_end(&mut buf)
            .map_err(|e| OnchainError::NetworkUnreachable(scrub_secrets(&e.to_string())))?;
        if buf.len() > cap {
            return Err(OnchainError::TooLarge(format!(
                "{provider} response exceeds the {cap}-byte cap"
            )));
        }
        String::from_utf8(buf).map_err(|e| {
            OnchainError::MalformedResponse(format!("{provider} body is not UTF-8: {e}"))
        })
    }

    /// Fetch from Sourcify's V2 lookup API, which returns file content inline.
    fn fetch_sourcify(&self, chain: Chain, address: &str) -> Result<Vec<SourceFile>, OnchainError> {
        // V1 `/files/any/...` was shut down on 2026-07-07. Request only sources,
        // avoiding large bytecode/ABI fields; verification status is always included.
        // API: https://docs.sourcify.dev/docs/api/
        // Schema: https://sourcify.dev/server/api-docs/swagger.json
        let url = format!(
            "https://sourcify.dev/server/v2/contract/{}/{}?fields=sources",
            chain.chain_id(),
            address
        );

        let agent = ureq::AgentBuilder::new().timeout(self.timeout).build();

        let resp = match agent.get(&url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(404, _)) => {
                return Err(OnchainError::Unverified {
                    address: address.to_string(),
                    provider: "sourcify",
                })
            }
            Err(ureq::Error::Status(429, _)) => return Err(OnchainError::RateLimited("sourcify")),
            Err(ureq::Error::Status(code, _)) if code >= 500 => {
                // A Sourcify outage is not "this contract is unverified" and not a
                // malformed answer: it used to abort the whole fetch even though the
                // Etherscan fallback was available.
                return Err(OnchainError::ProviderUnavailable {
                    provider: "sourcify",
                    status: code,
                });
            }
            Err(ureq::Error::Status(code, _)) => {
                return Err(OnchainError::MalformedResponse(format!(
                    "sourcify HTTP {code}"
                )))
            }
            Err(ureq::Error::Transport(t)) => {
                return Err(OnchainError::NetworkUnreachable(t.to_string()))
            }
        };

        let body = self.read_body(resp, "sourcify")?;
        self.parse_sourcify_body(&body, address)
    }

    /// Parse V2's verification status and project-relative `sources` map.
    fn parse_sourcify_body(
        &self,
        body: &str,
        address: &str,
    ) -> Result<Vec<SourceFile>, OnchainError> {
        let value: serde_json::Value = serde_json::from_str(body)
            .map_err(|e| OnchainError::MalformedResponse(e.to_string()))?;

        match value.get("match") {
            Some(serde_json::Value::String(status))
                if status == "exact_match" || status == "match" => {}
            Some(serde_json::Value::Null) => {
                return Err(OnchainError::Unverified {
                    address: address.to_string(),
                    provider: "sourcify",
                });
            }
            _ => {
                return Err(OnchainError::MalformedResponse(
                    "sourcify V2 response has no valid verification status".to_string(),
                ));
            }
        }

        let sources = value
            .get("sources")
            .and_then(|s| s.as_object())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                OnchainError::MalformedResponse(
                    "sourcify V2 response has no inline sources map".to_string(),
                )
            })?;

        let mut files = Vec::new();
        for (path, entry) in sources {
            // A missing file must fail the fetch, rather than silently yielding an
            // incomplete project. Remote URLs are never followed or executed.
            let content = entry
                .get("content")
                .and_then(|c| c.as_str())
                .ok_or_else(|| {
                    OnchainError::MalformedResponse(
                        "sourcify V2 source entry has no inline content".to_string(),
                    )
                })?;
            files.push(SourceFile {
                // V2 paths already use the project's original import layout.
                // write_sources validates every path before writing any files.
                path: path.clone(),
                content: content.to_string(),
            });
        }

        Ok(files)
    }

    /// Fetch from the Etherscan-family V2 multichain API. Key from `ETHERSCAN_API_KEY`.
    fn fetch_etherscan(
        &self,
        chain: Chain,
        address: &str,
    ) -> Result<Vec<SourceFile>, OnchainError> {
        let key = std::env::var("ETHERSCAN_API_KEY")
            .map_err(|_| OnchainError::MissingApiKey("ETHERSCAN_API_KEY"))?;
        if key.trim().is_empty() {
            return Err(OnchainError::MissingApiKey("ETHERSCAN_API_KEY"));
        }

        let url = format!(
            "https://api.etherscan.io/v2/api?chainid={}&module=contract&action=getsourcecode&address={}&apikey={}",
            chain.chain_id(),
            address,
            key
        );

        let agent = ureq::AgentBuilder::new().timeout(self.timeout).build();

        let resp = match agent.get(&url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(429, _)) => return Err(OnchainError::RateLimited("etherscan")),
            Err(ureq::Error::Status(code, _)) => {
                return Err(OnchainError::MalformedResponse(format!(
                    "etherscan HTTP {code}"
                )))
            }
            Err(ureq::Error::Transport(t)) => {
                // `t.to_string()` embeds the request URL, which carries `apikey=`.
                return Err(OnchainError::NetworkUnreachable(scrub_secrets(
                    &t.to_string(),
                )));
            }
        };

        let body = self.read_body(resp, "etherscan")?;
        self.parse_etherscan_body(&body, address)
    }

    /// Parse an Etherscan `getsourcecode` response body.
    fn parse_etherscan_body(
        &self,
        body: &str,
        address: &str,
    ) -> Result<Vec<SourceFile>, OnchainError> {
        let value: serde_json::Value = serde_json::from_str(body)
            .map_err(|e| OnchainError::MalformedResponse(e.to_string()))?;

        // Rate-limit is often signalled in the message with status "0".
        let status = value.get("status").and_then(|s| s.as_str()).unwrap_or("");
        let message = value.get("message").and_then(|m| m.as_str()).unwrap_or("");
        // V2 puts the explanation in `result` ("Max calls per sec rate limit reached")
        // and leaves `message` as a bare "NOTOK", so both fields have to be consulted.
        let result_note = value.get("result").and_then(|r| r.as_str()).unwrap_or("");
        let rate_limited = [message, result_note]
            .iter()
            .any(|t| t.to_lowercase().contains("rate limit"));
        if status == "0" && rate_limited {
            return Err(OnchainError::RateLimited("etherscan"));
        }

        let first = value
            .get("result")
            .and_then(|r| r.as_array())
            .and_then(|a| a.first())
            .ok_or_else(|| OnchainError::MalformedResponse("no result array".to_string()))?;

        let source_code = first
            .get("SourceCode")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        if source_code.trim().is_empty() {
            return Err(OnchainError::Unverified {
                address: address.to_string(),
                provider: "etherscan",
            });
        }

        let default_name = first
            .get("ContractName")
            .and_then(|n| n.as_str())
            .filter(|n| !n.is_empty())
            .map(|n| format!("{n}.sol"))
            .unwrap_or_else(|| "Contract.sol".to_string());

        parse_verified_sources(source_code, &default_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The offsets were taken from `text.to_lowercase()` and used to slice `text`. Unicode
    /// lowercasing is not length-preserving -- Turkish dotted capital `İ` (2 bytes) becomes
    /// `i` + combining dot (3 bytes) -- so on any non-ASCII input the two strings drift
    /// apart and the redaction lands in the wrong place: either the key survives, or the
    /// slice falls inside a character and panics. A provider error message quotes the
    /// request URL, and a host name can carry non-ASCII.
    #[test]
    fn scrub_secrets_is_not_thrown_off_by_non_ascii() {
        let url = "https://İstanbul.example/api?apikey=SECRETKEY123&chainid=1";
        let scrubbed = scrub_secrets(url);
        assert!(!scrubbed.contains("SECRETKEY123"), "{scrubbed}");
        assert!(scrubbed.contains("apikey=<redacted>"), "{scrubbed}");
        assert!(scrubbed.contains("chainid=1"), "{scrubbed}");
    }

    #[test]
    fn scrub_secrets_removes_query_credentials() {
        let url = "https://api.etherscan.io/v2/api?chainid=1&address=0xabc&apikey=SECRETKEY123";
        let scrubbed = scrub_secrets(url);
        assert!(!scrubbed.contains("SECRETKEY123"), "{scrubbed}");
        assert!(scrubbed.contains("apikey=<redacted>"), "{scrubbed}");
        // Non-secret parameters survive, so the message is still diagnosable.
        assert!(scrubbed.contains("chainid=1"), "{scrubbed}");
        // A transport error wraps the URL in prose; the key must still go.
        let wrapped = format!("dns error: failed to resolve host for {url}");
        assert!(!scrub_secrets(&wrapped).contains("SECRETKEY123"));
        // Nothing to do is a no-op.
        assert_eq!(scrub_secrets("plain message"), "plain message");
    }

    #[test]
    fn network_error_display_never_shows_a_key() {
        let err = OnchainError::NetworkUnreachable(
            "https://api.etherscan.io/v2/api?apikey=TOPSECRET: timed out".to_string(),
        );
        let shown = err.to_string();
        assert!(!shown.contains("TOPSECRET"), "{shown}");
    }

    #[test]
    fn etherscan_rate_limit_is_recognised_from_the_result_field() {
        let fetcher = SourceFetcher::default();
        // V2 answers with a bare "NOTOK" message and the explanation in `result`.
        let body = r#"{"status":"0","message":"NOTOK","result":"Max calls per sec rate limit reached (5/sec)"}"#;
        let err = fetcher
            .parse_etherscan_body(body, "0x0000000000000000000000000000000000000001")
            .expect_err("rate limit must be an error");
        assert!(
            matches!(err, OnchainError::RateLimited("etherscan")),
            "{err:?}"
        );
    }

    #[test]
    fn write_sources_refuses_to_follow_a_symlinked_directory() {
        let root = std::env::temp_dir().join(format!("41swara-onchain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let out = root.join("out");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        // A symlinked subdirectory planted before the fetch: lexical validation of
        // "contracts/X.sol" passes, so only the post-creation check catches it.
        #[cfg(unix)]
        std::os::unix::fs::symlink(&elsewhere, out.join("contracts")).unwrap();

        let fetcher = SourceFetcher::default();
        let files = vec![SourceFile {
            path: "contracts/Escape.sol".to_string(),
            content: "// escaped".to_string(),
        }];
        let result = fetcher.write_sources(&out, &files);
        #[cfg(unix)]
        {
            assert!(
                matches!(result, Err(OnchainError::UnsafePath(_))),
                "{result:?}"
            );
            assert!(!elsewhere.join("Escape.sol").exists());
        }
        #[cfg(not(unix))]
        assert!(result.is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn write_sources_writes_inside_the_output_directory() {
        let root = std::env::temp_dir().join(format!("41swara-onchain-ok-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let fetcher = SourceFetcher::default();
        let files = vec![SourceFile {
            path: "src/Vault.sol".to_string(),
            content: "// vault".to_string(),
        }];
        let written = fetcher.write_sources(&root, &files).expect("write");
        assert_eq!(written.len(), 1);
        assert!(written[0].starts_with(root.canonicalize().unwrap()));
        assert_eq!(std::fs::read_to_string(&written[0]).unwrap(), "// vault");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn write_sources_never_creates_directories_through_an_outside_symlink() {
        for target_exists in [false, true] {
            let temp = crate::cache::tests::TestDirectory::new();
            let out = temp.0.join("out");
            let outside = temp.0.join("outside");
            std::fs::create_dir(&out).unwrap();
            if target_exists {
                std::fs::create_dir(&outside).unwrap();
            }
            std::os::unix::fs::symlink(&outside, out.join("contracts")).unwrap();
            let files = [SourceFile {
                path: "contracts/new/nested/Escape.sol".into(),
                content: "// escaped".into(),
            }];

            assert!(SourceFetcher::default()
                .write_sources(&out, &files)
                .is_err());
            assert!(!outside.join("new").exists());
            assert_eq!(outside.exists(), target_exists);
            if target_exists {
                assert_eq!(std::fs::read_dir(outside).unwrap().count(), 0);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_sources_resolves_internal_aliases_and_explicit_output_symlinks() {
        let temp = crate::cache::tests::TestDirectory::new();
        let out = temp.0.join("out");
        let alias = temp.0.join("alias");
        std::fs::create_dir_all(out.join("actual")).unwrap();
        std::os::unix::fs::symlink(&out, &alias).unwrap();
        std::os::unix::fs::symlink(out.join("actual"), out.join("contracts")).unwrap();
        let files = [SourceFile {
            path: "contracts/new/Vault.sol".into(),
            content: "// vault".into(),
        }];

        let written = SourceFetcher::default()
            .write_sources(&alias, &files)
            .unwrap();
        assert_eq!(
            written,
            vec![out.canonicalize().unwrap().join("actual/new/Vault.sol")]
        );
        assert_eq!(std::fs::read_to_string(&written[0]).unwrap(), "// vault");
    }

    #[test]
    fn write_sources_reserves_cleanup_manifest_before_writing_any_source() {
        let temp = crate::cache::tests::TestDirectory::new();
        let out = temp.0.join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("Keep.sol"), "unrelated source").unwrap();
        std::fs::write(out.join(FETCH_MANIFEST), "[]").unwrap();
        for path in [
            FETCH_MANIFEST,
            "./.41swara-fetch.json",
            ".41SWARA-FETCH.JSON",
            ".41swara-fetch.json.",
            ".41swara-fetch.json ",
            ".41swara-fetch.json/Hidden.sol",
        ] {
            let files = [
                SourceFile {
                    path: "New.sol".into(),
                    content: "// new".into(),
                },
                SourceFile {
                    path: path.into(),
                    content: "[\"Keep.sol\"]".into(),
                },
            ];
            assert!(
                matches!(
                    SourceFetcher::default().write_sources(&out, &files),
                    Err(OnchainError::UnsafePath(_))
                ),
                "{path}"
            );
            assert!(
                !out.join("New.sol").exists(),
                "validate the entire bundle first"
            );
            assert_eq!(
                std::fs::read_to_string(out.join(FETCH_MANIFEST)).unwrap(),
                "[]"
            );
            assert_eq!(
                std::fs::read_to_string(out.join("Keep.sol")).unwrap(),
                "unrelated source"
            );
        }
        // The same filename below an ordinary directory does not own root metadata.
        let written = SourceFetcher::default()
            .write_sources(
                &out,
                &[SourceFile {
                    path: format!("nested/{FETCH_MANIFEST}"),
                    content: "// ordinary source".into(),
                }],
            )
            .unwrap();
        assert_eq!(written.len(), 1);
        assert_eq!(
            std::fs::read_to_string(out.join(FETCH_MANIFEST)).unwrap(),
            "[]"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_sources_rejects_internal_aliases_to_cleanup_metadata() {
        for manifest_exists in [false, true] {
            let temp = crate::cache::tests::TestDirectory::new();
            let out = temp.0.join("out");
            std::fs::create_dir(&out).unwrap();
            std::fs::write(out.join("Keep.sol"), "unrelated source").unwrap();
            if manifest_exists {
                std::fs::write(out.join(FETCH_MANIFEST), "[]").unwrap();
            }
            std::os::unix::fs::symlink(&out, out.join("alias")).unwrap();
            for path in [
                format!("alias/{FETCH_MANIFEST}"),
                format!("alias/{FETCH_MANIFEST}/Hidden.sol"),
            ] {
                assert!(matches!(
                    SourceFetcher::default().write_sources(
                        &out,
                        &[SourceFile {
                            path,
                            content: "[\"Keep.sol\"]".into(),
                        }]
                    ),
                    Err(OnchainError::UnsafePath(_))
                ));
                if manifest_exists {
                    assert_eq!(
                        std::fs::read_to_string(out.join(FETCH_MANIFEST)).unwrap(),
                        "[]"
                    );
                } else {
                    assert!(!out.join(FETCH_MANIFEST).exists());
                }
                assert_eq!(
                    std::fs::read_to_string(out.join("Keep.sol")).unwrap(),
                    "unrelated source"
                );
            }
        }
    }

    /// A fetch that failed part-way leaves files behind and no manifest, so the next
    /// `--fetch` into the same `--fetch-out` has to be able to replace them; but a
    /// pre-existing *symlink* must still never be written through.
    #[test]
    fn write_sources_replaces_a_leftover_file_but_never_a_symlink() {
        let root = std::env::temp_dir().join(format!(
            "41swara-onchain-leftover-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let out = root.join("out");
        let elsewhere = root.join("elsewhere");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        let fetcher = SourceFetcher::default();
        let files = vec![SourceFile {
            path: "src/Vault.sol".to_string(),
            content: "// new".to_string(),
        }];

        // A leftover from an interrupted fetch: replaced, not a permanent lockout.
        std::fs::create_dir_all(out.join("src")).unwrap();
        std::fs::write(out.join("src/Vault.sol"), "// stale partial fetch").unwrap();
        let written = fetcher.write_sources(&out, &files).expect("recoverable");
        assert_eq!(std::fs::read_to_string(&written[0]).unwrap(), "// new");

        // A symlink in the same position is refused and its target left untouched.
        #[cfg(unix)]
        {
            let target = elsewhere.join("Target.sol");
            std::fs::write(&target, "// victim").unwrap();
            std::fs::remove_file(out.join("src/Vault.sol")).unwrap();
            std::os::unix::fs::symlink(&target, out.join("src/Vault.sol")).unwrap();
            let result = fetcher.write_sources(&out, &files);
            assert!(
                matches!(result, Err(OnchainError::UnsafePath(_))),
                "{result:?}"
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "// victim");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn chain_parse_by_id_and_name() {
        assert_eq!(Chain::parse("1").unwrap(), Chain::Ethereum);
        assert_eq!(Chain::parse("base").unwrap(), Chain::Base);
        assert_eq!(Chain::parse("ARBITRUM").unwrap(), Chain::Arbitrum);
        assert_eq!(Chain::parse("optimism").unwrap().chain_id(), 10);
        assert_eq!(Chain::parse("137").unwrap(), Chain::Polygon);
        assert!(matches!(
            Chain::parse("dogechain"),
            Err(OnchainError::UnknownChain(_))
        ));
    }

    #[test]
    fn address_validation() {
        let ok = validate_address("0xAbC0000000000000000000000000000000000001").unwrap();
        assert_eq!(ok, "0xabc0000000000000000000000000000000000001");
        assert!(matches!(
            validate_address("0x1234"),
            Err(OnchainError::BadAddress(_))
        ));
        assert!(matches!(
            validate_address("nope"),
            Err(OnchainError::BadAddress(_))
        ));
        assert!(matches!(
            validate_address("0xZZZ0000000000000000000000000000000000001"),
            Err(OnchainError::BadAddress(_))
        ));
    }

    #[test]
    fn path_traversal_is_rejected() {
        let base = Path::new("/tmp/out");
        // Classic dot-dot escape.
        assert!(matches!(
            sanitize_relative_path(base, "../../../../etc/passwd"),
            Err(OnchainError::UnsafePath(_))
        ));
        // Absolute Unix path.
        assert!(matches!(
            sanitize_relative_path(base, "/etc/passwd"),
            Err(OnchainError::UnsafePath(_))
        ));
        // Windows separators used for traversal.
        assert!(matches!(
            sanitize_relative_path(base, "..\\..\\windows\\system32"),
            Err(OnchainError::UnsafePath(_))
        ));
        // Windows drive prefix.
        assert!(matches!(
            sanitize_relative_path(base, "C:/Windows/system32"),
            Err(OnchainError::UnsafePath(_))
        ));
        // Embedded dot-dot in the middle.
        assert!(matches!(
            sanitize_relative_path(base, "contracts/../../escape.sol"),
            Err(OnchainError::UnsafePath(_))
        ));
        // NUL byte.
        assert!(matches!(
            sanitize_relative_path(base, "a\0b.sol"),
            Err(OnchainError::UnsafePath(_))
        ));
        // Empty.
        assert!(matches!(
            sanitize_relative_path(base, ""),
            Err(OnchainError::UnsafePath(_))
        ));
    }

    #[test]
    fn safe_paths_are_accepted_and_contained() {
        let base = Path::new("/tmp/out");
        let p = sanitize_relative_path(base, "contracts/token/ERC20.sol").unwrap();
        assert_eq!(p, PathBuf::from("/tmp/out/contracts/token/ERC20.sol"));
        assert!(p.starts_with(base));
        // Leading "./" is harmless and stripped.
        let p2 = sanitize_relative_path(base, "./a/b.sol").unwrap();
        assert_eq!(p2, PathBuf::from("/tmp/out/a/b.sol"));
    }

    #[test]
    fn parse_shape_flat_source() {
        let raw = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\ncontract A {}";
        let files = parse_verified_sources(raw, "A.sol").unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "A.sol");
        assert!(files[0].content.contains("contract A"));
    }

    #[test]
    fn parse_shape_standard_json_input_double_braced() {
        // Etherscan's double-brace standard-json-input.
        let raw = r#"{{"language":"Solidity","sources":{"contracts/A.sol":{"content":"contract A {}"},"contracts/B.sol":{"content":"contract B {}"}},"settings":{}}}"#;
        let mut files = parse_verified_sources(raw, "default.sol").unwrap();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].path, "contracts/A.sol");
        assert_eq!(files[1].content, "contract B {}");
    }

    #[test]
    fn parse_shape_multifile_map() {
        // A bare map of path -> {content}, and path -> string.
        let raw = r#"{"src/X.sol":{"content":"contract X {}"},"src/Y.sol":"contract Y {}"}"#;
        let mut files = parse_verified_sources(raw, "default.sol").unwrap();
        files.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(files.len(), 2);
        assert_eq!(files[0].path, "src/X.sol");
        assert_eq!(files[1].content, "contract Y {}");
    }

    #[test]
    fn write_sources_enforces_containment_and_writes() {
        let dir = std::env::temp_dir().join(format!("onchain_write_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fetcher = SourceFetcher::new();

        // A malicious path in the bundle must abort the whole write with UnsafePath.
        let evil = vec![SourceFile {
            path: "../evil.sol".to_string(),
            content: "x".to_string(),
        }];
        assert!(matches!(
            fetcher.write_sources(&dir, &evil),
            Err(OnchainError::UnsafePath(_))
        ));

        // A safe bundle writes and stays inside `dir`.
        let good = vec![SourceFile {
            path: "contracts/A.sol".to_string(),
            content: "contract A {}".to_string(),
        }];
        let written = fetcher.write_sources(&dir, &good).unwrap();
        assert_eq!(written.len(), 1);
        assert!(written[0].starts_with(&dir));
        assert!(written[0].is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_sources_rejects_too_many_files() {
        let fetcher = SourceFetcher {
            timeout: NETWORK_TIMEOUT,
            max_files: 2,
            max_total_bytes: MAX_TOTAL_BYTES,
        };
        let files: Vec<SourceFile> = (0..3)
            .map(|i| SourceFile {
                path: format!("f{i}.sol"),
                content: "x".to_string(),
            })
            .collect();
        assert!(matches!(
            fetcher.write_sources(Path::new("/tmp/whatever"), &files),
            Err(OnchainError::TooLarge(_))
        ));
    }

    #[test]
    fn write_sources_rejects_oversized_total() {
        let fetcher = SourceFetcher {
            timeout: NETWORK_TIMEOUT,
            max_files: 10,
            max_total_bytes: 8,
        };
        let files = vec![SourceFile {
            path: "big.sol".to_string(),
            content: "0123456789".to_string(),
        }];
        assert!(matches!(
            fetcher.write_sources(Path::new("/tmp/whatever"), &files),
            Err(OnchainError::TooLarge(_))
        ));
    }

    #[test]
    fn fetch_report_exposes_all_fields() {
        // Documents the report shape the CLI consumes, and reads every field.
        let report = FetchReport {
            provider: "sourcify",
            chain: Chain::Base,
            address: "0xabc".to_string(),
            files_written: vec![PathBuf::from("/tmp/out/A.sol")],
            total_bytes: 12,
        };
        assert_eq!(report.provider, "sourcify");
        assert_eq!(report.chain, Chain::Base);
        assert_eq!(report.address, "0xabc");
        assert_eq!(report.files_written.len(), 1);
        assert_eq!(report.total_bytes, 12);
    }

    #[test]
    fn fetch_rejects_bad_address_before_any_network() {
        // Bad address short-circuits inside fetch_verified_source; no I/O occurs.
        let fetcher = SourceFetcher::new();
        let res = fetcher.fetch_verified_source(Chain::Ethereum, "0xbad", Path::new("/tmp/x"));
        assert!(matches!(res, Err(OnchainError::BadAddress(_))));
    }

    #[test]
    fn etherscan_body_parsing_flat_and_unverified() {
        let fetcher = SourceFetcher::new();
        let flat = r#"{"status":"1","message":"OK","result":[{"SourceCode":"contract A {}","ContractName":"A"}]}"#;
        let files = fetcher.parse_etherscan_body(flat, "0xabc").unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "A.sol");

        let unverified =
            r#"{"status":"1","message":"OK","result":[{"SourceCode":"","ContractName":""}]}"#;
        assert!(matches!(
            fetcher.parse_etherscan_body(unverified, "0xabc"),
            Err(OnchainError::Unverified { .. })
        ));

        let rate = r#"{"status":"0","message":"NOTOK Max rate limit reached","result":"..."}"#;
        assert!(matches!(
            fetcher.parse_etherscan_body(rate, "0xabc"),
            Err(OnchainError::RateLimited("etherscan"))
        ));
    }

    #[test]
    fn sourcify_v2_preserves_project_paths_and_accepts_both_match_types() {
        let fetcher = SourceFetcher::new();
        let addr = "0xabc0000000000000000000000000000000000001";
        for status in ["exact_match", "match"] {
            let body = serde_json::json!({
                "match": status,
                "address": addr,
                "chainId": "1",
                "sources": {
                    "sources/Token.sol": {"content": "import {Base} from './Base.sol'; contract Token is Base {}"},
                    "sources/Base.sol": {"content": "contract Base {}"}
                }
            });
            let mut files = fetcher
                .parse_sourcify_body(&body.to_string(), addr)
                .unwrap();
            files.sort_by(|a, b| a.path.cmp(&b.path));
            assert_eq!(files.len(), 2);
            assert_eq!(files[0].path, "sources/Base.sol");
            assert_eq!(files[1].path, "sources/Token.sol");
            assert!(files[1].content.contains("contract Token"));
        }
    }

    #[test]
    fn sourcify_v2_rejects_unverified_and_incomplete_responses() {
        let fetcher = SourceFetcher::new();
        assert!(matches!(
            fetcher.parse_sourcify_body(r#"{"match":null}"#, "0xabc"),
            Err(OnchainError::Unverified { .. })
        ));

        for body in [
            r#"{}"#,
            r#"{"match":"unexpected","sources":{"A.sol":{"content":"contract A {}"}}}"#,
            r#"{"match":"exact_match"}"#,
            r#"{"match":"match","sources":{}}"#,
            r#"{"match":"match","sources":[]}"#,
            r#"{"match":"match","sources":{"A.sol":{"content":"contract A {}"},"B.sol":{"urls":["https://example.com/B.sol"]}}}"#,
        ] {
            assert!(matches!(
                fetcher.parse_sourcify_body(body, "0xabc"),
                Err(OnchainError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn sourcify_v2_unsafe_source_path_is_rejected_before_writing() {
        let fetcher = SourceFetcher::new();
        let body = r#"{"match":"exact_match","sources":{"../../escape.sol":{"content":"contract Evil {}"}}}"#;
        let files = fetcher.parse_sourcify_body(body, "0xabc").unwrap();
        assert!(matches!(
            fetcher.write_sources(Path::new("/tmp/sourcify_v2_path_test"), &files),
            Err(OnchainError::UnsafePath(_))
        ));
    }
}
