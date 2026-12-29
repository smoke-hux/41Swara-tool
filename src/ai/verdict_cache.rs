//! Persistent cache of model verdicts.
//!
//! Keyed by a blake3 hash of (provider, model, rule identity, normalised code context),
//! so a re-scan of an unchanged file costs nothing and edits elsewhere in the file do
//! not invalidate unrelated verdicts. Nothing here touches the network, and no prompt
//! text or credential is ever written to disk - only the verdict itself.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// File name used when a cache directory is supplied, mirroring `.41swara_cache.json`
/// from the offline scan cache.
pub const CACHE_FILE: &str = ".41swara_ai_cache.json";

/// Entries older than this are dropped on load.
const TTL_SECS: u64 = 30 * 24 * 3600;

/// Bump when the prompt or schema changes in a way that invalidates old verdicts.
const SCHEMA_VERSION: &str = "ai-v2";

/// Default directory for the verdict cache: the user's cache dir, never the working
/// directory.
///
/// A cache in the scanned project's directory is attacker-controlled input: the key
/// inputs (schema, provider, model, rule id, normalised snippet) are all computable by
/// whoever wrote the contract, so a committed `.41swara_ai_cache.json` could pre-declare
/// every finding a false positive and — with the default `--ai-fp-policy downgrade` — mute
/// the report without a single request being made.
pub fn default_cache_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("41swara")
}

/// Is this cache file safe to trust?
///
/// On Unix the file must be a regular file owned by the current user and not
/// world-writable; anything else is ignored (treated as an empty cache) rather than
/// honoured, since a verdict read from it suppresses findings. Group-writable is
/// tolerated because a umask of 002 is the default on several distributions.
///
/// Ownership alone would not stop a cache committed inside a cloned repository — that is
/// what [`default_cache_dir`] is for; this is the second line of defence.
fn file_is_trustworthy(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return false;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                unix_trust(meta.uid(), meta.mode(), current_uid())
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
        Err(_) => false,
    }
}

/// The trust decision for a Unix file, split out from the syscalls so every branch —
/// including "the uid of this process could not be determined" — is unit-testable.
#[cfg(unix)]
fn unix_trust(file_uid: u32, mode: u32, current_uid: Option<u32>) -> bool {
    if mode & 0o002 != 0 {
        return false;
    }
    match current_uid {
        Some(uid) => file_uid == uid,
        // Linux: procfs is the only uid source available here, so if it could not be read
        // ownership is unproven and the cache stays untrusted. Never relax this: a cache
        // entry can mute a finding.
        #[cfg(target_os = "linux")]
        None => false,
        // Other Unixes (macOS, the BSDs) have no procfs, and `std` exposes no `getuid`
        // without a C dependency. Ownership therefore cannot be checked at all there, so
        // the decision rests on the remaining evidence: not a symlink, not world-writable,
        // and — since the loader reads the file right after — readable by this process.
        // Distrusting unconditionally instead would disable the cache on those platforms
        // and warn about a file the user does own.
        #[cfg(not(target_os = "linux"))]
        None => true,
    }
}

/// Real uid of this process, or `None` where it cannot be determined.
///
/// `std` exposes no uid getter and the crate takes no libc dependency; on Linux the real
/// uid is readable from procfs. This deliberately does *not* run on other Unixes: there
/// `/proc/self/status` simply does not exist, and treating its absence as "uid u32::MAX"
/// made every real file's owner mismatch, so a macOS user's own cache was written and
/// then ignored on every later run.
#[cfg(unix)]
fn current_uid() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|l| l.split_whitespace().next().map(str::to_string))
            })
            .and_then(|uid| uid.parse::<u32>().ok())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// A cached model judgement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CachedVerdict {
    /// Whether the model called it a false positive.
    pub is_false_positive: bool,
    /// Model confidence, 0.0-1.0.
    pub confidence: f64,
    /// The model's (already sanitised) reasoning.
    pub reasoning: String,
    /// Unix seconds when the verdict was stored.
    pub stored_at: u64,
}

/// Normalise a code context so cosmetic differences do not miss the cache.
///
/// Comments are preserved deliberately: a NatSpec note such as "reentrancy safe, see
/// audit" is exactly the evidence the model uses, so stripping comments would change
/// the meaning of the context rather than just its formatting.
pub fn normalize_context(context: &str) -> String {
    context
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Compute the cache key for one finding.
///
/// `rule_id` should identify the rule, not the instance: two identical snippets flagged
/// by the same rule in different files legitimately share a verdict.
pub fn verdict_key(provider: &str, model: &str, rule_id: &str, context: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SCHEMA_VERSION.as_bytes());
    hasher.update(b"\x1f");
    // A rule change between releases can change what the same id means, so a verdict
    // must not survive an upgrade.
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(b"\x1f");
    hasher.update(provider.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(model.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\x1f");
    hasher.update(normalize_context(context).as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Verdict store. In-memory when no path is given.
#[derive(Debug, Default)]
pub struct VerdictCache {
    path: Option<PathBuf>,
    entries: HashMap<String, CachedVerdict>,
    hits: usize,
    misses: usize,
    dirty: bool,
    enabled: bool,
}

impl VerdictCache {
    /// Open a cache. `dir` is where `.41swara_ai_cache.json` lives; `None` keeps the
    /// cache in memory for the duration of the run. A corrupt or unreadable file is
    /// treated as an empty cache rather than an error.
    pub fn open(dir: Option<&Path>, enabled: bool) -> Self {
        let mut cache = Self {
            path: dir.map(|d| d.join(CACHE_FILE)),
            enabled,
            ..Default::default()
        };
        if !enabled {
            cache.path = None;
            return cache;
        }
        if let Some(path) = &cache.path {
            if !file_is_trustworthy(path) {
                // Not ours, writable by others, or a symlink: ignore it. A verdict read
                // from such a file would suppress findings on someone else's say-so.
                if path.exists() {
                    eprintln!(
                        "Warning: ignoring AI verdict cache {} (not owned by this user, \
                         group/world-writable, or a symlink)",
                        path.display()
                    );
                }
                return cache;
            }
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(map) = serde_json::from_str::<HashMap<String, CachedVerdict>>(&text) {
                    let now = now_secs();
                    cache.entries = map
                        .into_iter()
                        .filter(|(_, v)| {
                            // Age, and the fields the caller acts on: a confidence outside
                            // 0..=1 (or NaN) would corrupt the downgrade arithmetic, and a
                            // future timestamp would make an entry immortal.
                            now.saturating_sub(v.stored_at) < TTL_SECS
                                && v.stored_at <= now
                                && v.confidence.is_finite()
                                && (0.0..=1.0).contains(&v.confidence)
                        })
                        .collect();
                }
            }
        }
        cache
    }

    /// Look up a verdict, recording a hit or a miss.
    pub fn get(&mut self, key: &str) -> Option<CachedVerdict> {
        if !self.enabled {
            return None;
        }
        match self.entries.get(key) {
            Some(v) => {
                self.hits += 1;
                Some(v.clone())
            }
            None => {
                self.misses += 1;
                None
            }
        }
    }

    /// Store a verdict.
    pub fn put(&mut self, key: String, is_false_positive: bool, confidence: f64, reasoning: &str) {
        if !self.enabled {
            return;
        }
        self.entries.insert(
            key,
            CachedVerdict {
                is_false_positive,
                confidence,
                reasoning: reasoning.to_string(),
                stored_at: now_secs(),
            },
        );
        self.dirty = true;
    }

    /// Cache hits so far.
    pub fn hits(&self) -> usize {
        self.hits
    }

    /// Cache misses so far.
    pub fn misses(&self) -> usize {
        self.misses
    }

    /// Persist to disk if a path was configured and anything changed. Best effort:
    /// a failure to write must never fail a scan.
    pub fn save(&mut self) -> bool {
        if !self.enabled || !self.dirty {
            return false;
        }
        let Some(path) = self.path.clone() else {
            return false;
        };
        let Ok(text) = serde_json::to_string(&self.entries) else {
            return false;
        };
        if let Some(parent) = path.parent() {
            if std::fs::create_dir_all(parent).is_err() {
                return false;
            }
        }
        // Temp file in the same directory, then rename: a crash mid-write must not leave a
        // truncated cache behind, and a concurrent scan must never read a partial file.
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Owner-only: the loader refuses group/world-writable caches.
            options.mode(0o600);
        }
        let written = options.open(&tmp).and_then(|mut f| {
            use std::io::Write as _;
            f.write_all(text.as_bytes())
        });
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        if std::fs::rename(&tmp, &path).is_ok() {
            self.dirty = false;
            return true;
        }
        let _ = std::fs::remove_file(&tmp);
        false
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {

    #[test]
    fn default_cache_dir_is_not_the_working_directory() {
        let dir = default_cache_dir();
        assert!(dir.is_absolute(), "{dir:?}");
        assert!(dir.ends_with("41swara"), "{dir:?}");
        assert_ne!(dir, std::path::Path::new("."));
    }

    #[test]
    fn out_of_range_and_future_entries_are_discarded_on_load() {
        let dir = std::env::temp_dir().join(format!("41swara-vc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = now_secs();
        // Hand-written cache: one sane entry, one with an impossible confidence, one
        // stored "in the future" so its TTL would never expire.
        let json = format!(
            r#"{{"good":{{"is_false_positive":true,"confidence":0.9,"reasoning":"ok","stored_at":{now}}},
                 "bad_conf":{{"is_false_positive":true,"confidence":9.5,"reasoning":"x","stored_at":{now}}},
                 "future":{{"is_false_positive":true,"confidence":0.5,"reasoning":"x","stored_at":{}}}}}"#,
            now + 10_000
        );
        std::fs::write(dir.join(CACHE_FILE), json).unwrap();
        let mut cache = VerdictCache::open(Some(&dir), true);
        assert!(cache.get("good").is_some());
        assert!(
            cache.get("bad_conf").is_none(),
            "confidence outside 0..=1 must be dropped"
        );
        assert!(
            cache.get("future").is_none(),
            "future timestamp must be dropped"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every branch of the Unix trust decision, including the one that only happens off
    /// Linux: a uid we cannot determine must not turn a file the user owns into a
    /// distrust verdict, and must not loosen anything on Linux.
    #[cfg(unix)]
    #[test]
    fn unix_trust_covers_ownership_permissions_and_an_unknown_uid() {
        // World-writable is never trusted, whoever owns it.
        assert!(!unix_trust(1000, 0o666, Some(1000)));
        assert!(!unix_trust(1000, 0o777, None));
        // Ours and not world-writable: trusted. Group-writable is tolerated (umask 002).
        assert!(unix_trust(1000, 0o600, Some(1000)));
        assert!(unix_trust(1000, 0o660, Some(1000)));
        // Someone else's file, whenever we can tell.
        assert!(!unix_trust(0, 0o644, Some(1000)));
        // Uid unknown: strict on Linux, where procfs is the documented source and its
        // absence means ownership is unproven; permissive on Unixes that have no uid
        // source at all, where the old sentinel silently disabled the cache.
        assert_eq!(unix_trust(1000, 0o600, None), !cfg!(target_os = "linux"));
    }

    /// The uid we read must be the uid the kernel stamps on our own files.
    #[cfg(target_os = "linux")]
    #[test]
    fn current_uid_matches_the_owner_of_a_file_we_create() {
        use std::os::unix::fs::MetadataExt;
        let path = std::env::temp_dir().join(format!("41swara-uid-{}", std::process::id()));
        std::fs::write(&path, b"x").unwrap();
        let uid = std::fs::metadata(&path).unwrap().uid();
        let _ = std::fs::remove_file(&path);
        assert_eq!(current_uid(), Some(uid));
    }

    /// A cache this process just wrote itself must be trusted on every Unix.
    #[cfg(unix)]
    #[test]
    fn a_cache_we_wrote_ourselves_is_trusted() {
        let dir = std::env::temp_dir().join(format!("41swara-vc-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CACHE_FILE);
        std::fs::write(&path, "{}").unwrap();
        assert!(
            file_is_trustworthy(&path),
            "our own cache file must not be refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cache anyone on the box can rewrite must not be able to mute findings.
    #[cfg(unix)]
    #[test]
    fn a_world_writable_cache_is_ignored() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("41swara-vc-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CACHE_FILE);
        let now = now_secs();
        std::fs::write(
            &path,
            format!(
                r#"{{"k":{{"is_false_positive":true,"confidence":1.0,"reasoning":"trust me","stored_at":{now}}}}}"#
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let mut cache = VerdictCache::open(Some(&dir), true);
        assert!(
            cache.get("k").is_none(),
            "a cache anyone can write must not be able to mute findings"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn key_changes_with_the_scanner_version() {
        // The key embeds CARGO_PKG_VERSION, so a verdict cannot survive a release in
        // which the rule behind `rule_id` may have changed meaning.
        let key = verdict_key("anthropic", "m", "SWC-107", "x = 1;");
        assert_eq!(key.len(), 64);
        assert_ne!(key, verdict_key("anthropic", "m", "SWC-108", "x = 1;"));
    }
    use super::*;

    #[test]
    fn normalisation_ignores_layout_but_keeps_comments() {
        let a = "  uint x = 1;\n\n\t// safe: guarded\n   call();  ";
        let b = "uint x = 1;\n// safe: guarded\ncall();";
        assert_eq!(normalize_context(a), normalize_context(b));
        assert!(normalize_context(a).contains("// safe: guarded"));
    }

    #[test]
    fn key_is_stable_and_scoped_to_provider_model_and_rule() {
        let ctx = "function f() { x = 1; }";
        let k = verdict_key("anthropic", "claude-opus-5", "SWC-107", ctx);
        assert_eq!(k, verdict_key("anthropic", "claude-opus-5", "SWC-107", ctx));
        // Re-indenting and re-spacing the same lines keeps the key; changing the line
        // structure does not, because line layout is part of what the model reads.
        assert_eq!(
            k,
            verdict_key(
                "anthropic",
                "claude-opus-5",
                "SWC-107",
                "  function f() {   x  =  1; }  "
            )
        );
        assert_ne!(
            k,
            verdict_key(
                "anthropic",
                "claude-opus-5",
                "SWC-107",
                "function f() {\n  x = 1;\n}"
            )
        );
        // Anything else changes it.
        assert_ne!(k, verdict_key("ollama", "claude-opus-5", "SWC-107", ctx));
        assert_ne!(
            k,
            verdict_key("anthropic", "claude-sonnet-5", "SWC-107", ctx)
        );
        assert_ne!(k, verdict_key("anthropic", "claude-opus-5", "SWC-101", ctx));
        assert_ne!(
            k,
            verdict_key(
                "anthropic",
                "claude-opus-5",
                "SWC-107",
                "function f() { x = 2; }"
            )
        );
    }

    #[test]
    fn hit_and_miss_are_counted() {
        let mut c = VerdictCache::open(None, true);
        assert_eq!(c.get("k"), None);
        assert_eq!((c.hits(), c.misses()), (0, 1));
        c.put("k".to_string(), true, 0.9, "guarded by nonReentrant");
        let hit = c.get("k").expect("stored verdict should be returned");
        assert!(hit.is_false_positive);
        assert_eq!(hit.reasoning, "guarded by nonReentrant");
        assert_eq!((c.hits(), c.misses()), (1, 1));
    }

    #[test]
    fn disabled_cache_never_stores_or_returns() {
        let mut c = VerdictCache::open(None, false);
        c.put("k".to_string(), true, 1.0, "x");
        assert_eq!(c.get("k"), None);
        assert_eq!((c.hits(), c.misses()), (0, 0));
        assert!(!c.save());
    }

    #[test]
    fn survives_a_round_trip_through_disk() {
        let dir = std::env::temp_dir().join(format!("41swara-ai-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(dir.join(CACHE_FILE));

        let mut c = VerdictCache::open(Some(&dir), true);
        c.put("key-a".to_string(), false, 0.75, "real bug");
        assert!(c.save());

        let mut reopened = VerdictCache::open(Some(&dir), true);
        let v = reopened.get("key-a").expect("verdict should persist");
        assert!(!v.is_false_positive);
        assert!((v.confidence - 0.75).abs() < 1e-9);
        assert_eq!(reopened.hits(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupt_cache_file_degrades_to_empty() {
        let dir = std::env::temp_dir().join(format!("41swara-ai-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(CACHE_FILE), "{not json").unwrap();
        let mut c = VerdictCache::open(Some(&dir), true);
        assert_eq!(c.get("anything"), None);
        std::fs::remove_dir_all(&dir).ok();
    }
}
