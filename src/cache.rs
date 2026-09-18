//! Incremental Parsing Cache
//!
//! Caches AST and analysis results by file hash for:
//! - Skipping unchanged files on rescan
//! - Persisting cache to disk for CI/CD
//! - Fast incremental analysis

use blake3::Hasher;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::vulnerabilities::Vulnerability;

/// Old caches omitted confidence scores and finding metadata and cannot be upgraded
/// without rescanning. The envelope also separates results from different inputs.
const CACHE_SCHEMA_VERSION: u32 = 2;

#[derive(Serialize, Deserialize)]
struct CacheFile {
    schema_version: u32,
    namespace: String,
    entries: HashMap<String, CacheEntry>,
}

/// Cache entry for a single file
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub file_hash: String,
    pub file_path: String,
    pub last_modified: u64,
    pub vulnerabilities: Vec<Vulnerability>,
    pub scan_timestamp: u64,
}

/// Findings are already serializable. Keep every field and enum variant intact.
pub type CachedVulnerability = Vulnerability;

/// Hash the running executable once. Embedded rules, compiler knowledge, and parser
/// changes invalidate caches even for development builds with the same version.
fn engine_fingerprint() -> &'static str {
    static FINGERPRINT: once_cell::sync::Lazy<String> = once_cell::sync::Lazy::new(|| {
        let fingerprint = std::env::current_exe().and_then(|path| {
            let mut file = File::open(path)?;
            let mut hasher = Hasher::new();
            hash_reader(&mut hasher, &mut file)?;
            Ok(hasher.finalize().to_hex().to_string())
        });
        fingerprint.unwrap_or_else(|_| {
            // Failure to inspect the executable must cause a cold cache, not reuse
            // of results from an unidentified engine.
            format!("uncacheable-{}-{:?}", std::process::id(), SystemTime::now())
        })
    });
    &FINGERPRINT
}

/// Stream input into a fingerprint without loading whole dependency files into RAM.
pub(crate) fn hash_reader(hasher: &mut Hasher, reader: &mut impl Read) -> std::io::Result<()> {
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        hasher.update(&buffer[..count]);
    }
}

/// Cache statistics
#[derive(Debug, Default, Clone)]
pub struct CacheStats {
    pub hits: usize,
    pub misses: usize,
    pub invalidations: usize,
    pub total_entries: usize,
}

/// Incremental scanning cache
pub struct ScanCache {
    /// In-memory cache using concurrent hashmap
    entries: Arc<DashMap<String, CacheEntry>>,
    /// Path to persistent cache file
    cache_path: Option<PathBuf>,
    /// Cache TTL (time-to-live)
    ttl: Duration,
    /// Statistics
    stats: Arc<Mutex<CacheStats>>,
    /// Engine, analysis settings, and dependency snapshot identity.
    namespace: String,
}

impl ScanCache {
    /// Include every analysis input beyond the source in `context` (configuration,
    /// custom rules, dependency contents). The engine identity is added internally.
    pub fn with_context(cache_path: Option<&Path>, ttl_hours: u64, context: &str) -> Self {
        let cache = Self {
            entries: Arc::new(DashMap::new()),
            cache_path: cache_path.map(|p| p.to_path_buf()),
            ttl: Duration::from_secs(ttl_hours.saturating_mul(3600)),
            stats: Arc::new(Mutex::new(CacheStats::default())),
            namespace: Self::compute_hash(&format!(
                "{}:{}:{}:{}",
                CACHE_SCHEMA_VERSION,
                env!("CARGO_PKG_VERSION"),
                engine_fingerprint(),
                context
            )),
        };

        // Load existing cache from disk
        if let Some(path) = &cache.cache_path {
            if path.exists() {
                cache.load_from_disk();
            }
        }

        cache
    }

    /// Create a persistent cache scoped to the current analysis inputs.
    pub fn persistent_with_context(cache_dir: &Path, context: &str) -> Self {
        let cache_file = cache_dir.join(".41swara_cache.json");
        Self::with_context(Some(&cache_file), 168, context) // 1 week TTL
    }

    /// Compute hash for file content
    pub fn compute_hash(content: &str) -> String {
        let mut hasher = Hasher::new();
        hasher.update(content.as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    /// Check if file is cached and still valid
    pub fn is_cached(&self, file_path: &str, content: &str) -> bool {
        let hash = Self::compute_hash(content);

        if let Some(entry) = self.entries.get(file_path) {
            // Check hash match
            if entry.file_hash != hash {
                self.stats.lock().unwrap().invalidations += 1;
                return false;
            }

            // Check TTL
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default() // a pre-1970 clock must not panic the scan
                .as_secs();

            if now < entry.scan_timestamp
                || now.saturating_sub(entry.scan_timestamp) > self.ttl.as_secs()
            {
                self.stats.lock().unwrap().invalidations += 1;
                return false;
            }

            self.stats.lock().unwrap().hits += 1;
            true
        } else {
            self.stats.lock().unwrap().misses += 1;
            false
        }
    }

    /// Get cached vulnerabilities for a file
    pub fn get(&self, file_path: &str) -> Option<Vec<CachedVulnerability>> {
        self.entries
            .get(file_path)
            .map(|e| e.vulnerabilities.clone())
    }

    /// Store scan results in cache
    pub fn put(&self, file_path: &str, content: &str, vulnerabilities: &[Vulnerability]) {
        let hash = Self::compute_hash(content);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default() // a pre-1970 clock must not panic the scan
            .as_secs();

        let last_modified = fs::metadata(file_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs())
            .unwrap_or(now);

        let entry = CacheEntry {
            file_hash: hash,
            file_path: file_path.to_string(),
            last_modified,
            vulnerabilities: vulnerabilities.to_vec(),
            scan_timestamp: now,
        };

        self.entries.insert(file_path.to_string(), entry);
    }

    /// Save cache to disk
    pub fn save_to_disk(&self) -> Result<(), std::io::Error> {
        if let Some(path) = &self.cache_path {
            // Create parent directory if needed
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }

            let entries: HashMap<String, CacheEntry> = self
                .entries
                .iter()
                .map(|e| (e.key().clone(), e.value().clone()))
                .collect();

            let cache_data = CacheFile {
                schema_version: CACHE_SCHEMA_VERSION,
                namespace: self.namespace.clone(),
                entries,
            };
            // Publish a complete envelope atomically. Concurrent scanner processes
            // may replace each other's cache, but cannot mix or truncate entries.
            let temporary = path.with_extension(format!(
                "json.{}-{}.tmp",
                std::process::id(),
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            let result = (|| -> std::io::Result<()> {
                let mut writer = BufWriter::new(file);
                serde_json::to_writer(&mut writer, &cache_data)?;
                writer.flush()?;
                drop(writer);
                fs::rename(&temporary, path)
            })();
            if result.is_err() {
                let _ = fs::remove_file(&temporary);
            }
            result?;
        }
        Ok(())
    }

    /// Load cache from disk
    pub fn load_from_disk(&self) {
        if let Some(path) = &self.cache_path {
            if let Ok(file) = File::open(path) {
                let reader = BufReader::new(file);
                if let Ok(cache_data) = serde_json::from_reader::<_, CacheFile>(reader) {
                    if cache_data.schema_version == CACHE_SCHEMA_VERSION
                        && cache_data.namespace == self.namespace
                    {
                        for (key, value) in cache_data.entries {
                            self.entries.insert(key, value);
                        }
                    }
                }
            }
        }

        self.stats.lock().unwrap().total_entries = self.entries.len();
    }

    /// Get cache statistics
    pub fn stats(&self) -> CacheStats {
        let mut stats = self.stats.lock().unwrap().clone();
        stats.total_entries = self.entries.len();
        stats
    }

    /// Prune expired entries
    pub fn prune_expired(&self) {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default() // a pre-1970 clock must not panic the scan
            .as_secs();

        let ttl_secs = self.ttl.as_secs();

        self.entries.retain(|_, entry| {
            now >= entry.scan_timestamp && now.saturating_sub(entry.scan_timestamp) <= ttl_secs
        });
    }
}

impl Drop for ScanCache {
    fn drop(&mut self) {
        // Auto-save on drop. A failure never affects results (the scan already happened),
        // but it must be visible: with an unwritable --cache-dir every run silently
        // rescanned everything while the user believed caching was on.
        if let Err(error) = self.save_to_disk() {
            if let Some(path) = &self.cache_path {
                eprintln!(
                    "Warning: scan cache could not be saved to {}: {}",
                    path.display(),
                    error
                );
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::vulnerabilities::{VulnerabilityCategory, VulnerabilitySeverity};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Unique test-owned directory; never touches a user's cache or source tree.
    pub(crate) struct TestDirectory(pub PathBuf);

    impl TestDirectory {
        pub(crate) fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "41swara-cache-test-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn complete_finding() -> Vulnerability {
        let mut finding = Vulnerability::new(
            VulnerabilitySeverity::High,
            VulnerabilityCategory::EIP7702DelegateStorageCollision,
            "Delegate storage collision".into(),
            "A delegated account reuses persistent storage.".into(),
            12,
            "address owner;".into(),
            "Namespace delegated account storage.".into(),
        )
        .with_confidence_percent(97);
        finding.end_line_number = Some(15);
        finding.context_before = Some("contract Delegate {".into());
        finding.context_after = Some("}".into());
        finding.fix_suggestion = Some("Use a namespaced storage struct".into());
        finding.cvss_score = Some(8.1);
        finding.cvss_vector = Some("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H".into());
        finding.exploit_references = vec!["Regression fixture reference".into()];
        finding.attack_path = Some("Change delegation, then reinterpret account state.".into());
        finding
    }

    #[test]
    fn persistent_round_trip_preserves_every_finding_field() {
        let temp = TestDirectory::new();
        let finding = complete_finding();
        let expected = serde_json::to_value(&finding).unwrap();
        {
            let cache = ScanCache::persistent_with_context(&temp.0, "same-inputs");
            cache.put("Delegate.sol", "contract Delegate {}", &[finding]);
            cache.save_to_disk().unwrap();
        }
        let cache = ScanCache::persistent_with_context(&temp.0, "same-inputs");
        assert!(cache.is_cached("Delegate.sol", "contract Delegate {}"));
        let actual = cache.get("Delegate.sol").unwrap();
        assert_eq!(serde_json::to_value(&actual[0]).unwrap(), expected);
        assert_eq!(actual[0].confidence_percent, 97);
        assert_eq!(actual[0].get_swc_id_str(), Some("41S-086"));
    }

    #[test]
    fn changed_context_invalidates_even_unchanged_source() {
        let temp = TestDirectory::new();
        {
            let cache = ScanCache::persistent_with_context(&temp.0, "rules-and-dependencies-v1");
            cache.put("Vault.sol", "contract Vault {}", &[complete_finding()]);
        }
        let cache = ScanCache::persistent_with_context(&temp.0, "rules-and-dependencies-v2");
        assert!(!cache.is_cached("Vault.sol", "contract Vault {}"));
        assert!(cache.get("Vault.sol").is_none());
    }

    #[test]
    fn legacy_and_unknown_schema_caches_are_ignored() {
        let temp = TestDirectory::new();
        let path = temp.0.join(".41swara_cache.json");
        let cache = ScanCache::with_context(None, 168, "inputs");
        cache.put("Vault.sol", "source", &[complete_finding()]);
        let entries: HashMap<_, _> = cache
            .entries
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect();

        // A pre-envelope map has no reliable confidence/metadata contract.
        fs::write(&path, serde_json::to_vec(&entries).unwrap()).unwrap();
        assert_eq!(
            ScanCache::persistent_with_context(&temp.0, "inputs")
                .stats()
                .total_entries,
            0
        );

        let future = CacheFile {
            schema_version: CACHE_SCHEMA_VERSION + 1,
            namespace: cache.namespace.clone(),
            entries,
        };
        fs::write(&path, serde_json::to_vec(&future).unwrap()).unwrap();
        assert_eq!(
            ScanCache::persistent_with_context(&temp.0, "inputs")
                .stats()
                .total_entries,
            0
        );
    }

    #[test]
    fn changed_source_and_future_timestamp_are_cache_misses() {
        let cache = ScanCache::with_context(None, 168, "inputs");
        cache.put("Vault.sol", "old source", &[]);
        assert!(!cache.is_cached("Vault.sol", "new source"));
        cache.entries.get_mut("Vault.sol").unwrap().scan_timestamp = u64::MAX;
        assert!(!cache.is_cached("Vault.sol", "old source"));
        cache.prune_expired();
        assert_eq!(cache.stats().total_entries, 0);
    }
}
