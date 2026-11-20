//! Durable host connection recency store.
//!
//! Enforces Security Invariant: Stores only known host IDs and successful connection
//! timestamps. Never stores credentials, tokens, command lines, or terminal output.
//! History records are bounded and prune deleted or unknown host IDs.

use crate::storage::{PersistedEnvelope, StorageManager};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const RECENT_HOSTS_FILE: &str = "recent_hosts.json";
pub const MAX_RECENT_HOSTS: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRecencyRecord {
    pub host_id: String,
    pub connected_at_utc: i64,
    #[serde(default)]
    pub is_demo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRecencyEntry {
    pub host_id: String,
    pub connected_at_utc: i64,
    pub is_demo: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentHostsResponse {
    pub entries: Vec<HostRecencyEntry>,
    pub last_error: Option<String>,
}

#[derive(Debug)]
pub struct RecentHostStore {
    records: HashMap<String, HostRecencyRecord>,
    storage: Option<StorageManager>,
    last_persistence_error: Option<String>,
    last_load_error: Option<String>,
}

impl Default for RecentHostStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl RecentHostStore {
    /// Creates an empty recency store, loading only what was persisted.
    ///
    /// Fresh or legacy installations deserialize as empty; demo fixtures are
    /// never fabricated here so an empty state remains truthful.
    pub fn new(storage: Option<StorageManager>) -> Self {
        let mut store = Self {
            records: HashMap::new(),
            storage,
            last_persistence_error: None,
            last_load_error: None,
        };
        store.load_from_storage();
        store
    }

    fn load_from_storage(&mut self) -> bool {
        self.reload_from_storage()
    }

    /// Reloads recency records from storage with deterministic capping, deduplication,
    /// and canonical trimmed IDs. Preserves existing acknowledged memory on disk failure.
    pub fn reload_from_storage(&mut self) -> bool {
        if let Some(ref storage) = self.storage {
            let res = storage.load_envelope::<Vec<HostRecencyRecord>>(RECENT_HOSTS_FILE);
            let corruption_backup = storage
                .base_dir()
                .join(format!("{}.corrupted.bak", RECENT_HOSTS_FILE));

            match res {
                Ok(Some(envelope)) => {
                    let mut temp: HashMap<String, HostRecencyRecord> = HashMap::new();
                    for mut rec in envelope.payload {
                        let id = rec.host_id.trim().to_string();
                        if !id.is_empty() && rec.connected_at_utc > 0 {
                            rec.host_id = id.clone();
                            let entry = temp.entry(id).or_insert_with(|| rec.clone());
                            if rec.connected_at_utc > entry.connected_at_utc {
                                *entry = rec;
                            }
                        }
                    }

                    if temp.len() > MAX_RECENT_HOSTS {
                        let mut list: Vec<HostRecencyRecord> = temp.into_values().collect();
                        list.sort_by(|a, b| {
                            b.connected_at_utc
                                .cmp(&a.connected_at_utc)
                                .then_with(|| a.host_id.cmp(&b.host_id))
                        });
                        list.truncate(MAX_RECENT_HOSTS);
                        self.records.clear();
                        for rec in list {
                            self.records.insert(rec.host_id.clone(), rec);
                        }
                    } else {
                        self.records = temp;
                    }
                    self.last_load_error = None;
                    return true;
                }
                Ok(None) => {
                    if corruption_backup.exists() {
                        self.last_load_error =
                            Some("历史记录文件已损坏并已备份，已恢复为空白历史".to_string());
                    } else {
                        self.last_load_error = None;
                    }
                    return false;
                }
                Err(err) => {
                    // On read failure, preserve existing acknowledged memory
                    self.last_load_error = Some(err);
                    return false;
                }
            }
        }
        false
    }

    pub fn has_load_error(&self) -> bool {
        self.last_load_error.is_some()
    }

    fn persist(&mut self, now_utc: i64) -> Result<(), String> {
        if let Some(ref storage) = self.storage {
            let mut list: Vec<HostRecencyRecord> = self.records.values().cloned().collect();
            list.sort_by(|a, b| {
                b.connected_at_utc
                    .cmp(&a.connected_at_utc)
                    .then_with(|| a.host_id.cmp(&b.host_id))
            });
            let envelope = PersistedEnvelope::new(list, now_utc);
            match storage.save_envelope(RECENT_HOSTS_FILE, &envelope) {
                Ok(()) => {
                    self.last_persistence_error = None;
                    Ok(())
                }
                Err(err) => {
                    self.last_persistence_error = Some(err.clone());
                    Err(err)
                }
            }
        } else {
            self.last_persistence_error = None;
            Ok(())
        }
    }

    /// Records a confirmed successful connection event.
    ///
    /// - Deduplicates by host ID.
    /// - Keeps the newer timestamp if an out-of-order completion reports an older one.
    /// - Bounds in-memory storage to `MAX_RECENT_HOSTS`.
    /// - Transactional: On persistence failure, completely rolls back memory to the last
    ///   confirmed state across all affected records (including evicted entries) and
    ///   tracks the error without crashing or corrupting state.
    pub fn record_success(
        &mut self,
        host_id: &str,
        connected_at_utc: i64,
        is_demo: bool,
    ) -> Result<(), String> {
        let trimmed_id = host_id.trim();
        if trimmed_id.is_empty() || connected_at_utc <= 0 {
            return Err("无效的主机历史元数据".to_string());
        }

        if let Some(existing) = self.records.get(trimmed_id) {
            if existing.connected_at_utc >= connected_at_utc {
                return Ok(());
            }
        }

        let prior_records = self.records.clone();

        if self.records.len() >= MAX_RECENT_HOSTS && !self.records.contains_key(trimmed_id) {
            if let Some((oldest_id, _)) = self
                .records
                .iter()
                .min_by(|(_, a), (_, b)| {
                    a.connected_at_utc
                        .cmp(&b.connected_at_utc)
                        .then_with(|| b.host_id.cmp(&a.host_id))
                })
                .map(|(k, v)| (k.clone(), v.connected_at_utc))
            {
                self.records.remove(&oldest_id);
            }
        }

        self.records.insert(
            trimmed_id.to_string(),
            HostRecencyRecord {
                host_id: trimmed_id.to_string(),
                connected_at_utc,
                is_demo,
            },
        );

        if let Err(err) = self.persist(connected_at_utc) {
            self.records = prior_records;
            return Err(err);
        }

        Ok(())
    }

    /// Removes a host from recency history, e.g. when the host is deleted.
    pub fn remove_host(&mut self, host_id: &str, now_utc: i64) -> Result<bool, String> {
        let trimmed_id = host_id.trim();
        if self.records.remove(trimmed_id).is_some() {
            let _ = self.persist(now_utc);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Prunes any host records that do not belong to the known host set.
    pub fn prune_unknown_hosts(&mut self, known_host_ids: &HashSet<String>, now_utc: i64) {
        let before_len = self.records.len();
        self.records.retain(|id, _| known_host_ids.contains(id));
        if self.records.len() != before_len {
            let _ = self.persist(now_utc);
        }
    }

    /// Returns the filtered and sorted recent host list for known saved hosts only.
    /// Deterministic order: most recent connection first, tie-broken by host ID.
    pub fn list_for_known_hosts(&self, known_host_ids: &HashSet<String>) -> RecentHostsResponse {
        let mut entries: Vec<HostRecencyEntry> = self
            .records
            .values()
            .filter(|r| known_host_ids.contains(&r.host_id))
            .map(|r| HostRecencyEntry {
                host_id: r.host_id.clone(),
                connected_at_utc: r.connected_at_utc,
                is_demo: r.is_demo,
            })
            .collect();

        entries.sort_by(|a, b| {
            b.connected_at_utc
                .cmp(&a.connected_at_utc)
                .then_with(|| a.host_id.cmp(&b.host_id))
        });

        let last_error = self
            .last_persistence_error
            .clone()
            .or_else(|| self.last_load_error.clone());

        RecentHostsResponse {
            entries,
            last_error,
        }
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_persistence_error
            .clone()
            .or_else(|| self.last_load_error.clone())
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_temp_storage(label: &str) -> (StorageManager, std::path::PathBuf) {
        let fixtures_dir = if let Ok(custom) = std::env::var("SHELLAXON_TEST_FIXTURES_DIR") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                std::path::PathBuf::from(trimmed)
            } else {
                std::env::temp_dir()
            }
        } else {
            std::env::temp_dir()
        };
        let dir = fixtures_dir.join(format!("recency_test_{}_{}", label, uuid::Uuid::new_v4()));
        let _ = fs::create_dir_all(&dir);
        let storage = StorageManager::new(&dir);
        (storage, dir)
    }

    #[test]
    fn test_fresh_store_deserializes_empty_not_demo() {
        let (storage, dir) = make_temp_storage("fresh_empty");
        let store = RecentHostStore::new(Some(storage));
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        let mut known = HashSet::new();
        known.insert("web-prod-01".to_string());
        let res = store.list_for_known_hosts(&known);
        assert!(res.entries.is_empty());
        assert!(res.last_error.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_persist_and_reload_restores_confirmed_history() {
        let (storage, dir) = make_temp_storage("persist_reload");
        {
            let mut store = RecentHostStore::new(Some(storage.clone()));
            store
                .record_success("host-a", 1700000100, false)
                .expect("record host-a");
            store
                .record_success("host-b", 1700000200, false)
                .expect("record host-b");
            store
                .record_success("host-demo", 1700000150, true)
                .expect("record host-demo");
        }

        // Simulate app restart by loading new instance from storage
        let reloaded = RecentHostStore::new(Some(storage));
        assert_eq!(reloaded.len(), 3);

        let mut known = HashSet::new();
        known.insert("host-a".to_string());
        known.insert("host-b".to_string());
        known.insert("host-demo".to_string());

        let res = reloaded.list_for_known_hosts(&known);
        assert_eq!(res.entries.len(), 3);
        // host-b (200), host-demo (150), host-a (100)
        assert_eq!(res.entries[0].host_id, "host-b");
        assert_eq!(res.entries[1].host_id, "host-demo");
        assert!(res.entries[1].is_demo);
        assert_eq!(res.entries[2].host_id, "host-a");
        assert!(!res.entries[2].is_demo);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_deduplication_and_sorting_tie_break() {
        let (storage, dir) = make_temp_storage("dedup_sort");
        let mut store = RecentHostStore::new(Some(storage));

        store
            .record_success("host-z", 1700000500, false)
            .expect("ok");
        store
            .record_success("host-a", 1700000500, false)
            .expect("ok");
        // Update host-z with older timestamp -> should NOT roll back
        store
            .record_success("host-z", 1700000100, false)
            .expect("ok");

        let mut known = HashSet::new();
        known.insert("host-z".to_string());
        known.insert("host-a".to_string());

        let res = store.list_for_known_hosts(&known);
        assert_eq!(res.entries.len(), 2);
        // Same timestamp 1700000500: tie broken deterministically by host_id ("host-a" before "host-z")
        assert_eq!(res.entries[0].host_id, "host-a");
        assert_eq!(res.entries[1].host_id, "host-z");
        assert_eq!(res.entries[1].connected_at_utc, 1700000500);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_unknown_and_deleted_hosts_are_pruned() {
        let (storage, dir) = make_temp_storage("pruning");
        let mut store = RecentHostStore::new(Some(storage));

        store.record_success("h1", 100, false).unwrap();
        store.record_success("h2", 200, false).unwrap();
        store.record_success("h3", 300, false).unwrap();

        // Only h1 and h3 exist in saved host inventory
        let mut known = HashSet::new();
        known.insert("h1".to_string());
        known.insert("h3".to_string());

        let res = store.list_for_known_hosts(&known);
        assert_eq!(res.entries.len(), 2);
        assert_eq!(res.entries[0].host_id, "h3");
        assert_eq!(res.entries[1].host_id, "h1");

        // Explicit deletion of h1
        store.remove_host("h1", 350).unwrap();
        let res2 = store.list_for_known_hosts(&known);
        assert_eq!(res2.entries.len(), 1);
        assert_eq!(res2.entries[0].host_id, "h3");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_write_failure_preserves_last_confirmed_state_at_capacity() {
        let (storage, dir) = make_temp_storage("write_failure_at_capacity");
        // Build 2000 initial entries (cap MAX_RECENT_HOSTS) efficiently via fixture envelope
        let mut initial_records = Vec::with_capacity(MAX_RECENT_HOSTS);
        for i in 0..MAX_RECENT_HOSTS {
            initial_records.push(HostRecencyRecord {
                host_id: format!("host-{:04}", i),
                connected_at_utc: 1000 + i as i64,
                is_demo: false,
            });
        }
        let envelope = PersistedEnvelope::new(initial_records, 1000 + MAX_RECENT_HOSTS as i64);
        storage.save_envelope(RECENT_HOSTS_FILE, &envelope).unwrap();

        let mut store = RecentHostStore::new(Some(storage.clone()));
        assert_eq!(store.len(), MAX_RECENT_HOSTS);

        // Snapshot acknowledged prior memory and persisted file bytes on disk
        let persisted_file = dir.join(RECENT_HOSTS_FILE);
        let persisted_bytes_before =
            fs::read(&persisted_file).expect("read initial persisted bytes");
        let memory_before = store.records.clone();

        // Oldest host is host-0000 (connected_at_utc: 1000)
        assert!(store.records.contains_key("host-0000"));

        // Force isolated filesystem failure: create the .tmp file path as a directory
        let tmp_file_path = dir.join(format!("{}.tmp", RECENT_HOSTS_FILE));
        fs::create_dir_all(&tmp_file_path).unwrap();

        // Attempting to insert incoming host at capacity MUST fail on disk write and trigger rollback
        let incoming_timestamp = 1000 + MAX_RECENT_HOSTS as i64 + 100;
        let res = store.record_success("incoming-overflow-host", incoming_timestamp, false);
        assert!(res.is_err());
        assert!(store.last_error().is_some());

        // 1. All prior memory remains unchanged (oldest record host-0000 is NOT evicted, incoming host is absent)
        assert_eq!(store.len(), MAX_RECENT_HOSTS);
        assert!(store.records.contains_key("host-0000"));
        assert!(!store.records.contains_key("incoming-overflow-host"));
        assert_eq!(store.records, memory_before);

        // 2. Persisted bytes on disk remain completely unchanged byte-for-byte
        let persisted_bytes_after =
            fs::read(&persisted_file).expect("read persisted bytes after failure");
        assert_eq!(persisted_bytes_before, persisted_bytes_after);

        // 3. Recover writability by removing the blocking .tmp directory
        fs::remove_dir_all(&tmp_file_path).unwrap();

        // 4. Retry recording the incoming host: MUST succeed, evict the oldest host (host-0000), and persist
        let retry_res = store.record_success("incoming-overflow-host", incoming_timestamp, false);
        assert!(retry_res.is_ok());
        assert!(store.last_error().is_none());
        assert_eq!(store.len(), MAX_RECENT_HOSTS);

        // Oldest record (host-0000) is now evicted; incoming-overflow-host is now present
        assert!(!store.records.contains_key("host-0000"));
        assert!(store.records.contains_key("incoming-overflow-host"));

        // Persisted bytes on disk are updated and differ from the prior snapshot
        let persisted_bytes_retried =
            fs::read(&persisted_file).expect("read persisted bytes after retry");
        assert_ne!(persisted_bytes_before, persisted_bytes_retried);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_load_deterministic_cap_and_canonical_ids() {
        let (storage, dir) = make_temp_storage("cap_dedup");
        // Create an envelope with 2005 records, untrimmed IDs, and duplicates
        let mut records = Vec::new();
        for i in 0..2005 {
            records.push(HostRecencyRecord {
                host_id: format!("  host-{:04}  ", i),
                connected_at_utc: 1000 + i as i64,
                is_demo: false,
            });
        }
        let envelope = PersistedEnvelope::new(records, 999999);
        storage.save_envelope(RECENT_HOSTS_FILE, &envelope).unwrap();

        // Load into store
        let store = RecentHostStore::new(Some(storage));
        // MUST be capped to exactly MAX_RECENT_HOSTS (2000)
        assert_eq!(store.len(), MAX_RECENT_HOSTS);

        // All IDs must be trimmed and canonical
        for (k, v) in &store.records {
            assert_eq!(k, &v.host_id);
            assert_eq!(k.trim(), k);
        }

        // Oldest 5 (i = 0, 1, 2, 3, 4) should have been truncated
        assert!(!store.records.contains_key("host-0000"));
        assert!(!store.records.contains_key("host-0004"));
        assert!(store.records.contains_key("host-0005"));
        assert!(store.records.contains_key("host-2004"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_read_error_retry_and_recovery() {
        let (storage, dir) = make_temp_storage("read_retry");
        let file_path = dir.join(RECENT_HOSTS_FILE);

        // Corrupt file
        fs::write(&file_path, b"not valid json").unwrap();
        let mut store = RecentHostStore::new(Some(storage.clone()));
        assert!(store.has_load_error());
        assert!(store.is_empty());

        // Now repair the file with valid records
        let valid_records = vec![HostRecencyRecord {
            host_id: "repaired-host".to_string(),
            connected_at_utc: 123456,
            is_demo: false,
        }];
        let envelope = PersistedEnvelope::new(valid_records, 123456);
        storage.save_envelope(RECENT_HOSTS_FILE, &envelope).unwrap();

        // Retry via reload_from_storage
        let recovered = store.reload_from_storage();
        assert!(recovered);
        assert!(!store.has_load_error());
        assert_eq!(store.len(), 1);
        assert!(store.records.contains_key("repaired-host"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corrupt_file_reports_truthful_recovery_state() {
        let (storage, dir) = make_temp_storage("corrupt");
        let file_path = dir.join(RECENT_HOSTS_FILE);
        fs::write(&file_path, b"invalid json content {{{").unwrap();

        let store = RecentHostStore::new(Some(storage));
        assert!(store.is_empty());
        assert!(store.last_error().is_some());

        let mut known = HashSet::new();
        known.insert("host-1".to_string());
        let res = store.list_for_known_hosts(&known);
        assert!(res.entries.is_empty());
        assert!(res.last_error.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
