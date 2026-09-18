//! Durable persistence engine with schema versioning, atomic writes, and safe recovery.
//!
//! Stores non-secret host profiles, application settings, and AI conversation history
//! in the application data directory.
//! Invariant: NEVER serializes passwords, private-key contents, tokens, or raw secrets.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Default ceiling on how many bytes are read from a persistence file.
///
/// These files hold the user's own configuration, not bulk data. Without a ceiling,
/// a single corrupt or substituted file would be read entirely into memory at
/// startup, so one bad file could make the app unusable.
pub const DEFAULT_MAX_PERSISTENCE_BYTES: u64 = 8 * 1024 * 1024;

/// Ceiling for the conversation store, which legitimately holds far more text than
/// the configuration files. It is still bounded: the store's own limits cap the
/// realistic size well below this.
pub const MAX_CONVERSATION_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Ceiling for the audit log.
///
/// Larger than the configuration files because the log grows with use rather than
/// with configuration, and because losing the ability to read it is worse than
/// reading a big file. It is still bounded, and [`crate::security::audit::AuditIntegrity`]
/// reports a distinct state when the file outgrows this — an unverifiable log is a
/// problem to surface, not to hide behind a generic read failure.
pub const MAX_AUDIT_LOG_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedEnvelope<T> {
    pub schema_version: u32,
    pub updated_at_utc: i64,
    pub payload: T,
}

impl<T> PersistedEnvelope<T> {
    pub fn new(payload: T, updated_at_utc: i64) -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            updated_at_utc,
            payload,
        }
    }
}

/// Durable storage manager handling atomic writes and corruption recovery.
#[derive(Debug, Clone)]
pub struct StorageManager {
    base_dir: PathBuf,
    /// Files that exist and are intact but could not be read by this build.
    ///
    /// Writing over one would destroy data this build does not understand — a file
    /// written by a newer version is the obvious case. Until the user resolves it the
    /// file is left untouched and saves to it fail loudly, because silently replacing
    /// it with an empty default is the worst possible outcome.
    ///
    /// A merely *corrupt* file is not protected: it is backed up to
    /// `<name>.corrupted.bak` on read, so overwriting the original loses nothing.
    protected_files: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

impl StorageManager {
    /// Creates a storage manager rooted at the specified directory.
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        let dir = base_dir.as_ref().to_path_buf();
        let _ = fs::create_dir_all(&dir);
        Self {
            base_dir: dir,
            protected_files: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
        }
    }

    /// True when the file exists but this build refused to read it.
    pub fn is_protected(&self, filename: &str) -> bool {
        self.protected_files
            .lock()
            .map(|set| set.contains(filename))
            .unwrap_or(false)
    }

    fn protect(&self, filename: &str) {
        if let Ok(mut set) = self.protected_files.lock() {
            set.insert(filename.to_string());
        }
    }

    /// Resolves default application data directory for Shellaxon.
    pub fn default_app_data_dir() -> PathBuf {
        if let Ok(appdata) = std::env::var("APPDATA") {
            PathBuf::from(appdata).join("shellaxon")
        } else if let Ok(home) = std::env::var("HOME") {
            PathBuf::from(home).join(".config").join("shellaxon")
        } else if let Ok(userprofile) = std::env::var("USERPROFILE") {
            PathBuf::from(userprofile).join(".shellaxon")
        } else {
            PathBuf::from(".shellaxon_data")
        }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// Atomically writes an envelope to disk with safe temp-file replacement.
    pub fn save_envelope<T: Serialize>(
        &self,
        filename: &str,
        envelope: &PersistedEnvelope<T>,
    ) -> Result<(), String> {
        // Never overwrite a file this build could not read. Doing so would replace
        // data from a newer version with an empty default — silent, irreversible loss.
        if self.is_protected(filename) {
            return Err(format!(
                "文件 {:?} 存在但本版本无法读取（可能由更新版本写入）。                 为避免覆盖其中可能存在的用户数据，已拒绝写入。                 请升级到较新版本，或先手动备份并移走该文件。",
                filename
            ));
        }

        let _ = fs::create_dir_all(&self.base_dir);
        let target_path = self.base_dir.join(filename);
        let tmp_path = self.base_dir.join(format!("{}.tmp", filename));

        let json_bytes = serde_json::to_vec_pretty(envelope)
            .map_err(|e| format!("Serialization error: {}", e))?;

        let mut tmp_file = File::create(&tmp_path)
            .map_err(|e| format!("Failed to create temporary file {:?}: {}", tmp_path, e))?;

        tmp_file
            .write_all(&json_bytes)
            .map_err(|e| format!("Failed to write temporary file: {}", e))?;

        tmp_file
            .sync_all()
            .map_err(|e| format!("Failed to flush temporary file: {}", e))?;

        drop(tmp_file);

        // Atomic replace
        #[cfg(windows)]
        {
            if target_path.exists() {
                let _ = fs::remove_file(&target_path);
            }
        }

        fs::rename(&tmp_path, &target_path).map_err(|e| {
            format!(
                "Failed to atomically rename file to {:?}: {}",
                target_path, e
            )
        })?;

        Ok(())
    }

    /// Loads an envelope from disk with safe recovery from corruption.
    pub fn load_envelope<T: DeserializeOwned>(
        &self,
        filename: &str,
    ) -> Result<Option<PersistedEnvelope<T>>, String> {
        self.load_envelope_with_limit(filename, DEFAULT_MAX_PERSISTENCE_BYTES)
    }

    /// Loads an envelope, refusing to read more than `max_bytes`.
    ///
    /// The size is checked from metadata **before** the file is read, so an oversized
    /// file is never pulled into memory at all.
    pub fn load_envelope_with_limit<T: DeserializeOwned>(
        &self,
        filename: &str,
        max_bytes: u64,
    ) -> Result<Option<PersistedEnvelope<T>>, String> {
        let target_path = self.base_dir.join(filename);
        if !target_path.exists() {
            return Ok(None);
        }

        // Refuse oversized files before reading a single byte.
        match fs::metadata(&target_path) {
            Ok(meta) if meta.len() > max_bytes => {
                // Intact but unreadable: protect it so a later save cannot replace it.
                self.protect(filename);
                return Err(format!(
                    "文件 {:?} 大小 {} 字节超过上限 {} 字节，已拒绝读取",
                    filename,
                    meta.len(),
                    max_bytes
                ));
            }
            Ok(_) => {}
            Err(e) => return Err(format!("Failed to stat file {:?}: {}", target_path, e)),
        }

        let mut file = match File::open(&target_path) {
            Ok(f) => f,
            Err(e) => return Err(format!("Failed to open file {:?}: {}", target_path, e)),
        };

        // Belt and braces: cap the reader too, in case the file grew between the
        // metadata check and the open.
        let mut content = String::new();
        if let Err(e) = (&mut file)
            .take(max_bytes.saturating_add(1))
            .read_to_string(&mut content)
        {
            return Err(format!("Failed to read file {:?}: {}", target_path, e));
        }
        if content.len() as u64 > max_bytes {
            return Err(format!(
                "文件 {:?} 在读取期间超过上限 {} 字节，已拒绝解析",
                filename, max_bytes
            ));
        }

        match serde_json::from_str::<PersistedEnvelope<T>>(&content) {
            Ok(envelope) => {
                // Check schema version migration if needed
                if envelope.schema_version > CURRENT_SCHEMA_VERSION {
                    // The file is intact and holds data from a newer build. Protect it:
                    // starting from defaults and then saving would destroy it.
                    self.protect(filename);
                    return Err(format!(
                        "File {:?} has newer schema version {} than supported {}",
                        filename, envelope.schema_version, CURRENT_SCHEMA_VERSION
                    ));
                }
                Ok(Some(envelope))
            }
            Err(err) => {
                // Safe recovery: preserve corrupted file and return None so defaults load cleanly
                let backup_path = self.base_dir.join(format!("{}.corrupted.bak", filename));
                let _ = fs::copy(&target_path, &backup_path);
                eprintln!(
                    "[Shellaxon Storage Warning] Corrupted persistence file {:?} backed up to {:?}: {}",
                    target_path,
                    backup_path,
                    err
                );
                Ok(None)
            }
        }
    }

    /// Deletes a persisted file.
    pub fn delete_file(&self, filename: &str) -> Result<bool, String> {
        let target_path = self.base_dir.join(filename);
        if target_path.exists() {
            fs::remove_file(target_path).map_err(|e| e.to_string())?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    struct SampleData {
        name: String,
        items: Vec<String>,
    }

    /// A single oversized file must not be read into memory at startup.
    #[test]
    fn test_oversized_file_is_refused_without_being_read() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_size_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        // Write a file larger than the limit we will ask for. It does not need to be
        // valid JSON: the size check must reject it first.
        let payload = "x".repeat(4096);
        let envelope = PersistedEnvelope::new(
            SampleData {
                name: "big".to_string(),
                items: vec![payload],
            },
            1,
        );
        storage.save_envelope("big.json", &envelope).expect("write");

        // A limit below the real size is refused.
        let refused = storage.load_envelope_with_limit::<SampleData>("big.json", 64);
        assert!(refused.is_err(), "an oversized file must be refused");
        assert!(refused.unwrap_err().contains("超过上限"));

        // A generous limit still reads it.
        let ok = storage
            .load_envelope_with_limit::<SampleData>("big.json", 1024 * 1024)
            .expect("load");
        assert!(ok.is_some());

        // A missing file is still simply absent, not an error.
        assert!(storage
            .load_envelope_with_limit::<SampleData>("missing.json", 64)
            .expect("missing is not an error")
            .is_none());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A file from a newer version must not be destroyed by a later save.
    ///
    /// The scenario: a newer build writes a file this build cannot parse, the user
    /// downgrades, and the app starts from defaults. Without protection the first save
    /// would replace the newer file with an empty one — silent, irreversible loss of
    /// whatever the user had.
    #[test]
    fn test_a_file_from_a_newer_version_is_not_overwritten() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_future_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        // A file claiming a schema version this build does not know.
        let future = format!(
            r#"{{"schema_version":{},"updated_at_utc":1,"payload":{{"name":"important","items":["keep me"]}}}}"#,
            CURRENT_SCHEMA_VERSION + 1
        );
        std::fs::write(temp_dir.join("future.json"), &future).unwrap();

        // Reading it is refused, and the file is marked protected.
        assert!(storage.load_envelope::<SampleData>("future.json").is_err());
        assert!(storage.is_protected("future.json"));

        // Saving to it is refused, so the original content survives.
        let attempt = storage.save_envelope(
            "future.json",
            &PersistedEnvelope::new(
                SampleData {
                    name: "default".to_string(),
                    items: Vec::new(),
                },
                2,
            ),
        );
        assert!(
            attempt.is_err(),
            "writing over an unreadable file must be refused"
        );
        assert!(attempt.unwrap_err().contains("拒绝写入"));

        let on_disk = std::fs::read_to_string(temp_dir.join("future.json")).unwrap();
        assert_eq!(on_disk, future, "the newer file must be untouched");
        assert!(on_disk.contains("keep me"));

        // A different, readable file is unaffected by the protection.
        assert!(storage
            .save_envelope(
                "other.json",
                &PersistedEnvelope::new(
                    SampleData {
                        name: "fine".to_string(),
                        items: Vec::new(),
                    },
                    3,
                )
            )
            .is_ok());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A file written by an older build must load and survive an upgrade.
    ///
    /// The invariant worth pinning is the *rejection direction*: only a version this build
    /// cannot read is refused. An older version is readable, so treating any version
    /// mismatch as "unreadable" would strand every existing user's data on upgrade — and
    /// the newer-version guard sits one comparison away from exactly that mistake.
    ///
    /// `CURRENT_SCHEMA_VERSION` is currently 1, so 0 is the only expressible "older"
    /// version; it is the same code path a future version 2 would take reading a version 1
    /// file.
    ///
    /// The byte-stability check below is weaker than it looks: there is no migration
    /// function yet, so what it actually verifies is that serialization is deterministic.
    /// It becomes a real idempotency check only once a version 2 migration exists.
    #[test]
    fn test_an_older_schema_version_loads_and_survives_an_upgrade() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_migrate_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let older_version = CURRENT_SCHEMA_VERSION - 1;
        let older = format!(
            r#"{{"schema_version":{},"updated_at_utc":1,"payload":{{"name":"legacy","items":["a","b"]}}}}"#,
            older_version
        );
        std::fs::write(temp_dir.join("legacy.json"), &older).unwrap();

        // Readable, therefore neither corrupt nor protected.
        let first: PersistedEnvelope<SampleData> = storage
            .load_envelope("legacy.json")
            .expect("an older file must load")
            .expect("present");
        assert!(
            !storage.is_protected("legacy.json"),
            "an older, readable file must not be protected"
        );
        assert_eq!(first.schema_version, older_version);
        assert_eq!(first.payload.name, "legacy");

        // Saving at the current version is the upgrade step.
        storage
            .save_envelope(
                "legacy.json",
                &PersistedEnvelope::new(first.payload.clone(), first.updated_at_utc),
            )
            .expect("upgrade");

        let after_upgrade: PersistedEnvelope<SampleData> = storage
            .load_envelope("legacy.json")
            .expect("load")
            .expect("present");
        assert_eq!(after_upgrade.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(
            after_upgrade.payload, first.payload,
            "the payload must survive the upgrade"
        );

        // Re-saving produces identical bytes: with no migration function in play this
        // asserts serialization stability rather than migration idempotency.
        let bytes_once = std::fs::read_to_string(temp_dir.join("legacy.json")).unwrap();
        storage
            .save_envelope("legacy.json", &after_upgrade)
            .expect("re-save");
        let bytes_twice = std::fs::read_to_string(temp_dir.join("legacy.json")).unwrap();
        assert_eq!(
            bytes_once, bytes_twice,
            "re-running the upgrade must not change the file"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A corrupt file is backed up rather than protected: overwriting it loses
    /// nothing, so blocking writes would only strand the user.
    #[test]
    fn test_a_corrupt_file_is_backed_up_and_not_protected() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_corrupt_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        std::fs::write(temp_dir.join("broken.json"), "not json at all").unwrap();

        assert!(matches!(
            storage.load_envelope::<SampleData>("broken.json"),
            Ok(None) | Err(_)
        ));
        assert!(
            temp_dir.join("broken.json.corrupted.bak").exists(),
            "the corrupt file is preserved for inspection"
        );
        assert!(
            !storage.is_protected("broken.json"),
            "a corrupt file must not block further writes"
        );

        // Writing a fresh file over it succeeds.
        assert!(storage
            .save_envelope(
                "broken.json",
                &PersistedEnvelope::new(
                    SampleData {
                        name: "recovered".to_string(),
                        items: Vec::new(),
                    },
                    4,
                )
            )
            .is_ok());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A file carrying an unexpected field is rejected rather than silently accepted.
    #[test]
    fn test_unknown_fields_are_rejected() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_unknown_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        let raw = r#"{"schema_version":1,"updated_at_utc":1,"payload":{"name":"a","items":[],"surprise":true}}"#;
        std::fs::create_dir_all(&temp_dir).unwrap();
        std::fs::write(temp_dir.join("strict.json"), raw).unwrap();

        // `SampleData` in this module does not deny unknown fields, so the strictness
        // under test is the envelope's. A dedicated strict type is used instead.
        #[derive(Debug, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Strict {
            name: String,
            items: Vec<String>,
        }

        let result = storage.load_envelope::<Strict>("strict.json");
        // The storage layer treats an unparseable file as corrupt and backs it up
        // rather than failing the whole load, so the observable effect is `None`.
        assert!(matches!(result, Ok(None) | Err(_)));
        assert!(
            temp_dir.join("strict.json.corrupted.bak").exists(),
            "the rejected file is preserved for inspection"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_storage_atomic_save_and_load() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_test_storage_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        let data = SampleData {
            name: "test_profile".to_string(),
            items: vec!["item1".to_string(), "item2".to_string()],
        };
        let envelope = PersistedEnvelope::new(data.clone(), 1700000000);

        storage
            .save_envelope("test.json", &envelope)
            .expect("save envelope");

        let loaded: Option<PersistedEnvelope<SampleData>> =
            storage.load_envelope("test.json").expect("load envelope");
        assert!(loaded.is_some());
        let unwrap = loaded.unwrap();
        assert_eq!(unwrap.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(unwrap.updated_at_utc, 1700000000);
        assert_eq!(unwrap.payload, data);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_storage_corrupted_file_safe_recovery() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_test_corrupt_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        // Write invalid corrupted json
        let corrupt_path = temp_dir.join("corrupt.json");
        fs::write(&corrupt_path, "NOT VALID JSON {{{{").expect("write corrupt");

        let loaded: Option<PersistedEnvelope<SampleData>> =
            storage.load_envelope("corrupt.json").expect("safe load");
        assert!(loaded.is_none());

        // Backup file should have been created
        let backup_path = temp_dir.join("corrupt.json.corrupted.bak");
        assert!(backup_path.exists());

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
