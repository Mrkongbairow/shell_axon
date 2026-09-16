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
}

impl StorageManager {
    /// Creates a storage manager rooted at the specified directory.
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Self {
        let dir = base_dir.as_ref().to_path_buf();
        let _ = fs::create_dir_all(&dir);
        Self { base_dir: dir }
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
        let target_path = self.base_dir.join(filename);
        if !target_path.exists() {
            return Ok(None);
        }

        let mut file = match File::open(&target_path) {
            Ok(f) => f,
            Err(e) => return Err(format!("Failed to open file {:?}: {}", target_path, e)),
        };

        let mut content = String::new();
        if let Err(e) = file.read_to_string(&mut content) {
            return Err(format!("Failed to read file {:?}: {}", target_path, e));
        }

        match serde_json::from_str::<PersistedEnvelope<T>>(&content) {
            Ok(envelope) => {
                // Check schema version migration if needed
                if envelope.schema_version > CURRENT_SCHEMA_VERSION {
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
