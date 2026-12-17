//! OS-backed secret storage abstraction and in-memory test implementation.
//!
//! Invariant: Secrets remain within the native trust boundary.
//! API keys, passwords, and private keys are never serialized to ordinary disk configuration,
//! prompts, logs, or frontend IPC messages.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

pub const SHELLAXON_SERVICE_NAME: &str = "com.shellaxon.desktop";

/// Validates secret identifier to ensure it is safe, opaque, and well-formed.
pub fn validate_secret_key(key: &str) -> Result<(), String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("Secret identifier cannot be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("Secret identifier cannot exceed 128 characters".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == ':' || c == '-' || c == '_')
    {
        return Err("Secret identifier contains invalid characters: only alphanumeric, ':', '-', and '_' are allowed".to_string());
    }
    Ok(())
}

/// Builds the canonical secret key for a host password.
pub fn host_password_key(host_id: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "host:password-v1:{}",
        hex::encode(Sha256::digest(host_id.trim().as_bytes()))
    )
}

fn host_password_binding(host: &crate::hosts::model::HostProfile) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"SHELLAXON_HOST_PASSWORD_V1\0");
    for value in [
        host.id.as_str(),
        host.protocol.as_str(),
        &host.host.trim().to_ascii_lowercase(),
        &host.port.to_string(),
        host.username.as_str(),
    ] {
        let bytes = value.as_bytes();
        digest.update(
            u32::try_from(bytes.len())
                .expect("validated host field length")
                .to_be_bytes(),
        );
        digest.update(bytes);
    }
    hex::encode(digest.finalize())
}

/// A password is stored and its binding published as a single vault value.
pub fn set_bound_host_password(
    store: &dyn SecretStore,
    host: &crate::hosts::model::HostProfile,
    password: &str,
) -> Result<(), String> {
    let identity = host_password_binding(host);
    store.set_secret(
        &host_password_key(&host.id),
        &format!("{identity}\n{password}"),
    )
}

/// Old ID-only entries cannot prove which endpoint the operator authorized.
pub fn get_bound_host_password(
    store: &dyn SecretStore,
    host: &crate::hosts::model::HostProfile,
) -> Result<Option<String>, String> {
    let value = store.get_secret(&host_password_key(&host.id))?;
    Ok(value
        .as_deref()
        .and_then(|entry| entry.split_once('\n'))
        .filter(|(binding, password)| {
            *binding == host_password_binding(host) && !password.is_empty()
        })
        .map(|(_, password)| password.to_string()))
}

pub fn delete_host_password(store: &dyn SecretStore, host_id: &str) -> Result<bool, String> {
    let bound = store.delete_secret(&host_password_key(host_id));
    let legacy = store.delete_secret(&format!("host:{}:password", host_id.trim()));
    let bound_removed = bound?;
    let legacy_removed = legacy?;
    Ok(bound_removed || legacy_removed)
}

/// Builds the canonical secret key for a host private key.
pub fn host_private_key_key(host_id: &str) -> String {
    format!("host:{}:private_key", host_id.trim())
}

/// Builds the canonical secret key for a host passphrase.
pub fn host_passphrase_key(host_id: &str) -> String {
    format!("host:{}:passphrase", host_id.trim())
}

/// Abstract interface for secure credential storage.
pub trait SecretStore: Send + Sync {
    fn get_secret(&self, key: &str) -> Result<Option<String>, String>;
    fn set_secret(&self, key: &str, value: &str) -> Result<(), String>;
    fn delete_secret(&self, key: &str) -> Result<bool, String>;

    fn has_secret(&self, key: &str) -> Result<bool, String> {
        Ok(self.get_secret(key)?.is_some())
    }
}

/// In-memory secret store for isolated unit tests and sandboxed runs.
#[derive(Default)]
pub struct InMemorySecretStore {
    secrets: RwLock<HashMap<String, String>>,
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self {
            secrets: RwLock::new(HashMap::new()),
        }
    }
}

impl fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.secrets.read().map(|s| s.len()).unwrap_or(0);
        f.debug_struct("InMemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

impl SecretStore for InMemorySecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<String>, String> {
        validate_secret_key(key)?;
        let store = self.secrets.read().map_err(|e| e.to_string())?;
        Ok(store.get(key).cloned())
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<(), String> {
        validate_secret_key(key)?;
        let mut store = self.secrets.write().map_err(|e| e.to_string())?;
        store.insert(key.to_string(), value.to_string());
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<bool, String> {
        validate_secret_key(key)?;
        let mut store = self.secrets.write().map_err(|e| e.to_string())?;
        Ok(store.remove(key).is_some())
    }
}

/// OS-backed secret storage integrating with the system credential manager
/// (Windows Credential Manager on Windows, Keychain on macOS, Secret Service on Linux)
/// through the maintained `keyring` crate under an explicit service namespace.
pub struct OsKeyringSecretStore {
    service_name: String,
    legacy_vault_detected: bool,
}

impl fmt::Debug for OsKeyringSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsKeyringSecretStore")
            .field("service_name", &self.service_name)
            .field("legacy_vault_detected", &self.legacy_vault_detected)
            .finish()
    }
}

impl OsKeyringSecretStore {
    pub fn new(app_data_dir: Option<&Path>) -> Self {
        let mut legacy_detected = false;
        if let Some(dir) = app_data_dir {
            let legacy_vault = dir.join(".secret_vault.bin");
            if legacy_vault.exists() {
                legacy_detected = true;
                // Security invariant: refuse to read or deserialize weakly-protected XOR vault.
                // Invalidate the legacy vault so it cannot be inspected or leaked.
                let _ = std::fs::remove_file(&legacy_vault);
            }
        }
        Self {
            service_name: SHELLAXON_SERVICE_NAME.to_string(),
            legacy_vault_detected: legacy_detected,
        }
    }

    pub fn legacy_vault_detected(&self) -> bool {
        self.legacy_vault_detected
    }
}

impl SecretStore for OsKeyringSecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<String>, String> {
        validate_secret_key(key)?;
        let entry = keyring::Entry::new(&self.service_name, key)
            .map_err(|e| format!("Failed to access OS keyring entry for '{}': {}", key, e))?;

        match entry.get_password() {
            Ok(pwd) => Ok(Some(pwd)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!(
                "Failed to retrieve secret from OS keyring for '{}': {}",
                key, e
            )),
        }
    }

    fn set_secret(&self, key: &str, value: &str) -> Result<(), String> {
        validate_secret_key(key)?;
        let entry = keyring::Entry::new(&self.service_name, key)
            .map_err(|e| format!("Failed to access OS keyring entry for '{}': {}", key, e))?;

        // Store credential without exposing secret value in error messages
        entry
            .set_password(value)
            .map_err(|e| format!("Failed to store secret in OS keyring for '{}': {}", key, e))
    }

    fn delete_secret(&self, key: &str) -> Result<bool, String> {
        validate_secret_key(key)?;
        let entry = keyring::Entry::new(&self.service_name, key)
            .map_err(|e| format!("Failed to access OS keyring entry for '{}': {}", key, e))?;

        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(format!(
                "Failed to delete secret from OS keyring for '{}': {}",
                key, e
            )),
        }
    }
}

/// Creates the application secret store.
/// When `test_mode` is true, returns an isolated in-memory store.
/// When `test_mode` is false, returns the production OS-backed keyring store.
/// Never falls back from OS keyring to memory store in production.
pub fn create_secret_store(test_mode: bool, app_data_dir: Option<PathBuf>) -> Arc<dyn SecretStore> {
    if test_mode {
        Arc::new(InMemorySecretStore::new())
    } else {
        Arc::new(OsKeyringSecretStore::new(app_data_dir.as_deref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_in_memory_secret_store_lifecycle() {
        let store = InMemorySecretStore::new();

        assert!(!store.has_secret("ai_provider:openai:api_key").unwrap());
        assert_eq!(
            store.get_secret("ai_provider:openai:api_key").unwrap(),
            None
        );

        store
            .set_secret("ai_provider:openai:api_key", "sk-live-1234567890")
            .unwrap();
        assert!(store.has_secret("ai_provider:openai:api_key").unwrap());
        assert_eq!(
            store.get_secret("ai_provider:openai:api_key").unwrap(),
            Some("sk-live-1234567890".to_string())
        );

        assert!(store.delete_secret("ai_provider:openai:api_key").unwrap());
        assert!(!store.has_secret("ai_provider:openai:api_key").unwrap());
        assert_eq!(
            store.get_secret("ai_provider:openai:api_key").unwrap(),
            None
        );
    }

    #[test]
    fn test_secret_identifier_validation() {
        // Valid identifiers
        assert!(validate_secret_key("host:web-01:password").is_ok());
        assert!(validate_secret_key("ai_provider:deepseek:api_key").is_ok());
        assert!(validate_secret_key("host:srv_12-a:private_key").is_ok());

        // Invalid identifiers
        assert!(validate_secret_key("").is_err());
        assert!(validate_secret_key("   ").is_err());
        assert!(validate_secret_key("host name with spaces").is_err());
        assert!(validate_secret_key("host\0nullbyte").is_err());
        assert!(validate_secret_key("host/slash/bad").is_err());
        assert!(validate_secret_key(&"a".repeat(200)).is_err());
    }

    #[test]
    fn test_secret_value_never_in_error_message() {
        let store = InMemorySecretStore::new();
        let invalid_key = "bad key with spaces";
        let secret_value = "SUPER_CONFIDENTIAL_PASSWORD_XYZ123";

        let err = store.set_secret(invalid_key, secret_value).unwrap_err();
        assert!(!err.contains(secret_value));
        assert!(err.contains("Secret identifier contains invalid characters"));
    }

    #[test]
    fn test_legacy_xor_vault_migration_refused_and_removed() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_vault_mig_{}", uuid::Uuid::new_v4()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let vault_file = temp_dir.join(".secret_vault.bin");

        // Write pseudo legacy vault
        std::fs::write(&vault_file, b"legacy_xor_obfuscated_data").unwrap();
        assert!(vault_file.exists());

        // Initialize OsKeyringSecretStore with this dir
        let store = OsKeyringSecretStore::new(Some(&temp_dir));
        assert!(store.legacy_vault_detected());

        // Legacy file must be completely deleted/removed from disk, never preserved
        assert!(!vault_file.exists());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_debug_formatting_does_not_leak_secrets() {
        let store = InMemorySecretStore::new();
        store
            .set_secret("host:prod-01:password", "topsecretpwd999!")
            .unwrap();

        let debug_str = format!("{:?}", store);
        assert!(!debug_str.contains("topsecretpwd999!"));
        assert!(debug_str.contains("entry_count"));
    }

    #[test]
    fn test_host_credential_key_builders() {
        let host_id = "srv-web-01";
        assert!(host_password_key(host_id).starts_with("host:password-v1:"));
        assert_ne!(host_password_key(host_id), host_password_key("SRV-WEB-01"));
        assert_eq!(host_private_key_key(host_id), "host:srv-web-01:private_key");
        assert_eq!(host_passphrase_key(host_id), "host:srv-web-01:passphrase");

        assert!(validate_secret_key(&host_password_key(host_id)).is_ok());
        assert!(validate_secret_key(&host_private_key_key(host_id)).is_ok());
        assert!(validate_secret_key(&host_passphrase_key(host_id)).is_ok());
    }

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "uses Windows Credential Manager"]
    fn test_windows_os_keyring_native_round_trip() {
        let store = OsKeyringSecretStore::new(None);
        let nonce = uuid::Uuid::new_v4();
        let key = format!("test:windows-keyring:{}", nonce);
        let value = format!("shellaxon-canary-{}", nonce);

        let write_result = store.set_secret(&key, &value);
        let read_result = if write_result.is_ok() {
            store.get_secret(&key)
        } else {
            Ok(None)
        };
        let delete_result = store.delete_secret(&key);

        write_result.expect("Windows Credential Manager write must succeed");
        assert_eq!(
            read_result.expect("Windows Credential Manager read must succeed"),
            Some(value)
        );
        assert!(delete_result.expect("Windows Credential Manager cleanup must succeed"));
    }
}
