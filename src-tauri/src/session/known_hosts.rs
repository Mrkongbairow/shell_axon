//! Strict known-hosts verification and pinning store.
//!
//! Enforces Security Invariant 8: Host-key verification is mandatory.
//! Changed keys fail closed immediately.
//! First-use trust requires an explicit human user action with visible fingerprint.

use crate::storage::{PersistedEnvelope, StorageManager};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyRecord {
    pub fingerprint_sha256: String,
    pub key_type: String,
    pub first_seen_utc: i64,
    pub last_verified_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyVerificationResult {
    Trusted,
    FirstTrustRequired {
        host: String,
        port: u16,
        fingerprint: String,
        key_type: String,
    },
    HostKeyChanged {
        host: String,
        port: u16,
        expected_fingerprint: String,
        actual_fingerprint: String,
    },
}

#[derive(Debug, Clone)]
pub struct KnownHostsStore {
    records: Arc<RwLock<HashMap<String, HostKeyRecord>>>,
    storage: Option<StorageManager>,
}

impl Default for KnownHostsStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl KnownHostsStore {
    pub fn new(storage: Option<StorageManager>) -> Self {
        let store = Self {
            records: Arc::new(RwLock::new(HashMap::new())),
            storage,
        };
        store.load_from_storage();
        store
    }

    fn host_key(host: &str, port: u16) -> String {
        format!("{}:{}", host.trim().to_lowercase(), port)
    }

    fn load_from_storage(&self) {
        if let Some(ref storage) = self.storage {
            if let Ok(Some(envelope)) =
                storage.load_envelope::<HashMap<String, HostKeyRecord>>("known_hosts.json")
            {
                if let Ok(mut lock) = self.records.write() {
                    *lock = envelope.payload;
                }
            }
        }
    }

    fn persist(&self) {
        if let Some(ref storage) = self.storage {
            if let Ok(lock) = self.records.read() {
                let envelope = PersistedEnvelope::new(lock.clone(), chrono::Utc::now().timestamp());
                let _ = storage.save_envelope("known_hosts.json", &envelope);
            }
        }
    }

    /// Verifies host key against the known hosts store.
    pub fn verify_host_key(
        &self,
        host: &str,
        port: u16,
        actual_fingerprint: &str,
        key_type: &str,
        now_utc: i64,
    ) -> HostKeyVerificationResult {
        let key = Self::host_key(host, port);
        let mut records = self.records.write().expect("lock known hosts");

        if let Some(record) = records.get_mut(&key) {
            if record.fingerprint_sha256 == actual_fingerprint {
                record.last_verified_utc = now_utc;
                HostKeyVerificationResult::Trusted
            } else {
                HostKeyVerificationResult::HostKeyChanged {
                    host: host.to_string(),
                    port,
                    expected_fingerprint: record.fingerprint_sha256.clone(),
                    actual_fingerprint: actual_fingerprint.to_string(),
                }
            }
        } else {
            HostKeyVerificationResult::FirstTrustRequired {
                host: host.to_string(),
                port,
                fingerprint: actual_fingerprint.to_string(),
                key_type: key_type.to_string(),
            }
        }
    }

    /// Explicitly pins and trusts a host key upon human confirmation.
    /// Fails closed and refuses to silently overwrite a mismatched known key.
    pub fn trust_host_key(
        &self,
        host: &str,
        port: u16,
        fingerprint: &str,
        key_type: &str,
        now_utc: i64,
    ) -> Result<bool, String> {
        let key = Self::host_key(host, port);
        let mut records = self.records.write().expect("lock known hosts");
        if let Some(existing) = records.get(&key) {
            if existing.fingerprint_sha256 != fingerprint {
                return Err(format!(
                    "拒绝信任: 主机 {}:{} 已存在已知公钥指纹 ({})，与待信任指纹 ({}) 不匹配。禁止直接静默覆写已知主机公钥，以防中间人攻击。",
                    host, port, existing.fingerprint_sha256, fingerprint
                ));
            }
        }
        records.insert(
            key,
            HostKeyRecord {
                fingerprint_sha256: fingerprint.to_string(),
                key_type: key_type.to_string(),
                first_seen_utc: now_utc,
                last_verified_utc: now_utc,
            },
        );
        drop(records);
        self.persist();
        Ok(true)
    }

    /// Removes a host from known hosts store.
    pub fn remove_host(&self, host: &str, port: u16) -> bool {
        let key = Self::host_key(host, port);
        let mut records = self.records.write().expect("lock known hosts");
        let removed = records.remove(&key).is_some();
        drop(records);
        if removed {
            self.persist();
        }
        removed
    }

    /// Checks if a host and port is trusted in the known hosts store.
    pub fn is_host_trusted(&self, host: &str, port: u16) -> Result<bool, String> {
        let key = Self::host_key(host, port);
        let records = self
            .records
            .read()
            .map_err(|_| "failed to acquire known hosts read lock".to_string())?;
        Ok(records.contains_key(&key))
    }

    /// Gets a record from the known hosts store.
    pub fn get_host_record(&self, host: &str, port: u16) -> Result<Option<HostKeyRecord>, String> {
        let key = Self::host_key(host, port);
        let records = self
            .records
            .read()
            .map_err(|_| "failed to acquire known hosts read lock".to_string())?;
        Ok(records.get(&key).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_known_hosts_lifecycle() {
        let store = KnownHostsStore::new(None);
        let now = 1700000000;

        // 1. First time connect requires explicit trust
        let res1 = store.verify_host_key(
            "prod.example.com",
            22,
            "SHA256:abc12345",
            "ssh-ed25519",
            now,
        );
        match res1 {
            HostKeyVerificationResult::FirstTrustRequired {
                host,
                port,
                fingerprint,
                ..
            } => {
                assert_eq!(host, "prod.example.com");
                assert_eq!(port, 22);
                assert_eq!(fingerprint, "SHA256:abc12345");
            }
            _ => panic!("Expected FirstTrustRequired"),
        }

        // 2. Explicitly trust key
        store
            .trust_host_key(
                "prod.example.com",
                22,
                "SHA256:abc12345",
                "ssh-ed25519",
                now,
            )
            .unwrap();

        // 3. Second connect is now trusted
        let res2 = store.verify_host_key(
            "prod.example.com",
            22,
            "SHA256:abc12345",
            "ssh-ed25519",
            now + 10,
        );
        assert_eq!(res2, HostKeyVerificationResult::Trusted);

        // 4. Changed key must FAIL CLOSED
        let res3 = store.verify_host_key(
            "prod.example.com",
            22,
            "SHA256:attacker999",
            "ssh-ed25519",
            now + 20,
        );
        match res3 {
            HostKeyVerificationResult::HostKeyChanged {
                expected_fingerprint,
                actual_fingerprint,
                ..
            } => {
                assert_eq!(expected_fingerprint, "SHA256:abc12345");
                assert_eq!(actual_fingerprint, "SHA256:attacker999");
            }
            _ => panic!("Expected HostKeyChanged fail-closed"),
        }

        // 5. Attempting to silently overwrite mismatched key must return error
        let overwrite_err = store.trust_host_key(
            "prod.example.com",
            22,
            "SHA256:attacker999",
            "ssh-ed25519",
            now + 30,
        );
        assert!(overwrite_err.is_err());
    }
}
