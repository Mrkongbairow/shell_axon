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
/// Unknown fields are rejected rather than ignored.
///
/// These files are written only by this application, so an unexpected field means
/// the file is corrupt, hand-edited, or from an incompatible build. Silently
/// dropping it would hide the mismatch; the schema version check already rejects
/// files from a newer build, so failing closed here is consistent.
#[serde(deny_unknown_fields)]
pub struct HostKeyRecord {
    pub fingerprint_sha256: String,
    pub key_type: String,
    pub first_seen_utc: i64,
    pub last_verified_utc: i64,
}

/// Read-only projection of a pinned host key, for the audit list.
///
/// `HostKeyRecord` deliberately does not carry the endpoint: it is stored as the map
/// key. The list needs it, so it is reconstructed explicitly here rather than
/// inferred by the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnownHostEntry {
    pub host: String,
    pub port: u16,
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

/// Maximum number of pinned host keys.
///
/// The store is held in memory and rewritten whole on every change, so the count must
/// be bounded. Far above any realistic inventory of distinct endpoints.
pub const MAX_KNOWN_HOSTS: usize = 1000;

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

        // The cap applies to new endpoints only: re-trusting an endpoint that is
        // already pinned must keep working once the store is full.
        if !records.contains_key(&key) && records.len() >= MAX_KNOWN_HOSTS {
            return Err(format!(
                "已固定的主机密钥数量已达上限 ({})",
                MAX_KNOWN_HOSTS
            ));
        }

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

    /// Lists every pinned host key, ordered by endpoint.
    ///
    /// The record map is keyed by `host:port`, so the endpoint is reconstructed
    /// here. Records whose key cannot be split are skipped rather than surfaced
    /// with a bogus endpoint: the list exists so the user can audit and un-pin
    /// keys, and a wrong endpoint would make that dangerous.
    pub fn list(&self) -> Vec<KnownHostEntry> {
        let records = match self.records.read() {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };

        let mut list: Vec<KnownHostEntry> = records
            .iter()
            .filter_map(|(key, record)| {
                // `host:port`; the host itself may contain colons for IPv6, so the
                // port is taken from the last segment.
                let (host, port_text) = key.rsplit_once(':')?;
                let port: u16 = port_text.parse().ok()?;
                Some(KnownHostEntry {
                    host: host.to_string(),
                    port,
                    fingerprint_sha256: record.fingerprint_sha256.clone(),
                    key_type: record.key_type.clone(),
                    first_seen_utc: record.first_seen_utc,
                    last_verified_utc: record.last_verified_utc,
                })
            })
            .collect();

        list.sort_by(|a, b| {
            a.host
                .cmp(&b.host)
                .then_with(|| a.port.cmp(&b.port))
                .then_with(|| a.key_type.cmp(&b.key_type))
        });
        list
    }

    /// Number of pinned keys.
    pub fn count(&self) -> usize {
        self.records.read().map(|r| r.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod cap_tests {
    use super::*;

    /// The store is rewritten whole on every change, so the number of pinned keys is
    /// bounded. Re-trusting an existing endpoint must keep working when full.
    #[test]
    fn test_known_host_count_is_capped_but_retrusting_works() {
        let store = KnownHostsStore::new(None);

        for i in 0..MAX_KNOWN_HOSTS {
            store
                .trust_host_key(
                    &format!("host-{i}.internal"),
                    22,
                    &format!("SHA256:fp{i}"),
                    "ssh-ed25519",
                    1,
                )
                .expect("pin below the cap");
        }
        assert_eq!(store.count(), MAX_KNOWN_HOSTS);

        let refused =
            store.trust_host_key("host-over.internal", 22, "SHA256:over", "ssh-ed25519", 1);
        assert!(refused.is_err());
        assert_eq!(store.count(), MAX_KNOWN_HOSTS);

        // Re-trusting the same endpoint with the same fingerprint still succeeds: a
        // full store must not become read-only for existing hosts.
        assert!(store
            .trust_host_key("host-0.internal", 22, "SHA256:fp0", "ssh-ed25519", 2)
            .is_ok());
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
