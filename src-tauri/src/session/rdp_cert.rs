//! RDP server-certificate pinning store.
//!
//! RDP's TLS layer is not backed by a public CA in the common deployment: servers
//! present a self-signed certificate. The identity is therefore the certificate
//! itself, pinned by SHA-256, exactly like an SSH host key. A pin change fails
//! closed and requires an explicit user action; first use requires an explicit
//! confirmation showing the full fingerprint.

use crate::storage::{PersistedEnvelope, StorageManager};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Maximum number of pinned RDP certificates. The store is rewritten whole on
/// every change, so the count is bounded. Far above a realistic inventory.
pub const MAX_RDP_CERTIFICATES: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpCertificateRecord {
    /// Lowercase hex SHA-256 of the DER end-entity certificate.
    pub fingerprint_sha256: String,
    pub subject: Option<String>,
    /// Unix timestamp of the certificate's notAfter, when parseable.
    pub not_after_utc: Option<i64>,
    pub first_seen_utc: i64,
    pub last_verified_utc: i64,
}

/// Read-only projection for the audit list. The endpoint is stored only as the
/// map key, so it is reconstructed explicitly here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpCertificateEntry {
    pub host: String,
    pub port: u16,
    pub fingerprint_sha256: String,
    pub subject: Option<String>,
    pub not_after_utc: Option<i64>,
    pub first_seen_utc: i64,
    pub last_verified_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpCertificateVerification {
    Trusted,
    FirstUseRequired {
        host: String,
        port: u16,
        fingerprint: String,
        subject: Option<String>,
        not_after_utc: Option<i64>,
    },
    Changed {
        host: String,
        port: u16,
        expected_fingerprint: String,
        actual_fingerprint: String,
    },
}

/// Observed certificate metadata captured during the TLS handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedRdpCertificate {
    pub fingerprint_sha256: String,
    pub subject: Option<String>,
    pub not_after_utc: Option<i64>,
}

impl ObservedRdpCertificate {
    pub fn from_der(der: &[u8]) -> Self {
        let fingerprint_sha256 = sha256_hex(der);
        let (subject, not_after_utc) = parse_certificate_metadata(der);
        Self {
            fingerprint_sha256,
            subject,
            not_after_utc,
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Best-effort subject and notAfter extraction. Pinning never depends on these
/// fields, so a parse failure only means the UI shows the fingerprint alone.
fn parse_certificate_metadata(der: &[u8]) -> (Option<String>, Option<i64>) {
    use x509_cert::der::Decode as _;

    let Ok(cert) = x509_cert::Certificate::from_der(der) else {
        return (None, None);
    };
    let subject = Some(cert.tbs_certificate.subject.to_string());
    let not_after_utc = cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs()
        .try_into()
        .ok();
    (subject, not_after_utc)
}

#[derive(Debug, Clone)]
pub struct RdpCertificateStore {
    records: Arc<RwLock<HashMap<String, RdpCertificateRecord>>>,
    storage: Option<StorageManager>,
}

impl Default for RdpCertificateStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl RdpCertificateStore {
    pub fn new(storage: Option<StorageManager>) -> Self {
        let store = Self {
            records: Arc::new(RwLock::new(HashMap::new())),
            storage,
        };
        store.load_from_storage();
        store
    }

    fn endpoint_key(host: &str, port: u16) -> String {
        format!("{}:{}", host.trim().to_lowercase(), port)
    }

    fn validate_endpoint(host: &str, port: u16) -> Result<(), String> {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return Err("RDP 主机地址不能为空".to_string());
        }
        if trimmed.len() > 255 {
            return Err("RDP 主机地址过长".to_string());
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("RDP 主机地址包含非法字符".to_string());
        }
        if port == 0 {
            return Err("RDP 端口必须大于 0".to_string());
        }
        Ok(())
    }

    fn validate_fingerprint(fingerprint: &str) -> Result<(), String> {
        if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("RDP 证书指纹必须是 64 位十六进制 SHA-256".to_string());
        }
        Ok(())
    }

    fn load_from_storage(&self) {
        if let Some(ref storage) = self.storage {
            if let Ok(Some(envelope)) = storage
                .load_envelope::<HashMap<String, RdpCertificateRecord>>("rdp_certificates.json")
            {
                if let Ok(mut lock) = self.records.write() {
                    *lock = envelope.payload;
                }
            }
        }
    }

    fn persist(
        &self,
        records: &HashMap<String, RdpCertificateRecord>,
        now_utc: i64,
    ) -> Result<(), String> {
        if let Some(ref storage) = self.storage {
            let envelope = PersistedEnvelope::new(records, now_utc);
            storage
                .save_envelope("rdp_certificates.json", &envelope)
                .map_err(|error| format!("无法保存 RDP 证书固定项: {error}"))?;
        }
        Ok(())
    }

    /// Checks an observed certificate against the pin store.
    ///
    /// A match refreshes `last_verified_utc`; a mismatch never mutates the pin.
    pub fn verify(
        &self,
        host: &str,
        port: u16,
        observed: &ObservedRdpCertificate,
        now_utc: i64,
    ) -> Result<RdpCertificateVerification, String> {
        Self::validate_endpoint(host, port)?;
        Self::validate_fingerprint(&observed.fingerprint_sha256)?;

        let key = Self::endpoint_key(host, port);
        let mut records = self
            .records
            .write()
            .map_err(|_| "failed to acquire RDP certificate store lock".to_string())?;

        if let Some(record) = records.get(&key) {
            if record.fingerprint_sha256 == observed.fingerprint_sha256 {
                let mut record = record.clone();
                record.last_verified_utc = now_utc;
                record.subject = observed.subject.clone();
                record.not_after_utc = observed.not_after_utc;
                let mut updated = records.clone();
                updated.insert(key, record);
                self.persist(&updated, now_utc)?;
                *records = updated;
                Ok(RdpCertificateVerification::Trusted)
            } else {
                Ok(RdpCertificateVerification::Changed {
                    host: host.to_string(),
                    port,
                    expected_fingerprint: record.fingerprint_sha256.clone(),
                    actual_fingerprint: observed.fingerprint_sha256.clone(),
                })
            }
        } else {
            Ok(RdpCertificateVerification::FirstUseRequired {
                host: host.to_string(),
                port,
                fingerprint: observed.fingerprint_sha256.clone(),
                subject: observed.subject.clone(),
                not_after_utc: observed.not_after_utc,
            })
        }
    }

    /// Pins a certificate after explicit human confirmation.
    ///
    /// Refuses to overwrite a different existing pin; the user must remove the
    /// old pin first, mirroring the SSH known-host flow.
    pub fn trust(
        &self,
        host: &str,
        port: u16,
        fingerprint: &str,
        subject: Option<String>,
        not_after_utc: Option<i64>,
        now_utc: i64,
    ) -> Result<bool, String> {
        Self::validate_endpoint(host, port)?;
        Self::validate_fingerprint(fingerprint)?;

        let key = Self::endpoint_key(host, port);
        let mut records = self
            .records
            .write()
            .map_err(|_| "failed to acquire RDP certificate store lock".to_string())?;

        if !records.contains_key(&key) && records.len() >= MAX_RDP_CERTIFICATES {
            return Err(format!(
                "已固定的 RDP 证书数量已达上限 ({})",
                MAX_RDP_CERTIFICATES
            ));
        }

        if let Some(existing) = records.get(&key) {
            if existing.fingerprint_sha256 != fingerprint {
                return Err(format!(
                    "拒绝信任: RDP 主机 {}:{} 已固定证书指纹 ({})，与待信任指纹 ({}) 不匹配。请先删除旧固定项，以防中间人攻击。",
                    host, port, existing.fingerprint_sha256, fingerprint
                ));
            }
        }

        let first_seen_utc = records
            .get(&key)
            .map_or(now_utc, |record| record.first_seen_utc);
        let mut updated = records.clone();
        updated.insert(
            key,
            RdpCertificateRecord {
                fingerprint_sha256: fingerprint.to_string(),
                subject,
                not_after_utc,
                first_seen_utc,
                last_verified_utc: now_utc,
            },
        );
        self.persist(&updated, now_utc)?;
        *records = updated;
        Ok(true)
    }

    /// Removes a pin. The next connection becomes a first-use confirmation.
    pub fn remove(
        &self,
        host: &str,
        port: u16,
        reviewed_fingerprint: &str,
    ) -> Result<bool, String> {
        let key = Self::endpoint_key(host, port);
        let mut records = self
            .records
            .write()
            .map_err(|_| "failed to acquire RDP certificate store lock".to_string())?;
        let Some(record) = records.get(&key) else {
            return Ok(false);
        };
        if record.fingerprint_sha256 != reviewed_fingerprint {
            return Err("RDP 证书固定项在确认期间已更改，请重新审查".to_string());
        }
        let mut updated = records.clone();
        updated.remove(&key);
        self.persist(&updated, chrono::Utc::now().timestamp())?;
        *records = updated;
        Ok(true)
    }

    pub fn get(&self, host: &str, port: u16) -> Result<Option<RdpCertificateRecord>, String> {
        let key = Self::endpoint_key(host, port);
        let records = self
            .records
            .read()
            .map_err(|_| "failed to acquire RDP certificate store lock".to_string())?;
        Ok(records.get(&key).cloned())
    }

    pub fn list(&self) -> Vec<RdpCertificateEntry> {
        let records = match self.records.read() {
            Ok(records) => records,
            Err(_) => return Vec::new(),
        };

        let mut list: Vec<RdpCertificateEntry> = records
            .iter()
            .filter_map(|(key, record)| {
                let (host, port_text) = key.rsplit_once(':')?;
                let port: u16 = port_text.parse().ok()?;
                Some(RdpCertificateEntry {
                    host: host.to_string(),
                    port,
                    fingerprint_sha256: record.fingerprint_sha256.clone(),
                    subject: record.subject.clone(),
                    not_after_utc: record.not_after_utc,
                    first_seen_utc: record.first_seen_utc,
                    last_verified_utc: record.last_verified_utc,
                })
            })
            .collect();

        list.sort_by(|a, b| a.host.cmp(&b.host).then_with(|| a.port.cmp(&b.port)));
        list
    }

    pub fn count(&self) -> usize {
        self.records.read().map(|r| r.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(fingerprint: &str) -> ObservedRdpCertificate {
        ObservedRdpCertificate {
            fingerprint_sha256: fingerprint.to_string(),
            subject: Some("CN=rdp-test".to_string()),
            not_after_utc: Some(1_900_000_000),
        }
    }

    const FP_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FP_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    struct ScratchDir(std::path::PathBuf);

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn storage_failure_keeps_the_last_persisted_pins() {
        let scratch =
            ScratchDir(std::env::temp_dir().join(format!("rdp-pin-test-{}", uuid::Uuid::new_v4())));
        let storage = StorageManager::new(&scratch.0);
        let store = RdpCertificateStore::new(Some(storage.clone()));
        store
            .trust("rdp.example", 3389, FP_A, None, None, 100)
            .unwrap();

        assert!(store.remove("rdp.example", 3389, FP_B).is_err());
        assert!(store.remove("rdp.example", 3389, FP_A).unwrap());
        assert_eq!(RdpCertificateStore::new(Some(storage.clone())).count(), 0);
        store
            .trust("rdp.example", 3389, FP_A, None, None, 100)
            .unwrap();

        // Block creation of the atomic replacement's temporary file.
        std::fs::create_dir(scratch.0.join("rdp_certificates.json.tmp")).unwrap();
        assert!(store
            .trust("other.example", 3389, FP_B, None, None, 101)
            .is_err());
        assert!(store
            .verify("rdp.example", 3389, &observed(FP_A), 102)
            .is_err());
        assert!(store.remove("rdp.example", 3389, FP_A).is_err());

        let record = store.get("rdp.example", 3389).unwrap().unwrap();
        assert_eq!(record.fingerprint_sha256, FP_A);
        assert_eq!(record.last_verified_utc, 100);
        assert_eq!(store.count(), 1);
        let reloaded = RdpCertificateStore::new(Some(storage));
        assert_eq!(
            reloaded
                .get("rdp.example", 3389)
                .unwrap()
                .unwrap()
                .fingerprint_sha256,
            FP_A
        );
        assert_eq!(reloaded.count(), 1);
    }

    #[test]
    fn first_use_then_trust_then_verified() {
        let store = RdpCertificateStore::new(None);
        let first = store
            .verify("rdp.example", 3389, &observed(FP_A), 100)
            .unwrap();
        assert!(matches!(
            first,
            RdpCertificateVerification::FirstUseRequired { .. }
        ));
        assert_eq!(store.count(), 0, "first use must not create a pin");

        store
            .trust(
                "rdp.example",
                3389,
                FP_A,
                Some("CN=rdp-test".into()),
                Some(1_900_000_000),
                101,
            )
            .unwrap();
        assert_eq!(store.count(), 1);

        let verified = store
            .verify("RDP.EXAMPLE", 3389, &observed(FP_A), 102)
            .unwrap();
        assert_eq!(verified, RdpCertificateVerification::Trusted);
        assert_eq!(
            store
                .get("rdp.example", 3389)
                .unwrap()
                .unwrap()
                .last_verified_utc,
            102
        );
    }

    #[test]
    fn changed_certificate_fails_closed_and_keeps_old_pin() {
        let store = RdpCertificateStore::new(None);
        store
            .trust("rdp.example", 3389, FP_A, None, None, 100)
            .unwrap();

        let changed = store
            .verify("rdp.example", 3389, &observed(FP_B), 101)
            .unwrap();
        match changed {
            RdpCertificateVerification::Changed {
                expected_fingerprint,
                actual_fingerprint,
                ..
            } => {
                assert_eq!(expected_fingerprint, FP_A);
                assert_eq!(actual_fingerprint, FP_B);
            }
            other => panic!("expected Changed, got {other:?}"),
        }
        assert_eq!(
            store
                .get("rdp.example", 3389)
                .unwrap()
                .unwrap()
                .fingerprint_sha256,
            FP_A
        );
    }

    #[test]
    fn trust_refuses_to_overwrite_a_different_pin() {
        let store = RdpCertificateStore::new(None);
        store
            .trust("rdp.example", 3389, FP_A, None, None, 100)
            .unwrap();
        let err = store
            .trust("rdp.example", 3389, FP_B, None, None, 101)
            .unwrap_err();
        assert!(err.contains("拒绝信任"));
        assert_eq!(
            store
                .get("rdp.example", 3389)
                .unwrap()
                .unwrap()
                .fingerprint_sha256,
            FP_A
        );
    }

    #[test]
    fn endpoints_are_scoped_by_port() {
        let store = RdpCertificateStore::new(None);
        store
            .trust("rdp.example", 3389, FP_A, None, None, 100)
            .unwrap();
        let other_port = store
            .verify("rdp.example", 3390, &observed(FP_A), 101)
            .unwrap();
        assert!(matches!(
            other_port,
            RdpCertificateVerification::FirstUseRequired { .. }
        ));
    }

    #[test]
    fn malformed_fingerprints_are_rejected() {
        let store = RdpCertificateStore::new(None);
        assert!(store
            .trust("rdp.example", 3389, "not-a-hash", None, None, 1)
            .is_err());
        assert!(store.trust("", 3389, FP_A, None, None, 1).is_err());
        assert!(store.trust("rdp.example", 0, FP_A, None, None, 1).is_err());
        assert!(!store.remove("rdp.example", 3389, FP_A).unwrap());
    }
}
