//! In-memory and persistent host profile store.
//!
//! Enforces Security Invariant: Host profiles never contain plaintext credentials,
//! private key bodies, or authorization tokens.

use super::model::{AuthMethod, HostProfile, HostProtocol};
use crate::storage::{PersistedEnvelope, StorageManager};
use std::collections::HashMap;

pub struct HostStore {
    hosts: HashMap<String, HostProfile>,
    order: Vec<String>,
    storage: Option<StorageManager>,
}

/// Maximum number of saved hosts.
///
/// The store is held in memory and written whole on every change, so an unbounded
/// count would make every save progressively slower and the file progressively
/// larger. The limit is far above any realistic personal or team inventory.
pub const MAX_HOSTS: usize = 2000;

impl Default for HostStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl HostStore {
    /// Creates an empty store, loading only what the user has actually saved.
    ///
    /// Demo fixtures are deliberately **not** loaded here. A real installation
    /// must never present fictional hosts as the user's own fleet: an empty store
    /// is an honest empty state, and the UI is responsible for saying so.
    pub fn new(storage: Option<StorageManager>) -> Self {
        let mut store = Self {
            hosts: HashMap::new(),
            order: Vec::new(),
            storage,
        };
        store.load_from_storage();
        store
    }

    /// Creates a store pre-populated with demo fixtures.
    ///
    /// Only for tests and for an explicitly requested demo session. Never call
    /// this on the normal application startup path.
    pub fn new_with_demo_fixtures(storage: Option<StorageManager>) -> Self {
        let mut store = Self::new(storage);
        if store.hosts.is_empty() {
            store.load_default_fixtures();
        }
        store
    }

    fn load_from_storage(&mut self) -> bool {
        if let Some(ref storage) = self.storage {
            if let Ok(Some(envelope)) = storage.load_envelope::<Vec<HostProfile>>("hosts.json") {
                if !envelope.payload.is_empty() {
                    for h in envelope.payload {
                        self.order.push(h.id.clone());
                        self.hosts.insert(h.id.clone(), h);
                    }
                    return true;
                }
            }
        }
        false
    }

    fn persist(&self, now_utc: i64) {
        if let Some(ref storage) = self.storage {
            let envelope = PersistedEnvelope::new(self.list(), now_utc);
            let _ = storage.save_envelope("hosts.json", &envelope);
        }
    }

    fn load_default_fixtures(&mut self) {
        // A single demo host.
        //
        // A larger fixture fleet is actively harmful: it makes an empty workspace
        // look populated, and the user cannot tell invented infrastructure from
        // their own.
        let fixtures = vec![HostProfile {
            id: "web-prod-01".to_string(),
            name: "web-prod-01".to_string(),
            host: "10.0.1.12".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "生产环境".to_string(),
            os: "Ubuntu 22.04".to_string(),
            notes: "主 Web 节点 (演示模拟)".to_string(),
            is_favorite: true,
            is_demo: true,
            latency_ms: 24,
            created_at_utc: 1700000000,
            updated_at_utc: 1700000000,
        }];

        for h in fixtures {
            self.order.push(h.id.clone());
            self.hosts.insert(h.id.clone(), h);
        }
    }

    pub fn list(&self) -> Vec<HostProfile> {
        let mut result = Vec::with_capacity(self.order.len());
        for id in &self.order {
            if let Some(h) = self.hosts.get(id) {
                result.push(h.clone());
            }
        }
        result
    }

    pub fn get(&self, id: &str) -> Option<&HostProfile> {
        self.hosts.get(id)
    }

    pub fn get_host(&self, id: &str) -> Option<&HostProfile> {
        self.get(id)
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut HostProfile> {
        self.hosts.get_mut(id)
    }

    pub fn persist_now(&self, now_utc: i64) {
        self.persist(now_utc);
    }

    pub fn save(&mut self, mut profile: HostProfile, now_utc: i64) -> Result<HostProfile, String> {
        // The cap applies to new entries only: updating an existing host must keep
        // working once the store is full.
        if !profile.id.is_empty()
            && !self.hosts.contains_key(&profile.id)
            && self.hosts.len() >= MAX_HOSTS
        {
            return Err(format!("主机数量已达上限 ({})", MAX_HOSTS));
        }

        profile.validate()?;

        if profile.id.trim().is_empty() {
            // Generate safe ID
            profile.id = format!("host-{}", uuid::Uuid::new_v4());
            profile.created_at_utc = now_utc;
            profile.is_demo = false;
        }

        profile.updated_at_utc = now_utc;

        if !self.hosts.contains_key(&profile.id) {
            self.order.push(profile.id.clone());
        }

        self.hosts.insert(profile.id.clone(), profile.clone());
        self.persist(now_utc);
        Ok(profile)
    }

    pub fn delete(&mut self, id: &str) -> Result<bool, String> {
        if self.hosts.remove(id).is_some() {
            self.order.retain(|item| item != id);
            self.persist(chrono::Utc::now().timestamp());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn toggle_favorite(&mut self, id: &str, now_utc: i64) -> Result<bool, String> {
        if let Some(host) = self.hosts.get_mut(id) {
            host.is_favorite = !host.is_favorite;
            host.updated_at_utc = now_utc;
            let fav = host.is_favorite;
            self.persist(now_utc);
            Ok(fav)
        } else {
            Err("未找到指定主机".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A real installation with nothing saved must present an empty fleet.
    ///
    /// Regression guard: the store used to seed eight fictional hosts whenever its
    /// storage was empty or unreadable, so a brand-new install showed the user
    /// infrastructure that did not exist.
    #[test]
    fn test_empty_store_does_not_inject_demo_hosts() {
        let store = HostStore::new(None);
        assert_eq!(store.list().len(), 0);

        let store_with_storage = HostStore::new(Some(StorageManager::new(
            std::env::temp_dir().join("shellaxon-empty-hoststore-test"),
        )));
        assert_eq!(store_with_storage.list().len(), 0);
    }

    /// Demo fixtures remain reachable, but only through the explicit opt-in.
    #[test]
    fn test_demo_fixtures_require_explicit_opt_in() {
        let store = HostStore::new_with_demo_fixtures(None);
        let hosts = store.list();
        assert_eq!(hosts.len(), 1);
        assert!(hosts.iter().all(|h| h.is_demo));
    }

    /// The store is held in memory and rewritten whole on every change, so the number
    /// of hosts must be bounded. The cap applies to new entries only.
    #[test]
    fn test_host_count_is_capped_but_updates_still_work() {
        let mut store = HostStore::new(None);

        let make = |id: usize| HostProfile {
            id: format!("cap-host-{id}"),
            name: format!("cap-host-{id}"),
            host: format!("10.0.0.{id}"),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        // Fill to just below the cap, then confirm the next insert is refused.
        for i in 0..MAX_HOSTS {
            store.save(make(i), 0).expect("save below the cap");
        }
        assert_eq!(store.list().len(), MAX_HOSTS);
        assert!(store.save(make(MAX_HOSTS), 0).is_err());

        // Updating an existing host must still work once the store is full, otherwise
        // a full store would become read-only.
        let mut existing = make(0);
        existing.notes = "updated".to_string();
        assert!(store.save(existing, 1).is_ok());
        assert_eq!(store.list().len(), MAX_HOSTS);
    }

    #[test]
    fn test_host_store_fixtures_and_crud() {
        let mut store = HostStore::new_with_demo_fixtures(None);
        let initial_count = store.list().len();
        assert_eq!(initial_count, 1);

        // Validation failure: empty name
        let bad_host = HostProfile {
            id: "".to_string(),
            name: "   ".to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "测试".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        assert!(store.save(bad_host, 1700000000).is_err());

        // Valid host save
        let new_host = HostProfile {
            id: "".to_string(),
            name: "my-test-node".to_string(),
            host: "192.168.1.100".to_string(),
            port: 2222,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "测试环境".to_string(),
            os: "Ubuntu 22.04".to_string(),
            notes: "临时测试机".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        let saved = store
            .save(new_host, 1700000000)
            .expect("save should succeed");
        assert!(!saved.id.is_empty());
        assert!(!saved.is_demo);
        assert_eq!(store.list().len(), initial_count + 1);

        // Toggle favorite
        let fav_res = store
            .toggle_favorite(&saved.id, 1700000010)
            .expect("toggle");
        assert!(fav_res);
        assert!(store.get(&saved.id).unwrap().is_favorite);

        // Delete
        let del_res = store.delete(&saved.id).expect("delete");
        assert!(del_res);
        assert_eq!(store.list().len(), initial_count);
    }

    #[test]
    fn test_host_store_durable_persistence() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_hosts_test_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);

        let mut store = HostStore::new(Some(storage.clone()));
        let custom_host = HostProfile {
            id: "custom-srv-01".to_string(),
            name: "custom-srv-01".to_string(),
            host: "192.168.2.50".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "生产".to_string(),
            os: "Ubuntu".to_string(),
            notes: "".to_string(),
            is_favorite: true,
            is_demo: false,
            latency_ms: 15,
            created_at_utc: 1700000000,
            updated_at_utc: 1700000000,
        };

        store.save(custom_host, 1700000000).expect("save host");

        // Open new store from the same directory
        let store2 = HostStore::new(Some(storage));
        assert!(store2.get("custom-srv-01").is_some());
        assert_eq!(store2.get("custom-srv-01").unwrap().name, "custom-srv-01");

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
