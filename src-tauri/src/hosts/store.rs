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

impl Default for HostStore {
    fn default() -> Self {
        Self::new(None)
    }
}

impl HostStore {
    pub fn new(storage: Option<StorageManager>) -> Self {
        let mut store = Self {
            hosts: HashMap::new(),
            order: Vec::new(),
            storage,
        };
        if !store.load_from_storage() {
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
        let fixtures = vec![
            HostProfile {
                id: "web-prod-01".to_string(),
                name: "web-prod-01".to_string(),
                host: "10.0.1.12".to_string(),
                port: 22,
                protocol: HostProtocol::Ssh,
                username: "ops".to_string(),
                auth_method: AuthMethod::KeyFile,
                key_path: None,
                group: "生产环境".to_string(),
                os: "Ubuntu 22.04".to_string(),
                notes: "主 Web 节点 (演示模拟)".to_string(),
                is_favorite: true,
                is_demo: true,
                latency_ms: 24,
                created_at_utc: 1700000000,
                updated_at_utc: 1700000000,
            },
            HostProfile {
                id: "api-prod-01".to_string(),
                name: "api-prod-01".to_string(),
                host: "10.0.1.13".to_string(),
                port: 22,
                protocol: HostProtocol::Ssh,
                username: "ops".to_string(),
                auth_method: AuthMethod::KeyFile,
                key_path: None,
                group: "生产环境".to_string(),
                os: "Ubuntu 22.04".to_string(),
                notes: "后端网关服务 (演示模拟)".to_string(),
                is_favorite: true,
                is_demo: true,
                latency_ms: 28,
                created_at_utc: 1700000000,
                updated_at_utc: 1700000000,
            },
            HostProfile {
                id: "db-prod-01".to_string(),
                name: "db-prod-01".to_string(),
                host: "10.0.1.14".to_string(),
                port: 22,
                protocol: HostProtocol::Ssh,
                username: "dba".to_string(),
                auth_method: AuthMethod::KeyFile,
                key_path: None,
                group: "生产环境".to_string(),
                os: "Debian 12".to_string(),
                notes: "主数据库 (演示模拟)".to_string(),
                is_favorite: true,
                is_demo: true,
                latency_ms: 22,
                created_at_utc: 1700000000,
                updated_at_utc: 1700000000,
            },
            HostProfile {
                id: "win-prod-01".to_string(),
                name: "win-prod-01".to_string(),
                host: "10.0.1.20".to_string(),
                port: 3389,
                protocol: HostProtocol::Rdp,
                username: "administrator".to_string(),
                auth_method: AuthMethod::Password,
                key_path: None,
                group: "生产环境".to_string(),
                os: "Windows Server 2022".to_string(),
                notes: "财务服务器 (演示模拟)".to_string(),
                is_favorite: true,
                is_demo: true,
                latency_ms: 45,
                created_at_utc: 1700000000,
                updated_at_utc: 1700000000,
            },
            HostProfile {
                id: "dev-server".to_string(),
                name: "dev-server".to_string(),
                host: "192.168.1.10".to_string(),
                port: 22,
                protocol: HostProtocol::Ssh,
                username: "dev".to_string(),
                auth_method: AuthMethod::Agent,
                key_path: None,
                group: "开发环境".to_string(),
                os: "Ubuntu 24.04".to_string(),
                notes: "共享开发测试机器 (演示模拟)".to_string(),
                is_favorite: false,
                is_demo: true,
                latency_ms: 5,
                created_at_utc: 1700000000,
                updated_at_utc: 1700000000,
            },
            HostProfile {
                id: "local-terminal".to_string(),
                name: "本地终端".to_string(),
                host: "localhost".to_string(),
                port: 0,
                protocol: HostProtocol::Til,
                username: "local".to_string(),
                auth_method: AuthMethod::Password,
                key_path: None,
                group: "开发环境".to_string(),
                os: "Localhost".to_string(),
                notes: "本地运行环境 (演示模拟)".to_string(),
                is_favorite: false,
                is_demo: true,
                latency_ms: 1,
                created_at_utc: 1700000000,
                updated_at_utc: 1700000000,
            },
            HostProfile {
                id: "serial-gateway".to_string(),
                name: "串口网关".to_string(),
                host: "192.168.1.50".to_string(),
                port: 23,
                protocol: HostProtocol::Serial,
                username: "admin".to_string(),
                auth_method: AuthMethod::Password,
                key_path: None,
                group: "开发环境".to_string(),
                os: "OpenWrt".to_string(),
                notes: "串口路由器 (演示模拟)".to_string(),
                is_favorite: false,
                is_demo: true,
                latency_ms: 12,
                created_at_utc: 1700000000,
                updated_at_utc: 1700000000,
            },
            HostProfile {
                id: "bastion-hk".to_string(),
                name: "bastion-hk".to_string(),
                host: "203.0.113.10".to_string(),
                port: 22,
                protocol: HostProtocol::Ssh,
                username: "jump".to_string(),
                auth_method: AuthMethod::KeyFile,
                key_path: None,
                group: "跳板机".to_string(),
                os: "Alpine Linux".to_string(),
                notes: "香港公网跳板机 (演示模拟)".to_string(),
                is_favorite: false,
                is_demo: true,
                latency_ms: 52,
                created_at_utc: 1700000000,
                updated_at_utc: 1700000000,
            },
        ];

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

    #[test]
    fn test_host_store_fixtures_and_crud() {
        let mut store = HostStore::new(None);
        let initial_count = store.list().len();
        assert!(initial_count >= 8);

        // Validation failure: empty name
        let bad_host = HostProfile {
            id: "".to_string(),
            name: "   ".to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: AuthMethod::KeyFile,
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
