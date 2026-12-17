//! SSH jump links (single or chained).
//!
//! A link says "reach this host through that other SSH host". It is not a group
//! label, and it does not grant a connection by itself. Every hop keeps its own
//! host-key check and its own credentials. Chains are cycle-checked at write
//! time and bounded at connection time.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::hosts::model::{HostProfile, HostProtocol};
use crate::storage::{PersistedEnvelope, StorageManager};

pub const JUMP_LINKS_FILE: &str = "jump_links.json";

/// Maximum number of SSH hops between this client and the target.
pub const MAX_JUMP_HOPS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JumpLinkFile {
    links: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct JumpLinkStore {
    links: BTreeMap<String, String>,
    storage: Option<StorageManager>,
}

impl JumpLinkStore {
    pub fn load(storage: Option<StorageManager>) -> Result<Self, String> {
        let mut store = Self {
            links: BTreeMap::new(),
            storage,
        };
        if let Some(storage) = store.storage.clone() {
            let path = storage.base_dir().join(JUMP_LINKS_FILE);
            if path.exists() {
                match storage.load_envelope::<JumpLinkFile>(JUMP_LINKS_FILE)? {
                    Some(envelope) => store.links = envelope.payload.links,
                    None => {
                        return Err("跳板机记录无法读取，已保留损坏备份，未覆盖原文件".to_string());
                    }
                }
            }
        }
        Ok(store)
    }

    pub fn get(&self, host_id: &str) -> Option<String> {
        self.links.get(host_id).cloned()
    }

    pub fn list(&self) -> Vec<(String, String)> {
        self.links
            .iter()
            .map(|(host, jump)| (host.clone(), jump.clone()))
            .collect()
    }

    /// Resolves the upstream chain for `host_id`, nearest hop first.
    ///
    /// Fails closed on a cycle or a chain longer than [`MAX_JUMP_HOPS`]. This is
    /// the authoritative bound even for a hand-edited or older link file.
    pub fn chain_ids_for(&self, host_id: &str) -> Result<Vec<String>, String> {
        let mut chain = Vec::new();
        let mut seen = BTreeSet::new();
        seen.insert(host_id.to_string());
        let mut current = self.links.get(host_id).cloned();
        while let Some(id) = current {
            if !seen.insert(id.clone()) {
                return Err("跳板机链存在循环引用".to_string());
            }
            if chain.len() >= MAX_JUMP_HOPS {
                return Err(format!("跳板机链最多支持 {} 级", MAX_JUMP_HOPS));
            }
            chain.push(id.clone());
            current = self.links.get(&id).cloned();
        }
        Ok(chain)
    }

    pub fn set(
        &mut self,
        host_id: &str,
        jump_host_id: Option<&str>,
        now_utc: i64,
    ) -> Result<(), String> {
        let host_id = host_id.trim();
        if host_id.is_empty() {
            return Err("主机标识无效".to_string());
        }
        let mut candidate = self.links.clone();
        match jump_host_id.map(str::trim).filter(|id| !id.is_empty()) {
            Some(jump) => {
                if jump == host_id {
                    return Err("不能把主机自己设为跳板机".to_string());
                }
                candidate.insert(host_id.to_string(), jump.to_string());

                // Reject cycles and over-deep chains at write time, so a stored
                // graph can never make connection resolution unbounded.
                let mut cursor = jump.to_string();
                let mut depth = 0usize;
                while let Some(next) = candidate.get(&cursor) {
                    depth += 1;
                    if depth >= MAX_JUMP_HOPS {
                        return Err(format!("跳板机链最多支持 {} 级", MAX_JUMP_HOPS));
                    }
                    if next == host_id {
                        return Err("跳板机链存在循环引用".to_string());
                    }
                    cursor = next.clone();
                }
            }
            None => {
                candidate.remove(host_id);
            }
        }
        self.persist_links(&candidate, now_utc)?;
        self.links = candidate;
        Ok(())
    }

    pub fn remove_host(&mut self, host_id: &str, now_utc: i64) -> Result<(), String> {
        let mut candidate = self.links.clone();
        let before = candidate.len();
        candidate.retain(|host, jump| host != host_id && jump != host_id);
        if candidate.len() != before {
            self.persist_links(&candidate, now_utc)?;
            self.links = candidate;
        }
        Ok(())
    }

    fn persist_links(&self, links: &BTreeMap<String, String>, now_utc: i64) -> Result<(), String> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        let envelope = PersistedEnvelope::new(
            JumpLinkFile {
                links: links.clone(),
            },
            now_utc,
        );
        storage.save_envelope(JUMP_LINKS_FILE, &envelope)
    }
}

pub fn validate_jump_choice(target: &HostProfile, jump: &HostProfile) -> Result<(), String> {
    if target.id == jump.id {
        return Err("不能把主机自己设为跳板机".to_string());
    }
    if target.protocol != HostProtocol::Ssh || jump.protocol != HostProtocol::Ssh {
        return Err("跳板机连接只支持 SSH 主机".to_string());
    }
    if target.is_demo || jump.is_demo {
        return Err("演示主机不能作为跳板机，也不能经跳板机连接".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::model::AuthMethod;

    fn host(id: &str, protocol: HostProtocol, is_demo: bool) -> HostProfile {
        HostProfile {
            id: id.to_string(),
            name: id.to_string(),
            host: "10.0.0.8".to_string(),
            port: 22,
            protocol,
            username: "root".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "未分组".to_string(),
            os: "Linux".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo,
            latency_ms: 0,
            created_at_utc: 0,
            updated_at_utc: 0,
        }
    }

    #[test]
    fn jump_choice_rejects_self_demo_and_non_ssh() {
        let target = host("web", HostProtocol::Ssh, false);
        assert!(validate_jump_choice(&target, &target)
            .unwrap_err()
            .contains("自己"));
        assert!(
            validate_jump_choice(&target, &host("bastion", HostProtocol::Rdp, false))
                .unwrap_err()
                .contains("只支持 SSH")
        );
        assert!(
            validate_jump_choice(&target, &host("demo", HostProtocol::Ssh, true))
                .unwrap_err()
                .contains("演示")
        );
        assert!(validate_jump_choice(&target, &host("bastion", HostProtocol::Ssh, false)).is_ok());
    }

    #[test]
    fn jump_links_resolve_chains_and_reject_cycles_and_depth() {
        let mut store = JumpLinkStore::load(None).unwrap();
        store.set("target", Some("jump1"), 1).unwrap();
        store.set("jump1", Some("jump2"), 2).unwrap();
        assert_eq!(
            store.chain_ids_for("target").unwrap(),
            vec!["jump1".to_string(), "jump2".to_string()]
        );

        // A cycle is rejected at write time.
        let err = store.set("jump2", Some("target"), 3).unwrap_err();
        assert!(err.contains("循环"), "unexpected error: {err}");

        // A hand-built over-deep graph is rejected at resolution time.
        let mut deep = BTreeMap::new();
        for index in 0..=MAX_JUMP_HOPS {
            deep.insert(format!("h{index}"), format!("h{}", index + 1));
        }
        let store = JumpLinkStore {
            links: deep,
            storage: None,
        };
        assert!(store.chain_ids_for("h0").is_err());
    }

    #[test]
    fn jump_links_roundtrip_and_do_not_write_when_missing() {
        let base_dir = std::path::PathBuf::from(
            std::env::var("SHELLAXON_TEST_FIXTURES_DIR").expect(
                "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly provided by the test runner",
            ),
        );
        let dir = base_dir.join(format!("shellaxon-jump-{}", uuid::Uuid::new_v4().simple()));
        let storage = StorageManager::new(&dir);
        let mut store = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert!(store.get("web").is_none());
        assert!(!dir.join(JUMP_LINKS_FILE).exists());
        store.set("web", Some("bastion"), 1).unwrap();
        store.set("db", Some("bastion"), 2).unwrap();
        store.remove_host("bastion", 3).unwrap();
        let reloaded = JumpLinkStore::load(Some(storage)).unwrap();
        assert!(reloaded.get("web").is_none());
        assert!(reloaded.get("db").is_none());
        store.set("web", Some("bastion"), 4).unwrap();
        let kept = JumpLinkStore::load(Some(StorageManager::new(&dir))).unwrap();
        assert_eq!(kept.get("web").as_deref(), Some("bastion"));
        // Physical fixture removal is managed exclusively by outer PowerShell guarded cleanup
    }

    #[test]
    fn test_jump_link_store_set_failure_and_retry_preserves_transactional_state() {
        let base_dir = std::path::PathBuf::from(
            std::env::var("SHELLAXON_TEST_FIXTURES_DIR").expect(
                "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly provided by the test runner",
            ),
        );
        let dir = base_dir.join(format!("jump-tx-set-{}", uuid::Uuid::new_v4().simple()));
        let storage = StorageManager::new(&dir);
        let mut store = JumpLinkStore::load(Some(storage.clone())).unwrap();

        // 1. Initial state: "web" -> "bastion1" successfully persisted
        store.set("web", Some("bastion1"), 100).unwrap();
        assert_eq!(store.get("web").as_deref(), Some("bastion1"));

        // Confirm on-disk state matches
        let disk1 = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert_eq!(disk1.get("web").as_deref(), Some("bastion1"));

        // 2. Scenario A: Changing a link fails write -> in-memory and on-disk remain unchanged
        let tmp_blocker = dir.join(format!("{}.tmp", JUMP_LINKS_FILE));
        std::fs::create_dir(&tmp_blocker).expect("create blocker dir for failure injection");

        // Attempt to change "web" -> "bastion2"
        let fail_res = store.set("web", Some("bastion2"), 101);
        assert!(
            fail_res.is_err(),
            "Write should fail due to blocker tmp dir"
        );

        // In-memory must remain old confirmed state ("bastion1")
        assert_eq!(store.get("web").as_deref(), Some("bastion1"));
        assert_eq!(
            store.list(),
            vec![("web".to_string(), "bastion1".to_string())]
        );

        // On-disk must remain old confirmed state ("bastion1")
        let disk_during_fail = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert_eq!(disk_during_fail.get("web").as_deref(), Some("bastion1"));

        // Move blocker to a unique retained name in the fixture directory (no in-test deletion)
        let unblocker_1 = dir.join(format!("{}.unblocked-1", JUMP_LINKS_FILE));
        std::fs::rename(&tmp_blocker, &unblocker_1).expect("rename blocker dir to retained path");
        let retry_res = store.set("web", Some("bastion2"), 102);
        assert!(retry_res.is_ok(), "Retry should succeed after unblocking");

        // In-memory updated to "bastion2"
        assert_eq!(store.get("web").as_deref(), Some("bastion2"));

        // On-disk updated and survives reload
        let disk_after_retry = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert_eq!(disk_after_retry.get("web").as_deref(), Some("bastion2"));

        // 3. Scenario B: Clearing a link fails write -> in-memory and on-disk remain unchanged
        std::fs::create_dir(&tmp_blocker).expect("create blocker dir for clearing failure");

        // Attempt to clear "web" link (None)
        let clear_fail_res = store.set("web", None, 103);
        assert!(
            clear_fail_res.is_err(),
            "Write should fail when clearing link"
        );

        // In-memory must remain old confirmed state ("bastion2")
        assert_eq!(store.get("web").as_deref(), Some("bastion2"));

        // On-disk must remain old confirmed state ("bastion2")
        let disk_during_clear_fail = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert_eq!(
            disk_during_clear_fail.get("web").as_deref(),
            Some("bastion2")
        );

        // Move blocker to a unique retained name in the fixture directory (no in-test deletion)
        let unblocker_2 = dir.join(format!("{}.unblocked-2", JUMP_LINKS_FILE));
        std::fs::rename(&tmp_blocker, &unblocker_2).expect("rename blocker dir to retained path");
        let clear_retry_res = store.set("web", None, 104);
        assert!(clear_retry_res.is_ok(), "Retry clearing should succeed");

        // In-memory is now cleared
        assert!(store.get("web").is_none());

        // On-disk is now cleared and survives reload
        let disk_after_clear = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert!(disk_after_clear.get("web").is_none());
        // Physical fixture removal is managed exclusively by outer PowerShell guarded cleanup
    }

    #[test]
    fn test_jump_link_store_remove_host_failure_and_retry_preserves_transactional_state() {
        let base_dir = std::path::PathBuf::from(
            std::env::var("SHELLAXON_TEST_FIXTURES_DIR").expect(
                "SHELLAXON_TEST_FIXTURES_DIR environment variable must be explicitly provided by the test runner",
            ),
        );
        let dir = base_dir.join(format!("jump-tx-remove-{}", uuid::Uuid::new_v4().simple()));
        let storage = StorageManager::new(&dir);
        let mut store = JumpLinkStore::load(Some(storage.clone())).unwrap();

        // 1. Initial state: "web" -> "bastion", "db" -> "bastion", "edge" -> "gateway"
        store.set("web", Some("bastion"), 200).unwrap();
        store.set("db", Some("bastion"), 201).unwrap();
        store.set("edge", Some("gateway"), 202).unwrap();

        assert_eq!(store.get("web").as_deref(), Some("bastion"));
        assert_eq!(store.get("db").as_deref(), Some("bastion"));
        assert_eq!(store.get("edge").as_deref(), Some("gateway"));

        let disk_init = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert_eq!(disk_init.get("web").as_deref(), Some("bastion"));
        assert_eq!(disk_init.get("db").as_deref(), Some("bastion"));
        assert_eq!(disk_init.get("edge").as_deref(), Some("gateway"));

        // 2. Removing references to deleted jump "bastion" fails write
        let tmp_blocker = dir.join(format!("{}.tmp", JUMP_LINKS_FILE));
        std::fs::create_dir(&tmp_blocker).expect("create blocker dir for remove_host failure");

        let remove_fail_res = store.remove_host("bastion", 203);
        assert!(remove_fail_res.is_err(), "Write failure must be propagated");

        // In-memory must retain all previous links without partial corruption
        assert_eq!(store.get("web").as_deref(), Some("bastion"));
        assert_eq!(store.get("db").as_deref(), Some("bastion"));
        assert_eq!(store.get("edge").as_deref(), Some("gateway"));

        // On-disk must also remain unchanged
        let disk_during_fail = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert_eq!(disk_during_fail.get("web").as_deref(), Some("bastion"));
        assert_eq!(disk_during_fail.get("db").as_deref(), Some("bastion"));
        assert_eq!(disk_during_fail.get("edge").as_deref(), Some("gateway"));

        // Move blocker to a unique retained name in the fixture directory (no in-test deletion)
        let unblocker_remove = dir.join(format!("{}.unblocked-remove", JUMP_LINKS_FILE));
        std::fs::rename(&tmp_blocker, &unblocker_remove)
            .expect("rename blocker dir to retained path");
        let remove_retry_res = store.remove_host("bastion", 204);
        assert!(remove_retry_res.is_ok(), "Retry remove_host should succeed");

        // In-memory: "web" and "db" removed, "edge" retained
        assert!(store.get("web").is_none());
        assert!(store.get("db").is_none());
        assert_eq!(store.get("edge").as_deref(), Some("gateway"));

        // On-disk: survives reload and matches in-memory
        let disk_after_retry = JumpLinkStore::load(Some(storage.clone())).unwrap();
        assert!(disk_after_retry.get("web").is_none());
        assert!(disk_after_retry.get("db").is_none());
        assert_eq!(disk_after_retry.get("edge").as_deref(), Some("gateway"));
        // Physical fixture removal is managed exclusively by outer PowerShell guarded cleanup
    }
}
