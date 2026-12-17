//! Native persistent port forwarding API and coordination layer.
//!
//! Provides durable persistence for user-defined local port forwarding configurations
//! and port reservations across application restarts. Configurations remain intact
//! when restarting the desktop client or reconnecting to hosts, while ensuring no
//! live sockets or stale sessions outlive their authorized context. Activation of
//! forwarding rules and tunnels requires explicit USER action; there is NEVER
//! automatic start on reconnection or restart.

use crate::api::AppState;
use crate::hosts::model::HostProtocol;
use crate::session::port_forward::{ForwardStatus, PortForwardRule, PortForwardType};
use crate::session::port_forward_store::{PersistedPortForward, PortForwardOwner};
use serde::{Deserialize, Serialize};

/// Public DTO representing an individual saved port forward rule along with its live runtime state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPortForwardRuleItem {
    pub definition: PersistedPortForward,
    pub runtime: Option<PortForwardRule>,
    pub owner_available: bool,
    pub host_name: Option<String>,
}

/// Truthful snapshot of persisted rules, live runtime bindings, and store readiness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPortForwardsSnapshot {
    pub rules: Vec<SavedPortForwardRuleItem>,
    pub is_ready: bool,
    pub load_error: Option<String>,
    pub last_updated_at_utc: Option<i64>,
}

/// Strict request payload for explicitly starting a saved port forward rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartSavedPortForwardRequest {
    pub rule_id: String,
    pub session_id: Option<String>,
    pub session_generation: Option<u64>,
}

/// Builds a truthful snapshot of confirmed saved port forward definitions combined with live runtime rules.
/// Caller must already hold the operation gate.
fn build_saved_snapshot(state: &AppState) -> Result<SavedPortForwardsSnapshot, String> {
    let (definitions, is_ready, load_error, last_updated_at_utc) = {
        let store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let snap = store.snapshot();
        (
            snap.definitions,
            snap.is_ready,
            snap.load_error,
            snap.last_updated_at_utc,
        )
    };

    let runtime_rules = state.sessions.list_port_forwards();

    let deleting_guard = state
        .hosts_being_deleted
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;

    let hosts_guard = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;

    let mut rules = Vec::with_capacity(definitions.len());

    for definition in definitions {
        let runtime = runtime_rules
            .iter()
            .find(|r| r.id == definition.id)
            .cloned();

        let (owner_available, host_name) = match &definition.owner {
            PortForwardOwner::Reservation => (true, None),
            PortForwardOwner::Host { host_id } => {
                if deleting_guard.contains(host_id) {
                    let h_name = hosts_guard.get_host(host_id).map(|h| h.name.clone());
                    (false, h_name)
                } else if let Some(h) = hosts_guard.get_host(host_id) {
                    let available = !h.is_demo && h.protocol == HostProtocol::Ssh;
                    (available, Some(h.name.clone()))
                } else {
                    (false, None)
                }
            }
        };

        rules.push(SavedPortForwardRuleItem {
            definition,
            runtime,
            owner_available,
            host_name,
        });
    }

    drop(hosts_guard);
    drop(deleting_guard);

    Ok(SavedPortForwardsSnapshot {
        rules,
        is_ready,
        load_error,
        last_updated_at_utc,
    })
}

/// Lists all saved port forward definitions together with live runtime indicators.
///
/// Acquires the operation gate to prevent partial snapshot states during concurrent save or start.
pub async fn list_saved_port_forwards_impl(
    state: &AppState,
) -> Result<SavedPortForwardsSnapshot, String> {
    let _gate = state.port_forward_operation_gate.lock().await;
    build_saved_snapshot(state)
}

/// Explicitly reloads saved definitions from disk under the operation gate.
///
/// Refuses if any runtime rule currently exists to prevent identity reassignment
/// while a listener is active. On reload failure, returns error without turning
/// failure into unqualified success.
pub async fn reload_saved_port_forwards_impl(
    state: &AppState,
) -> Result<SavedPortForwardsSnapshot, String> {
    let _gate = state.port_forward_operation_gate.lock().await;

    let runtime_rules = state.sessions.list_port_forwards();
    if !runtime_rules.is_empty() {
        return Err(
            "当前存在处于运行或暂停状态的端口转发规则，无法重新加载配置。请先停止所有规则"
                .to_string(),
        );
    }

    let reload_res = {
        let mut store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        store.reload()
    };

    reload_res?;

    build_saved_snapshot(state)
}

/// Saves or updates a port forward definition.
///
/// If `id` is empty, assigns a native UUID-based identifier.
/// Blocks mutations when store is not ready (`is_ready == false`).
/// Rejects save/update while that ID has an active runtime entry.
/// Validates host ownership under deletion -> hosts locks, rejecting missing, demo, or non-SSH hosts.
pub async fn save_port_forward_definition_impl(
    state: &AppState,
    definition: PersistedPortForward,
) -> Result<PersistedPortForward, String> {
    let _gate = state.port_forward_operation_gate.lock().await;

    let is_ready = {
        let store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        store.snapshot().is_ready
    };

    if !is_ready {
        return Err("存储处于未就绪或错误状态，已阻止保存操作".to_string());
    }

    let mut def = definition;
    if def.id.trim().is_empty() {
        def.id = format!("pf-{}", uuid::Uuid::new_v4());
    }

    def.validate()?;

    // Reject save/update while that ID has any runtime entry; users stop it first.
    // Also ensures new save IDs cannot claim an existing transient runtime ID.
    let runtime_rules = state.sessions.list_port_forwards();
    if runtime_rules.iter().any(|r| r.id == def.id) {
        return Err(format!(
            "规则 ID '{}' 当前存在运行态条目，禁止保存修改或占用临时转发 ID，请先停止该规则",
            def.id
        ));
    }

    let now = chrono::Utc::now().timestamp();

    match &def.owner {
        PortForwardOwner::Reservation => {
            let mut store = state
                .saved_port_forwards
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            store.upsert(def.clone(), now)?;
        }
        PortForwardOwner::Host { host_id } => {
            let deleting_guard = state
                .hosts_being_deleted
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            if deleting_guard.contains(host_id) {
                return Err(format!(
                    "主机 '{}' 正在被删除，无法保存端口转发规则",
                    host_id
                ));
            }

            let hosts_guard = state
                .hosts
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            let host_profile = hosts_guard
                .get_host(host_id)
                .ok_or_else(|| format!("未找到所属主机 '{}'", host_id))?;

            if host_profile.is_demo {
                return Err("演示主机不支持持久化端口转发规则".to_string());
            }

            if host_profile.protocol != HostProtocol::Ssh {
                return Err(format!("主机 '{}' 不是 SSH 协议主机", host_id));
            }

            let mut store = state
                .saved_port_forwards
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;
            store.upsert(def.clone(), now)?;

            drop(store);
            drop(hosts_guard);
            drop(deleting_guard);
        }
    }

    Ok(def)
}

/// Explicitly starts a saved port forward rule.
///
/// For Reservations: requires BOTH `session_id` and `session_generation` to be `None`.
/// For Hosts: requires existing SSH session with non-zero generation. Resolves SSH handle
/// asynchronously before acquiring host guards, verifies host is valid, non-demo SSH and
/// not being deleted, and synchronously starts port forward under host and session locks.
pub async fn start_saved_port_forward_impl(
    state: &AppState,
    req: StartSavedPortForwardRequest,
) -> Result<PortForwardRule, String> {
    let gate = state.port_forward_operation_gate.lock().await;

    let (definition, is_ready) = {
        let store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let snapshot = store.snapshot();
        (store.get(&req.rule_id).cloned(), snapshot.is_ready)
    };

    if !is_ready {
        return Err("存储处于未就绪或错误状态，已阻止启动操作".to_string());
    }

    let definition =
        definition.ok_or_else(|| format!("未找到 ID 为 '{}' 的已保存端口转发规则", req.rule_id))?;

    // Check if rule is already active in runtime
    let runtime_rules = state.sessions.list_port_forwards();
    if runtime_rules.iter().any(|r| r.id == definition.id) {
        return Err(format!(
            "端口转发规则 '{}' 已处于启动、运行或暂停状态，无法重复启动",
            definition.id
        ));
    }

    match &definition.owner {
        PortForwardOwner::Reservation => {
            if req.session_id.is_some() || req.session_generation.is_some() {
                return Err(
                    "端口保留规则不能指定会话上下文 (session_id 或 session_generation)".to_string(),
                );
            }

            if definition.forward_type == PortForwardType::Dynamic {
                return Err("动态 (SOCKS5) 转发必须绑定 SSH 主机，不能作为本地预留启动".to_string());
            }
            if definition.forward_type == PortForwardType::Remote {
                return Err("远程 (Remote) 转发必须绑定 SSH 主机，不能作为本地预留启动".to_string());
            }

            let rule = PortForwardRule {
                id: definition.id.clone(),
                forward_type: definition.forward_type.clone(),
                local_port: definition.local_port,
                remote_target: definition.remote_target.clone(),
                description: definition.description.clone(),
                status: ForwardStatus::Paused,
                error_message: None,
                session_id: String::new(),
                session_generation: 0,
                is_tunnel: false,
                active_connections: 0,
                total_connections: 0,
                bytes_sent: 0,
                bytes_received: 0,
            };

            state.sessions.start_port_forward(rule).await
        }
        PortForwardOwner::Host { host_id } => {
            let session_id = req
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "启动主机端口转发规则必须提供有效的 session_id".to_string())?;

            let session_generation =
                req.session_generation.filter(|&g| g > 0).ok_or_else(|| {
                    "启动主机端口转发规则必须提供大于 0 的 session_generation".to_string()
                })?;

            // Resolve transport handle asynchronously BEFORE acquiring host guards
            let handle = state
                .sessions
                .get_ssh_handle(session_id)
                .await
                .ok_or_else(|| format!("未找到会话 '{}' 的活跃 SSH 传输句柄", session_id))?;

            let pending = {
                let deleting_guard = state
                    .hosts_being_deleted
                    .lock()
                    .map_err(|_| "internal_concurrency_error".to_string())?;
                if deleting_guard.contains(host_id) {
                    return Err(format!("主机 '{}' 正在被删除，已阻止启动端口转发", host_id));
                }
                let hosts_guard = state
                    .hosts
                    .lock()
                    .map_err(|_| "internal_concurrency_error".to_string())?;
                let host_profile = hosts_guard
                    .get_host(host_id)
                    .ok_or_else(|| format!("未找到所属主机 '{}'", host_id))?;
                if host_profile.is_demo {
                    return Err("演示主机不支持端口转发隧道".to_string());
                }
                if host_profile.protocol != HostProtocol::Ssh {
                    return Err(format!("主机 '{}' 不是 SSH 协议主机", host_id));
                }
                let expected_endpoint = format!("{}:{}", host_profile.host, host_profile.port);
                let rule = PortForwardRule {
                    id: definition.id.clone(),
                    forward_type: definition.forward_type.clone(),
                    local_port: definition.local_port,
                    remote_target: definition.remote_target.clone(),
                    description: definition.description.clone(),
                    status: ForwardStatus::Paused,
                    error_message: None,
                    session_id: session_id.to_string(),
                    session_generation,
                    is_tunnel: true,
                    active_connections: 0,
                    total_connections: 0,
                    bytes_sent: 0,
                    bytes_received: 0,
                };

                if rule.forward_type != PortForwardType::Remote {
                    return state.sessions.start_port_forward_for_verified_host(
                        rule,
                        handle,
                        &host_profile.id,
                        &expected_endpoint,
                        session_generation,
                    );
                }
                state.sessions.prepare_remote_forward_for_verified_host(
                    rule,
                    handle,
                    &host_profile.id,
                    &expected_endpoint,
                    session_generation,
                )?
            };

            // The rule reservation remains visible and stoppable while SSH replies.
            drop(gate);
            pending.start().await
        }
    }
}

/// Explicitly stops a saved port forward rule's live runtime listener and connections.
///
/// Retains the definition in the store. Remains available even when store has `load_error`.
/// Idempotent if runtime entry is already absent.
pub async fn stop_saved_port_forward_impl(
    state: &AppState,
    rule_id: String,
) -> Result<bool, String> {
    let _gate = state.port_forward_operation_gate.lock().await;

    let is_confirmed = {
        let store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        store.get(&rule_id).is_some()
    };

    if !is_confirmed {
        return Err(format!("未找到 ID 为 '{}' 的已保存端口转发规则", rule_id));
    }

    state.sessions.delete_port_forward(&rule_id)
}

/// Deletes a saved port forward rule.
///
/// Confirms saved membership, stops and removes the live runtime entry (propagating errors),
/// then removes the definition from backing storage (which enforces store readiness).
/// On storage failure, returns error and retains definition (listener remains stopped).
pub async fn delete_saved_port_forward_impl(
    state: &AppState,
    rule_id: String,
) -> Result<bool, String> {
    let _gate = state.port_forward_operation_gate.lock().await;

    let exists = {
        let store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        store.get(&rule_id).is_some()
    };

    if !exists {
        return Err(format!("未找到 ID 为 '{}' 的已保存端口转发规则", rule_id));
    }

    // Stop and remove runtime listener first; propagate real runtime deletion error
    state.sessions.delete_port_forward(&rule_id)?;

    let now = chrono::Utc::now().timestamp();
    let removed = {
        let mut store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        store.remove(&rule_id, now)?
    };

    Ok(removed)
}

/// Legacy transient forward start under the shared operation gate.
/// Rejects rule if ID is present in the confirmed saved store.
pub async fn start_transient_port_forward_impl(
    state: &AppState,
    rule: PortForwardRule,
) -> Result<PortForwardRule, String> {
    let gate = state.port_forward_operation_gate.lock().await;

    let is_saved = {
        let store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        store.get(&rule.id).is_some()
    };

    if is_saved {
        return Err(format!(
            "规则 ID '{}' 为已保存的持久化规则，无法通过临时转发接口启动，请使用 start_saved_port_forward",
            rule.id
        ));
    }

    if rule.forward_type == PortForwardType::Remote {
        let pending = state
            .sessions
            .prepare_transient_remote_forward(rule)
            .await?;
        drop(gate);
        return pending.start().await;
    }
    state.sessions.start_port_forward(rule).await
}

/// Legacy transient forward pause under the shared operation gate.
/// Rejects rule if ID is present in the confirmed saved store.
pub async fn pause_transient_port_forward_impl(
    state: &AppState,
    rule_id: String,
) -> Result<bool, String> {
    let _gate = state.port_forward_operation_gate.lock().await;

    let is_saved = {
        let store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        store.get(&rule_id).is_some()
    };

    if is_saved {
        return Err(format!(
            "规则 ID '{}' 为已保存的持久化规则，无法通过临时转发接口暂停，请使用 stop_saved_port_forward",
            rule_id
        ));
    }

    state.sessions.pause_port_forward(&rule_id)
}

/// Legacy transient forward deletion under the shared operation gate.
/// Rejects rule if ID is present in the confirmed saved store.
pub async fn delete_transient_port_forward_impl(
    state: &AppState,
    rule_id: String,
) -> Result<bool, String> {
    let _gate = state.port_forward_operation_gate.lock().await;

    let is_saved = {
        let store = state
            .saved_port_forwards
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        store.get(&rule_id).is_some()
    };

    if is_saved {
        return Err(format!(
            "规则 ID '{}' 为已保存的持久化规则，无法通过临时转发接口删除，请使用 delete_saved_port_forward",
            rule_id
        ));
    }

    state.sessions.delete_port_forward(&rule_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::model::{AuthMethod, HostProfile, HostProtocol};
    use crate::session::model::SessionStatus;
    use crate::session::port_forward::PortForwardType;
    use crate::session::transport::compute_public_key_fingerprint;
    use crate::session::transport::tests::{run_scoped_agent_scenario, OwnedMockSshServer};
    use crate::settings::secrets::InMemorySecretStore;
    use crate::storage::StorageManager;
    use futures_util::FutureExt;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    fn require_env_path(name: &str) -> PathBuf {
        let raw = std::env::var(name).unwrap_or_else(|_| {
            panic!(
                "缺少必需的环境变量 {}: 测试必须在显式配置的环境中运行",
                name
            )
        });
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            panic!("环境变量 {} 不能为空", name);
        }
        let p = PathBuf::from(trimmed);
        if !p.is_absolute() {
            panic!("环境变量 {} 必须是绝对路径: {:?}", name, p);
        }
        if trimmed.contains("..") {
            panic!("环境变量 {} 不能包含 '..' 片段: {:?}", name, p);
        }
        p
    }

    fn is_reparse_point_or_symlink(meta: &fs::Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & 0x400) != 0 {
                return true;
            }
        }
        false
    }

    fn validate_path_ancestors(dir: &Path) -> Result<(), String> {
        let mut ancestors: Vec<&Path> = dir.ancestors().collect();
        ancestors.reverse();
        for ancestor in ancestors {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            match fs::symlink_metadata(ancestor) {
                Ok(meta) => {
                    if is_reparse_point_or_symlink(&meta) {
                        return Err(format!(
                            "路径组件 {:?} 是符号链接或重解析点，拒绝访问",
                            ancestor
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(format!("路径组件 {:?} 不是目录，拒绝访问", ancestor));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    break;
                }
                Err(e) => {
                    return Err(format!("无法读取路径组件元数据 {:?}: {}", ancestor, e));
                }
            }
        }
        Ok(())
    }

    fn test_fixture_dir(sub: &str) -> PathBuf {
        let base = require_env_path("SHELLAXON_TEST_FIXTURES_DIR");
        validate_path_ancestors(&base)
            .expect("环境变量 SHELLAXON_TEST_FIXTURES_DIR 祖先路径包含符号链接或重解析点");
        if !base.is_dir() {
            panic!(
                "环境变量 SHELLAXON_TEST_FIXTURES_DIR 指向的路径不存在或不是目录: {:?}",
                base
            );
        }
        let path = base.join(format!("pf_api_{}_{}", sub, uuid::Uuid::new_v4()));
        validate_path_ancestors(&path).expect("创建子夹具前祖先检查失败");
        fs::create_dir_all(&path).expect("创建测试子夹具目录必须成功");
        validate_path_ancestors(&path).expect("创建的测试子夹具路径包含符号链接或重解析点");
        path
    }

    fn create_test_app_state(
        fixture_root: &Path,
    ) -> (AppState, Arc<InMemorySecretStore>, StorageManager) {
        validate_path_ancestors(fixture_root).expect("fixture_root 祖先路径检查失败");
        if !fixture_root.is_dir() {
            panic!("fixture_root 不是有效目录: {:?}", fixture_root);
        }
        let storage_dir = fixture_root.join("data");
        let staging_dir = fixture_root.join("staging");
        validate_path_ancestors(&storage_dir).expect("存储目录创建前祖先检查失败");
        validate_path_ancestors(&staging_dir).expect("暂存目录创建前祖先检查失败");
        fs::create_dir_all(&storage_dir).expect("创建存储目录失败");
        fs::create_dir_all(&staging_dir).expect("创建暂存目录失败");
        validate_path_ancestors(&storage_dir).expect("存储目录创建后祖先检查失败");
        validate_path_ancestors(&staging_dir).expect("暂存目录创建后祖先检查失败");

        let secret_store = Arc::new(InMemorySecretStore::new());
        let storage_mgr = StorageManager::new(&storage_dir);

        let app_state = AppState::try_new_inner(
            secret_store.clone(),
            Some(storage_mgr.clone()),
            Some(staging_dir),
            None,
            false,
        )
        .expect("初始化测试 AppState 必须成功");

        (app_state, secret_store, storage_mgr)
    }

    async fn wait_for_port_release(
        port: u16,
        max_duration: std::time::Duration,
    ) -> Result<(), String> {
        let start = std::time::Instant::now();
        loop {
            match std::net::TcpListener::bind(("127.0.0.1", port)) {
                Ok(listener) => {
                    drop(listener);
                    return Ok(());
                }
                Err(_) => {
                    if start.elapsed() > max_duration {
                        return Err(format!("端口 {} 在 {:?} 内未能释放", port, max_duration));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
        }
    }

    fn dummy_waker() -> std::task::Waker {
        std::task::Waker::noop().clone()
    }

    fn get_free_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("获取空闲端口必须成功");
        let port = listener.local_addr().expect("获取端口号失败").port();
        drop(listener);
        port
    }

    fn create_sample_ssh_host(host_id: &str, port: u16) -> HostProfile {
        let now = chrono::Utc::now().timestamp();
        HostProfile {
            id: host_id.to_string(),
            name: format!("Host-{}", host_id),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "tester".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "default".to_string(),
            os: "linux".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: now,
            updated_at_utc: now,
        }
    }

    /// 1. Saved and reservation roundtrip, recreated AppState preserving definitions,
    /// creating zero sessions/listeners and leaving port bindable.
    #[tokio::test]
    async fn test_saved_and_reservation_roundtrip_and_recreated_app_state() {
        let fixture = test_fixture_dir("roundtrip");
        let port1 = get_free_port();
        let port2 = get_free_port();

        {
            let (state, _secret, _storage) = create_test_app_state(&fixture);
            let host = create_sample_ssh_host("host-rt", 22);
            state
                .hosts
                .lock()
                .unwrap()
                .save(host, chrono::Utc::now().timestamp())
                .unwrap();

            let host_def = PersistedPortForward {
                id: "pf-rt-host".to_string(),
                owner: PortForwardOwner::Host {
                    host_id: "host-rt".to_string(),
                },
                forward_type: PortForwardType::Local,
                local_port: port1,
                remote_target: "127.0.0.1:8080".to_string(),
                description: "host forward rule".to_string(),
            };
            let saved_host = save_port_forward_definition_impl(&state, host_def)
                .await
                .expect("save host rule");
            assert_eq!(saved_host.id, "pf-rt-host");

            let res_def = PersistedPortForward {
                id: "pf-rt-res".to_string(),
                owner: PortForwardOwner::Reservation,
                forward_type: PortForwardType::Local,
                local_port: port2,
                remote_target: "127.0.0.1:9090".to_string(),
                description: "reservation rule".to_string(),
            };
            let saved_res = save_port_forward_definition_impl(&state, res_def)
                .await
                .expect("save reservation rule");
            assert_eq!(saved_res.id, "pf-rt-res");

            let snap = list_saved_port_forwards_impl(&state).await.unwrap();
            assert_eq!(snap.rules.len(), 2);
            assert!(snap.rules[0].runtime.is_none());
            assert!(snap.rules[1].runtime.is_none());
        }

        // Recreate AppState at the same fixture storage root
        {
            let (state2, _secret2, _storage2) = create_test_app_state(&fixture);
            let host = create_sample_ssh_host("host-rt", 22);
            state2
                .hosts
                .lock()
                .unwrap()
                .save(host, chrono::Utc::now().timestamp())
                .unwrap();

            let snap2 = list_saved_port_forwards_impl(&state2).await.unwrap();
            assert_eq!(snap2.rules.len(), 2);
            assert!(snap2.is_ready);
            assert!(snap2.load_error.is_none());

            // Zero sessions and zero listeners active
            assert_eq!(state2.sessions.list_sessions().len(), 0);
            assert_eq!(state2.sessions.list_port_forwards().len(), 0);
            assert!(snap2.rules.iter().all(|r| r.runtime.is_none()));

            // Ports are not bound by any listener
            let l1 =
                std::net::TcpListener::bind(("127.0.0.1", port1)).expect("port1 must be bindable");
            let l2 =
                std::net::TcpListener::bind(("127.0.0.1", port2)).expect("port2 must be bindable");
            drop(l1);
            drop(l2);
        }
    }

    /// 2. Explicit reservation start, stop, and restart without auto-start.
    #[tokio::test]
    async fn test_reservation_start_stop_and_restart_does_not_autostart() {
        let fixture = test_fixture_dir("res_lifecycle");
        let port = get_free_port();

        {
            let (state, _secret, _storage) = create_test_app_state(&fixture);
            let res_def = PersistedPortForward {
                id: "pf-res-1".to_string(),
                owner: PortForwardOwner::Reservation,
                forward_type: PortForwardType::Local,
                local_port: port,
                remote_target: "127.0.0.1:9090".to_string(),
                description: "reservation rule".to_string(),
            };
            save_port_forward_definition_impl(&state, res_def)
                .await
                .unwrap();

            // Start reservation rule explicitly
            let started = start_saved_port_forward_impl(
                &state,
                StartSavedPortForwardRequest {
                    rule_id: "pf-res-1".to_string(),
                    session_id: None,
                    session_generation: None,
                },
            )
            .await
            .expect("start reservation forward");

            assert_eq!(started.id, "pf-res-1");
            assert_eq!(started.status, ForwardStatus::Active);
            assert!(!started.is_tunnel);
            assert_eq!(started.session_id, "");
            assert_eq!(started.session_generation, 0);

            // Listener is active on port
            let bind_attempt = std::net::TcpListener::bind(("127.0.0.1", port));
            assert!(
                bind_attempt.is_err(),
                "Port should be bound by active reservation"
            );

            let snap = list_saved_port_forwards_impl(&state).await.unwrap();
            let rule_item = snap
                .rules
                .iter()
                .find(|r| r.definition.id == "pf-res-1")
                .unwrap();
            assert!(rule_item.runtime.is_some());
            assert!(!rule_item.runtime.as_ref().unwrap().is_tunnel);
            assert!(rule_item.owner_available);

            // Stop reservation forward
            let stopped = stop_saved_port_forward_impl(&state, "pf-res-1".to_string())
                .await
                .expect("stop reservation forward");
            assert!(stopped);

            let snap_after = list_saved_port_forwards_impl(&state).await.unwrap();
            let item_after = snap_after
                .rules
                .iter()
                .find(|r| r.definition.id == "pf-res-1")
                .unwrap();
            assert!(item_after.runtime.is_none());
            assert_eq!(item_after.definition.id, "pf-res-1");

            // Port is released
            wait_for_port_release(port, std::time::Duration::from_secs(5))
                .await
                .expect("Port must be released");
        }

        // Recreate AppState to simulate client restart
        {
            let (state2, _secret2, _storage2) = create_test_app_state(&fixture);
            let snap = list_saved_port_forwards_impl(&state2).await.unwrap();
            let item = snap
                .rules
                .iter()
                .find(|r| r.definition.id == "pf-res-1")
                .unwrap();
            assert!(
                item.runtime.is_none(),
                "Restart must NOT auto-start forwarding rules"
            );

            wait_for_port_release(port, std::time::Duration::from_secs(5))
                .await
                .expect("Port must remain free");
        }
    }

    /// 3. Reservation start rejects supplied session context.
    #[tokio::test]
    async fn test_reservation_start_rejects_supplied_session_context() {
        let fixture = test_fixture_dir("res_reject_session");
        let port = get_free_port();
        let (state, _secret, _storage) = create_test_app_state(&fixture);

        let res_def = PersistedPortForward {
            id: "pf-res-rej".to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port: port,
            remote_target: "127.0.0.1:9090".to_string(),
            description: "reservation rule".to_string(),
        };
        save_port_forward_definition_impl(&state, res_def)
            .await
            .unwrap();

        let err1 = start_saved_port_forward_impl(
            &state,
            StartSavedPortForwardRequest {
                rule_id: "pf-res-rej".to_string(),
                session_id: Some("session-123".to_string()),
                session_generation: None,
            },
        )
        .await
        .unwrap_err();
        assert!(err1.contains("端口保留规则不能指定会话上下文"));

        let err2 = start_saved_port_forward_impl(
            &state,
            StartSavedPortForwardRequest {
                rule_id: "pf-res-rej".to_string(),
                session_id: None,
                session_generation: Some(1),
            },
        )
        .await
        .unwrap_err();
        assert!(err2.contains("端口保留规则不能指定会话上下文"));

        // No port bound
        wait_for_port_release(port, std::time::Duration::from_secs(5))
            .await
            .expect("Port must remain free");
    }

    /// 4. Missing/invalid owner and native wrong/missing/demo/stale host-session refusal.
    #[tokio::test]
    async fn test_missing_and_invalid_owner_and_host_session_refusal() {
        let fixture = test_fixture_dir("invalid_owner");
        let (state, _secret, _storage) = create_test_app_state(&fixture);

        // A. Missing host owner
        let missing_def = PersistedPortForward {
            id: "pf-no-host".to_string(),
            owner: PortForwardOwner::Host {
                host_id: "nonexistent-host".to_string(),
            },
            forward_type: PortForwardType::Local,
            local_port: get_free_port(),
            remote_target: "127.0.0.1:80".to_string(),
            description: "missing host rule".to_string(),
        };
        let err_missing = save_port_forward_definition_impl(&state, missing_def)
            .await
            .unwrap_err();
        assert!(err_missing.contains("未找到所属主机"));

        // B. Demo host owner
        let mut demo_host = create_sample_ssh_host("demo-host", 22);
        demo_host.is_demo = true;
        state
            .hosts
            .lock()
            .unwrap()
            .save(demo_host, chrono::Utc::now().timestamp())
            .unwrap();

        let demo_def = PersistedPortForward {
            id: "pf-demo-host".to_string(),
            owner: PortForwardOwner::Host {
                host_id: "demo-host".to_string(),
            },
            forward_type: PortForwardType::Local,
            local_port: get_free_port(),
            remote_target: "127.0.0.1:80".to_string(),
            description: "demo host rule".to_string(),
        };
        let err_demo = save_port_forward_definition_impl(&state, demo_def)
            .await
            .unwrap_err();
        assert!(err_demo.contains("演示主机不支持持久化端口转发规则"));

        // C. Non-SSH host owner
        let mut rdp_host = create_sample_ssh_host("rdp-host", 3389);
        rdp_host.protocol = HostProtocol::Rdp;
        state
            .hosts
            .lock()
            .unwrap()
            .save(rdp_host, chrono::Utc::now().timestamp())
            .unwrap();

        let rdp_def = PersistedPortForward {
            id: "pf-rdp-host".to_string(),
            owner: PortForwardOwner::Host {
                host_id: "rdp-host".to_string(),
            },
            forward_type: PortForwardType::Local,
            local_port: get_free_port(),
            remote_target: "127.0.0.1:80".to_string(),
            description: "rdp host rule".to_string(),
        };
        let err_rdp = save_port_forward_definition_impl(&state, rdp_def)
            .await
            .unwrap_err();
        assert!(err_rdp.contains("不是 SSH 协议主机"));

        // D. Valid SSH host but starting with missing or wrong session context
        let real_ssh = create_sample_ssh_host("real-ssh", 22);
        state
            .hosts
            .lock()
            .unwrap()
            .save(real_ssh, chrono::Utc::now().timestamp())
            .unwrap();

        let port = get_free_port();
        let valid_def = PersistedPortForward {
            id: "pf-real-ssh".to_string(),
            owner: PortForwardOwner::Host {
                host_id: "real-ssh".to_string(),
            },
            forward_type: PortForwardType::Local,
            local_port: port,
            remote_target: "127.0.0.1:80".to_string(),
            description: "valid ssh rule".to_string(),
        };
        save_port_forward_definition_impl(&state, valid_def)
            .await
            .unwrap();

        // Missing session_id
        let err_no_session = start_saved_port_forward_impl(
            &state,
            StartSavedPortForwardRequest {
                rule_id: "pf-real-ssh".to_string(),
                session_id: None,
                session_generation: Some(1),
            },
        )
        .await
        .unwrap_err();
        assert!(err_no_session.contains("必须提供有效的 session_id"));

        // Zero generation
        let err_zero_gen = start_saved_port_forward_impl(
            &state,
            StartSavedPortForwardRequest {
                rule_id: "pf-real-ssh".to_string(),
                session_id: Some("session-x".to_string()),
                session_generation: Some(0),
            },
        )
        .await
        .unwrap_err();
        assert!(err_zero_gen.contains("必须提供大于 0 的 session_generation"));

        // Non-existent session
        let err_nonexistent = start_saved_port_forward_impl(
            &state,
            StartSavedPortForwardRequest {
                rule_id: "pf-real-ssh".to_string(),
                session_id: Some("nonexistent-session".to_string()),
                session_generation: Some(1),
            },
        )
        .await
        .unwrap_err();
        assert!(err_nonexistent.contains("未找到会话"));

        // No port bound
        wait_for_port_release(port, std::time::Duration::from_secs(5))
            .await
            .expect("Port must remain free");
    }

    /// 5. ID collision and managed-ID rejection through legacy helpers.
    #[tokio::test]
    async fn test_id_collision_and_managed_id_rejection() {
        let fixture = test_fixture_dir("id_collision");
        let port1 = get_free_port();
        let port2 = get_free_port();
        let (state, _secret, _storage) = create_test_app_state(&fixture);

        // Start transient port forward
        let transient_rule = PortForwardRule {
            id: "pf-transient-1".to_string(),
            forward_type: PortForwardType::Local,
            local_port: port1,
            remote_target: "127.0.0.1:80".to_string(),
            description: "transient rule".to_string(),
            status: ForwardStatus::Active,
            error_message: None,
            session_id: String::new(),
            session_generation: 0,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
        };
        start_transient_port_forward_impl(&state, transient_rule)
            .await
            .expect("start transient forward");

        // Attempt to save a definition with colliding ID
        let colliding_def = PersistedPortForward {
            id: "pf-transient-1".to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port: port2,
            remote_target: "127.0.0.1:80".to_string(),
            description: "colliding rule".to_string(),
        };
        let save_err = save_port_forward_definition_impl(&state, colliding_def)
            .await
            .unwrap_err();
        assert!(save_err.contains("当前存在运行态条目"));

        // Clean up transient rule
        delete_transient_port_forward_impl(&state, "pf-transient-1".to_string())
            .await
            .expect("delete transient rule");

        // Save persistent definition
        let saved_def = PersistedPortForward {
            id: "pf-managed-1".to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port: port2,
            remote_target: "127.0.0.1:80".to_string(),
            description: "managed rule".to_string(),
        };
        save_port_forward_definition_impl(&state, saved_def)
            .await
            .expect("save managed rule");

        // Legacy start rejection
        let dummy_rule = PortForwardRule {
            id: "pf-managed-1".to_string(),
            forward_type: PortForwardType::Local,
            local_port: port2,
            remote_target: "127.0.0.1:80".to_string(),
            description: "dummy".to_string(),
            status: ForwardStatus::Paused,
            error_message: None,
            session_id: String::new(),
            session_generation: 0,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
        };
        let leg_start_err = start_transient_port_forward_impl(&state, dummy_rule)
            .await
            .unwrap_err();
        assert!(leg_start_err.contains("为已保存的持久化规则"));

        // Legacy pause rejection
        let leg_pause_err = pause_transient_port_forward_impl(&state, "pf-managed-1".to_string())
            .await
            .unwrap_err();
        assert!(leg_pause_err.contains("为已保存的持久化规则"));

        // Legacy delete rejection
        let leg_del_err = delete_transient_port_forward_impl(&state, "pf-managed-1".to_string())
            .await
            .unwrap_err();
        assert!(leg_del_err.contains("为已保存的持久化规则"));
    }

    /// 6. Corrupt store blocks start/mutation, failed reload retains confirmed snapshot, explicit retry recovers.
    #[tokio::test]
    async fn test_corrupt_store_blocks_mutations_and_retains_confirmed_snapshot() {
        let fixture = test_fixture_dir("corrupt_store");
        let port = get_free_port();
        let (state, _secret, storage) = create_test_app_state(&fixture);

        let res_def = PersistedPortForward {
            id: "pf-recover-1".to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port: port,
            remote_target: "127.0.0.1:80".to_string(),
            description: "recoverable rule".to_string(),
        };
        save_port_forward_definition_impl(&state, res_def)
            .await
            .unwrap();

        let snap_ok = list_saved_port_forwards_impl(&state).await.unwrap();
        assert!(snap_ok.is_ready);
        assert_eq!(snap_ok.rules.len(), 1);

        // Corrupt file on disk
        let file_path = storage
            .base_dir()
            .join(crate::session::port_forward_store::PORT_FORWARDS_FILE_NAME);
        fs::write(&file_path, b"corrupted invalid json contents").expect("corrupt file");

        // Reload fails
        let reload_err = reload_saved_port_forwards_impl(&state).await.unwrap_err();
        assert!(reload_err.contains("解析端口规则文件") || reload_err.contains("expected"));

        // Snapshot truthfully reflects is_ready == false, load_error present, confirmed rules retained
        let snap_err = list_saved_port_forwards_impl(&state).await.unwrap();
        assert!(!snap_err.is_ready);
        assert!(snap_err.load_error.is_some());
        assert_eq!(snap_err.rules.len(), 1);
        assert_eq!(snap_err.rules[0].definition.id, "pf-recover-1");

        // Mutations and start blocked
        let start_err = start_saved_port_forward_impl(
            &state,
            StartSavedPortForwardRequest {
                rule_id: "pf-recover-1".to_string(),
                session_id: None,
                session_generation: None,
            },
        )
        .await
        .unwrap_err();
        assert!(start_err.contains("未就绪或错误状态"));

        let save_new = PersistedPortForward {
            id: "pf-new-blocked".to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port: get_free_port(),
            remote_target: "127.0.0.1:80".to_string(),
            description: "blocked".to_string(),
        };
        let save_err = save_port_forward_definition_impl(&state, save_new)
            .await
            .unwrap_err();
        assert!(save_err.contains("未就绪或错误状态"));

        // Explicit stop remains available for confirmed rule
        let stop_res = stop_saved_port_forward_impl(&state, "pf-recover-1".to_string()).await;
        assert!(stop_res.is_ok());

        // Recover: rewrite valid envelope on disk
        let valid_json = serde_json::json!({
            "schema_version": 1,
            "updated_at_utc": chrono::Utc::now().timestamp(),
            "payload": [{
                "id": "pf-recover-1",
                "owner": { "kind": "reservation" },
                "forward_type": "local",
                "local_port": port,
                "remote_target": "127.0.0.1:80",
                "description": "recovered rule"
            }]
        });
        fs::write(
            &file_path,
            serde_json::to_string(&valid_json).unwrap().as_bytes(),
        )
        .unwrap();

        // Reload recovers
        let snap_recovered = reload_saved_port_forwards_impl(&state)
            .await
            .expect("reload should succeed");
        assert!(snap_recovered.is_ready);
        assert!(snap_recovered.load_error.is_none());
        assert_eq!(snap_recovered.rules.len(), 1);
    }

    /// 7. Real filesystem save/delete failure preserves configuration and stop-on-delete-failure behavior.
    #[tokio::test]
    async fn test_real_filesystem_collision_and_delete_failure() {
        let fixture = test_fixture_dir("fs_failure");
        let port = get_free_port();
        let (state, _secret, storage) = create_test_app_state(&fixture);

        let res_def = PersistedPortForward {
            id: "pf-del-fail".to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port: port,
            remote_target: "127.0.0.1:80".to_string(),
            description: "delete failure test rule".to_string(),
        };
        save_port_forward_definition_impl(&state, res_def)
            .await
            .unwrap();

        // Start rule
        start_saved_port_forward_impl(
            &state,
            StartSavedPortForwardRequest {
                rule_id: "pf-del-fail".to_string(),
                session_id: None,
                session_generation: None,
            },
        )
        .await
        .unwrap();

        // Verify running and capture acknowledged state
        let snap1 = list_saved_port_forwards_impl(&state).await.unwrap();
        assert!(snap1.rules[0].runtime.is_some());
        let confirmed_snapshot_before = snap1;
        let confirmed_store_snapshot_before = {
            let store = state.saved_port_forwards.lock().unwrap();
            store.snapshot()
        };

        let config_path = storage
            .base_dir()
            .join(crate::session::port_forward_store::PORT_FORWARDS_FILE_NAME);
        let acknowledged_config_bytes =
            fs::read(&config_path).expect("read acknowledged config bytes");

        // Force a collision on disk for the sibling temporary file
        let collision_bytes = b"pre-existing temporary collision content";
        let colliding_name = format!(".port_forwards_collide_{}.tmp", uuid::Uuid::new_v4());
        let colliding_path = storage.base_dir().join(&colliding_name);
        fs::write(&colliding_path, collision_bytes).expect("write collision");

        {
            let mut store = state.saved_port_forwards.lock().unwrap();
            store.set_temp_file_name_override(Some(colliding_name.clone()));
        }

        // Real exclusive-create failure during save of a valid NEW definition
        let new_port = get_free_port();
        let new_def = PersistedPortForward {
            id: "pf-new-save-fail".to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port: new_port,
            remote_target: "127.0.0.1:80".to_string(),
            description: "new save failure rule".to_string(),
        };
        let save_err = save_port_forward_definition_impl(&state, new_def)
            .await
            .unwrap_err();
        assert!(
            save_err.contains("无法创建临时文件") || save_err.contains("已存在"),
            "unexpected save failure error: {}",
            save_err
        );

        // Acknowledged config bytes, confirmed snapshot, and collision bytes remain untouched after save failure
        assert_eq!(fs::read(&config_path).unwrap(), acknowledged_config_bytes);
        let snap_after_save_fail = list_saved_port_forwards_impl(&state).await.unwrap();
        assert_eq!(snap_after_save_fail, confirmed_snapshot_before);
        let store_snap_after_save_fail = {
            let store = state.saved_port_forwards.lock().unwrap();
            store.snapshot()
        };
        assert_eq!(store_snap_after_save_fail, confirmed_store_snapshot_before);
        assert_eq!(fs::read(&colliding_path).unwrap(), collision_bytes);

        // Delete fails during file rename/write
        let del_err = delete_saved_port_forward_impl(&state, "pf-del-fail".to_string())
            .await
            .unwrap_err();
        assert!(
            del_err.contains("无法创建临时文件") || del_err.contains("已存在"),
            "unexpected delete failure error: {}",
            del_err
        );

        // Exact config bytes and collision bytes unchanged after delete failure too
        assert_eq!(fs::read(&config_path).unwrap(), acknowledged_config_bytes);
        assert_eq!(fs::read(&colliding_path).unwrap(), collision_bytes);
        let store_snap_after_delete_fail = {
            let store = state.saved_port_forwards.lock().unwrap();
            store.snapshot()
        };
        assert_eq!(
            store_snap_after_delete_fail,
            confirmed_store_snapshot_before
        );

        // Definition is preserved in store!
        let snap2 = list_saved_port_forwards_impl(&state).await.unwrap();
        assert_eq!(snap2.rules.len(), 1);
        assert_eq!(snap2.rules[0].definition.id, "pf-del-fail");

        // BUT runtime listener was stopped first!
        assert!(
            snap2.rules[0].runtime.is_none(),
            "runtime listener must be stopped before store.remove"
        );
        wait_for_port_release(port, std::time::Duration::from_secs(5))
            .await
            .expect("Port must be released");

        // Reset override without deleting the collision fixture (leave for outer cleanup)
        {
            let mut store = state.saved_port_forwards.lock().unwrap();
            store.set_temp_file_name_override(None);
        }

        // Clean deletion now succeeds
        let del_ok = delete_saved_port_forward_impl(&state, "pf-del-fail".to_string())
            .await
            .expect("delete succeeds");
        assert!(del_ok);

        let snap3 = list_saved_port_forwards_impl(&state).await.unwrap();
        assert_eq!(snap3.rules.len(), 0);

        // Collision bytes remain untouched for outer checked cleanup
        assert_eq!(fs::read(&colliding_path).unwrap(), collision_bytes);
    }

    /// 8. Positive Host path with a REAL in-process SSH session via OwnedMockSshServer + run_scoped_agent_scenario.
    #[tokio::test]
    async fn test_positive_host_path_with_real_ssh_session() {
        let fixture = test_fixture_dir("real_ssh");
        let (state, secrets, _storage) = create_test_app_state(&fixture);

        let server = OwnedMockSshServer::start("correct-password", None, None, None).await;
        let server_port = server.port;
        let server_public_key = server.public_key.clone();
        let host_id = "mock-ssh-host".to_string();
        let other_host_id = "other-mock-ssh-host".to_string();

        let state_arc = Arc::new(state);
        let state_for_cleanup = state_arc.clone();
        let secrets_arc = secrets;

        run_scoped_agent_scenario((), server, move || async move {
            let now = chrono::Utc::now().timestamp();

            let scenario_future = async {
                let forward_port = get_free_port();
                let other_forward_port = get_free_port();

                // Pin server host key inside fixture KnownHostsStore
                state_arc
                    .sessions
                    .known_hosts()
                    .trust_host_key(
                        "127.0.0.1",
                        server_port,
                        &compute_public_key_fingerprint(&server_public_key),
                        server_public_key.algorithm().as_str(),
                        now,
                    )
                    .expect("trust server host key");

                // Save first host profile
                let host = create_sample_ssh_host(&host_id, server_port);
                crate::settings::secrets::set_bound_host_password(
                    secrets_arc.as_ref(),
                    &host,
                    "correct-password",
                )
                .expect("save password");
                state_arc.hosts.lock().unwrap().save(host, now).unwrap();

                // Save second real host profile (shares server, distinct host_id)
                let other_host = create_sample_ssh_host(&other_host_id, server_port);
                crate::settings::secrets::set_bound_host_password(
                    secrets_arc.as_ref(),
                    &other_host,
                    "correct-password",
                )
                .expect("save other password");
                state_arc
                    .hosts
                    .lock()
                    .unwrap()
                    .save(other_host, now)
                    .unwrap();

                // Save first host port forward definition
                let forward_def = PersistedPortForward {
                    id: "pf-ssh-real".to_string(),
                    owner: PortForwardOwner::Host {
                        host_id: host_id.clone(),
                    },
                    forward_type: PortForwardType::Local,
                    local_port: forward_port,
                    remote_target: "127.0.0.1:80".to_string(),
                    description: "ssh tunnel rule".to_string(),
                };
                save_port_forward_definition_impl(&state_arc, forward_def)
                    .await
                    .expect("save host forward definition");

                // Save second host port forward definition
                let other_forward_def = PersistedPortForward {
                    id: "pf-ssh-other".to_string(),
                    owner: PortForwardOwner::Host {
                        host_id: other_host_id.clone(),
                    },
                    forward_type: PortForwardType::Local,
                    local_port: other_forward_port,
                    remote_target: "127.0.0.1:80".to_string(),
                    description: "other host tunnel rule".to_string(),
                };
                save_port_forward_definition_impl(&state_arc, other_forward_def)
                    .await
                    .expect("save other host forward definition");

                let current_host = state_arc
                    .hosts
                    .lock()
                    .unwrap()
                    .get(&host_id)
                    .unwrap()
                    .clone();
                let (session_info, is_new) = state_arc
                    .sessions
                    .connect_host_detailed_via(&current_host, None, now)
                    .await;

                assert_eq!(
                    session_info.status,
                    SessionStatus::Connected,
                    "SSH session must connect successfully"
                );
                assert!(is_new);
                let session_id = session_info.session_id.clone();
                let generation = session_info.generation;

                let pending_id = "pf-ssh-remote-pending";
                let remote_port = get_free_port();
                save_port_forward_definition_impl(
                    &state_arc,
                    PersistedPortForward {
                        id: pending_id.to_string(),
                        owner: PortForwardOwner::Host {
                            host_id: host_id.clone(),
                        },
                        forward_type: PortForwardType::Remote,
                        local_port: remote_port,
                        remote_target: "127.0.0.1:80".to_string(),
                        description: "Remote request waiting for SSH".to_string(),
                    },
                )
                .await
                .unwrap();

                let ssh = state_arc
                    .sessions
                    .get_ssh_handle(&session_id)
                    .await
                    .unwrap();
                {
                    let client = ssh.lock_client().await;
                    let start = start_saved_port_forward_impl(
                        &state_arc,
                        StartSavedPortForwardRequest {
                            rule_id: pending_id.to_string(),
                            session_id: Some(session_id.clone()),
                            session_generation: Some(generation),
                        },
                    );
                    tokio::pin!(start);
                    std::future::poll_fn(|cx| {
                        use std::future::Future;
                        assert!(
                            start.as_mut().poll(cx).is_pending(),
                            "SSH client lock is held"
                        );
                        std::task::Poll::Ready(())
                    })
                    .await;

                    tokio::time::timeout(std::time::Duration::from_secs(2), async {
                        let snapshot = list_saved_port_forwards_impl(&state_arc).await.unwrap();
                        let row = snapshot
                            .rules
                            .iter()
                            .find(|row| row.definition.id == pending_id)
                            .unwrap();
                        let runtime = row.runtime.as_ref().expect("starting rule is visible");
                        assert_eq!(runtime.status, ForwardStatus::Starting);
                        assert!(!runtime.is_tunnel);
                        assert!(
                            stop_saved_port_forward_impl(&state_arc, pending_id.to_string())
                                .await
                                .unwrap()
                        );
                    })
                    .await
                    .expect("list and stop must complete while the remote start waits");

                    let result =
                        tokio::time::timeout(std::time::Duration::from_secs(2), start.as_mut())
                            .await
                            .expect(
                                "cancelled start must return before the client lock is released",
                            );
                    assert!(result.is_err());
                    assert!(!ssh.is_disconnected());
                    drop(client);
                }
                assert!(std::net::TcpListener::bind(("127.0.0.1", remote_port)).is_ok());
                assert!(
                    delete_saved_port_forward_impl(&state_arc, pending_id.to_string())
                        .await
                        .unwrap()
                );
                assert!(generation > 0);

                // Initial snapshot before start: definition exists, runtime is None
                let snap0 = list_saved_port_forwards_impl(&state_arc).await.unwrap();
                let item0 = snap0
                    .rules
                    .iter()
                    .find(|r| r.definition.id == "pf-ssh-real")
                    .unwrap();
                assert!(item0.runtime.is_none());
                assert!(item0.owner_available);
                assert_eq!(item0.host_name.as_deref(), Some("Host-mock-ssh-host"));

                // Real different saved Host owner mismatch test:
                // Call actual start helper with rule belonging to other_host_id using session_id belonging to host_id
                let wrong_host_err = start_saved_port_forward_impl(
                    &state_arc,
                    StartSavedPortForwardRequest {
                        rule_id: "pf-ssh-other".to_string(),
                        session_id: Some(session_id.clone()),
                        session_generation: Some(generation),
                    },
                )
                .await
                .unwrap_err();
                assert!(
                    wrong_host_err.contains("不匹配")
                        || wrong_host_err.contains("主机")
                        || wrong_host_err.contains("会话"),
                    "wrong host mismatch must report honest error: {}",
                    wrong_host_err
                );

                // Assert no runtime created for other rule
                let snap_mismatch = list_saved_port_forwards_impl(&state_arc).await.unwrap();
                let item_mismatch = snap_mismatch
                    .rules
                    .iter()
                    .find(|r| r.definition.id == "pf-ssh-other")
                    .unwrap();
                assert!(
                    item_mismatch.runtime.is_none(),
                    "host mismatch must not create runtime entry"
                );

                // Assert no socket bind
                wait_for_port_release(other_forward_port, std::time::Duration::from_secs(2))
                    .await
                    .expect("other_forward_port must remain free");

                // Assert no reservation fallback
                assert!(!state_arc
                    .sessions
                    .list_port_forwards()
                    .iter()
                    .any(|r| r.id == "pf-ssh-other"));

                // Stale generation refusal: must NOT bind or fallback to reservation
                let stale_gen_err = start_saved_port_forward_impl(
                    &state_arc,
                    StartSavedPortForwardRequest {
                        rule_id: "pf-ssh-real".to_string(),
                        session_id: Some(session_id.clone()),
                        session_generation: Some(generation + 99),
                    },
                )
                .await
                .unwrap_err();
                assert!(
                    stale_gen_err.contains("会话代次不匹配")
                        || stale_gen_err.contains("未处于已连接状态")
                );

                // Successful start of saved port forward rule
                let started = start_saved_port_forward_impl(
                    &state_arc,
                    StartSavedPortForwardRequest {
                        rule_id: "pf-ssh-real".to_string(),
                        session_id: Some(session_id.clone()),
                        session_generation: Some(generation),
                    },
                )
                .await
                .expect("start host port forward");

                assert_eq!(started.id, "pf-ssh-real");
                assert_eq!(started.status, ForwardStatus::Active);
                assert!(
                    started.is_tunnel,
                    "Active SSH forward must report is_tunnel = true"
                );
                assert_eq!(started.session_id, session_id);
                assert_eq!(started.session_generation, generation);

                // Verify snapshot reflects active tunnel
                let snap1 = list_saved_port_forwards_impl(&state_arc).await.unwrap();
                let item1 = snap1
                    .rules
                    .iter()
                    .find(|r| r.definition.id == "pf-ssh-real")
                    .unwrap();
                assert!(item1.runtime.is_some());
                assert!(item1.runtime.as_ref().unwrap().is_tunnel);

                // Disconnect session: removes runtime while definition survives
                let disconnect_ok = state_arc
                    .sessions
                    .disconnect_session(&session_id, now)
                    .await
                    .expect("disconnect session");
                assert!(disconnect_ok);

                let snap2 = list_saved_port_forwards_impl(&state_arc).await.unwrap();
                let item2 = snap2
                    .rules
                    .iter()
                    .find(|r| r.definition.id == "pf-ssh-real")
                    .unwrap();
                assert!(
                    item2.runtime.is_none(),
                    "Disconnect must remove runtime tunnel entry"
                );
                assert_eq!(
                    item2.definition.id, "pf-ssh-real",
                    "Definition must survive session disconnect"
                );

                // Port is released with bounded polling
                wait_for_port_release(forward_port, std::time::Duration::from_secs(5))
                    .await
                    .expect("Port released after disconnect");

                // Reconnect: definition does NOT auto-start
                let (reconnected_info, _) = state_arc
                    .sessions
                    .connect_host_detailed_via(&current_host, None, now)
                    .await;
                assert_eq!(reconnected_info.status, SessionStatus::Connected);

                let snap3 = list_saved_port_forwards_impl(&state_arc).await.unwrap();
                let item3 = snap3
                    .rules
                    .iter()
                    .find(|r| r.definition.id == "pf-ssh-real")
                    .unwrap();
                assert!(
                    item3.runtime.is_none(),
                    "Reconnection must NEVER auto-start forwarding rules"
                );

                // Disconnect reconnected session
                let _ = state_arc
                    .sessions
                    .disconnect_session(&reconnected_info.session_id, now)
                    .await;
            };

            let scenario_res = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                std::panic::AssertUnwindSafe(scenario_future).catch_unwind(),
            )
            .await;

            // Guaranteed client session teardown on panic, timeout or success
            // ALWAYS enumerate ALL sessions from exclusively-owned AppState without holding locks across await
            let cleanup_ids: Vec<String> = state_for_cleanup
                .sessions
                .list_sessions()
                .into_iter()
                .map(|s| s.session_id)
                .collect();

            let mut cleanup_error = None;
            for sid in cleanup_ids {
                let cleanup_res = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    state_for_cleanup
                        .sessions
                        .disconnect_session(&sid, chrono::Utc::now().timestamp()),
                )
                .await;
                match cleanup_res {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        cleanup_error = Some(format!("清理会话 '{}' 失败: {}", sid, e));
                    }
                    Err(_) => {
                        cleanup_error = Some(format!("清理会话 '{}' 超时", sid));
                    }
                }
            }

            if let Some(err_msg) = cleanup_error {
                panic!("测试清理阶段发生错误: {}", err_msg);
            }

            match scenario_res {
                Ok(Ok(())) => {}
                Ok(Err(panic_payload)) => {
                    std::panic::resume_unwind(panic_payload);
                }
                Err(_timeout) => {
                    panic!("测试用例执行超时 (30s)");
                }
            }
        })
        .await;
    }

    /// 9. List waiting under operation gate: explicitly polls to Pending while held,
    /// and returns coherent definition/runtime pair after release.
    #[tokio::test]
    async fn test_list_saved_port_forwards_waits_for_operation_gate() {
        let fixture = test_fixture_dir("gate_wait");
        let port = get_free_port();
        let (state, _secret, _storage) = create_test_app_state(&fixture);

        let res_def = PersistedPortForward {
            id: "pf-gate-wait".to_string(),
            owner: PortForwardOwner::Reservation,
            forward_type: PortForwardType::Local,
            local_port: port,
            remote_target: "127.0.0.1:80".to_string(),
            description: "gate wait reservation".to_string(),
        };
        save_port_forward_definition_impl(&state, res_def)
            .await
            .expect("save rule");

        // Start rule so runtime entry exists
        start_saved_port_forward_impl(
            &state,
            StartSavedPortForwardRequest {
                rule_id: "pf-gate-wait".to_string(),
                session_id: None,
                session_generation: None,
            },
        )
        .await
        .expect("start rule");

        // Acquire operation gate
        let gate_guard = state.port_forward_operation_gate.lock().await;

        // Construct list future and poll to Pending using standard Context/Waker
        let waker = dummy_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        let mut list_fut = Box::pin(list_saved_port_forwards_impl(&state));

        let poll_res = std::future::Future::poll(list_fut.as_mut(), &mut cx);
        assert!(
            matches!(poll_res, std::task::Poll::Pending),
            "list_saved_port_forwards_impl must be Pending while operation gate is held"
        );

        // Release operation gate
        drop(gate_guard);

        // Awaiting the future succeeds and returns coherent definition/runtime pair
        let snap = list_fut.await.expect("list after gate release");
        assert_eq!(snap.rules.len(), 1);
        assert_eq!(snap.rules[0].definition.id, "pf-gate-wait");
        assert_eq!(snap.rules[0].definition.local_port, port);
        assert!(snap.rules[0].runtime.is_some());
        assert_eq!(snap.rules[0].runtime.as_ref().unwrap().id, "pf-gate-wait");
        assert_eq!(
            snap.rules[0].runtime.as_ref().unwrap().status,
            ForwardStatus::Active
        );

        // Stop rule and verify port release
        stop_saved_port_forward_impl(&state, "pf-gate-wait".to_string())
            .await
            .expect("stop rule");
        wait_for_port_release(port, std::time::Duration::from_secs(5))
            .await
            .expect("port released");
    }
}
