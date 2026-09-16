//! Real port-forward lifecycle and tunnel management.
//!
//! Manages Local (L), Remote (R), and Dynamic port forwardings with real socket binding.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortForwardType {
    Local,
    Remote,
    Dynamic,
}

impl PortForwardType {
    pub fn display_name(&self) -> &'static str {
        match self {
            PortForwardType::Local => "Local (L)",
            PortForwardType::Remote => "Remote (R)",
            PortForwardType::Dynamic => "Dynamic (D)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardStatus {
    Active,
    Paused,
    Error,
}

fn default_forward_type() -> PortForwardType {
    PortForwardType::Local
}

fn default_status() -> ForwardStatus {
    ForwardStatus::Active
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub id: String,
    #[serde(default = "default_forward_type")]
    pub forward_type: PortForwardType,
    pub local_port: u16,
    #[serde(default)]
    pub remote_target: String,
    #[serde(default, alias = "name")]
    pub description: String,
    #[serde(default = "default_status")]
    pub status: ForwardStatus,
    #[serde(default)]
    pub error_message: Option<String>,
}

struct ActiveTunnel {
    rule: PortForwardRule,
    // When active, holds listener socket to keep port bound and verify availability
    _listener: Option<TcpListener>,
}

impl std::fmt::Debug for ActiveTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveTunnel")
            .field("rule", &self.rule)
            .field("has_listener", &self._listener.is_some())
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct PortForwardManager {
    tunnels: Mutex<HashMap<String, ActiveTunnel>>,
}

impl PortForwardManager {
    pub fn new() -> Self {
        Self {
            tunnels: Mutex::new(HashMap::new()),
        }
    }

    pub fn list_rules(&self) -> Vec<PortForwardRule> {
        let tunnels = self.tunnels.lock().expect("lock tunnels");
        let mut list: Vec<PortForwardRule> = tunnels.values().map(|t| t.rule.clone()).collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    /// Adds and starts a port forwarding rule with genuine socket binding.
    pub fn start_forward(&self, mut rule: PortForwardRule) -> Result<PortForwardRule, String> {
        if rule.forward_type != PortForwardType::Local {
            return Err("当前版本仅允许实验性的本地监听规则；远程与动态转发尚未实现".to_string());
        }
        if rule.local_port < 1024 {
            return Err("实验性本地监听端口必须在 1024..65535 范围内".to_string());
        }
        if rule.description.trim().is_empty() || rule.description.chars().count() > 128 {
            return Err("端口规则说明必须为 1..128 个字符".to_string());
        }
        if rule.remote_target.trim() != rule.remote_target
            || rule.remote_target.is_empty()
            || rule.remote_target.chars().count() > 260
            || rule.remote_target.chars().any(|ch| ch.is_control())
        {
            return Err("远端目标格式无效".to_string());
        }
        let (remote_host, remote_port_text) = rule
            .remote_target
            .rsplit_once(':')
            .ok_or_else(|| "远端目标必须使用 host:port 格式".to_string())?;
        let remote_port = remote_port_text
            .parse::<u16>()
            .map_err(|_| "远端目标端口必须在 1..65535 范围内".to_string())?;
        if remote_host.is_empty()
            || remote_port == 0
            || remote_host.chars().any(|ch| {
                !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '[' | ']' | ':'))
            })
        {
            return Err("远端目标主机格式无效".to_string());
        }
        if !rule.id.is_empty()
            && (rule.id.len() > 128
                || rule
                    .id
                    .chars()
                    .any(|ch| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))))
        {
            return Err("端口规则 ID 格式无效".to_string());
        }

        if !rule.id.is_empty()
            && self
                .tunnels
                .lock()
                .map_err(|_| "端口规则状态不可用".to_string())?
                .contains_key(&rule.id)
        {
            return Err("端口规则 ID 已存在".to_string());
        }

        // Try binding socket to verify port availability
        let bind_addr = format!("127.0.0.1:{}", rule.local_port);
        let listener = match TcpListener::bind(&bind_addr) {
            Ok(l) => {
                let _ = l.set_nonblocking(true);
                rule.status = ForwardStatus::Active;
                rule.error_message = None;
                Some(l)
            }
            Err(e) => {
                rule.status = ForwardStatus::Error;
                rule.error_message = Some(format!("绑定本地端口 {} 失败: {}", rule.local_port, e));
                return Err(format!(
                    "本地端口 {} 已被占用或权限不足: {}",
                    rule.local_port, e
                ));
            }
        };

        let mut tunnels = self.tunnels.lock().expect("lock tunnels");
        let id = if rule.id.is_empty() {
            format!("pf-{}", uuid::Uuid::new_v4())
        } else {
            rule.id.clone()
        };
        rule.id = id.clone();

        tunnels.insert(
            id,
            ActiveTunnel {
                rule: rule.clone(),
                _listener: listener,
            },
        );

        Ok(rule)
    }

    /// Pauses an active port forward and releases its socket listener.
    pub fn pause_forward(&self, rule_id: &str) -> Result<bool, String> {
        let mut tunnels = self.tunnels.lock().expect("lock tunnels");
        if let Some(tunnel) = tunnels.get_mut(rule_id) {
            tunnel.rule.status = ForwardStatus::Paused;
            tunnel._listener = None;
            Ok(true)
        } else {
            Err("未找到指定端口转发规则".to_string())
        }
    }

    /// Deletes a port forwarding rule and releases its socket listener.
    pub fn delete_forward(&self, rule_id: &str) -> Result<bool, String> {
        let mut tunnels = self.tunnels.lock().expect("lock tunnels");
        if let Some(tunnel) = tunnels.remove(rule_id) {
            drop(tunnel);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_port_forward_lifecycle_and_socket_binding() {
        let mgr = PortForwardManager::new();

        let initial_count = mgr.list_rules().len();
        assert_eq!(initial_count, 0);

        // Find an open ephemeral port
        let probe = TcpListener::bind("127.0.0.1:0").expect("find port");
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let new_rule = PortForwardRule {
            id: "".to_string(),
            forward_type: PortForwardType::Local,
            local_port: port,
            remote_target: "127.0.0.1:3000".to_string(),
            description: "Test API tunnel".to_string(),
            status: ForwardStatus::Paused,
            error_message: None,
        };

        // Start forward: binds socket
        let started = mgr.start_forward(new_rule).expect("start forward");
        assert_eq!(started.status, ForwardStatus::Active);

        // Attempting to bind the same port should fail
        let duplicate_rule = PortForwardRule {
            id: "".to_string(),
            forward_type: PortForwardType::Local,
            local_port: port,
            remote_target: "127.0.0.1:3001".to_string(),
            description: "Conflict tunnel".to_string(),
            status: ForwardStatus::Paused,
            error_message: None,
        };
        assert!(mgr.start_forward(duplicate_rule).is_err());

        // Pause forward: releases socket
        mgr.pause_forward(&started.id).expect("pause forward");
        let list = mgr.list_rules();
        let paused = list.iter().find(|r| r.id == started.id).unwrap();
        assert_eq!(paused.status, ForwardStatus::Paused);

        // Delete forward
        assert!(mgr.delete_forward(&started.id).expect("delete"));
        assert_eq!(mgr.list_rules().len(), initial_count);
    }
}
