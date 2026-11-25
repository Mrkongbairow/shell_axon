//! Port forwarding: local (L) and dynamic SOCKS5 (D) tunnels over SSH `direct-tcpip`.
//!
//! Scope
//! -----
//! Local and dynamic forwarding are implemented, and every listener binds loopback
//! only. Dynamic forwarding speaks the restricted RFC 1928 CONNECT/no-auth subset in
//! [`super::socks5`]/[`super::socks5_io`]: the SOCKS5 client chooses the target, and the
//! listener only exists while a verified SSH session is connected. Remote (R)
//! forwarding stays closed: it lets a remote peer reach into the local network without
//! a local process asking for it, which is a different risk class.
//!
//! Honesty about what a rule actually is
//! -------------------------------------
//! A rule can be created without a live SSH session. That case binds a loopback
//! port but cannot carry traffic, so it is recorded as a *reservation*
//! ([`PortForwardRule::is_tunnel`] = false) and the UI must label it as such. It
//! must never be presented as an active tunnel.
//!
//! Lifecycle guarantees
//! --------------------
//! * A listener is bound to the session **and generation** that authorised it; a
//!   reconnect tears down listeners from the superseded generation instead of
//!   inheriting them.
//! * Teardown cancels the accept loop and drops every child connection, so no
//!   loopback port or half-open socket outlives its session.
//! * Concurrent connections are capped, so a listener cannot be used to exhaust
//!   file descriptors.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::session::socks5::{encode_connect_response, ProtocolError, ReplyCode};
use crate::session::socks5_io::{negotiate_socks5_stream, NegotiationError};
use crate::session::transport::{SshSessionHandle, FORWARD_REQUEST_TIMEOUT};

/// Maximum number of port-forward rules.
///
/// Each active rule holds a loopback listener, so an unbounded count is a
/// file-descriptor problem as much as a memory one.
pub const MAX_PORT_FORWARDS: usize = 64;

/// Maximum simultaneously open connections through one tunnel.
pub const MAX_ACTIVE_CONNECTIONS: usize = 32;
/// A connection with no traffic in either direction for this long is closed.
pub const IDLE_TIMEOUT_SECS: u64 = 300;
/// Absolute budget covering a SOCKS5 greeting, CONNECT request, and the SSH
/// `direct-tcpip` channel open that follows it.
pub const SOCKS5_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
/// Buffer size for each direction of a tunnel copy.
pub const COPY_BUFFER_BYTES: usize = 16 * 1024;
/// How often the idle watchdog checks a connection.
const IDLE_CHECK_INTERVAL_SECS: u64 = 15;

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
    Starting,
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
    /// Owning SSH session. A listener must never outlive the session that
    /// authorised it, so teardown is scoped by this id.
    #[serde(default)]
    pub session_id: String,
    /// Generation of the owning session at the time the listener was bound.
    /// A listener bound to a superseded generation is torn down rather than
    /// being silently inherited by a reconnect.
    #[serde(default)]
    pub session_generation: u64,
    /// True when this rule carries real traffic over SSH.
    ///
    /// False means the port is bound but nothing is forwarded. The UI must not
    /// present such a rule as a working tunnel.
    #[serde(default)]
    pub is_tunnel: bool,
    /// Live connection count, for display.
    #[serde(default)]
    pub active_connections: usize,
    /// Total connections accepted since the rule started.
    #[serde(default)]
    pub total_connections: u64,
    /// Bytes copied local -> remote.
    #[serde(default)]
    pub bytes_sent: u64,
    /// Bytes copied remote -> local.
    #[serde(default)]
    pub bytes_received: u64,
}

/// Live counters for one tunnel.
#[derive(Debug, Default)]
pub struct TunnelStats {
    active_connections: AtomicUsize,
    total_connections: AtomicU64,
    bytes_local_to_remote: AtomicU64,
    bytes_remote_to_local: AtomicU64,
}

impl TunnelStats {
    fn snapshot(&self) -> (usize, u64, u64, u64) {
        (
            self.active_connections.load(Ordering::SeqCst),
            self.total_connections.load(Ordering::SeqCst),
            self.bytes_local_to_remote.load(Ordering::SeqCst),
            self.bytes_remote_to_local.load(Ordering::SeqCst),
        )
    }
}

struct ActiveTunnel {
    rule: PortForwardRule,
    /// Set on teardown; the accept loop and every child connection observe it.
    cancel: Arc<AtomicBool>,
    stats: Arc<TunnelStats>,
    /// Kept so the port stays bound for the whole lifetime of the rule.
    listener: Option<StdTcpListener>,
}

impl std::fmt::Debug for ActiveTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveTunnel")
            .field("rule", &self.rule)
            .field("has_listener", &self.listener.is_some())
            .finish()
    }
}

/// Destination selected by a validated forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ForwardTarget {
    /// Local forwarding: every connection goes to this fixed target.
    Local { host: String, port: u16 },
    /// Dynamic forwarding: the SOCKS5 client supplies the target per connection.
    Dynamic,
    /// Remote forwarding: the SSH server listens and dials this local target.
    Remote { host: String, port: u16 },
}

/// One live remote-forward route, keyed by the server-side listen port.
#[derive(Debug, Clone)]
pub(crate) struct RemoteForwardRoute {
    pub(crate) target_host: String,
    pub(crate) target_port: u16,
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) stats: Arc<TunnelStats>,
    ready: Arc<AtomicBool>,
}

/// Routes for `forwarded-tcpip` channels opened by the SSH server.
///
/// The client handler consults this table; a channel whose port has no route,
/// or whose route is cancelled, is closed without dialling anything.
#[derive(Debug, Default)]
pub(crate) struct RemoteForwardTable {
    routes: Mutex<HashMap<u16, RemoteForwardRoute>>,
}

impl RemoteForwardTable {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn insert(&self, port: u16, route: RemoteForwardRoute) -> Result<(), String> {
        let mut routes = self
            .routes
            .lock()
            .map_err(|_| "远程转发路由表不可用".to_string())?;
        if routes.contains_key(&port) {
            return Err(format!("远程监听端口 {} 已有转发规则或正在停止", port));
        }
        if routes.len() >= MAX_PORT_FORWARDS {
            return Err(format!(
                "远程端口转发规则数量已达上限 ({MAX_PORT_FORWARDS})"
            ));
        }
        routes.insert(port, route);
        Ok(())
    }

    fn remove(&self, port: u16, cancel: &Arc<AtomicBool>) {
        if let Ok(mut routes) = self.routes.lock() {
            if routes
                .get(&port)
                .is_some_and(|route| Arc::ptr_eq(&route.cancel, cancel))
            {
                routes.remove(&port);
            }
        }
    }

    pub(crate) fn get(&self, port: u16) -> Option<RemoteForwardRoute> {
        self.routes
            .lock()
            .ok()?
            .get(&port)
            .filter(|route| {
                route.ready.load(Ordering::SeqCst) && !route.cancel.load(Ordering::SeqCst)
            })
            .cloned()
    }
}

#[derive(Debug, Default)]
pub struct PortForwardManager {
    tunnels: Mutex<HashMap<String, ActiveTunnel>>,
}

/// Reserves one rule while the SSH round trip runs outside the operation gate.
pub(crate) struct PendingRemoteForward<'a> {
    manager: &'a PortForwardManager,
    handle: Arc<SshSessionHandle>,
    rule_id: String,
    port: u16,
    cancel: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
    acknowledged: bool,
}

impl PendingRemoteForward<'_> {
    pub(crate) async fn start(mut self) -> Result<PortForwardRule, String> {
        self.handle
            .request_remote_forward(self.port, &self.cancel)
            .await
            .map_err(|error| error.to_string())?;

        // After the acknowledgement only this watcher is allowed to give up
        // the route reservation, even if stop/delete won before publication.
        let handle = self.handle.clone();
        let cancel = self.cancel.clone();
        let port = self.port;
        tokio::spawn(async move {
            tokio::select! {
                _ = wait_for_cancel(&cancel) => {}
                _ = wait_for_cancel(&handle.cancel_token) => {}
            }
            cancel.store(true, Ordering::SeqCst);
            let _ = handle.cancel_remote_forward(port).await;
            handle.remote_forwards.remove(port, &cancel);
        });
        self.acknowledged = true;

        let mut tunnels = self
            .manager
            .tunnels
            .lock()
            .map_err(|_| "端口规则状态不可用".to_string())?;
        let tunnel = tunnels
            .get_mut(&self.rule_id)
            .filter(|tunnel| Arc::ptr_eq(&tunnel.cancel, &self.cancel))
            .filter(|tunnel| tunnel.rule.status == ForwardStatus::Starting)
            .ok_or_else(|| "远程端口转发在建立期间已停止".to_string())?;
        if self.cancel.load(Ordering::SeqCst)
            || self.handle.is_disconnected()
            || self.handle.cancel_token.load(Ordering::SeqCst)
        {
            return Err("SSH 会话或转发规则在建立期间已停止".to_string());
        }
        tunnel.rule.status = ForwardStatus::Active;
        tunnel.rule.is_tunnel = true;
        self.ready.store(true, Ordering::SeqCst);
        Ok(tunnel.rule.clone())
    }
}

impl Drop for PendingRemoteForward<'_> {
    fn drop(&mut self) {
        if self.ready.load(Ordering::SeqCst) {
            return;
        }
        self.cancel.store(true, Ordering::SeqCst);
        if let Ok(mut tunnels) = self.manager.tunnels.lock() {
            if tunnels.get(&self.rule_id).is_some_and(|tunnel| {
                Arc::ptr_eq(&tunnel.cancel, &self.cancel)
                    && tunnel.rule.status == ForwardStatus::Starting
            }) {
                tunnels.remove(&self.rule_id);
            }
        }
        if !self.acknowledged {
            self.handle.remote_forwards.remove(self.port, &self.cancel);
        }
    }
}

impl PortForwardManager {
    pub fn new() -> Self {
        Self {
            tunnels: Mutex::new(HashMap::new()),
        }
    }

    /// Lists rules with live counters folded in.
    pub fn list_rules(&self) -> Vec<PortForwardRule> {
        let tunnels = self.tunnels.lock().expect("lock tunnels");
        let mut list: Vec<PortForwardRule> = tunnels
            .values()
            .map(|t| {
                let (active, total, sent, received) = t.stats.snapshot();
                let mut rule = t.rule.clone();
                rule.active_connections = active;
                rule.total_connections = total;
                rule.bytes_sent = sent;
                rule.bytes_received = received;
                rule
            })
            .collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    /// Validates a rule without binding anything.
    ///
    /// Returns the fixed target for local/remote rules, or [`ForwardTarget::Dynamic`]
    /// when every accepted connection supplies its own SOCKS5 target.
    pub(crate) fn validate_rule(rule: &PortForwardRule) -> Result<ForwardTarget, String> {
        if rule.local_port < 1024 {
            return Err("监听端口必须在 1024..65535 范围内".to_string());
        }
        if rule.description.trim().is_empty() || rule.description.chars().count() > 128 {
            return Err("端口规则说明必须为 1..128 个字符".to_string());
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

        if rule.forward_type == PortForwardType::Dynamic {
            if !rule.remote_target.is_empty() {
                return Err("动态 (SOCKS5) 转发不能指定固定远端目标".to_string());
            }
            return Ok(ForwardTarget::Dynamic);
        }

        if rule.forward_type == PortForwardType::Remote {
            // Threat design: the remote side may only dial this machine's
            // loopback, and the server listener is always bound to its own
            // loopback (passed separately to `tcpip_forward`).
            if rule.remote_target.trim() != rule.remote_target
                || rule.remote_target.is_empty()
                || rule.remote_target.chars().count() > 21
                || rule.remote_target.chars().any(|ch| ch.is_control())
            {
                return Err("远程转发的本地目标格式无效".to_string());
            }
            let (local_host, local_port_text) = rule
                .remote_target
                .rsplit_once(':')
                .ok_or_else(|| "远程转发的本地目标必须使用 127.0.0.1:port 格式".to_string())?;
            let local_port = local_port_text
                .parse::<u16>()
                .map_err(|_| "远程转发的本地目标端口必须在 1..65535 范围内".to_string())?;
            if local_host != "127.0.0.1" || local_port == 0 {
                return Err("远程 (Remote) 转发仅允许本地目标 127.0.0.1:<1..65535>".to_string());
            }
            return Ok(ForwardTarget::Remote {
                host: "127.0.0.1".to_string(),
                port: local_port,
            });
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
        Ok(ForwardTarget::Local {
            host: remote_host.to_string(),
            port: remote_port,
        })
    }

    /// Binds a loopback listener and, when a live session is supplied, forwards
    /// every accepted connection over SSH `direct-tcpip`.
    ///
    /// `handle` is `None` for the demo/reservation case: the port is bound, but
    /// `is_tunnel` stays false so the UI reports it truthfully.
    pub async fn start_forward(
        &self,
        rule: PortForwardRule,
        handle: Option<Arc<SshSessionHandle>>,
    ) -> Result<PortForwardRule, String> {
        if rule.forward_type == PortForwardType::Remote {
            return self.prepare_remote_forward(rule, handle)?.start().await;
        }
        self.start_forward_sync(rule, handle)
    }

    /// Reserves a rule and its server-side port without doing network I/O.
    pub(crate) fn prepare_remote_forward(
        &self,
        mut rule: PortForwardRule,
        handle: Option<Arc<SshSessionHandle>>,
    ) -> Result<PendingRemoteForward<'_>, String> {
        let target = Self::validate_rule(&rule)?;
        let ForwardTarget::Remote {
            host: target_host,
            port: target_port,
        } = target
        else {
            return Err("远程转发规则校验结果不一致".to_string());
        };

        let handle = handle
            .ok_or_else(|| "远程 (Remote) 转发必须绑定活动 SSH 会话，不支持离线预留".to_string())?;
        if rule.session_id.is_empty() {
            return Err("远程 (Remote) 转发必须绑定有效 SSH 会话".to_string());
        }
        if rule.session_generation == 0 {
            return Err("远程 (Remote) 转发必须绑定大于 0 的会话代次".to_string());
        }
        if handle.session_id != rule.session_id || handle.generation != rule.session_generation {
            return Err("远程转发规则与会话句柄不匹配".to_string());
        }
        if handle.is_disconnected() || handle.cancel_token.load(Ordering::SeqCst) {
            return Err("SSH 会话已断开或已取消".to_string());
        }

        let mut tunnels = self
            .tunnels
            .lock()
            .map_err(|_| "端口规则状态不可用".to_string())?;
        if !rule.id.is_empty() && tunnels.contains_key(&rule.id) {
            return Err("端口规则 ID 已存在".to_string());
        }
        if tunnels.len() >= MAX_PORT_FORWARDS {
            return Err(format!("端口转发规则数量已达上限 ({MAX_PORT_FORWARDS})"));
        }

        let id = if rule.id.is_empty() {
            format!("pf-{}", uuid::Uuid::new_v4())
        } else {
            rule.id.clone()
        };
        rule.id = id.clone();
        rule.status = ForwardStatus::Starting;
        rule.error_message = None;
        rule.is_tunnel = false;

        let cancel = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(TunnelStats::default());
        let port = rule.local_port;
        handle.remote_forwards.insert(
            port,
            RemoteForwardRoute {
                target_host,
                target_port,
                cancel: cancel.clone(),
                stats: stats.clone(),
                ready: ready.clone(),
            },
        )?;

        tunnels.insert(
            id.clone(),
            ActiveTunnel {
                rule,
                cancel: cancel.clone(),
                stats,
                listener: None,
            },
        );
        Ok(PendingRemoteForward {
            manager: self,
            handle,
            rule_id: id,
            port,
            cancel,
            ready,
            acknowledged: false,
        })
    }

    /// Synchronously binds a loopback listener and publishes the active tunnel or reservation.
    pub(crate) fn start_forward_sync(
        &self,
        mut rule: PortForwardRule,
        handle: Option<Arc<SshSessionHandle>>,
    ) -> Result<PortForwardRule, String> {
        let target = Self::validate_rule(&rule)?;
        if matches!(&target, ForwardTarget::Remote { .. }) {
            return Err("远程转发必须通过异步启动路径".to_string());
        }
        let is_dynamic = matches!(&target, ForwardTarget::Dynamic);

        // Dynamic forwarding has no fixed target: without a live SSH session it
        // would be a listener that accepts SOCKS5 handshakes and can never carry
        // them, so it is host-only rather than a reservation.
        if is_dynamic && handle.is_none() {
            return Err("动态 (SOCKS5) 转发必须绑定活动 SSH 会话，不支持离线预留".to_string());
        }
        if is_dynamic && rule.session_id.is_empty() {
            return Err("动态 (SOCKS5) 转发必须绑定有效 SSH 会话".to_string());
        }

        let mut tunnels = self
            .tunnels
            .lock()
            .map_err(|_| "端口规则状态不可用".to_string())?;

        if !rule.id.is_empty() && tunnels.contains_key(&rule.id) {
            return Err("端口规则 ID 已存在".to_string());
        }

        // Each active rule holds a listener, so the count is bounded.
        if tunnels.len() >= MAX_PORT_FORWARDS {
            return Err(format!("端口转发规则数量已达上限 ({})", MAX_PORT_FORWARDS));
        }

        // Bind on loopback only. A listener on 0.0.0.0 would expose the user's
        // machine to the local network without them asking for it.
        let std_listener = StdTcpListener::bind(("127.0.0.1", rule.local_port))
            .map_err(|e| format!("本地端口 {} 已被占用或权限不足: {}", rule.local_port, e))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("无法将监听套接字设置为非阻塞: {}", e))?;
        let listener = tokio::net::TcpListener::from_std(std_listener)
            .map_err(|e| format!("无法将监听套接字注册到运行时: {}", e))?;

        let id = if rule.id.is_empty() {
            format!("pf-{}", uuid::Uuid::new_v4())
        } else {
            rule.id.clone()
        };
        rule.id = id.clone();
        rule.status = ForwardStatus::Active;
        rule.error_message = None;
        rule.is_tunnel = handle.is_some();

        let cancel = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(TunnelStats::default());

        if let Some(handle) = handle {
            match target {
                ForwardTarget::Local {
                    host: remote_host,
                    port: remote_port,
                } => {
                    spawn_accept_loop(
                        listener,
                        handle,
                        remote_host,
                        u32::from(remote_port),
                        cancel.clone(),
                        stats.clone(),
                    );
                }
                ForwardTarget::Dynamic => {
                    spawn_dynamic_accept_loop(
                        listener,
                        handle,
                        rule.session_generation,
                        cancel.clone(),
                        stats.clone(),
                    );
                }
                ForwardTarget::Remote { .. } => {
                    return Err("远程转发必须通过异步启动路径".to_string());
                }
            }
            tunnels.insert(
                id,
                ActiveTunnel {
                    rule: rule.clone(),
                    cancel,
                    stats,
                    listener: None,
                },
            );
        } else {
            // Reservation only: keep the port bound so availability is real, but
            // never claim traffic is flowing.
            std::mem::drop(listener);
            let reservation = StdTcpListener::bind(("127.0.0.1", rule.local_port))
                .map_err(|e| format!("本地端口 {} 已被占用: {}", rule.local_port, e))?;
            tunnels.insert(
                id,
                ActiveTunnel {
                    rule: rule.clone(),
                    cancel,
                    stats,
                    listener: Some(reservation),
                },
            );
        }

        Ok(rule)
    }

    /// Pauses an active rule and releases its listener.
    pub fn pause_forward(&self, rule_id: &str) -> Result<bool, String> {
        let mut tunnels = self.tunnels.lock().expect("lock tunnels");
        if let Some(tunnel) = tunnels.get_mut(rule_id) {
            tunnel.cancel.store(true, Ordering::SeqCst);
            tunnel.rule.status = ForwardStatus::Paused;
            tunnel.listener = None;
            Ok(true)
        } else {
            Err("未找到指定端口转发规则".to_string())
        }
    }

    /// Deletes a rule and releases its listener and every child connection.
    pub fn delete_forward(&self, rule_id: &str) -> Result<bool, String> {
        let mut tunnels = self.tunnels.lock().expect("lock tunnels");
        if let Some(tunnel) = tunnels.remove(rule_id) {
            tunnel.cancel.store(true, Ordering::SeqCst);
            drop(tunnel);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Removes every listener owned by the given session and releases its socket.
    ///
    /// Returns the ids that were torn down. Called during session teardown so a
    /// closed or reconnected session can never leave an orphaned loopback
    /// listener behind.
    pub fn stop_all_for_session(&self, session_id: &str) -> Vec<String> {
        let mut tunnels = self.tunnels.lock().expect("lock tunnels");
        let doomed: Vec<String> = tunnels
            .iter()
            .filter(|(_, tunnel)| tunnel.rule.session_id == session_id)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &doomed {
            if let Some(tunnel) = tunnels.remove(id) {
                tunnel.cancel.store(true, Ordering::SeqCst);
                drop(tunnel);
            }
        }
        doomed
    }

    /// Removes listeners whose owning session generation has been superseded.
    ///
    /// A reconnect advances the session generation; listeners bound to the old
    /// generation must not be inherited by the new one.
    pub fn stop_superseded_generations(
        &self,
        session_id: &str,
        current_generation: u64,
    ) -> Vec<String> {
        let mut tunnels = self.tunnels.lock().expect("lock tunnels");
        let doomed: Vec<String> = tunnels
            .iter()
            .filter(|(_, tunnel)| {
                tunnel.rule.session_id == session_id
                    && tunnel.rule.session_generation != current_generation
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &doomed {
            if let Some(tunnel) = tunnels.remove(id) {
                tunnel.cancel.store(true, Ordering::SeqCst);
                drop(tunnel);
            }
        }
        doomed
    }
}

/// Runs the accept loop for one tunnel until cancelled.
fn spawn_accept_loop(
    listener: tokio::net::TcpListener,
    handle: Arc<SshSessionHandle>,
    remote_host: String,
    remote_port: u32,
    cancel: Arc<AtomicBool>,
    stats: Arc<TunnelStats>,
) {
    tokio::spawn(async move {
        loop {
            if cancel.load(Ordering::SeqCst) {
                break;
            }

            let accepted = tokio::select! {
                biased;
                _ = wait_for_cancel(&cancel) => break,
                result = listener.accept() => result,
            };

            let (stream, peer) = match accepted {
                Ok(pair) => pair,
                Err(_) => {
                    // A transient accept error must not kill the tunnel.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };

            if cancel.load(Ordering::SeqCst) {
                break;
            }

            // Refuse rather than queue without bound: an unbounded accept backlog
            // is a file-descriptor exhaustion vector.
            let active = stats.active_connections.load(Ordering::SeqCst);
            if active >= MAX_ACTIVE_CONNECTIONS {
                drop(stream);
                continue;
            }

            if handle.is_disconnected() {
                break;
            }

            stats.total_connections.fetch_add(1, Ordering::SeqCst);
            stats.active_connections.fetch_add(1, Ordering::SeqCst);

            let child_handle = handle.clone();
            let child_cancel = cancel.clone();
            let child_stats = stats.clone();
            let target_host = remote_host.clone();
            let originator = peer.to_string();

            tokio::spawn(async move {
                let result = forward_connection(
                    stream,
                    child_handle,
                    &target_host,
                    remote_port,
                    &originator,
                    child_cancel,
                    child_stats.clone(),
                )
                .await;
                let _ = result;
                child_stats
                    .active_connections
                    .fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
}

/// Runs the SOCKS5 accept loop for one dynamic tunnel until cancelled.
///
/// The listener is bound to a verified session generation: if the session
/// disconnects or reconnects, the loop stops rather than inheriting authority.
fn spawn_dynamic_accept_loop(
    listener: tokio::net::TcpListener,
    handle: Arc<SshSessionHandle>,
    expected_generation: u64,
    cancel: Arc<AtomicBool>,
    stats: Arc<TunnelStats>,
) {
    tokio::spawn(async move {
        loop {
            if cancel.load(Ordering::SeqCst)
                || handle.is_disconnected()
                || handle.generation != expected_generation
            {
                break;
            }

            let accepted = tokio::select! {
                biased;
                _ = wait_for_cancel(&cancel) => break,
                result = listener.accept() => result,
            };

            let (stream, peer) = match accepted {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };

            if cancel.load(Ordering::SeqCst)
                || handle.is_disconnected()
                || handle.generation != expected_generation
            {
                break;
            }

            let active = stats.active_connections.load(Ordering::SeqCst);
            if active >= MAX_ACTIVE_CONNECTIONS {
                drop(stream);
                continue;
            }

            stats.total_connections.fetch_add(1, Ordering::SeqCst);
            stats.active_connections.fetch_add(1, Ordering::SeqCst);

            let child_handle = handle.clone();
            let child_cancel = cancel.clone();
            let child_stats = stats.clone();

            tokio::spawn(async move {
                handle_socks5_connection(
                    stream,
                    child_handle,
                    expected_generation,
                    peer,
                    child_cancel,
                    child_stats.clone(),
                )
                .await;
                child_stats
                    .active_connections
                    .fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
}

/// Negotiates one SOCKS5 client, then relays it over SSH `direct-tcpip`.
///
/// A success reply is sent only after the SSH channel is genuinely open. Every
/// failure before that point produces an RFC 1928 failure reply where one is
/// appropriate, never a fabricated success.
async fn handle_socks5_connection(
    mut local: tokio::net::TcpStream,
    handle: Arc<SshSessionHandle>,
    expected_generation: u64,
    peer: SocketAddr,
    cancel: Arc<AtomicBool>,
    stats: Arc<TunnelStats>,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(SOCKS5_HANDSHAKE_TIMEOUT_SECS);

    let request =
        match negotiate_socks5_stream(&mut local, deadline, wait_for_cancel(&cancel)).await {
            Ok(request) => request,
            Err(NegotiationError::Protocol(error)) => {
                // Greeting failures (bad version / no methods) are terminal without
                // a CONNECT reply; request-stage failures get their RFC mapping.
                if is_request_stage_protocol_error(&error) {
                    let _ = tokio::time::timeout_at(
                        deadline,
                        write_socks5_reply(&mut local, error.to_reply_code()),
                    )
                    .await;
                }
                return;
            }
            // Timeout, cancellation, IO errors, and no-acceptable-methods need no
            // further reply: the negotiation adapter already wrote `05 FF` when
            // that case applies, and the stream is unusable in the others.
            Err(_) => return,
        };

    if cancel.load(Ordering::SeqCst)
        || handle.is_disconnected()
        || handle.generation != expected_generation
    {
        return;
    }

    let target_host = request.host_str();
    let target_port = u32::from(request.port());
    let originator_host = peer.ip().to_string();
    let originator_port = u32::from(peer.port());

    let channel = match handle
        .open_direct_tcpip_until(
            &target_host,
            target_port,
            &originator_host,
            originator_port,
            deadline,
            &cancel,
        )
        .await
    {
        Ok(channel) => channel,
        Err(_) => {
            if !cancel.load(Ordering::SeqCst) {
                let _ = tokio::time::timeout_at(
                    deadline,
                    write_socks5_reply(&mut local, ReplyCode::GeneralFailure),
                )
                .await;
            }
            return;
        }
    };

    if cancel.load(Ordering::SeqCst)
        || handle.is_disconnected()
        || handle.generation != expected_generation
        || tokio::time::Instant::now() >= deadline
        || !matches!(
            tokio::time::timeout_at(deadline, write_socks5_reply(&mut local, ReplyCode::Success))
                .await,
            Ok(Ok(()))
        )
    {
        if tokio::time::timeout(Duration::from_secs(1), channel.close())
            .await
            .is_err()
        {
            handle.abort_transport();
        }
        return;
    }

    relay_streams(local, channel.into_stream(), cancel, stats).await;
}

/// True for errors raised while parsing the CONNECT request (not the greeting).
fn is_request_stage_protocol_error(error: &ProtocolError) -> bool {
    !matches!(
        error,
        ProtocolError::InvalidVersion(_) | ProtocolError::EmptyMethods
    )
}

/// Writes one CONNECT reply. BND.ADDR/PORT are unspecified because the SSH
/// `direct-tcpip` API does not expose the server-side bound socket.
async fn write_socks5_reply(
    stream: &mut tokio::net::TcpStream,
    code: ReplyCode,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    let reply = encode_connect_response(code, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    stream.write_all(&reply).await?;
    stream.flush().await
}

async fn wait_for_cancel(cancel: &Arc<AtomicBool>) {
    while !cancel.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Copies one accepted connection to the remote target and back.
async fn forward_connection(
    local: tokio::net::TcpStream,
    handle: Arc<SshSessionHandle>,
    target_host: &str,
    target_port: u32,
    originator: &str,
    cancel: Arc<AtomicBool>,
    stats: Arc<TunnelStats>,
) -> Result<(), String> {
    let originator_port = originator
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u32>().ok())
        .unwrap_or(0);
    let originator_host = originator
        .rsplit_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let channel = handle
        .open_direct_tcpip_until(
            target_host,
            target_port,
            &originator_host,
            originator_port,
            tokio::time::Instant::now() + FORWARD_REQUEST_TIMEOUT,
            cancel.as_ref(),
        )
        .await
        .map_err(|e| format!("打开端口转发通道失败: {}", e))?;

    relay_streams(local, channel.into_stream(), cancel, stats).await;
    Ok(())
}

/// Relays one `forwarded-tcpip` channel to its loopback target.
///
/// Admission is decided by the caller (address/port/route checks). This
/// function enforces the concurrency cap and counts the connection.
pub(crate) async fn relay_remote_forward_channel(
    channel: russh::Channel<russh::client::Msg>,
    route: RemoteForwardRoute,
) {
    if route.cancel.load(Ordering::SeqCst) {
        let _ = channel.close().await;
        return;
    }

    if route
        .stats
        .active_connections
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
            (active < MAX_ACTIVE_CONNECTIONS).then_some(active + 1)
        })
        .is_err()
    {
        let _ = channel.close().await;
        return;
    }

    route.stats.total_connections.fetch_add(1, Ordering::SeqCst);

    let target = format!("{}:{}", route.target_host, route.target_port);
    let local = match tokio::net::TcpStream::connect(&target).await {
        Ok(stream) => stream,
        Err(_) => {
            let _ = channel.close().await;
            route
                .stats
                .active_connections
                .fetch_sub(1, Ordering::SeqCst);
            return;
        }
    };

    relay_streams(
        local,
        channel.into_stream(),
        route.cancel.clone(),
        route.stats.clone(),
    )
    .await;

    route
        .stats
        .active_connections
        .fetch_sub(1, Ordering::SeqCst);
}

/// Relays one established local stream to an established SSH channel.
async fn relay_streams<R>(
    local: tokio::net::TcpStream,
    remote: R,
    cancel: Arc<AtomicBool>,
    stats: Arc<TunnelStats>,
) where
    R: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let last_activity = Arc::new(Mutex::new(Instant::now()));

    // Split both streams so each direction owns one read half and one write half.
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);

    let to_remote = copy_counted(
        &mut local_read,
        &mut remote_write,
        ByteCounter::local_to_remote(&stats),
        last_activity.clone(),
    );
    let to_local = copy_counted(
        &mut remote_read,
        &mut local_write,
        ByteCounter::remote_to_local(&stats),
        last_activity.clone(),
    );

    tokio::pin!(to_remote);
    tokio::pin!(to_local);

    // Whichever direction finishes first tears the pair down, matching the
    // behaviour of a real TCP proxy.
    tokio::select! {
        biased;
        _ = wait_for_cancel(&cancel) => {}
        _ = &mut to_remote => {}
        _ = &mut to_local => {}
        _ = idle_watchdog(last_activity) => {}
    }
}

/// Closes the connection when neither direction has moved bytes for a while.
async fn idle_watchdog(last_activity: Arc<Mutex<Instant>>) {
    loop {
        tokio::time::sleep(Duration::from_secs(IDLE_CHECK_INTERVAL_SECS)).await;
        let elapsed = match last_activity.lock() {
            Ok(instant) => instant.elapsed(),
            Err(_) => return,
        };
        if elapsed >= Duration::from_secs(IDLE_TIMEOUT_SECS) {
            return;
        }
    }
}

/// Copies `reader` into `writer`, counting bytes and stamping activity.
async fn copy_counted<R, W>(
    reader: &mut R,
    writer: &mut W,
    counter: ByteCounter,
    last_activity: Arc<Mutex<Instant>>,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = vec![0u8; COPY_BUFFER_BYTES];
    loop {
        let read = match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        if writer.write_all(&buf[..read]).await.is_err() {
            break;
        }
        if writer.flush().await.is_err() {
            break;
        }
        counter.add(read as u64);
        if let Ok(mut instant) = last_activity.lock() {
            *instant = Instant::now();
        }
    }
    let _ = writer.shutdown().await;
}

/// Cheap handle to one of a tunnel's byte counters.
#[derive(Clone)]
struct ByteCounter {
    stats: Arc<TunnelStats>,
    local_to_remote: bool,
}

impl ByteCounter {
    fn local_to_remote(stats: &Arc<TunnelStats>) -> Self {
        Self {
            stats: stats.clone(),
            local_to_remote: true,
        }
    }

    fn remote_to_local(stats: &Arc<TunnelStats>) -> Self {
        Self {
            stats: stats.clone(),
            local_to_remote: false,
        }
    }

    fn add(&self, n: u64) {
        let target = if self.local_to_remote {
            &self.stats.bytes_local_to_remote
        } else {
            &self.stats.bytes_remote_to_local
        };
        target.fetch_add(n, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_port() -> u16 {
        let probe = StdTcpListener::bind("127.0.0.1:0").expect("find port");
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        port
    }

    fn rule_on_port(session_id: &str, generation: u64, port: u16) -> PortForwardRule {
        PortForwardRule {
            id: String::new(),
            forward_type: PortForwardType::Local,
            local_port: port,
            remote_target: "127.0.0.1:3000".to_string(),
            description: "Scoped tunnel".to_string(),
            status: ForwardStatus::Paused,
            error_message: None,
            session_id: session_id.to_string(),
            session_generation: generation,
            is_tunnel: false,
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_received: 0,
        }
    }

    /// A rule created without a live session binds a port but forwards nothing,
    /// and must say so rather than claiming to be a tunnel.
    #[tokio::test]
    async fn test_reservation_binds_port_but_is_not_a_tunnel() {
        let mgr = PortForwardManager::new();
        let port = free_port();

        let started = mgr
            .start_forward(rule_on_port("sess-a", 1, port), None)
            .await
            .expect("reserve port");

        assert_eq!(started.status, ForwardStatus::Active);
        assert!(!started.is_tunnel, "no session means no tunnel");

        // The port really is bound.
        assert!(
            StdTcpListener::bind(("127.0.0.1", port)).is_err(),
            "the reservation should hold the port"
        );

        mgr.delete_forward(&started.id).expect("delete");
        // Released.
        assert!(StdTcpListener::bind(("127.0.0.1", port)).is_ok());
    }

    #[tokio::test]
    async fn test_duplicate_binding_is_rejected() {
        let mgr = PortForwardManager::new();
        let port = free_port();

        let started = mgr
            .start_forward(rule_on_port("sess-a", 1, port), None)
            .await
            .expect("first bind");

        let conflict = mgr
            .start_forward(rule_on_port("sess-b", 1, port), None)
            .await;
        assert!(conflict.is_err());

        mgr.delete_forward(&started.id).expect("delete");
    }

    #[tokio::test]
    async fn test_pause_releases_the_port() {
        let mgr = PortForwardManager::new();
        let port = free_port();

        let started = mgr
            .start_forward(rule_on_port("sess-a", 1, port), None)
            .await
            .expect("bind");

        assert!(mgr.pause_forward(&started.id).expect("pause"));
        let list = mgr.list_rules();
        let paused = list.iter().find(|r| r.id == started.id).unwrap();
        assert_eq!(paused.status, ForwardStatus::Paused);
        assert!(StdTcpListener::bind(("127.0.0.1", port)).is_ok());
    }

    #[tokio::test]
    async fn test_stop_all_for_session_releases_only_that_session() {
        let mgr = PortForwardManager::new();

        let a = mgr
            .start_forward(rule_on_port("sess-a", 1, free_port()), None)
            .await
            .expect("start a");
        let b = mgr
            .start_forward(rule_on_port("sess-b", 1, free_port()), None)
            .await
            .expect("start b");

        let stopped = mgr.stop_all_for_session("sess-a");
        assert_eq!(stopped, vec![a.id.clone()]);

        let remaining = mgr.list_rules();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, b.id);

        // Closing an unknown session must be a no-op, not a blanket teardown.
        assert!(mgr.stop_all_for_session("sess-unknown").is_empty());
        assert_eq!(mgr.list_rules().len(), 1);
    }

    #[tokio::test]
    async fn test_superseded_generation_listeners_are_released() {
        let mgr = PortForwardManager::new();

        let old = mgr
            .start_forward(rule_on_port("sess-a", 1, free_port()), None)
            .await
            .expect("start old");
        let current = mgr
            .start_forward(rule_on_port("sess-a", 2, free_port()), None)
            .await
            .expect("start current");

        let stopped = mgr.stop_superseded_generations("sess-a", 2);
        assert_eq!(stopped, vec![old.id.clone()]);

        let remaining = mgr.list_rules();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, current.id);
    }

    /// Remote forwarding is host-only and may only target local loopback.
    #[tokio::test]
    async fn test_remote_forwarding_requires_a_session_and_loopback_target() {
        let mgr = PortForwardManager::new();

        let mut valid_shape = rule_on_port("sess-a", 1, free_port());
        valid_shape.forward_type = PortForwardType::Remote;
        valid_shape.remote_target = "127.0.0.1:3000".to_string();
        let err = mgr
            .start_forward(valid_shape, None)
            .await
            .expect_err("remote reservation must fail closed");
        assert!(err.contains("活动 SSH 会话"), "unexpected error: {err}");

        for target in [
            "",
            "localhost:3000",
            "0.0.0.0:3000",
            "10.0.0.5:3000",
            "[::1]:3000",
            "127.0.0.1:0",
            "127.0.0.1:3000 ",
            "127.0.0.1",
        ] {
            let mut rule = rule_on_port("sess-a", 1, free_port());
            rule.forward_type = PortForwardType::Remote;
            rule.remote_target = target.to_string();
            assert!(
                mgr.start_forward(rule, None).await.is_err(),
                "expected remote target {target:?} to be rejected"
            );
        }
    }

    /// Dynamic forwarding is host-only: without a live session it would accept
    /// SOCKS5 clients and never be able to carry them anywhere.
    #[tokio::test]
    async fn test_dynamic_requires_a_live_session() {
        let mgr = PortForwardManager::new();
        let mut rule = rule_on_port("sess-a", 1, free_port());
        rule.forward_type = PortForwardType::Dynamic;
        rule.remote_target = String::new();

        let err = mgr
            .start_forward(rule, None)
            .await
            .expect_err("dynamic reservation must fail closed");
        assert!(err.contains("活动 SSH 会话"), "unexpected error: {err}");

        let empty_session = {
            let mut rule = rule_on_port("", 1, free_port());
            rule.forward_type = PortForwardType::Dynamic;
            rule.remote_target = String::new();
            rule
        };
        assert!(
            mgr.start_forward(empty_session, None).await.is_err(),
            "an empty session id must also fail closed"
        );
    }

    #[tokio::test]
    async fn test_dynamic_rejects_a_fixed_remote_target() {
        let mgr = PortForwardManager::new();
        let mut rule = rule_on_port("sess-a", 1, free_port());
        rule.forward_type = PortForwardType::Dynamic;
        rule.remote_target = "127.0.0.1:3000".to_string();

        let err = mgr
            .start_forward(rule, None)
            .await
            .expect_err("dynamic rule with fixed target must fail");
        assert!(
            err.contains("不能指定固定远端目标"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_privileged_ports_are_rejected() {
        let mgr = PortForwardManager::new();
        let mut rule = rule_on_port("sess-a", 1, 80);
        rule.local_port = 80;
        assert!(mgr.start_forward(rule, None).await.is_err());
    }

    #[tokio::test]
    async fn test_invalid_remote_targets_are_rejected() {
        let mgr = PortForwardManager::new();

        for target in [
            "",                  // empty
            "no-port",           // missing port
            "host:0",            // port zero
            "host:99999",        // out of range
            "host:22; rm -rf /", // injection shape
            "host:22\nother",    // control character
            "bad host:22",       // space
            " host:22",          // leading space
        ] {
            let mut rule = rule_on_port("sess-a", 1, free_port());
            rule.remote_target = target.to_string();
            assert!(
                mgr.start_forward(rule, None).await.is_err(),
                "expected {target:?} to be rejected"
            );
        }
    }

    /// Each active rule holds a loopback listener, so the number of rules is bounded.
    #[tokio::test]
    async fn test_port_forward_count_is_capped() {
        let mgr = PortForwardManager::new();

        for i in 0..MAX_PORT_FORWARDS {
            let port = free_port();
            mgr.start_forward(rule_on_port(&format!("sess-{i}"), 1, port), None)
                .await
                .expect("start below the cap");
        }
        assert_eq!(mgr.list_rules().len(), MAX_PORT_FORWARDS);

        // One more is refused rather than silently holding another listener.
        let refused = mgr
            .start_forward(rule_on_port("sess-over", 1, free_port()), None)
            .await;
        assert!(refused.is_err());
        assert_eq!(mgr.list_rules().len(), MAX_PORT_FORWARDS);
    }

    /// The listener must be reachable only from this machine.
    ///
    /// The assertion is on the loopback address being held, not on a wildcard bind
    /// failing: Windows permits binding `0.0.0.0:port` while `127.0.0.1:port` is in
    /// use, so "0.0.0.0 fails" would be a platform-dependent test.
    #[tokio::test]
    async fn test_listener_binds_loopback_only() {
        let mgr = PortForwardManager::new();
        let port = free_port();

        let started = mgr
            .start_forward(rule_on_port("sess-a", 1, port), None)
            .await
            .expect("bind");

        // The loopback address is genuinely held by the reservation.
        assert!(
            StdTcpListener::bind(("127.0.0.1", port)).is_err(),
            "the loopback address must be held"
        );

        mgr.delete_forward(&started.id).expect("delete");

        // And it is released on teardown.
        assert!(
            StdTcpListener::bind(("127.0.0.1", port)).is_ok(),
            "teardown must release the loopback port"
        );
    }
}
