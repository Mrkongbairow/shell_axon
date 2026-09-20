//! Native SSH transport lifecycle, real russh client core, and explicit demo isolation.
//!
//! Enforces Security Invariants:
//! 1. Host key verification is mandatory; unknown keys require explicit human trust, changed keys fail closed.
//! 2. Fingerprints are calculated from cryptographic public key bytes, never from banners or addresses.
//! 3. Passwords and private keys are retrieved strictly at connection time and never logged.
//! 4. Live authenticated sessions are retained after connect for subsequent operations.
//! 5. Demo environment is strictly isolated via explicit `is_demo` flag with no IP-address heuristics.

use super::known_hosts::{HostKeyVerificationResult, KnownHostsStore};
use super::model::{TerminalLine, TerminalLineType};
use crate::hosts::model::{AuthMethod, HostProfile, HostProtocol};
use crate::settings::secrets::{
    host_passphrase_key, host_password_key, host_private_key_key, SecretStore,
};
use russh::keys::PublicKey;
use russh::keys::PublicKeyBase64;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};

#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub timeout: Duration,
    pub retry_attempts: u32,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            retry_attempts: 2,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("DNS resolution failed for {0}")]
    DnsResolutionFailed(String),

    #[error("Connection timed out to {0}:{1}")]
    ConnectionTimeout(String, u16),

    #[error("Connection refused to {0}:{1}: {2}")]
    ConnectionRefused(String, u16, String),

    #[error("Connection cancelled by user")]
    Cancelled,

    #[error("First trust required: host key fingerprint {fingerprint} ({key_type})")]
    FirstTrustRequired {
        host: String,
        port: u16,
        fingerprint: String,
        key_type: String,
    },

    #[error("Host key verification failed: expected {expected}, got {actual} (FAIL CLOSED)")]
    HostKeyMismatch { expected: String, actual: String },

    #[error("Authentication failed ({method}): {detail}")]
    AuthenticationFailed { method: String, detail: String },

    #[error("Unsupported authentication method: {0}")]
    UnsupportedAuthMethod(String),

    #[error("Protocol error: {0}")]
    ProtocolError(String),
}

/// Outcome of attempting a native SSH connection.
pub enum ConnectionAttemptOutcome {
    Connected {
        session_id: String,
        initial_lines: Vec<TerminalLine>,
    },
    FirstTrustRequired {
        host: String,
        port: u16,
        fingerprint: String,
        key_type: String,
    },
    Failed {
        error: TransportError,
    },
}

/// Russh client handler for strict host key verification.
pub struct SshClientHandler {
    host: String,
    port: u16,
    known_hosts: KnownHostsStore,
    now_utc: i64,
    verification_outcome: Arc<Mutex<Option<HostKeyVerificationResult>>>,
}

impl russh::client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let key_type = server_public_key.algorithm().as_str().to_string();
        let fingerprint = compute_public_key_fingerprint(server_public_key);

        let result = self.known_hosts.verify_host_key(
            &self.host,
            self.port,
            &fingerprint,
            &key_type,
            self.now_utc,
        );

        if let Ok(mut lock) = self.verification_outcome.lock() {
            *lock = Some(result.clone());
        }

        match result {
            HostKeyVerificationResult::Trusted => Ok(true),
            HostKeyVerificationResult::FirstTrustRequired { .. } => {
                // Unknown host key: fail handshake closed before sending credentials
                Ok(false)
            }
            HostKeyVerificationResult::HostKeyChanged { .. } => {
                // Host key mismatch: fail closed immediately
                Ok(false)
            }
        }
    }
}

/// Active authenticated SSH session holding a live protocol handle.
#[derive(Clone)]
pub struct SshSessionHandle {
    pub session_id: String,
    pub host_id: String,
    pub host: String,
    pub port: u16,
    pub client_handle: Arc<AsyncMutex<russh::client::Handle<SshClientHandler>>>,
    pub cancel_token: Arc<AtomicBool>,
    pub generation: u64,
    pub connected_at_utc: i64,
    pub disconnected: Arc<AtomicBool>,
}

impl SshSessionHandle {
    /// Returns the authoritative endpoint ("host:port") bound at connection creation.
    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Acquires an asynchronous lock on the underlying russh client handle.
    pub async fn lock_client(
        &self,
    ) -> AsyncMutexGuard<'_, russh::client::Handle<SshClientHandler>> {
        self.client_handle.lock().await
    }

    /// Returns a clone of the shared client handle wrapper.
    pub fn shared_client(&self) -> Arc<AsyncMutex<russh::client::Handle<SshClientHandler>>> {
        self.client_handle.clone()
    }

    /// Opens a new session channel for PTY or command execution.
    pub async fn open_session_channel(
        &self,
    ) -> Result<russh::Channel<russh::client::Msg>, TransportError> {
        let client = self.client_handle.lock().await;
        client
            .channel_open_session()
            .await
            .map_err(|e| TransportError::ProtocolError(format!("打开会话通道失败: {}", e)))
    }

    /// Opens a session channel, requests the "sftp" subsystem, and constructs a real async SFTP client.
    pub async fn open_sftp_session(
        &self,
    ) -> Result<russh_sftp::client::SftpSession, TransportError> {
        let channel = self.open_session_channel().await?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| TransportError::ProtocolError(format!("请求 sftp 子系统失败: {}", e)))?;
        let stream = channel.into_stream();
        russh_sftp::client::SftpSession::new(stream)
            .await
            .map_err(|e| TransportError::ProtocolError(format!("初始化 SFTP 客户端失败: {}", e)))
    }

    /// Opens a direct-tcpip channel for port forwarding.
    pub async fn open_direct_tcpip(
        &self,
        target_host: &str,
        target_port: u32,
        originator_host: &str,
        originator_port: u32,
    ) -> Result<russh::Channel<russh::client::Msg>, TransportError> {
        let client = self.client_handle.lock().await;
        client
            .channel_open_direct_tcpip(target_host, target_port, originator_host, originator_port)
            .await
            .map_err(|e| TransportError::ProtocolError(format!("打开端口转发通道失败: {}", e)))
    }

    /// Explicitly disconnects and closes the SSH transport once.
    pub async fn disconnect(&self) -> Result<(), TransportError> {
        self.cancel_token.store(true, Ordering::SeqCst);
        if !self.disconnected.swap(true, Ordering::SeqCst) {
            let client = self.client_handle.lock().await;
            let _ = client
                .disconnect(
                    russh::Disconnect::ByApplication,
                    "Disconnected by user",
                    "en",
                )
                .await;
        }
        Ok(())
    }

    /// Checks if this session handle has already been marked as disconnected.
    pub fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::SeqCst)
    }

    /// Reusable bounded SSH command execution over a fresh session channel.
    /// Captures stdout and stderr separately, enforces timeouts, cancellation/disconnection checks,
    /// live session generation, host binding, and stream byte caps.
    pub async fn exec_bounded(
        &self,
        command: &str,
        expected_host_id: &str,
        expected_generation: u64,
        timeout_dur: Duration,
        max_bytes: usize,
    ) -> Result<SshExecOutput, SshExecError> {
        // 1. Host binding check
        if self.host_id != expected_host_id {
            return Err(SshExecError::HostMismatch {
                session_host: self.host_id.clone(),
                requested_host: expected_host_id.to_string(),
            });
        }
        // 2. Disconnection check
        if self.is_disconnected() {
            return Err(SshExecError::SessionDisconnected);
        }
        // 3. Cancellation check
        if self.cancel_token.load(Ordering::SeqCst) {
            return Err(SshExecError::Cancelled);
        }
        // 4. Session generation check
        if self.generation != expected_generation {
            return Err(SshExecError::StaleGeneration {
                expected: expected_generation,
                current: self.generation,
            });
        }

        // 5. Open fresh session channel
        let mut channel = self
            .open_session_channel()
            .await
            .map_err(|e| SshExecError::ProtocolError(e.to_string()))?;

        // 6. Request remote execution
        if let Err(e) = channel.exec(true, command).await {
            let _ = channel.close().await;
            return Err(SshExecError::ProtocolError(format!(
                "SSH exec 请求失败: {}",
                e
            )));
        }

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut exit_status: Option<u32> = None;
        let start_time = tokio::time::Instant::now();

        loop {
            if self.is_disconnected() {
                let _ = channel.close().await;
                return Err(SshExecError::SessionDisconnected);
            }
            if self.cancel_token.load(Ordering::SeqCst) {
                let _ = channel.close().await;
                return Err(SshExecError::Cancelled);
            }

            let elapsed = start_time.elapsed();
            if elapsed >= timeout_dur {
                let _ = channel.close().await;
                return Err(SshExecError::Timeout(timeout_dur));
            }
            let remaining = timeout_dur - elapsed;

            let msg_res = tokio::time::timeout(remaining, channel.wait()).await;
            let msg = match msg_res {
                Ok(Some(msg)) => msg,
                Ok(None) => break,
                Err(_) => {
                    let _ = channel.close().await;
                    return Err(SshExecError::Timeout(timeout_dur));
                }
            };

            match msg {
                russh::ChannelMsg::Data { data } => {
                    if stdout_buf.len() + data.len() > max_bytes {
                        let _ = channel.close().await;
                        return Err(SshExecError::OutputOverflow {
                            stream: "stdout",
                            limit: max_bytes,
                        });
                    }
                    stdout_buf.extend_from_slice(&data);
                }
                russh::ChannelMsg::ExtendedData { data, ext } => {
                    if ext == 1 {
                        if stderr_buf.len() + data.len() > max_bytes {
                            let _ = channel.close().await;
                            return Err(SshExecError::OutputOverflow {
                                stream: "stderr",
                                limit: max_bytes,
                            });
                        }
                        stderr_buf.extend_from_slice(&data);
                    }
                }
                russh::ChannelMsg::ExitStatus { exit_status: code } => {
                    exit_status = Some(code);
                }
                russh::ChannelMsg::ExitSignal { .. } => {
                    if exit_status.is_none() {
                        exit_status = Some(128);
                    }
                }
                russh::ChannelMsg::Eof => {}
                russh::ChannelMsg::Close => {
                    break;
                }
                _ => {}
            }
        }

        let _ = channel.close().await;

        let status = exit_status.ok_or(SshExecError::MissingExitStatus)?;

        let stdout = String::from_utf8_lossy(&stdout_buf).to_string();
        let stderr = String::from_utf8_lossy(&stderr_buf).to_string();

        Ok(SshExecOutput {
            exit_status: status,
            stdout,
            stderr,
        })
    }
}

pub const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_EXEC_OUTPUT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshExecOutput {
    pub exit_status: u32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum SshExecError {
    #[error("会话已断开连接")]
    SessionDisconnected,

    #[error("操作已被用户取消")]
    Cancelled,

    #[error("会话代次已失效 (当前: {current}, 期望: {expected})")]
    StaleGeneration { expected: u64, current: u64 },

    #[error("主机不匹配: 会话绑定主机为「{session_host}」，但请求主机为「{requested_host}」")]
    HostMismatch {
        session_host: String,
        requested_host: String,
    },

    #[error("远端执行超时 (限制: {0:?})")]
    Timeout(Duration),

    #[error("输出流超出大小上限: {stream} 超过 {limit} 字节")]
    OutputOverflow { stream: &'static str, limit: usize },

    #[error("远端未返回退出状态码")]
    MissingExitStatus,

    #[error("SSH 通道或协议错误: {0}")]
    ProtocolError(String),
}

/// Computes the standard OpenSSH SHA-256 fingerprint from cryptographic public key bytes.
pub fn compute_key_bytes_fingerprint(key_bytes: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use base64::Engine;
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(key_bytes);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(hash))
}

/// Computes the standard OpenSSH SHA-256 fingerprint of a public key.
/// Decodes the canonical base64 public-key blob from `russh::keys::PublicKeyBase64::public_key_base64`,
/// hashes the canonical bytes with Sha256, and encodes the digest using base64 without padding prefixed with "SHA256:".
pub fn compute_public_key_fingerprint(key: &PublicKey) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let b64 = key.public_key_base64();
    match STANDARD.decode(b64.as_bytes()) {
        Ok(bytes) => compute_key_bytes_fingerprint(&bytes),
        Err(_) => compute_key_bytes_fingerprint(b64.as_bytes()),
    }
}

/// Manages native SSH transport connections, real protocol handshakes, and session handles.
pub struct SshTransportHandler {
    known_hosts: KnownHostsStore,
    secret_store: Arc<dyn SecretStore>,
    config: TransportConfig,
    active_handles: Arc<AsyncMutex<HashMap<String, Arc<SshSessionHandle>>>>,
    session_generations: Arc<AsyncMutex<HashMap<String, u64>>>,
}

impl SshTransportHandler {
    pub fn new(
        known_hosts: KnownHostsStore,
        secret_store: Arc<dyn SecretStore>,
        config: TransportConfig,
    ) -> Self {
        Self {
            known_hosts,
            secret_store,
            config,
            active_handles: Arc::new(AsyncMutex::new(HashMap::new())),
            session_generations: Arc::new(AsyncMutex::new(HashMap::new())),
        }
    }

    async fn is_cancelled_or_stale(
        &self,
        session_id: &str,
        generation: u64,
        cancel_token: &Arc<AtomicBool>,
    ) -> bool {
        if cancel_token.load(Ordering::SeqCst) {
            return true;
        }
        let gens = self.session_generations.lock().await;
        gens.get(session_id).copied() != Some(generation)
    }

    /// Explicit demo isolation: only profiles with explicit `is_demo == true` use fixture transport.
    /// Never infers demo state from IP addresses, subnets, or hostnames.
    pub fn is_demo_profile(host: &HostProfile) -> bool {
        host.is_demo
    }

    /// Performs the native SSH connection lifecycle with cancellation support.
    pub async fn connect(
        &self,
        host: &HostProfile,
        session_id: &str,
        cancel_token: &Arc<AtomicBool>,
        now_utc: i64,
    ) -> ConnectionAttemptOutcome {
        if cancel_token.load(Ordering::SeqCst) {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::Cancelled,
            };
        }

        // Check explicit demo profile flag
        if Self::is_demo_profile(host) {
            return self.connect_demo_profile(host, session_id, now_utc);
        }

        if host.protocol != HostProtocol::Ssh {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::ProtocolError(format!(
                    "{} 真实传输尚未接入；当前生产连接仅支持 SSH",
                    host.protocol.as_str()
                )),
            };
        }

        // Allocate a fresh generation for this connect/reconnect attempt and remove any prior active handle
        let (generation, old_handle) = {
            let mut gens = self.session_generations.lock().await;
            let next_gen = gens.get(session_id).copied().unwrap_or(0) + 1;
            gens.insert(session_id.to_string(), next_gen);

            let mut handles = self.active_handles.lock().await;
            (next_gen, handles.remove(session_id))
        };
        if let Some(handle) = old_handle {
            let _ = handle.disconnect().await;
        }

        // Real native SSH connection path
        self.connect_real_host(host, session_id, cancel_token, generation, now_utc)
            .await
    }

    fn connect_demo_profile(
        &self,
        host: &HostProfile,
        session_id: &str,
        now_utc: i64,
    ) -> ConnectionAttemptOutcome {
        let mut lines = Vec::new();
        lines.push(TerminalLine {
            line_type: TerminalLineType::System,
            content: format!(
                "已建立与 {} ({}:{}) 的终端会话 (演示模拟环境 · 隔离沙箱)",
                host.name, host.host, host.port
            ),
            timestamp_utc: now_utc,
        });
        lines.push(TerminalLine {
            line_type: TerminalLineType::System,
            content: format!("登录身份: {} · 操作系统: {}", host.username, host.os),
            timestamp_utc: now_utc,
        });

        ConnectionAttemptOutcome::Connected {
            session_id: session_id.to_string(),
            initial_lines: lines,
        }
    }

    async fn connect_real_host(
        &self,
        host: &HostProfile,
        session_id: &str,
        cancel_token: &Arc<AtomicBool>,
        generation: u64,
        now_utc: i64,
    ) -> ConnectionAttemptOutcome {
        // 1. Initial cancellation check
        if self
            .is_cancelled_or_stale(session_id, generation, cancel_token)
            .await
        {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::Cancelled,
            };
        }

        // 2. Fetch and validate credentials prior to network initiation
        let (password_opt, private_key_opt) = match host.auth_method {
            AuthMethod::Password => {
                let secret_key = host_password_key(&host.id);
                match self.secret_store.get_secret(&secret_key) {
                    Ok(Some(pwd)) if !pwd.is_empty() => (Some(pwd), None),
                    Ok(_) => {
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::AuthenticationFailed {
                                method: "password".to_string(),
                                detail: "本地凭据保管库中未找到密码，请前往主机配置设置密码"
                                    .to_string(),
                            },
                        };
                    }
                    Err(error) => {
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::AuthenticationFailed {
                                method: "password".to_string(),
                                detail: format!("无法读取系统凭据保管库: {}", error),
                            },
                        };
                    }
                }
            }
            AuthMethod::KeyFile => {
                let passphrase = match self.secret_store.get_secret(&host_passphrase_key(&host.id))
                {
                    Ok(value) => value,
                    Err(error) => {
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::AuthenticationFailed {
                                method: "key_file".to_string(),
                                detail: format!("无法读取系统凭据保管库中的私钥短语: {}", error),
                            },
                        };
                    }
                };

                let stored_private_key = match self
                    .secret_store
                    .get_secret(&host_private_key_key(&host.id))
                {
                    Ok(value) => value,
                    Err(error) => {
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::AuthenticationFailed {
                                method: "key_file".to_string(),
                                detail: format!("无法读取系统凭据保管库中的私钥: {}", error),
                            },
                        };
                    }
                };

                let key_material = match stored_private_key {
                    Some(key_str) if !key_str.trim().is_empty() => key_str,
                    _ => {
                        if let Some(ref path_str) = host.key_path {
                            let path = std::path::Path::new(path_str);
                            if !path.exists() {
                                return ConnectionAttemptOutcome::Failed {
                                    error: TransportError::AuthenticationFailed {
                                        method: "key_file".to_string(),
                                        detail: format!("指定私钥文件不存在: {}", path_str),
                                    },
                                };
                            }
                            match std::fs::read_to_string(path) {
                                Ok(content) => content,
                                Err(e) => {
                                    return ConnectionAttemptOutcome::Failed {
                                        error: TransportError::AuthenticationFailed {
                                            method: "key_file".to_string(),
                                            detail: format!("无法读取私钥文件: {}", e),
                                        },
                                    };
                                }
                            }
                        } else {
                            return ConnectionAttemptOutcome::Failed {
                                error: TransportError::AuthenticationFailed {
                                    method: "key_file".to_string(),
                                    detail:
                                        "未配置私钥内容且未指定私钥文件路径，请前往主机设置录入私钥凭据"
                                            .to_string(),
                                },
                            };
                        }
                    }
                };

                let parsed_key =
                    match russh::keys::decode_secret_key(&key_material, passphrase.as_deref()) {
                        Ok(k) => k,
                        Err(e) => {
                            return ConnectionAttemptOutcome::Failed {
                                error: TransportError::AuthenticationFailed {
                                    method: "key_file".to_string(),
                                    detail: format!("私钥解析或解密失败: {}", e),
                                },
                            };
                        }
                    };

                (None, Some(parsed_key))
            }
            AuthMethod::Agent => {
                #[cfg(windows)]
                let agent_available = std::path::Path::new(r"\\.\pipe\openssh-ssh-agent").exists();
                #[cfg(not(windows))]
                let agent_available = std::env::var("SSH_AUTH_SOCK").is_ok();

                if !agent_available {
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::UnsupportedAuthMethod(
                            "当前系统平台未检测到可用的 SSH Agent 守护进程或命名管道 (openssh-ssh-agent)".to_string(),
                        ),
                    };
                }

                // If platform agent is reachable, proceed with precise failure if not integrated
                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::UnsupportedAuthMethod(
                        "SSH Agent 协议在当前构建中未配置直通管道，请使用密码或私钥认证"
                            .to_string(),
                    ),
                };
            }
        };

        // 3. DNS resolution with timeout and cancellation checks
        if self
            .is_cancelled_or_stale(session_id, generation, cancel_token)
            .await
        {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::Cancelled,
            };
        }

        let addr_str = format!("{}:{}", host.host.trim(), host.port);
        let addrs: Vec<SocketAddr> =
            match tokio::time::timeout(self.config.timeout, tokio::net::lookup_host(&addr_str))
                .await
            {
                Ok(Ok(iter)) => iter.collect(),
                Ok(Err(_)) => {
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::DnsResolutionFailed(host.host.clone()),
                    };
                }
                Err(_) => {
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::ConnectionTimeout(host.host.clone(), host.port),
                    };
                }
            };

        if addrs.is_empty() {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::DnsResolutionFailed(host.host.clone()),
            };
        }

        if self
            .is_cancelled_or_stale(session_id, generation, cancel_token)
            .await
        {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::Cancelled,
            };
        }

        // 4. Real TCP connection with timeout and cancellation checks
        let target_addr = addrs[0];
        let tcp_stream = match tokio::time::timeout(
            self.config.timeout,
            tokio::net::TcpStream::connect(&target_addr),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                let err = match e.kind() {
                    std::io::ErrorKind::TimedOut => {
                        TransportError::ConnectionTimeout(host.host.clone(), host.port)
                    }
                    std::io::ErrorKind::ConnectionRefused => TransportError::ConnectionRefused(
                        host.host.clone(),
                        host.port,
                        "连接被远端主机拒绝".to_string(),
                    ),
                    _ => TransportError::ConnectionRefused(
                        host.host.clone(),
                        host.port,
                        e.to_string(),
                    ),
                };
                return ConnectionAttemptOutcome::Failed { error: err };
            }
            Err(_) => {
                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::ConnectionTimeout(host.host.clone(), host.port),
                };
            }
        };

        if self
            .is_cancelled_or_stale(session_id, generation, cancel_token)
            .await
        {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::Cancelled,
            };
        }

        // 5. Russh client protocol handshake with host-key verification
        let outcome_holder = Arc::new(Mutex::new(None));
        let handler = SshClientHandler {
            host: host.host.clone(),
            port: host.port,
            known_hosts: self.known_hosts.clone(),
            now_utc,
            verification_outcome: outcome_holder.clone(),
        };

        let client_config = Arc::new(russh::client::Config {
            inactivity_timeout: Some(Duration::from_secs(300)),
            ..Default::default()
        });

        let connect_result = tokio::time::timeout(
            self.config.timeout,
            russh::client::connect_stream(client_config, tcp_stream, handler),
        )
        .await;

        let mut client_handle = match connect_result {
            Ok(Ok(handle)) => handle,
            Ok(Err(russh_err)) => {
                // Inspect verification outcome holder
                let outcome = outcome_holder.lock().ok().and_then(|g| g.clone());
                if let Some(res) = outcome {
                    match res {
                        HostKeyVerificationResult::FirstTrustRequired {
                            host,
                            port,
                            fingerprint,
                            key_type,
                        } => {
                            return ConnectionAttemptOutcome::FirstTrustRequired {
                                host,
                                port,
                                fingerprint,
                                key_type,
                            };
                        }
                        HostKeyVerificationResult::HostKeyChanged {
                            expected_fingerprint,
                            actual_fingerprint,
                            ..
                        } => {
                            return ConnectionAttemptOutcome::Failed {
                                error: TransportError::HostKeyMismatch {
                                    expected: expected_fingerprint,
                                    actual: actual_fingerprint,
                                },
                            };
                        }
                        HostKeyVerificationResult::Trusted => {}
                    }
                }

                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::ProtocolError(format!(
                        "SSH 握手协商失败: {}",
                        russh_err
                    )),
                };
            }
            Err(_) => {
                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::ConnectionTimeout(host.host.clone(), host.port),
                };
            }
        };

        // If verification outcome required trust or failed verification, fail closed before authenticating
        let outcome = outcome_holder.lock().ok().and_then(|g| g.clone());
        match outcome {
            Some(HostKeyVerificationResult::FirstTrustRequired {
                host,
                port,
                fingerprint,
                key_type,
            }) => {
                let _ = client_handle
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        "First trust required",
                        "en",
                    )
                    .await;
                return ConnectionAttemptOutcome::FirstTrustRequired {
                    host,
                    port,
                    fingerprint,
                    key_type,
                };
            }
            Some(HostKeyVerificationResult::HostKeyChanged {
                expected_fingerprint,
                actual_fingerprint,
                ..
            }) => {
                let _ = client_handle
                    .disconnect(russh::Disconnect::ByApplication, "Host key mismatch", "en")
                    .await;
                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::HostKeyMismatch {
                        expected: expected_fingerprint,
                        actual: actual_fingerprint,
                    },
                };
            }
            _ => {}
        }

        if self
            .is_cancelled_or_stale(session_id, generation, cancel_token)
            .await
        {
            let _ = client_handle
                .disconnect(russh::Disconnect::ByApplication, "Cancelled", "en")
                .await;
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::Cancelled,
            };
        }

        // 6. Real SSH Authentication
        let auth_result = if let Some(ref pwd) = password_opt {
            match client_handle
                .authenticate_password(&host.username, pwd)
                .await
            {
                Ok(result) => result,
                Err(e) => {
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::AuthenticationFailed {
                            method: "password".to_string(),
                            detail: format!("密码认证阶段发生协议错误: {}", e),
                        },
                    };
                }
            }
        } else if let Some(ref priv_key) = private_key_opt {
            // 0.60.3 起 `authenticate_publickey` 要求 `PrivateKeyWithHashAlg`；
            // 对 RSA 密钥必须显式协商 sha2 哈希（0.45 的 `Arc<KeyPair>` 内部自动完成），
            // 否则会退回已被现代服务端拒绝的 ssh-rsa(SHA-1)。非 RSA 密钥忽略该参数。
            let hash_alg = client_handle
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(priv_key.clone()), hash_alg);
            match client_handle
                .authenticate_publickey(&host.username, key)
                .await
            {
                Ok(result) => result,
                Err(e) => {
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::AuthenticationFailed {
                            method: "key_file".to_string(),
                            detail: format!("私钥认证阶段发生协议错误: {}", e),
                        },
                    };
                }
            }
        } else {
            russh::client::AuthResult::Failure {
                remaining_methods: russh::MethodSet::empty(),
                partial_success: false,
            }
        };

        if !auth_result.success() {
            let method_name = host.auth_method.as_str().to_string();
            let _ = client_handle
                .disconnect(russh::Disconnect::ByApplication, "Auth failed", "en")
                .await;
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::AuthenticationFailed {
                    method: method_name,
                    detail: "远端服务器拒绝凭据认证 (用户名、密码或公钥未授权)".to_string(),
                },
            };
        }

        if self
            .is_cancelled_or_stale(session_id, generation, cancel_token)
            .await
        {
            let _ = client_handle
                .disconnect(russh::Disconnect::ByApplication, "Cancelled", "en")
                .await;
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::Cancelled,
            };
        }

        // 7. Retain live authenticated SSH client handle
        let shared_client = Arc::new(AsyncMutex::new(client_handle));
        let disconnected = Arc::new(AtomicBool::new(false));
        let session_handle = Arc::new(SshSessionHandle {
            session_id: session_id.to_string(),
            host_id: host.id.clone(),
            host: host.host.clone(),
            port: host.port,
            client_handle: shared_client,
            cancel_token: cancel_token.clone(),
            generation,
            connected_at_utc: now_utc,
            disconnected,
        });

        {
            let gens = self.session_generations.lock().await;
            if gens.get(session_id).copied() == Some(generation)
                && !cancel_token.load(Ordering::SeqCst)
            {
                let mut handles = self.active_handles.lock().await;
                handles.insert(session_id.to_string(), session_handle);
            } else {
                let _ = session_handle.disconnect().await;
                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::Cancelled,
                };
            }
        }

        // 8. Construct initial terminal session lines
        let mut lines = Vec::new();
        lines.push(TerminalLine {
            line_type: TerminalLineType::System,
            content: format!(
                "已建立与 {} ({}:{}) 的安全 SSH 终端连接",
                host.name, host.host, host.port
            ),
            timestamp_utc: now_utc,
        });
        lines.push(TerminalLine {
            line_type: TerminalLineType::System,
            content: format!(
                "登录身份: {} · 认证方式: {}",
                host.username,
                host.auth_method.as_str()
            ),
            timestamp_utc: now_utc,
        });

        ConnectionAttemptOutcome::Connected {
            session_id: session_id.to_string(),
            initial_lines: lines,
        }
    }

    /// Retrieves an active session handle by session ID.
    pub async fn get_session_handle(&self, session_id: &str) -> Option<Arc<SshSessionHandle>> {
        let lock = self.active_handles.lock().await;
        lock.get(session_id).cloned()
    }

    /// Retrieves the current generation counter for a session ID.
    pub async fn get_session_generation(&self, session_id: &str) -> u64 {
        let gens = self.session_generations.lock().await;
        gens.get(session_id).copied().unwrap_or(0)
    }

    /// Explicitly disconnects an active session handle and closes transport.
    pub async fn disconnect_session(&self, session_id: &str) -> Result<bool, String> {
        // Invalidate generation and remove handle atomically under lock
        let handle_opt = {
            let mut gens = self.session_generations.lock().await;
            let next_gen = gens.get(session_id).copied().unwrap_or(0) + 1;
            gens.insert(session_id.to_string(), next_gen);

            let mut lock = self.active_handles.lock().await;
            lock.remove(session_id)
        };

        if let Some(handle) = handle_opt {
            let _ = handle.disconnect().await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Disconnects only if the handle's generation matches the requested generation,
    /// preventing a stale generation task from disconnecting a newer generation.
    pub async fn disconnect_session_generation(
        &self,
        session_id: &str,
        expected_generation: u64,
    ) -> Result<bool, String> {
        let handle_opt = {
            let mut gens = self.session_generations.lock().await;
            if gens.get(session_id).copied() != Some(expected_generation) {
                return Ok(false);
            }
            gens.insert(session_id.to_string(), expected_generation + 1);

            let mut lock = self.active_handles.lock().await;
            if let Some(h) = lock.get(session_id) {
                if h.generation == expected_generation {
                    lock.remove(session_id)
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(handle) = handle_opt {
            let _ = handle.disconnect().await;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::hosts::model::HostProtocol;
    use crate::settings::secrets::InMemorySecretStore;

    #[derive(Clone, Debug)]
    pub struct TestExecResponse {
        pub stdout: Vec<u8>,
        pub stderr: Vec<u8>,
        pub exit_status: Option<u32>,
    }

    impl Default for TestExecResponse {
        fn default() -> Self {
            Self {
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_status: Some(0),
            }
        }
    }

    pub type TestExecResponder = Arc<dyn Fn(&str) -> TestExecResponse + Send + Sync>;

    #[derive(Clone)]
    pub struct TestServerHandler {
        pub expected_password: String,
        pub window_changes: Arc<Mutex<Vec<(u32, u32)>>>,
        pub input_bytes: Arc<Mutex<Vec<Vec<u8>>>>,
        pub executed_commands: Arc<Mutex<Vec<String>>>,
        pub exec_responder: Option<TestExecResponder>,
    }

    impl russh::server::Handler for TestServerHandler {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _user: &str,
            password: &str,
        ) -> Result<russh::server::Auth, Self::Error> {
            if password == self.expected_password {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _public_key: &PublicKey,
        ) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            _session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        /// Serves a real `direct-tcpip` channel by proxying to the requested
        /// target. This is what makes a port-forward test meaningful: without it
        /// the client could only be shown to open a channel, not to carry bytes.
        async fn channel_open_direct_tcpip(
            &mut self,
            mut channel: russh::Channel<russh::server::Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            _session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            let target = format!("{host_to_connect}:{port_to_connect}");
            let stream = match tokio::net::TcpStream::connect(&target).await {
                Ok(s) => s,
                Err(_) => return Ok(false),
            };

            let mut stream = stream;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    tokio::select! {
                        msg = channel.wait() => {
                            match msg {
                                Some(russh::ChannelMsg::Data { data }) => {
                                    use tokio::io::AsyncWriteExt;
                                    if stream.write_all(&data).await.is_err() {
                                        break;
                                    }
                                }
                                Some(russh::ChannelMsg::Eof) | None => break,
                                _ => {}
                            }
                        }
                        read = async {
                            use tokio::io::AsyncReadExt;
                            let n = stream.read(&mut buf).await;
                            (n, buf.clone())
                        } => {
                            let (n, data) = read;
                            match n {
                                Ok(0) => {
                                    let _ = channel.eof().await;
                                    break;
                                }
                                Ok(n) => {
                                    if channel.data(&data[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
            });

            Ok(true)
        }

        async fn pty_request(
            &mut self,
            channel: russh::ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: russh::ChannelId,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            let _ = session.data(channel, b"Welcome to Test SSH Shell\r\n".to_vec());
            Ok(())
        }

        async fn window_change_request(
            &mut self,
            _channel: russh::ChannelId,
            col_width: u32,
            row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            let mut list = self.window_changes.lock().unwrap();
            list.push((col_width, row_height));
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            let cmd_str = String::from_utf8_lossy(data).to_string();
            {
                let mut list = self.executed_commands.lock().unwrap();
                list.push(cmd_str.clone());
            }
            session.channel_success(channel)?;

            let resp = if let Some(ref responder) = self.exec_responder {
                responder(&cmd_str)
            } else {
                TestExecResponse::default()
            };

            if !resp.stdout.is_empty() {
                let _ = session.data(channel, resp.stdout.clone());
            }
            if !resp.stderr.is_empty() {
                let _ = session.extended_data(channel, 1, resp.stderr.clone());
            }
            if let Some(code) = resp.exit_status {
                let _ = session.exit_status_request(channel, code);
            }
            let _ = session.close(channel);
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            {
                let mut list = self.input_bytes.lock().unwrap();
                list.push(data.to_vec());
            }
            let _ = session.data(channel, data.to_vec());
            Ok(())
        }
    }

    pub async fn start_test_ssh_server_with_trackers(
        password: &str,
    ) -> (
        u16,
        PublicKey,
        Arc<Mutex<Vec<(u32, u32)>>>,
        Arc<Mutex<Vec<Vec<u8>>>>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (port, pubkey, wc, ib, _, _, tx) = start_test_ssh_server_custom(password, None).await;
        (port, pubkey, wc, ib, tx)
    }

    pub async fn start_test_ssh_server_custom(
        password: &str,
        exec_responder: Option<TestExecResponder>,
    ) -> (
        u16,
        PublicKey,
        Arc<Mutex<Vec<(u32, u32)>>>,
        Arc<Mutex<Vec<Vec<u8>>>>,
        Arc<Mutex<Vec<String>>>,
        Option<TestExecResponder>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut rng = ssh_key::rand_core::OsRng;
        let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
        let openssh_str = sk_priv.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None).unwrap();
        let public_key = keypair.public_key().clone();

        let server_config = russh::server::Config {
            auth_rejection_time: Duration::from_millis(10),
            keys: vec![keypair],
            ..Default::default()
        };
        let config = Arc::new(server_config);
        let expected_password = password.to_string();
        let window_changes = Arc::new(Mutex::new(Vec::new()));
        let input_bytes = Arc::new(Mutex::new(Vec::new()));
        let executed_commands = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();

        let wc_clone = window_changes.clone();
        let in_clone = input_bytes.clone();
        let exec_clone = executed_commands.clone();
        let resp_clone = exec_responder.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    res = listener.accept() => {
                        if let Ok((stream, _)) = res {
                            let cfg = config.clone();
                            let handler = TestServerHandler {
                                expected_password: expected_password.clone(),
                                window_changes: wc_clone.clone(),
                                input_bytes: in_clone.clone(),
                                executed_commands: exec_clone.clone(),
                                exec_responder: resp_clone.clone(),
                            };
                            tokio::spawn(async move {
                                // 0.60.3: `run_stream` 返回 `RunningSession`（实现 `Future`），
                                // 必须被 await 驱动，否则会话不会被推进。
                                if let Ok(session) =
                                    russh::server::run_stream(cfg, stream, handler).await
                                {
                                    let _ = session.await;
                                }
                            });
                        }
                    }
                }
            }
        });

        (
            port,
            public_key,
            window_changes,
            input_bytes,
            executed_commands,
            exec_responder,
            shutdown_tx,
        )
    }

    pub async fn start_test_ssh_server(
        password: &str,
    ) -> (u16, PublicKey, tokio::sync::oneshot::Sender<()>) {
        let (port, pubkey, _, _, tx) = start_test_ssh_server_with_trackers(password).await;
        (port, pubkey, tx)
    }

    #[tokio::test]
    async fn test_demo_profile_isolation_no_ip_heuristics() {
        let known_hosts = KnownHostsStore::new(None);
        let secrets = Arc::new(InMemorySecretStore::new());
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default());

        // Host at 10.0.1.12 with is_demo = false must NOT be treated as demo
        let real_private_host = HostProfile {
            id: "real-internal-01".to_string(),
            name: "real-internal-01".to_string(),
            host: "10.0.1.12".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "内网".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false, // NOT demo
            latency_ms: 10,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        assert!(!SshTransportHandler::is_demo_profile(&real_private_host));

        // Host at 192.168.1.1 with is_demo = false must NOT be treated as demo
        let real_lan_host = HostProfile {
            id: "real-lan-01".to_string(),
            name: "real-lan-01".to_string(),
            host: "192.168.1.1".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "局域网".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 5,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        assert!(!SshTransportHandler::is_demo_profile(&real_lan_host));

        // Host at localhost with is_demo = false must NOT be treated as demo
        let real_local_host = HostProfile {
            id: "real-local".to_string(),
            name: "real-local".to_string(),
            host: "localhost".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "dev".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "本地".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        assert!(!SshTransportHandler::is_demo_profile(&real_local_host));

        // Only explicit is_demo = true is demo profile
        let explicit_demo_host = HostProfile {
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
            notes: "".to_string(),
            is_favorite: true,
            is_demo: true,
            latency_ms: 20,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        assert!(SshTransportHandler::is_demo_profile(&explicit_demo_host));

        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = handler
            .connect(&explicit_demo_host, "sess-demo", &cancel, 1700000000)
            .await;
        match outcome {
            ConnectionAttemptOutcome::Connected {
                session_id,
                initial_lines,
            } => {
                assert_eq!(session_id, "sess-demo");
                assert!(initial_lines
                    .iter()
                    .any(|l| l.content.contains("演示模拟环境")));
            }
            _ => panic!("Expected explicit demo profile to connect with fixture transport"),
        }
    }

    #[tokio::test]
    async fn test_cancelled_connection_aborts_immediately() {
        let known_hosts = KnownHostsStore::new(None);
        let secrets = Arc::new(InMemorySecretStore::new());
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default());

        let host = HostProfile {
            id: "customer-srv".to_string(),
            name: "customer-srv".to_string(),
            host: "198.51.100.25".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "外部".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 50,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(true)); // Pre-cancelled
        let outcome = handler
            .connect(&host, "sess-cancel", &cancel, 1700000000)
            .await;

        match outcome {
            ConnectionAttemptOutcome::Failed { error } => {
                assert!(matches!(error, TransportError::Cancelled));
            }
            _ => panic!("Expected cancellation failure"),
        }

        // Verify no live handle retained
        assert!(handler.get_session_handle("sess-cancel").await.is_none());
    }

    #[tokio::test]
    async fn test_host_key_fingerprint_uses_actual_key_bytes_and_is_stable() {
        let mut rng = ssh_key::rand_core::OsRng;
        let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
        let openssh_str = sk_priv.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None).unwrap();
        let pub_key = keypair.public_key().clone();

        let fp1 = compute_public_key_fingerprint(&pub_key);
        let fp2 = compute_public_key_fingerprint(&pub_key);
        assert_eq!(fp1, fp2);
        assert!(fp1.starts_with("SHA256:"));

        // Comparing against manual key bytes hash
        let sk_pub = sk_priv.public_key();
        let key_bytes = sk_pub.to_bytes().unwrap();
        let fp_bytes = compute_key_bytes_fingerprint(&key_bytes);
        assert_eq!(fp1, fp_bytes);
    }

    #[tokio::test]
    async fn test_unconfigured_password_fails_closed_honestly() {
        let known_hosts = KnownHostsStore::new(None);
        let secrets = Arc::new(InMemorySecretStore::new());
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default());

        let host = HostProfile {
            id: "customer-srv".to_string(),
            name: "customer-srv".to_string(),
            host: "127.0.0.1".to_string(),
            port: 59999,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "外部".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 50,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = handler.connect(&host, "sess-03", &cancel, 1700000000).await;

        match outcome {
            ConnectionAttemptOutcome::Failed { error } => match error {
                TransportError::AuthenticationFailed { method, detail } => {
                    assert_eq!(method, "password");
                    assert!(detail.contains("本地凭据保管库中未找到密码"));
                }
                _ => panic!("Expected AuthenticationFailed due to unconfigured password"),
            },
            _ => panic!("Expected connection failure"),
        }
    }

    #[tokio::test]
    async fn test_real_ssh_protocol_handshake_and_auth_lifecycle() {
        let (port, server_pubkey, _shutdown) = start_test_ssh_server("StrongP@ssword123!").await;
        let fingerprint = compute_public_key_fingerprint(&server_pubkey);

        let known_hosts = KnownHostsStore::new(None);
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(&host_password_key("test-node"), "StrongP@ssword123!")
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts.clone(),
            secrets.clone(),
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "test-node".to_string(),
            name: "test-node".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "测试".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        // 1. First connection: Unknown host key must fail closed and require explicit trust
        let cancel1 = Arc::new(AtomicBool::new(false));
        let outcome1 = handler
            .connect(&host, "sess-real-01", &cancel1, 1700000000)
            .await;
        match outcome1 {
            ConnectionAttemptOutcome::FirstTrustRequired {
                host: h,
                port: p,
                fingerprint: fp,
                key_type: kt,
            } => {
                assert_eq!(h, "127.0.0.1");
                assert_eq!(p, port);
                assert_eq!(fp, fingerprint);
                assert_eq!(kt, "ssh-ed25519");
            }
            _ => panic!("Expected FirstTrustRequired on first contact"),
        }
        assert!(handler.get_session_handle("sess-real-01").await.is_none());

        // 2. Explicitly trust the verified host key
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();

        // 3. Second connection: Known host key trusted, password auth succeeds, session handle retained!
        let cancel2 = Arc::new(AtomicBool::new(false));
        let outcome2 = handler
            .connect(&host, "sess-real-02", &cancel2, 1700000010)
            .await;
        match outcome2 {
            ConnectionAttemptOutcome::Connected {
                session_id,
                initial_lines,
            } => {
                assert_eq!(session_id, "sess-real-02");
                assert!(!initial_lines.is_empty());
            }
            _ => panic!("Expected successful real SSH connection"),
        }

        // Live authenticated handle is retained!
        let handle = handler.get_session_handle("sess-real-02").await;
        assert!(handle.is_some());

        // Disconnect closes handle safely
        let disconnected = handler.disconnect_session("sess-real-02").await.unwrap();
        assert!(disconnected);
        assert!(handler.get_session_handle("sess-real-02").await.is_none());

        // 4. Changed host key must fail closed immediately
        // Start an altered in-process server with a distinct cryptographic key on an ephemeral port
        let (altered_port, altered_server_pubkey, _shutdown2) =
            start_test_ssh_server("StrongP@ssword123!").await;
        let altered_fingerprint = compute_public_key_fingerprint(&altered_server_pubkey);

        // Pre-seed known_hosts for this altered server's exact host:port with the original fingerprint
        known_hosts
            .trust_host_key(
                "127.0.0.1",
                altered_port,
                &fingerprint,
                "ssh-ed25519",
                1700000020,
            )
            .unwrap();

        let mut altered_host = host.clone();
        altered_host.port = altered_port;

        let cancel3 = Arc::new(AtomicBool::new(false));
        let outcome3 = handler
            .connect(&altered_host, "sess-real-03", &cancel3, 1700000030)
            .await;
        match outcome3 {
            ConnectionAttemptOutcome::Failed { error } => match error {
                TransportError::HostKeyMismatch { expected, actual } => {
                    assert_eq!(expected, fingerprint);
                    assert_eq!(actual, altered_fingerprint);
                }
                _ => panic!(
                    "Expected HostKeyMismatch on altered host key, got {:?}",
                    error
                ),
            },
            _ => panic!("Expected connection failure on changed key"),
        }
        assert!(handler.get_session_handle("sess-real-03").await.is_none());

        // 5. Wrong password fails with AuthenticationFailed
        known_hosts.remove_host("127.0.0.1", port);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000040)
            .unwrap();
        secrets
            .set_secret(&host_password_key("test-node"), "WrongPassword!")
            .unwrap();

        let cancel4 = Arc::new(AtomicBool::new(false));
        let outcome4 = handler
            .connect(&host, "sess-real-04", &cancel4, 1700000050)
            .await;
        match outcome4 {
            ConnectionAttemptOutcome::Failed { error } => match error {
                TransportError::AuthenticationFailed { method, detail } => {
                    assert_eq!(method, "password");
                    assert!(detail.contains("拒绝凭据认证"));
                }
                _ => panic!("Expected AuthenticationFailed on bad password"),
            },
            _ => panic!("Expected connection failure on bad password"),
        }
    }

    #[tokio::test]
    async fn test_reconnect_fresh_cancellation_and_stale_generation_protection() {
        let (port, server_pubkey, _shutdown) = start_test_ssh_server("StrongP@ssword123!").await;
        let fingerprint = compute_public_key_fingerprint(&server_pubkey);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(&host_password_key("reconnect-node"), "StrongP@ssword123!")
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts,
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "reconnect-node".to_string(),
            name: "reconnect-node".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "测试".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        // Generation 1: Connect and disconnect
        let cancel1 = Arc::new(AtomicBool::new(false));
        let outcome1 = handler
            .connect(&host, "sess-recon-01", &cancel1, 1700000010)
            .await;
        assert!(matches!(
            outcome1,
            ConnectionAttemptOutcome::Connected { .. }
        ));
        assert!(!cancel1.load(Ordering::SeqCst));

        let handle1 = handler.get_session_handle("sess-recon-01").await.unwrap();
        assert_eq!(handle1.generation, 1);

        // Disconnect cancels token1 and clears active handle
        let disconnected = handler.disconnect_session("sess-recon-01").await.unwrap();
        assert!(disconnected);
        assert!(cancel1.load(Ordering::SeqCst));
        assert!(handler.get_session_handle("sess-recon-01").await.is_none());

        // Generation 2 (Reconnect): receives fresh token, succeeds, not poisoned by cancel1
        let cancel2 = Arc::new(AtomicBool::new(false));
        let outcome2 = handler
            .connect(&host, "sess-recon-01", &cancel2, 1700000020)
            .await;
        assert!(matches!(
            outcome2,
            ConnectionAttemptOutcome::Connected { .. }
        ));
        assert!(!cancel2.load(Ordering::SeqCst));

        let handle2 = handler.get_session_handle("sess-recon-01").await.unwrap();
        assert_eq!(handle2.generation, 3); // gen 1 -> disconnect became gen 2 -> connect became gen 3

        // Stale disconnect from old generation (gen 1) cannot disconnect generation 3
        let stale_disc = handler
            .disconnect_session_generation("sess-recon-01", 1)
            .await
            .unwrap();
        assert!(!stale_disc);
        assert!(handler.get_session_handle("sess-recon-01").await.is_some());

        // Clean disconnect of current generation succeeds
        let final_disc = handler.disconnect_session("sess-recon-01").await.unwrap();
        assert!(final_disc);
        assert!(handler.get_session_handle("sess-recon-01").await.is_none());
    }

    #[tokio::test]
    async fn test_shared_client_handle_ownership_and_idempotent_disconnect() {
        let (port, server_pubkey, _shutdown) = start_test_ssh_server("StrongP@ssword123!").await;
        let fingerprint = compute_public_key_fingerprint(&server_pubkey);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(
                &host_password_key("shared-handle-node"),
                "StrongP@ssword123!",
            )
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts,
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "shared-handle-node".to_string(),
            name: "shared-handle-node".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "测试".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = handler
            .connect(&host, "sess-shared-01", &cancel, 1700000010)
            .await;
        assert!(matches!(
            outcome,
            ConnectionAttemptOutcome::Connected { .. }
        ));

        let handle = handler
            .get_session_handle("sess-shared-01")
            .await
            .expect("handle present");
        assert!(!handle.is_disconnected());

        // Verify async lock borrowing on the shared client handle wrapper
        {
            let _client = handle.lock_client().await;
        }

        // Verify SshSessionHandle clone shares the exact same underlying connection
        let cloned_handle = (*handle).clone();
        assert_eq!(cloned_handle.session_id, handle.session_id);
        assert_eq!(cloned_handle.generation, handle.generation);

        // Disconnecting once closes the shared connection
        assert!(handle.disconnect().await.is_ok());
        assert!(handle.is_disconnected());
        assert!(cloned_handle.is_disconnected());

        // Repeated disconnect is a safe, idempotent no-op
        assert!(handle.disconnect().await.is_ok());
        assert!(cloned_handle.disconnect().await.is_ok());
    }

    #[tokio::test]
    async fn test_exec_bounded_stdout_stderr_separation() {
        let (port, server_pubkey, _, _, _, _, _shutdown) = start_test_ssh_server_custom(
            "StrongP@ssword123!",
            Some(Arc::new(|_cmd: &str| TestExecResponse {
                stdout: b"Standard Output Line 1\nStandard Output Line 2\n".to_vec(),
                stderr: b"Standard Error Diagnostic\n".to_vec(),
                exit_status: Some(0),
            })),
        )
        .await;

        let fingerprint = compute_public_key_fingerprint(&server_pubkey);
        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(&host_password_key("exec-node-01"), "StrongP@ssword123!")
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts,
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "exec-node-01".to_string(),
            name: "exec-node-01".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = handler
            .connect(&host, "sess-exec-01", &cancel, 1700000010)
            .await;
        assert!(matches!(
            outcome,
            ConnectionAttemptOutcome::Connected { .. }
        ));

        let handle = handler
            .get_session_handle("sess-exec-01")
            .await
            .expect("session handle");

        let res = handle
            .exec_bounded(
                "echo both",
                "exec-node-01",
                handle.generation,
                Duration::from_secs(5),
                1024 * 1024,
            )
            .await
            .expect("exec output");

        assert_eq!(res.exit_status, 0);
        assert_eq!(
            res.stdout,
            "Standard Output Line 1\nStandard Output Line 2\n"
        );
        assert_eq!(res.stderr, "Standard Error Diagnostic\n");
    }

    #[tokio::test]
    async fn test_exec_bounded_zero_and_nonzero_exit() {
        let (port, server_pubkey, _, _, _, _, _shutdown) = start_test_ssh_server_custom(
            "StrongP@ssword123!",
            Some(Arc::new(|cmd: &str| {
                if cmd == "exit 0" {
                    TestExecResponse {
                        stdout: b"ok".to_vec(),
                        stderr: Vec::new(),
                        exit_status: Some(0),
                    }
                } else {
                    TestExecResponse {
                        stdout: Vec::new(),
                        stderr: b"command failed".to_vec(),
                        exit_status: Some(42),
                    }
                }
            })),
        )
        .await;

        let fingerprint = compute_public_key_fingerprint(&server_pubkey);
        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(&host_password_key("exec-node-02"), "StrongP@ssword123!")
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts,
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "exec-node-02".to_string(),
            name: "exec-node-02".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let _ = handler
            .connect(&host, "sess-exec-02", &cancel, 1700000010)
            .await;
        let handle = handler.get_session_handle("sess-exec-02").await.unwrap();

        // 1. Exit code 0
        let res_zero = handle
            .exec_bounded(
                "exit 0",
                "exec-node-02",
                handle.generation,
                Duration::from_secs(5),
                1024,
            )
            .await
            .expect("exec zero");
        assert_eq!(res_zero.exit_status, 0);
        assert_eq!(res_zero.stdout, "ok");

        // 2. Exit code 42
        let res_nonzero = handle
            .exec_bounded(
                "exit 42",
                "exec-node-02",
                handle.generation,
                Duration::from_secs(5),
                1024,
            )
            .await
            .expect("exec nonzero");
        assert_eq!(res_nonzero.exit_status, 42);
        assert_eq!(res_nonzero.stderr, "command failed");
    }

    #[tokio::test]
    async fn test_exec_bounded_missing_exit_status() {
        let (port, server_pubkey, _, _, _, _, _shutdown) = start_test_ssh_server_custom(
            "StrongP@ssword123!",
            Some(Arc::new(|_cmd: &str| TestExecResponse {
                stdout: b"no exit code provided".to_vec(),
                stderr: Vec::new(),
                exit_status: None,
            })),
        )
        .await;

        let fingerprint = compute_public_key_fingerprint(&server_pubkey);
        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(&host_password_key("exec-node-03"), "StrongP@ssword123!")
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts,
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "exec-node-03".to_string(),
            name: "exec-node-03".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let _ = handler
            .connect(&host, "sess-exec-03", &cancel, 1700000010)
            .await;
        let handle = handler.get_session_handle("sess-exec-03").await.unwrap();

        let res = handle
            .exec_bounded(
                "cmd",
                "exec-node-03",
                handle.generation,
                Duration::from_secs(5),
                1024,
            )
            .await;
        assert_eq!(res, Err(SshExecError::MissingExitStatus));
    }

    #[tokio::test]
    async fn test_exec_bounded_output_overflow() {
        let (port, server_pubkey, _, _, _, _, _shutdown) = start_test_ssh_server_custom(
            "StrongP@ssword123!",
            Some(Arc::new(|cmd: &str| {
                if cmd == "large_stdout" {
                    TestExecResponse {
                        stdout: vec![b'A'; 2000],
                        stderr: Vec::new(),
                        exit_status: Some(0),
                    }
                } else {
                    TestExecResponse {
                        stdout: Vec::new(),
                        stderr: vec![b'E'; 2000],
                        exit_status: Some(1),
                    }
                }
            })),
        )
        .await;

        let fingerprint = compute_public_key_fingerprint(&server_pubkey);
        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(&host_password_key("exec-node-04"), "StrongP@ssword123!")
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts,
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "exec-node-04".to_string(),
            name: "exec-node-04".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let _ = handler
            .connect(&host, "sess-exec-04", &cancel, 1700000010)
            .await;
        let handle = handler.get_session_handle("sess-exec-04").await.unwrap();

        // 1. Stdout overflow (limit 500 bytes, sent 2000 bytes)
        let res_out = handle
            .exec_bounded(
                "large_stdout",
                "exec-node-04",
                handle.generation,
                Duration::from_secs(5),
                500,
            )
            .await;
        assert_eq!(
            res_out,
            Err(SshExecError::OutputOverflow {
                stream: "stdout",
                limit: 500,
            })
        );

        // 2. Stderr overflow (limit 500 bytes, sent 2000 bytes)
        let res_err = handle
            .exec_bounded(
                "large_stderr",
                "exec-node-04",
                handle.generation,
                Duration::from_secs(5),
                500,
            )
            .await;
        assert_eq!(
            res_err,
            Err(SshExecError::OutputOverflow {
                stream: "stderr",
                limit: 500,
            })
        );
    }

    #[tokio::test]
    async fn test_exec_bounded_host_and_generation_and_cancellation_guards() {
        let (port, server_pubkey, _shutdown) = start_test_ssh_server("StrongP@ssword123!").await;
        let fingerprint = compute_public_key_fingerprint(&server_pubkey);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(&host_password_key("exec-node-05"), "StrongP@ssword123!")
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts,
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "exec-node-05".to_string(),
            name: "exec-node-05".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let _ = handler
            .connect(&host, "sess-exec-05", &cancel, 1700000010)
            .await;
        let handle = handler.get_session_handle("sess-exec-05").await.unwrap();

        // 1. Host mismatch fails immediately without sending request
        let res_host = handle
            .exec_bounded(
                "ls",
                "wrong-host",
                handle.generation,
                Duration::from_secs(5),
                1024,
            )
            .await;
        assert_eq!(
            res_host,
            Err(SshExecError::HostMismatch {
                session_host: "exec-node-05".to_string(),
                requested_host: "wrong-host".to_string(),
            })
        );

        // 2. Stale generation fails immediately without sending request
        let res_gen = handle
            .exec_bounded(
                "ls",
                "exec-node-05",
                handle.generation + 1,
                Duration::from_secs(5),
                1024,
            )
            .await;
        assert_eq!(
            res_gen,
            Err(SshExecError::StaleGeneration {
                expected: handle.generation + 1,
                current: handle.generation,
            })
        );

        // 3. Cancellation token fails immediately
        cancel.store(true, Ordering::SeqCst);
        let res_cancel = handle
            .exec_bounded(
                "ls",
                "exec-node-05",
                handle.generation,
                Duration::from_secs(5),
                1024,
            )
            .await;
        assert_eq!(res_cancel, Err(SshExecError::Cancelled));

        // 4. Disconnected session fails immediately
        cancel.store(false, Ordering::SeqCst);
        handle.disconnect().await.unwrap();
        let res_disc = handle
            .exec_bounded(
                "ls",
                "exec-node-05",
                handle.generation,
                Duration::from_secs(5),
                1024,
            )
            .await;
        assert_eq!(res_disc, Err(SshExecError::SessionDisconnected));
    }

    #[tokio::test]
    async fn test_exec_bounded_timeout() {
        let (port, server_pubkey, _shutdown) = start_test_ssh_server("StrongP@ssword123!").await;
        let fingerprint = compute_public_key_fingerprint(&server_pubkey);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(
                &host_password_key("exec-node-timeout"),
                "StrongP@ssword123!",
            )
            .unwrap();

        let handler = SshTransportHandler::new(
            known_hosts,
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(4),
                retry_attempts: 1,
            },
        );

        let host = HostProfile {
            id: "exec-node-timeout".to_string(),
            name: "exec-node-timeout".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let cancel = Arc::new(AtomicBool::new(false));
        let _ = handler
            .connect(&host, "sess-timeout", &cancel, 1700000010)
            .await;
        let handle = handler.get_session_handle("sess-timeout").await.unwrap();

        // Enforce 0 millisecond timeout
        let res = handle
            .exec_bounded(
                "sleep 10",
                "exec-node-timeout",
                handle.generation,
                Duration::from_millis(0),
                1024,
            )
            .await;
        assert!(matches!(res, Err(SshExecError::Timeout(_))));
    }
}
