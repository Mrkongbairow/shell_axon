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
use super::port_forward::{relay_remote_forward_channel, RemoteForwardTable};
use crate::hosts::model::{AuthMethod, HostProfile, HostProtocol};
use crate::settings::secrets::{
    get_bound_host_password, host_passphrase_key, host_private_key_key, SecretStore,
};
use futures_util::future::{AbortHandle, AbortRegistration, Abortable};
use russh::keys::PublicKey;
use russh::keys::PublicKeyBase64;
use std::collections::{HashMap, HashSet};
use std::future::{pending, poll_fn, Future, Pending};
use std::io;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};
use tokio::time::Instant;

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
#[derive(Debug)]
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
    pub(crate) keepalive_timeout_signalled: Arc<AtomicBool>,
    /// Routes for `forwarded-tcpip` channels opened by the SSH server.
    pub(crate) remote_forwards: Arc<RemoteForwardTable>,
}

#[cfg(test)]
impl SshClientHandler {
    pub(crate) fn new_test_handler(
        host: String,
        port: u16,
        known_hosts: KnownHostsStore,
        now_utc: i64,
        verification_outcome: Arc<Mutex<Option<HostKeyVerificationResult>>>,
    ) -> Self {
        Self {
            host,
            port,
            known_hosts,
            now_utc,
            verification_outcome,
            keepalive_timeout_signalled: Arc::new(AtomicBool::new(false)),
            remote_forwards: Arc::new(RemoteForwardTable::new()),
        }
    }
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

    /// Accepts a server-opened `forwarded-tcpip` channel only when it matches a
    /// live remote-forward route bound to server loopback.
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<russh::client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        if connected_address == "127.0.0.1" {
            if let Ok(port) = u16::try_from(connected_port) {
                if let Some(route) = self.remote_forwards.get(port) {
                    tokio::spawn(async move {
                        relay_remote_forward_channel(channel, route).await;
                    });
                    return Ok(());
                }
            }
        }

        // No matching route, wrong bind address, or cancelled rule: close the
        // channel without dialling any local service.
        session.close(channel.id())
    }

    async fn disconnected(
        &mut self,
        reason: russh::client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        if let russh::client::DisconnectReason::Error(russh::Error::KeepaliveTimeout) = &reason {
            self.keepalive_timeout_signalled
                .store(true, Ordering::SeqCst);
        }
        match reason {
            russh::client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            russh::client::DisconnectReason::Error(e) => Err(e),
        }
    }
}

/// State of the private atomic SFTP channel acquisition gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtomicSftpGateState {
    Idle = 0,
    Opening = 1,
    Acquired = 2,
    Indeterminate = 3,
}

pub(crate) const GATE_IDLE: u8 = 0;
pub(crate) const GATE_OPENING: u8 = 1;
pub(crate) const GATE_ACQUIRED: u8 = 2;
pub(crate) const GATE_INDETERMINATE: u8 = 3;

/// Errors when attempting to transition the atomic SFTP acquisition gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AtomicGateError {
    #[error("atomic SFTP acquisition is busy (opening or currently active)")]
    Busy,
    #[error("atomic SFTP channel open outcome is indeterminate; reconnect required")]
    Indeterminate,
}

/// Shared per-handle gate governing atomic SFTP channel acquisition.
#[derive(Debug)]
pub(crate) struct AtomicSftpGate {
    state: std::sync::atomic::AtomicU8,
}

impl AtomicSftpGate {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::atomic::AtomicU8::new(GATE_IDLE),
        }
    }

    pub(crate) fn state(&self) -> AtomicSftpGateState {
        match self.state.load(std::sync::atomic::Ordering::SeqCst) {
            GATE_IDLE => AtomicSftpGateState::Idle,
            GATE_OPENING => AtomicSftpGateState::Opening,
            GATE_ACQUIRED => AtomicSftpGateState::Acquired,
            GATE_INDETERMINATE => AtomicSftpGateState::Indeterminate,
            _ => AtomicSftpGateState::Indeterminate,
        }
    }

    /// Attempts atomic CAS transition from Idle to Opening.
    pub(crate) fn try_start_opening(&self) -> Result<(), AtomicGateError> {
        match self.state.compare_exchange(
            GATE_IDLE,
            GATE_OPENING,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        ) {
            Ok(_) => Ok(()),
            Err(GATE_INDETERMINATE) => Err(AtomicGateError::Indeterminate),
            Err(_) => Err(AtomicGateError::Busy),
        }
    }

    /// Latches the gate permanently into Indeterminate state.
    pub(crate) fn mark_indeterminate(&self) {
        self.state
            .store(GATE_INDETERMINATE, std::sync::atomic::Ordering::SeqCst);
    }

    /// Releases Opening state back to Idle (e.g. pre-dispatch cancellation or explicit remote refusal).
    pub(crate) fn release_opening_to_idle(&self) -> Result<(), AtomicGateError> {
        self.state
            .compare_exchange(
                GATE_OPENING,
                GATE_IDLE,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .map(|_| ())
            .map_err(|actual| match actual {
                GATE_INDETERMINATE => AtomicGateError::Indeterminate,
                _ => AtomicGateError::Busy,
            })
    }

    /// Transitions Opening state to Acquired upon successful acquisition.
    pub(crate) fn mark_acquired(&self) -> Result<(), AtomicGateError> {
        self.state
            .compare_exchange(
                GATE_OPENING,
                GATE_ACQUIRED,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .map(|_| ())
            .map_err(|actual| match actual {
                GATE_INDETERMINATE => AtomicGateError::Indeterminate,
                _ => AtomicGateError::Busy,
            })
    }

    /// Releases Acquired state back to Idle when the acquired bundle is dropped cleanly.
    pub(crate) fn release_acquired(&self) -> Result<(), AtomicGateError> {
        self.state
            .compare_exchange(
                GATE_ACQUIRED,
                GATE_IDLE,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .map(|_| ())
            .map_err(|actual| match actual {
                GATE_INDETERMINATE => AtomicGateError::Indeterminate,
                _ => AtomicGateError::Busy,
            })
    }
}

/// Active authenticated SSH session holding a live protocol handle.
/// russh does not expose cancellation of an unconfirmed channel or forwarding
/// request. Wake its I/O and close the old connection when the outcome is unknown.
struct AbortableSshIo<S> {
    stream: Option<S>,
    closed: Abortable<Pending<()>>,
}

impl<S: Unpin> AbortableSshIo<S> {
    fn new(stream: S, registration: AbortRegistration) -> Self {
        Self {
            stream: Some(stream),
            closed: Abortable::new(pending(), registration),
        }
    }

    fn stream(&mut self, cx: &mut Context<'_>) -> io::Result<Pin<&mut S>> {
        if Pin::new(&mut self.closed).poll(cx).is_ready() {
            self.stream.take();
        }
        self.stream
            .as_mut()
            .map(Pin::new)
            .ok_or_else(|| io::Error::from(io::ErrorKind::ConnectionAborted))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AbortableSshIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream(cx)?.poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AbortableSshIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.stream(cx)?.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream(cx)?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream(cx)?.poll_shutdown(cx)
    }
}

pub(crate) const FORWARD_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SSH_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(1);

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
    abort_io: AbortHandle,
    pub(crate) atomic_sftp_gate: Arc<AtomicSftpGate>,
    pub(crate) keepalive_timeout_signalled: Arc<AtomicBool>,
    /// Shared with the client handler; maps server-side listen ports to loopback targets.
    pub(crate) remote_forwards: Arc<RemoteForwardTable>,
}

struct PendingForwardRequest<'a> {
    session: &'a SshSessionHandle,
    polled: bool,
}

impl Drop for PendingForwardRequest<'_> {
    fn drop(&mut self) {
        if self.polled {
            self.session.abort_transport();
        }
    }
}

impl SshSessionHandle {
    /// Returns the authoritative endpoint ("host:port") bound at connection creation.
    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Returns a reference to the shared atomic SFTP acquisition gate.
    pub(crate) fn atomic_sftp_gate(&self) -> &Arc<AtomicSftpGate> {
        &self.atomic_sftp_gate
    }

    /// Checks if this session has received a positive keepalive timeout signal.
    #[allow(dead_code)]
    pub(crate) fn is_keepalive_timeout_signalled(&self) -> bool {
        self.keepalive_timeout_signalled.load(Ordering::SeqCst)
    }

    /// Returns a clone of the positive keepalive timeout signal.
    pub(crate) fn keepalive_timeout_signal(&self) -> Arc<AtomicBool> {
        self.keepalive_timeout_signalled.clone()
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

    /// Opens a channel within a shared deadline, including waiting for the handle.
    pub(crate) async fn open_direct_tcpip_until(
        &self,
        target_host: &str,
        target_port: u32,
        originator_host: &str,
        originator_port: u32,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Result<russh::Channel<russh::client::Msg>, TransportError> {
        let client = self.lock_forward_client(deadline, stop).await?;
        self.await_forward_reply(
            deadline,
            stop,
            "打开端口转发通道",
            client.channel_open_direct_tcpip(
                target_host,
                target_port,
                originator_host,
                originator_port,
            ),
        )
        .await
    }

    /// Asks the SSH server to listen on its loopback and forward back to us.
    ///
    /// The bind address is fixed at `127.0.0.1`; callers cannot choose a wider
    /// bind. A server denial is returned as an error and no route is published
    /// by the caller.
    pub(crate) async fn request_remote_forward(
        &self,
        port: u16,
        stop: &AtomicBool,
    ) -> Result<(), TransportError> {
        let deadline = Instant::now() + FORWARD_REQUEST_TIMEOUT;
        let client = self.lock_forward_client(deadline, stop).await?;
        self.await_forward_reply(
            deadline,
            stop,
            "请求远程端口转发",
            client.tcpip_forward("127.0.0.1", u32::from(port)),
        )
        .await
        .map(|_| ())
    }

    /// Removes a confirmed remote listener. Close the session if it cannot
    /// confirm removal, so a subsequent rule cannot inherit the old listener.
    pub(crate) async fn cancel_remote_forward(&self, port: u16) -> Result<(), TransportError> {
        let result = async {
            let deadline = Instant::now() + FORWARD_REQUEST_TIMEOUT;
            let client = self
                .lock_forward_client(deadline, &self.cancel_token)
                .await?;
            self.await_forward_reply(
                deadline,
                &self.cancel_token,
                "取消远程端口转发",
                client.cancel_tcpip_forward("127.0.0.1", u32::from(port)),
            )
            .await
        }
        .await;
        if result.is_err() {
            self.abort_transport();
        }
        result
    }

    fn forward_stopped(&self, stop: &AtomicBool) -> bool {
        stop.load(Ordering::SeqCst)
            || self.cancel_token.load(Ordering::SeqCst)
            || self.is_disconnected()
    }

    async fn wait_for_forward_stop(&self, stop: &AtomicBool) {
        while !self.forward_stopped(stop) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn check_forward_request(
        &self,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Result<(), TransportError> {
        if self.forward_stopped(stop) {
            return Err(TransportError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(TransportError::ConnectionTimeout(
                self.host.clone(),
                self.port,
            ));
        }
        Ok(())
    }

    async fn lock_forward_client(
        &self,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> Result<AsyncMutexGuard<'_, russh::client::Handle<SshClientHandler>>, TransportError> {
        self.check_forward_request(deadline, stop)?;
        tokio::select! {
            biased;
            _ = self.wait_for_forward_stop(stop) => Err(TransportError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(TransportError::ConnectionTimeout(self.host.clone(), self.port)),
            client = self.lock_client() => Ok(client),
        }
    }

    async fn await_forward_reply<T>(
        &self,
        deadline: Instant,
        stop: &AtomicBool,
        action: &str,
        request: impl Future<Output = Result<T, russh::Error>>,
    ) -> Result<T, TransportError> {
        let mut pending_request = PendingForwardRequest {
            session: self,
            polled: false,
        };
        let mut request = pin!(request);
        let result = tokio::select! {
            biased;
            _ = self.wait_for_forward_stop(stop) => Err(TransportError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(TransportError::ConnectionTimeout(self.host.clone(), self.port)),
            result = poll_fn(|cx| {
                self.check_forward_request(deadline, stop)?;
                pending_request.polled = true;
                request.as_mut().poll(cx).map(Ok)
            }) => result,
        };
        match result {
            Ok(reply) => {
                pending_request.polled = false;
                reply.map_err(|error| {
                    TransportError::ProtocolError(format!("{action}失败: {error}"))
                })
            }
            Err(error) if pending_request.polled => Err(TransportError::ProtocolError(format!(
                "{action}的结果无法确认 ({error})，SSH 会话已关闭，请重新连接"
            ))),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn abort_transport(&self) {
        self.disconnected.store(true, Ordering::SeqCst);
        self.cancel_token.store(true, Ordering::SeqCst);
        self.abort_io.abort();
    }

    /// Explicitly disconnects and closes the SSH transport once.
    pub async fn disconnect(&self) -> Result<(), TransportError> {
        self.cancel_token.store(true, Ordering::SeqCst);
        if !self.disconnected.swap(true, Ordering::SeqCst) {
            let result = tokio::time::timeout(SSH_DISCONNECT_TIMEOUT, async {
                let client = self.lock_client().await;
                client
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        "Disconnected by user",
                        "en",
                    )
                    .await
            })
            .await;
            if !matches!(result, Ok(Ok(()))) {
                self.abort_transport();
            }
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

enum SshDial {
    Tcp(tokio::net::TcpStream),
    Jump(russh::ChannelStream<russh::client::Msg>),
}

/// Manages native SSH transport connections, real protocol handshakes, and session handles.
pub struct SshTransportHandler {
    known_hosts: KnownHostsStore,
    secret_store: Arc<dyn SecretStore>,
    config: TransportConfig,
    active_handles: Arc<AsyncMutex<HashMap<String, Arc<SshSessionHandle>>>>,
    session_generations: Arc<AsyncMutex<HashMap<String, u64>>>,
    /// Target session id -> jump session id. The jump session stays up so the
    /// direct-tcpip channel carrying the target SSH connection stays open.
    jump_upstreams: Arc<AsyncMutex<HashMap<String, String>>>,
    #[cfg(test)]
    pub(crate) test_agent_connector: Option<crate::session::agent::TestAgentConnector>,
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
            jump_upstreams: Arc::new(AsyncMutex::new(HashMap::new())),
            #[cfg(test)]
            test_agent_connector: None,
        }
    }

    #[cfg(test)]
    pub fn with_test_agent_connector(
        mut self,
        connector: crate::session::agent::TestAgentConnector,
    ) -> Self {
        self.test_agent_connector = Some(connector);
        self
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
        self.connect_real_host(
            host,
            session_id,
            cancel_token,
            generation,
            now_utc,
            None,
            None,
        )
        .await
    }

    /// Connects `host` through an already described SSH jump host.
    pub async fn connect_with_jump(
        &self,
        host: &HostProfile,
        jump: Option<&HostProfile>,
        session_id: &str,
        cancel_token: &Arc<AtomicBool>,
        now_utc: i64,
    ) -> ConnectionAttemptOutcome {
        match jump {
            Some(jump) => {
                self.connect_with_chain(
                    host,
                    std::slice::from_ref(jump),
                    session_id,
                    cancel_token,
                    now_utc,
                )
                .await
            }
            None => self.connect(host, session_id, cancel_token, now_utc).await,
        }
    }

    /// Connects `host` through a chain of SSH jump hosts, nearest hop first.
    ///
    /// Every hop is connected with its own credentials and host-key check. Each
    /// hop's `direct-tcpip` channel carries the next hop's SSH handshake; the
    /// target's handshake runs over the last hop's channel. Any failure tears
    /// down every upstream session opened for this attempt.
    pub async fn connect_with_chain(
        &self,
        host: &HostProfile,
        chain: &[HostProfile],
        session_id: &str,
        cancel_token: &Arc<AtomicBool>,
        now_utc: i64,
    ) -> ConnectionAttemptOutcome {
        if chain.is_empty() {
            return self.connect(host, session_id, cancel_token, now_utc).await;
        }
        if chain.len() > crate::hosts::jump::MAX_JUMP_HOPS {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::ProtocolError(format!(
                    "跳板机链最多支持 {} 级",
                    crate::hosts::jump::MAX_JUMP_HOPS
                )),
            };
        }
        let mut seen = HashSet::new();
        seen.insert(host.id.as_str());
        for hop in chain {
            if let Err(message) = crate::hosts::jump::validate_jump_choice(host, hop) {
                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::ProtocolError(message),
                };
            }
            if !seen.insert(hop.id.as_str()) {
                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::ProtocolError(
                        "跳板机链存在重复主机或循环引用".to_string(),
                    ),
                };
            }
        }
        if cancel_token.load(Ordering::SeqCst) {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::Cancelled,
            };
        }
        if host.protocol != HostProtocol::Ssh {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::ProtocolError(format!(
                    "{} 真实传输尚未接入；当前生产连接仅支持 SSH",
                    host.protocol.as_str()
                )),
            };
        }

        let mut upstream_handle: Option<Arc<SshSessionHandle>> = None;
        let mut upstream_session_id: Option<String> = None;
        let mut connected_ids: Vec<String> = Vec::new();
        let mut via_parts: Vec<String> = Vec::new();

        for (reverse_index, hop) in chain.iter().rev().enumerate() {
            let hop_session_id = if chain.len() == 1 {
                format!("{session_id}#jump")
            } else {
                format!("{session_id}#jump-{}", reverse_index + 1)
            };
            let hop_via = (!via_parts.is_empty()).then(|| via_parts.join(" → "));

            let outcome = if let Some(parent) = &upstream_handle {
                let channel = match parent
                    .open_direct_tcpip_until(
                        hop.host.trim(),
                        u32::from(hop.port),
                        "127.0.0.1",
                        0,
                        Instant::now() + self.config.timeout,
                        cancel_token,
                    )
                    .await
                {
                    Ok(channel) => channel,
                    Err(error) => {
                        self.cleanup_chain_sessions(&connected_ids).await;
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::ProtocolError(format!(
                                "跳板机 {} 通道打开失败: {error}",
                                hop.name
                            )),
                        };
                    }
                };
                let (generation, old_handle) = {
                    let mut gens = self.session_generations.lock().await;
                    let next_gen = gens.get(&hop_session_id).copied().unwrap_or(0) + 1;
                    gens.insert(hop_session_id.clone(), next_gen);
                    let mut handles = self.active_handles.lock().await;
                    (next_gen, handles.remove(&hop_session_id))
                };
                if let Some(old_handle) = old_handle {
                    let _ = old_handle.disconnect().await;
                }
                self.connect_real_host(
                    hop,
                    &hop_session_id,
                    cancel_token,
                    generation,
                    now_utc,
                    Some(channel.into_stream()),
                    hop_via,
                )
                .await
            } else {
                self.connect(hop, &hop_session_id, cancel_token, now_utc)
                    .await
            };

            match outcome {
                ConnectionAttemptOutcome::Connected { .. } => {}
                ConnectionAttemptOutcome::FirstTrustRequired {
                    host: jump_host,
                    port,
                    ..
                } => {
                    self.cleanup_chain_sessions(&connected_ids).await;
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::ProtocolError(format!(
                            "跳板机 {jump_host}:{port} 的主机密钥尚未确认。请先直接连接该跳板机并确认指纹，再连接目标。"
                        )),
                    };
                }
                ConnectionAttemptOutcome::Failed { error } => {
                    self.cleanup_chain_sessions(&connected_ids).await;
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::ProtocolError(format!(
                            "跳板机 {} 连接失败: {error}",
                            hop.name
                        )),
                    };
                }
            }

            let handle = match self.get_session_handle(&hop_session_id).await {
                Some(handle) => handle,
                None => {
                    self.cleanup_chain_sessions(&connected_ids).await;
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::ProtocolError("跳板机会话没有保留下来".to_string()),
                    };
                }
            };
            if let Some(parent_id) = &upstream_session_id {
                self.jump_upstreams
                    .lock()
                    .await
                    .insert(hop_session_id.clone(), parent_id.clone());
            }
            connected_ids.push(hop_session_id.clone());
            via_parts.push(format!("{} ({}:{})", hop.name, hop.host, hop.port));
            upstream_handle = Some(handle);
            upstream_session_id = Some(hop_session_id);
        }

        let Some(parent) = upstream_handle else {
            return ConnectionAttemptOutcome::Failed {
                error: TransportError::ProtocolError("跳板机链为空".to_string()),
            };
        };
        let channel = match parent
            .open_direct_tcpip_until(
                host.host.trim(),
                u32::from(host.port),
                "127.0.0.1",
                0,
                Instant::now() + self.config.timeout,
                cancel_token,
            )
            .await
        {
            Ok(channel) => channel,
            Err(error) => {
                self.cleanup_chain_sessions(&connected_ids).await;
                return ConnectionAttemptOutcome::Failed { error };
            }
        };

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

        let via = via_parts.join(" → ");
        let outcome = self
            .connect_real_host(
                host,
                session_id,
                cancel_token,
                generation,
                now_utc,
                Some(channel.into_stream()),
                Some(via),
            )
            .await;
        if matches!(outcome, ConnectionAttemptOutcome::Connected { .. }) {
            if let Some(last_hop_id) = upstream_session_id {
                self.jump_upstreams
                    .lock()
                    .await
                    .insert(session_id.to_string(), last_hop_id);
            }
        } else {
            self.cleanup_chain_sessions(&connected_ids).await;
        }
        outcome
    }

    async fn cleanup_chain_sessions(&self, ids: &[String]) {
        for id in ids.iter().rev() {
            let _ = self.disconnect_session(id).await;
        }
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

    #[allow(clippy::too_many_arguments)]
    async fn connect_real_host(
        &self,
        host: &HostProfile,
        session_id: &str,
        cancel_token: &Arc<AtomicBool>,
        generation: u64,
        now_utc: i64,
        dial_override: Option<russh::ChannelStream<russh::client::Msg>>,
        via_jump: Option<String>,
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
                match get_bound_host_password(self.secret_store.as_ref(), host) {
                    Ok(Some(pwd)) if !pwd.is_empty() => (Some(pwd), None),
                    Ok(_) => {
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::AuthenticationFailed {
                                method: "password".to_string(),
                                detail:
                                    "本地凭据保管库中未找到密码，请为当前连接重新输入并保存密码"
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
                #[cfg(not(windows))]
                {
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::UnsupportedAuthMethod(
                            "SSH Agent 认证当前仅在 Windows 平台受支持 (命名管道 \\\\.\\pipe\\openssh-ssh-agent)".to_string(),
                        ),
                    };
                }
                #[cfg(windows)]
                {
                    // In Step 2, do NOT open the pipe or contact the agent:
                    // TOFU and host key verification (Step 5) must precede opening/signing with Agent.
                    (None, None)
                }
            }
        };

        // 3. Reach the target. A jump supplies an already opened direct-tcpip stream.
        // Direct connections still resolve DNS and open TCP themselves.
        let dialed = if let Some(stream) = dial_override {
            SshDial::Jump(stream)
        } else {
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
            SshDial::Tcp(tcp_stream)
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
        let keepalive_timeout_signalled = Arc::new(AtomicBool::new(false));
        let remote_forwards = Arc::new(RemoteForwardTable::new());
        let handler = SshClientHandler {
            host: host.host.clone(),
            port: host.port,
            known_hosts: self.known_hosts.clone(),
            now_utc,
            verification_outcome: outcome_holder.clone(),
            keepalive_timeout_signalled: keepalive_timeout_signalled.clone(),
            remote_forwards: remote_forwards.clone(),
        };

        let client_config = Arc::new(build_russh_client_config());
        let (abort_io, registration) = AbortHandle::new_pair();

        let connect_result = tokio::time::timeout(self.config.timeout, async move {
            match dialed {
                SshDial::Tcp(stream) => {
                    russh::client::connect_stream(
                        client_config,
                        AbortableSshIo::new(stream, registration),
                        handler,
                    )
                    .await
                }
                SshDial::Jump(stream) => {
                    russh::client::connect_stream(
                        client_config,
                        AbortableSshIo::new(stream, registration),
                        handler,
                    )
                    .await
                }
            }
        })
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
        } else if let Some(priv_key) = private_key_opt {
            // 0.60.3 起 `authenticate_publickey` 要求 `PrivateKeyWithHashAlg`；
            // 对 RSA 密钥必须显式协商 sha2 哈希（0.45 的 `Arc<KeyPair>` 内部自动完成），
            // 否则会退回已被现代服务端拒绝的 ssh-rsa(SHA-1)。非 RSA 密钥忽略该参数。
            let hash_alg = client_handle
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(priv_key), hash_alg);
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
        } else if host.auth_method == AuthMethod::Agent {
            // 1. Establish single Agent-phase deadline after trusted SSH handshake
            let agent_deadline = tokio::time::Instant::now() + self.config.timeout;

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

            // 2. Prepare agent keys (connect agent + request identities under deadline & cancellation)
            let (mut agent_signer, ordinary_keys) = match crate::session::agent::prepare_agent_keys(
                agent_deadline,
                cancel_token,
                &self.session_generations,
                session_id,
                generation,
                #[cfg(test)]
                self.test_agent_connector.as_ref(),
            )
            .await
            {
                Ok(pair) => pair,
                Err(error) => {
                    let _ = client_handle
                        .disconnect(
                            russh::Disconnect::ByApplication,
                            "Agent prepare failed",
                            "en",
                        )
                        .await;
                    return ConnectionAttemptOutcome::Failed { error };
                }
            };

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

            // 3. Explicit RSA Decision
            let has_rsa = ordinary_keys
                .iter()
                .any(|(k, _)| matches!(k.algorithm(), russh::keys::ssh_key::Algorithm::Rsa { .. }));

            enum RsaNegotiationOutcome {
                Supported(russh::keys::ssh_key::HashAlg),
                LegacyOnly,
                NegotiationError(String),
                ExtensionAbsentProbeSha256,
            }

            let rsa_outcome = if has_rsa {
                let rsa_negotiation_fut = client_handle.best_supported_rsa_hash();
                let rsa_res = tokio::select! {
                    res = rsa_negotiation_fut => res,
                    abort = crate::session::agent::watch_cancel_or_stale_or_deadline(
                        cancel_token,
                        &self.session_generations,
                        session_id,
                        generation,
                        agent_deadline,
                    ) => {
                        let _ = client_handle
                            .disconnect(russh::Disconnect::ByApplication, "Abort", "en")
                            .await;
                        match abort {
                            crate::session::agent::AbortReason::Cancelled
                            | crate::session::agent::AbortReason::StaleGeneration => {
                                return ConnectionAttemptOutcome::Failed {
                                    error: TransportError::Cancelled,
                                };
                            }
                            crate::session::agent::AbortReason::DeadlineExceeded => {
                                return ConnectionAttemptOutcome::Failed {
                                    error: TransportError::AuthenticationFailed {
                                        method: "agent".to_string(),
                                        detail: "SSH Agent RSA 算法协商超时".to_string(),
                                    },
                                };
                            }
                        }
                    }
                };

                match rsa_res {
                    Ok(Some(Some(hash_alg))) => RsaNegotiationOutcome::Supported(hash_alg),
                    Ok(Some(None)) => RsaNegotiationOutcome::LegacyOnly,
                    Ok(None) => RsaNegotiationOutcome::ExtensionAbsentProbeSha256,
                    Err(e) => RsaNegotiationOutcome::NegotiationError(e.to_string()),
                }
            } else {
                RsaNegotiationOutcome::ExtensionAbsentProbeSha256
            };

            let mut agent_auth_success = false;
            let mut rejected_keys = 0usize;
            let mut skipped_rsa_count = 0usize;
            let mut last_rsa_rejection_reason: Option<String> = None;

            let total_to_attempt = ordinary_keys
                .len()
                .min(crate::session::agent::MAX_AGENT_IDENTITIES_ATTEMPT);

            for (idx, (key, comment)) in
                ordinary_keys.into_iter().take(total_to_attempt).enumerate()
            {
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

                if tokio::time::Instant::now() >= agent_deadline {
                    let _ = client_handle
                        .disconnect(russh::Disconnect::ByApplication, "Timeout", "en")
                        .await;
                    return ConnectionAttemptOutcome::Failed {
                        error: TransportError::AuthenticationFailed {
                            method: "agent".to_string(),
                            detail: format!(
                                "SSH Agent 认证阶段超时 (身份 [{}/{}] {})",
                                idx + 1,
                                total_to_attempt,
                                comment
                            ),
                        },
                    };
                }

                let is_rsa = matches!(key.algorithm(), russh::keys::ssh_key::Algorithm::Rsa { .. });

                let hash_alg = if is_rsa {
                    match &rsa_outcome {
                        RsaNegotiationOutcome::Supported(alg) => Some(*alg),
                        RsaNegotiationOutcome::ExtensionAbsentProbeSha256 => {
                            Some(russh::keys::ssh_key::HashAlg::Sha256)
                        }
                        RsaNegotiationOutcome::LegacyOnly => {
                            skipped_rsa_count += 1;
                            last_rsa_rejection_reason = Some(
                                "远端服务器仅支持已被废弃的 SHA-1 RSA 算法 (ssh-rsa)，拒绝使用不安全的 SHA-1 进行 Agent 签名".to_string(),
                            );
                            continue;
                        }
                        RsaNegotiationOutcome::NegotiationError(err) => {
                            skipped_rsa_count += 1;
                            last_rsa_rejection_reason =
                                Some(format!("RSA 签名算法协商失败: {}", err));
                            continue;
                        }
                    }
                } else {
                    None
                };

                let auth_fut = client_handle.authenticate_publickey_with(
                    &host.username,
                    key,
                    hash_alg,
                    &mut agent_signer,
                );

                let auth_res = tokio::select! {
                    res = auth_fut => res,
                    abort = crate::session::agent::watch_cancel_or_stale_or_deadline(
                        cancel_token,
                        &self.session_generations,
                        session_id,
                        generation,
                        agent_deadline,
                    ) => {
                        let _ = client_handle
                            .disconnect(russh::Disconnect::ByApplication, "Abort", "en")
                            .await;
                        match abort {
                            crate::session::agent::AbortReason::Cancelled
                            | crate::session::agent::AbortReason::StaleGeneration => {
                                return ConnectionAttemptOutcome::Failed {
                                    error: TransportError::Cancelled,
                                };
                            }
                            crate::session::agent::AbortReason::DeadlineExceeded => {
                                return ConnectionAttemptOutcome::Failed {
                                    error: TransportError::AuthenticationFailed {
                                        method: "agent".to_string(),
                                        detail: format!(
                                            "SSH Agent 签名认证超时 (身份 [{}/{}] {})",
                                            idx + 1,
                                            total_to_attempt,
                                            comment
                                        ),
                                    },
                                };
                            }
                        }
                    }
                };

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

                match auth_res {
                    Ok(russh::client::AuthResult::Success) => {
                        agent_auth_success = true;
                        break;
                    }
                    Ok(russh::client::AuthResult::Failure { .. }) => {
                        rejected_keys += 1;
                    }
                    Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure)) => {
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
                        let _ = client_handle
                            .disconnect(russh::Disconnect::ByApplication, "Agent failure", "en")
                            .await;
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::AuthenticationFailed {
                                method: "agent".to_string(),
                                detail: format!(
                                    "SSH Agent 拒绝为公钥签名 (身份 [{}/{}] {})",
                                    idx + 1,
                                    total_to_attempt,
                                    comment
                                ),
                            },
                        };
                    }
                    Err(russh::AgentAuthError::Key(russh::keys::Error::AgentProtocolError)) => {
                        let _ = client_handle
                            .disconnect(russh::Disconnect::ByApplication, "Protocol error", "en")
                            .await;
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::ProtocolError(
                                "SSH Agent 签名响应协议格式错误或数据帧异常".to_string(),
                            ),
                        };
                    }
                    Err(e) => {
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
                        let _ = client_handle
                            .disconnect(russh::Disconnect::ByApplication, "Auth error", "en")
                            .await;
                        return ConnectionAttemptOutcome::Failed {
                            error: TransportError::AuthenticationFailed {
                                method: "agent".to_string(),
                                detail: format!("SSH Agent 签名阶段发生协议错误: {}", e),
                            },
                        };
                    }
                }
            }

            if agent_auth_success {
                russh::client::AuthResult::Success
            } else {
                let _ = client_handle
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        "All keys rejected or skipped",
                        "en",
                    )
                    .await;

                let detail = if skipped_rsa_count > 0 && rejected_keys == 0 {
                    last_rsa_rejection_reason.unwrap_or_else(|| {
                        "SSH Agent 中的 RSA 身份不被远端服务器支持 (拒绝使用不安全的 SHA-1)"
                            .to_string()
                    })
                } else {
                    format!(
                        "远端服务器拒绝了 SSH Agent 提供的所有公钥身份认证 (共尝试 {} 个公钥{})",
                        rejected_keys,
                        if skipped_rsa_count > 0 {
                            format!("，跳过 {} 个不受支持的 RSA 密钥", skipped_rsa_count)
                        } else {
                            String::new()
                        }
                    )
                };

                return ConnectionAttemptOutcome::Failed {
                    error: TransportError::AuthenticationFailed {
                        method: "agent".to_string(),
                        detail,
                    },
                };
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
            abort_io,
            atomic_sftp_gate: Arc::new(AtomicSftpGate::new()),
            keepalive_timeout_signalled,
            remote_forwards,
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
        if let Some(via) = via_jump.as_ref() {
            lines.push(TerminalLine {
                line_type: TerminalLineType::System,
                content: format!("经由跳板机 {via} 的 direct-tcpip 转发；目标主机密钥单独校验"),
                timestamp_utc: now_utc,
            });
        }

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

    /// Drops one session handle without following a jump upstream.
    async fn disconnect_retained(&self, session_id: &str) -> bool {
        let handle_opt = {
            let mut gens = self.session_generations.lock().await;
            let next_gen = gens.get(session_id).copied().unwrap_or(0) + 1;
            gens.insert(session_id.to_string(), next_gen);
            let mut lock = self.active_handles.lock().await;
            lock.remove(session_id)
        };
        if let Some(handle) = handle_opt {
            let _ = handle.disconnect().await;
            true
        } else {
            false
        }
    }

    /// Explicitly disconnects an active session handle and closes transport.
    pub async fn disconnect_session(&self, session_id: &str) -> Result<bool, String> {
        let removed = self.disconnect_retained(session_id).await;
        self.disconnect_upstream_chain(session_id).await;
        Ok(removed)
    }

    /// Tears down every upstream hop recorded for a session, nearest to farthest.
    async fn disconnect_upstream_chain(&self, session_id: &str) {
        let mut visited = HashSet::new();
        visited.insert(session_id.to_string());
        let mut next = self.jump_upstreams.lock().await.remove(session_id);
        while let Some(jump_id) = next {
            if !visited.insert(jump_id.clone()) {
                break;
            }
            let _ = self.disconnect_retained(&jump_id).await;
            next = self.jump_upstreams.lock().await.remove(&jump_id);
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
            self.disconnect_upstream_chain(session_id).await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[cfg(test)]
    pub(crate) async fn insert_test_session_handle(
        &self,
        session_id: &str,
        generation: u64,
        handle: Arc<SshSessionHandle>,
    ) {
        let mut gens = self.session_generations.lock().await;
        gens.insert(session_id.to_string(), generation);
        let mut handles = self.active_handles.lock().await;
        handles.insert(session_id.to_string(), handle);
    }

    #[cfg(test)]
    pub(crate) async fn lock_active_handles_for_test(
        &self,
    ) -> tokio::sync::MutexGuard<'_, std::collections::HashMap<String, Arc<SshSessionHandle>>> {
        self.active_handles.lock().await
    }
}

/// Constructs the production russh client configuration with keepalive probes
/// to prevent silent 300-second idle disconnects while bounding dead-peer detection.
fn build_russh_client_config() -> russh::client::Config {
    russh::client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        ..Default::default()
    }
}

#[cfg(test)]
mod idle_liveness_tests;

#[cfg(test)]
mod disconnect_cause_tests;

#[cfg(test)]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
impl SshSessionHandle {
    pub(crate) fn new_test_handle(
        session_id: String,
        host_id: String,
        host: String,
        port: u16,
        client_handle: Arc<AsyncMutex<russh::client::Handle<SshClientHandler>>>,
        cancel_token: Arc<AtomicBool>,
        generation: u64,
        connected_at_utc: i64,
        disconnected: Arc<AtomicBool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            session_id,
            host_id,
            host,
            port,
            client_handle,
            cancel_token,
            generation,
            connected_at_utc,
            disconnected,
            abort_io: AbortHandle::new_pair().0,
            atomic_sftp_gate: Arc::new(AtomicSftpGate::new()),
            keepalive_timeout_signalled: Arc::new(AtomicBool::new(false)),
            remote_forwards: Arc::new(RemoteForwardTable::new()),
        })
    }

    pub(crate) fn new_test_handle_with_cause(
        session_id: String,
        host_id: String,
        host: String,
        port: u16,
        client_handle: Arc<AsyncMutex<russh::client::Handle<SshClientHandler>>>,
        cancel_token: Arc<AtomicBool>,
        generation: u64,
        connected_at_utc: i64,
        disconnected: Arc<AtomicBool>,
        keepalive_timeout_signalled: Arc<AtomicBool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            session_id,
            host_id,
            host,
            port,
            client_handle,
            cancel_token,
            generation,
            connected_at_utc,
            disconnected,
            abort_io: AbortHandle::new_pair().0,
            atomic_sftp_gate: Arc::new(AtomicSftpGate::new()),
            keepalive_timeout_signalled,
            remote_forwards: Arc::new(RemoteForwardTable::new()),
        })
    }
}

#[cfg(test)]
mod jump_positive_tests;

#[cfg(test)]
pub mod tests {
    #![allow(
        clippy::field_reassign_with_default,
        clippy::too_many_arguments,
        clippy::type_complexity
    )]

    use super::*;
    use crate::hosts::model::HostProtocol;
    use crate::settings::secrets::InMemorySecretStore;
    use std::sync::atomic::AtomicUsize;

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
        pub pubkey_validator: Option<Arc<dyn Fn(&PublicKey) -> bool + Send + Sync>>,
        pub auth_reached: Option<Arc<tokio::sync::Notify>>,
        pub auth_pause: Option<Arc<tokio::sync::Notify>>,
        pub auth_delay: Option<Duration>,
        /// Server-side listeners created by `tcpip_forward`, keyed by port.
        pub forwarded_listeners: Arc<Mutex<HashMap<u32, tokio::task::JoinHandle<()>>>>,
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
            public_key: &PublicKey,
        ) -> Result<russh::server::Auth, Self::Error> {
            if let Some(ref reached) = self.auth_reached {
                reached.notify_one();
            }
            if let Some(ref pause) = self.auth_pause {
                pause.notified().await;
            }
            if let Some(delay) = self.auth_delay {
                tokio::time::sleep(delay).await;
            }
            if let Some(ref validator) = self.pubkey_validator {
                if validator(public_key) {
                    Ok(russh::server::Auth::Accept)
                } else {
                    Ok(russh::server::Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    })
                }
            } else {
                Ok(russh::server::Auth::Accept)
            }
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
            channel: russh::Channel<russh::server::Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            _session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            let target = format!("{host_to_connect}:{port_to_connect}");
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                let mut stream = match tokio::net::TcpStream::connect(&target).await {
                    Ok(stream) => stream,
                    Err(_) => {
                        let _ = channel.eof().await;
                        return;
                    }
                };
                let _ = stream.set_nodelay(true);
                let mut channel = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut channel, &mut stream).await;
            });
            Ok(true)
        }

        /// Serves remote forwarding: bind the requested loopback port and open a
        /// `forwarded-tcpip` channel back to the client for each connection.
        async fn tcpip_forward(
            &mut self,
            address: &str,
            port: &mut u32,
            session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            if address != "127.0.0.1" {
                return Ok(false);
            }

            let requested_port = match u16::try_from(*port) {
                Ok(port) => port,
                Err(_) => return Ok(false),
            };
            let listener = match tokio::net::TcpListener::bind(("127.0.0.1", requested_port)).await
            {
                Ok(listener) => listener,
                Err(_) => return Ok(false),
            };
            let actual_port = match listener.local_addr() {
                Ok(addr) => addr.port(),
                Err(_) => return Ok(false),
            };
            *port = u32::from(actual_port);

            let handle = session.handle();
            let connected_address = address.to_string();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, peer)) = listener.accept().await else {
                        break;
                    };
                    let handle = handle.clone();
                    let address = connected_address.clone();
                    tokio::spawn(async move {
                        let channel = match handle
                            .channel_open_forwarded_tcpip(
                                address,
                                u32::from(actual_port),
                                peer.ip().to_string(),
                                u32::from(peer.port()),
                            )
                            .await
                        {
                            Ok(channel) => channel,
                            Err(_) => return,
                        };
                        let mut channel = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut channel, &mut stream).await;
                    });
                }
            });

            if let Some(previous) = self
                .forwarded_listeners
                .lock()
                .unwrap()
                .insert(u32::from(actual_port), task)
            {
                previous.abort();
            }
            Ok(true)
        }

        async fn cancel_tcpip_forward(
            &mut self,
            address: &str,
            port: u32,
            _session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            if address != "127.0.0.1" {
                return Ok(false);
            }
            match self.forwarded_listeners.lock().unwrap().remove(&port) {
                Some(task) => {
                    task.abort();
                    Ok(true)
                }
                None => Ok(false),
            }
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
                                pubkey_validator: None,
                                auth_pause: None,
                                auth_reached: None,
                                auth_delay: None,
                                forwarded_listeners: Arc::new(Mutex::new(HashMap::new())),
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

    pub async fn start_test_ssh_server_with_pubkey_validator(
        password: &str,
        pubkey_validator: Arc<dyn Fn(&PublicKey) -> bool + Send + Sync>,
    ) -> (u16, PublicKey, tokio::sync::oneshot::Sender<()>) {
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
        let validator_clone = pubkey_validator.clone();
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
                                exec_responder: None,
                                pubkey_validator: Some(validator_clone.clone()),
                                auth_pause: None,
                                auth_reached: None,
                                auth_delay: None,
                                forwarded_listeners: Arc::new(Mutex::new(HashMap::new())),
                            };
                            tokio::spawn(async move {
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

        (port, public_key, shutdown_tx)
    }

    /// Owned mock SSH server fixture with full task tracking and guaranteed stop completion.
    #[derive(Clone)]
    pub struct OwnedMockSshServer {
        pub port: u16,
        pub public_key: PublicKey,
        shutdown_tx: tokio::sync::broadcast::Sender<()>,
        server_task: Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
        session_tasks: Arc<tokio::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
        session_handles: Arc<tokio::sync::Mutex<Vec<russh::server::Handle>>>,
    }

    impl OwnedMockSshServer {
        pub async fn start(
            password: &str,
            pubkey_validator: Option<Arc<dyn Fn(&PublicKey) -> bool + Send + Sync>>,
            preferred_keys: Option<&'static [russh::keys::ssh_key::Algorithm]>,
            auth_pause: Option<Arc<tokio::sync::Notify>>,
        ) -> Self {
            Self::start_custom(
                password,
                pubkey_validator,
                preferred_keys,
                None,
                auth_pause,
                None,
            )
            .await
        }

        pub async fn start_custom(
            password: &str,
            pubkey_validator: Option<Arc<dyn Fn(&PublicKey) -> bool + Send + Sync>>,
            preferred_keys: Option<&'static [russh::keys::ssh_key::Algorithm]>,
            auth_reached: Option<Arc<tokio::sync::Notify>>,
            auth_pause: Option<Arc<tokio::sync::Notify>>,
            auth_delay: Option<Duration>,
        ) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();

            let mut rng = ssh_key::rand_core::OsRng;
            let sk_priv =
                ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
            let openssh_str = sk_priv.to_openssh(ssh_key::LineEnding::LF).unwrap();
            let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None).unwrap();
            let public_key = keypair.public_key().clone();

            let mut server_config = russh::server::Config {
                auth_rejection_time: Duration::from_millis(10),
                keys: vec![keypair],
                ..Default::default()
            };
            if let Some(pref) = preferred_keys {
                server_config.preferred.key = std::borrow::Cow::Borrowed(pref);
            }
            let config = Arc::new(server_config);
            let expected_password = password.to_string();
            let window_changes = Arc::new(Mutex::new(Vec::new()));
            let input_bytes = Arc::new(Mutex::new(Vec::new()));
            let executed_commands = Arc::new(Mutex::new(Vec::new()));

            let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
            let session_tasks = Arc::new(tokio::sync::Mutex::new(Vec::new()));
            let session_handles = Arc::new(tokio::sync::Mutex::new(Vec::new()));

            let mut shutdown_rx = shutdown_tx.subscribe();
            let session_tasks_clone = session_tasks.clone();
            let session_handles_clone = session_handles.clone();

            let server_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown_rx.recv() => break,
                        res = listener.accept() => {
                            if let Ok((stream, _)) = res {
                                let cfg = config.clone();
                                let handler = TestServerHandler {
                                    expected_password: expected_password.clone(),
                                    window_changes: window_changes.clone(),
                                    input_bytes: input_bytes.clone(),
                                    executed_commands: executed_commands.clone(),
                                    exec_responder: None,
                                    pubkey_validator: pubkey_validator.clone(),
                                    auth_reached: auth_reached.clone(),
                                    auth_pause: auth_pause.clone(),
                                    auth_delay,
                                    forwarded_listeners: Arc::new(Mutex::new(HashMap::new())),
                                };
                                let handles_clone = session_handles_clone.clone();
                                let session_handle = tokio::spawn(async move {
                                    if let Ok(session) = russh::server::run_stream(cfg, stream, handler).await {
                                        handles_clone.lock().await.push(session.handle());
                                        let _ = session.await;
                                    }
                                });
                                session_tasks_clone.lock().await.push(session_handle);
                            }
                        }
                    }
                }
            });

            Self {
                port,
                public_key,
                shutdown_tx,
                server_task: Arc::new(tokio::sync::Mutex::new(Some(server_task))),
                session_tasks,
                session_handles,
            }
        }

        pub async fn disconnect_sessions(&self) {
            let mut handles = self.session_handles.lock().await;
            for h in handles.drain(..) {
                let _ = h
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        "Server terminated session".to_string(),
                        "en".to_string(),
                    )
                    .await;
            }
        }

        pub async fn abort_sessions(&self) {
            let mut sessions = self.session_tasks.lock().await;
            for s in sessions.drain(..) {
                s.abort();
                let _ = s.await;
            }
        }

        pub async fn stop(&self) {
            let _ = self.shutdown_tx.send(());
            let task = self.server_task.lock().await.take();
            if let Some(h) = task {
                h.abort();
                let _ = h.await;
            }
            let mut sessions = self.session_tasks.lock().await;
            for s in sessions.drain(..) {
                s.abort();
                let _ = s.await;
            }
        }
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
            serial_baud_rate: 115_200,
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
            serial_baud_rate: 115_200,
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
            serial_baud_rate: 115_200,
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
            serial_baud_rate: 115_200,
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
            serial_baud_rate: 115_200,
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
            serial_baud_rate: 115_200,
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
    async fn test_jump_host_does_not_connect_before_its_own_key_is_trusted() {
        let (jump_port, _jump_key, _jump_shutdown) = start_test_ssh_server("JumpPassword!").await;
        let (target_port, _target_key, _target_shutdown) =
            start_test_ssh_server("TargetPassword!").await;
        let known_hosts = KnownHostsStore::new(None);
        let secrets = Arc::new(InMemorySecretStore::new());
        let handler = SshTransportHandler::new(
            known_hosts.clone(),
            secrets,
            TransportConfig {
                timeout: Duration::from_secs(5),
                retry_attempts: 1,
            },
        );
        let jump = HostProfile {
            id: "jump".to_string(),
            name: "bastion".to_string(),
            host: "127.0.0.1".to_string(),
            port: jump_port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "未分组".to_string(),
            os: "Linux".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &jump,
            "JumpPassword!",
        )
        .unwrap();
        let target = HostProfile {
            id: "target".to_string(),
            name: "web".to_string(),
            host: "127.0.0.1".to_string(),
            port: target_port,
            protocol: HostProtocol::Ssh,
            username: "testuser".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "未分组".to_string(),
            os: "Linux".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &target,
            "TargetPassword!",
        )
        .unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let untrusted = handler
            .connect_with_jump(&target, Some(&jump), "sess-via", &cancel, 10)
            .await;
        match untrusted {
            ConnectionAttemptOutcome::Failed { error } => {
                let text = error.to_string();
                assert!(text.contains("主机密钥尚未确认"), "{text}");
            }
            other => panic!("untrusted jump must fail closed, got {other:?}"),
        }
        assert!(handler.get_session_handle("sess-via").await.is_none());
        assert!(handler.get_session_handle("sess-via#jump").await.is_none());
    }

    #[tokio::test]
    async fn test_real_ssh_protocol_handshake_and_auth_lifecycle() {
        let (port, server_pubkey, _shutdown) = start_test_ssh_server("StrongP@ssword123!").await;
        let fingerprint = compute_public_key_fingerprint(&server_pubkey);

        let known_hosts = KnownHostsStore::new(None);
        let secrets = Arc::new(InMemorySecretStore::new());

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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &altered_host,
            "StrongP@ssword123!",
        )
        .unwrap();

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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "WrongPassword!",
        )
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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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

        let next_cancel = Arc::new(AtomicBool::new(false));
        assert!(matches!(
            handler
                .connect(&host, "sess-shared-01", &next_cancel, 1700000020)
                .await,
            ConnectionAttemptOutcome::Connected { .. }
        ));
        let next = handler.get_session_handle("sess-shared-01").await.unwrap();
        let stop = AtomicBool::new(false);
        let budget = Duration::from_millis(100);
        let target = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        {
            let client = next.lock_client().await;
            let result = next
                .open_direct_tcpip_until(
                    "127.0.0.1",
                    u32::from(target.local_addr().unwrap().port()),
                    "127.0.0.1",
                    0,
                    Instant::now() + budget,
                    &stop,
                )
                .await;
            assert!(matches!(result, Err(TransportError::ConnectionTimeout(..))));
            assert!(!next.is_disconnected(), "no request was dispatched");
            drop(client);
        }

        // Model an unanswered RPC after its first poll and verify that the real
        // SSH I/O driver closes, even with the client's mutex still held.
        let client = next.lock_client().await;
        let mut polled = false;
        let result = next
            .await_forward_reply::<()>(
                Instant::now() + budget,
                &stop,
                "test forwarding request",
                poll_fn(|_| {
                    polled = true;
                    Poll::Pending
                }),
            )
            .await;
        assert!(polled);
        assert!(
            matches!(result, Err(TransportError::ProtocolError(reason)) if reason.contains("重新连接"))
        );
        assert!(next.is_disconnected());
        assert!(next_cancel.load(Ordering::SeqCst));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !client.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the old SSH transport must actually close");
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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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
            serial_baud_rate: 115_200,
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
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            &host,
            "StrongP@ssword123!",
        )
        .unwrap();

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

    // =========================================================================
    // Windows OpenSSH Agent Native Auth Regressions & KeyFile Positive
    // =========================================================================

    fn generate_test_agent_key() -> (Arc<russh::keys::ssh_key::PrivateKey>, PublicKey) {
        let mut rng = ssh_key::rand_core::OsRng;
        let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
        let openssh_str = sk_priv.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None).unwrap();
        let pubkey = keypair.public_key().clone();
        (Arc::new(keypair), pubkey)
    }

    const SYNTHETIC_PUBLIC_RSA_TEST_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\n\
NhAAAAAwEAAQAAAQEAyC1p6kWYomHnVdRgqqiNjKXV4yiiozI/rf/4sAekwfFDyEIyja3T\n\
QpUdn8FjvuuVvj8U5ZFcaQQ+YKQGYP2z0Paqm6wY0hu3YE6MGaEgUyc8p3r8zMnsP92RQl\n\
xi8W7ngZYpZKdny6rKb8bRA1wHVgA6JtSySjb/MWz5pnAzWTiZSPMpPPaIjwKrOgtLuTXp\n\
RdKKKlnxW3rKy4z38EroRgNtgo/b2D1N5vRwKEyJVwaXnk7WLYn5qnWN9h7x/RexbiaLCj\n\
vTXgCA8s8bham/hiHFYb+5ZmbPlfm4rAWU5ZIYptAKsWIx3rfFsMtfegzBbdKiDPFLFwPp\n\
u+MHUDRzlwAAA9ip88vWqfPL1gAAAAdzc2gtcnNhAAABAQDILWnqRZiiYedV1GCqqI2Mpd\n\
XjKKKjMj+t//iwB6TB8UPIQjKNrdNClR2fwWO+65W+PxTlkVxpBD5gpAZg/bPQ9qqbrBjS\n\
G7dgTowZoSBTJzynevzMyew/3ZFCXGLxbueBlilkp2fLqspvxtEDXAdWADom1LJKNv8xbP\n\
mmcDNZOJlI8yk89oiPAqs6C0u5NelF0ooqWfFbesrLjPfwSuhGA22Cj9vYPU3m9HAoTIlX\n\
BpeeTtYtifmqdY32HvH9F7FuJosKO9NeAIDyzxuFqb+GIcVhv7lmZs+V+bisBZTlkhim0A\n\
qxYjHet8Wwy196DMFt0qIM8UsXA+m74wdQNHOXAAAAAwEAAQAAAQB8MuEiP6giKAh2Ulzf\n\
xdB9UW9Rj6bJBqZH+Sd9YGCzDFR37cqb6RvIlehZdI3EqTqxXUZD4Vqqtb1WDK8AgqiMoF\n\
7eU3ra8eNm15VJWZVKwm95om8zSJ1SStCTkeq5zYvJ9Tcdglh+HyuXCo4oPXM3wtBRw2oT\n\
begL7IdA4yCY29H0Mu3GvJ/rdXujPTCKudXg9vWu7AIAOvhNoxRGo7P5aD+Ca/2T1Lwx8W\n\
GBcZKUjBIQ7GqguGUzPshNToAXvhTh52gBNMBqbQbntjXhvtJ6USw5+CSisglvUQo56Ghk\n\
IUCHxhswWAPRbZltl/rg1RqCSY51AeL3WjxgpaeIMNmxAAAAgBpMjppPxuwriK7KlgroV5\n\
WInelCzj99Sg7rcdcPtn5cvoGKsm+f3I7tMWmETlsJM2Fja7oLSXySxRzQJd6o3zlwmlEE\n\
9y1Ux82iIgN2TONHcIlY6BehQ/uxGEwwf0yEZJZsfBaVgVOrCinv+/XF1FXQcUOXLDBDtf\n\
vPo2d8t968AAAAgQDrAPkcLQabCEyAkZLBO5OnlzbkwBP0o0oiOOfpb8hiK6iLLLdrdSTV\n\
nef/cmUkt7Z3R1JpNeTcpZVWJ6sYm2MclwVr6kNWz9UUK/XKQjWntratt+LRtX/hKvxylW\n\
5VLFEe64FgoXE2thC+5rta4vaxS0lGWTE/8eejS4MQa+C1ewAAAIEA2g/jX6pSBmGru99g\n\
rmcN/8j+pl9yUQGX0XQ2+ACnoKBg8o/LkgU5IeChCY4Op06FaP/ss5lgtCIZ4LjqdAr5Kf\n\
m3eoLMJCrc9U2MAeyN6sASRI7aAVJ/oQI/1f3lCbo5waEs+cbjy/GbCK7hihGXDjzG7S6a\n\
tacZQT7jv0AkiZUAAAAic3ludGhldGljLXB1YmxpYy1yc2EtdGVzdC1rZXktb25seQE=\n\
-----END OPENSSH PRIVATE KEY-----\n";

    static TEST_RSA_KEY: std::sync::OnceLock<(Arc<russh::keys::ssh_key::PrivateKey>, PublicKey)> =
        std::sync::OnceLock::new();

    fn generate_test_rsa_agent_key() -> (Arc<russh::keys::ssh_key::PrivateKey>, PublicKey) {
        let (k, p) = TEST_RSA_KEY.get_or_init(|| {
            let keypair = russh::keys::decode_secret_key(SYNTHETIC_PUBLIC_RSA_TEST_KEY, None)
                .expect("Valid synthetic public RSA test key");
            let pubkey = keypair.public_key().clone();
            (Arc::new(keypair), pubkey)
        });
        (k.clone(), p.clone())
    }

    pub trait IntoAgentHandle {
        fn into_agent_handle(self) -> Option<crate::session::agent::tests::FakeAgentHandle>;
    }
    impl IntoAgentHandle for crate::session::agent::tests::FakeAgentHandle {
        fn into_agent_handle(self) -> Option<crate::session::agent::tests::FakeAgentHandle> {
            Some(self)
        }
    }
    impl IntoAgentHandle for &crate::session::agent::tests::FakeAgentHandle {
        fn into_agent_handle(self) -> Option<crate::session::agent::tests::FakeAgentHandle> {
            Some(self.clone())
        }
    }
    impl IntoAgentHandle for Option<crate::session::agent::tests::FakeAgentHandle> {
        fn into_agent_handle(self) -> Option<crate::session::agent::tests::FakeAgentHandle> {
            self
        }
    }
    impl IntoAgentHandle for () {
        fn into_agent_handle(self) -> Option<crate::session::agent::tests::FakeAgentHandle> {
            None
        }
    }

    pub trait IntoMockServer {
        fn into_mock_server(self) -> Option<OwnedMockSshServer>;
    }
    impl IntoMockServer for OwnedMockSshServer {
        fn into_mock_server(self) -> Option<OwnedMockSshServer> {
            Some(self)
        }
    }
    impl IntoMockServer for &OwnedMockSshServer {
        fn into_mock_server(self) -> Option<OwnedMockSshServer> {
            Some(self.clone())
        }
    }
    impl IntoMockServer for Option<OwnedMockSshServer> {
        fn into_mock_server(self) -> Option<OwnedMockSshServer> {
            self
        }
    }
    impl IntoMockServer for () {
        fn into_mock_server(self) -> Option<OwnedMockSshServer> {
            None
        }
    }

    /// Local scoped test runner guaranteeing owned FakeAgent and OwnedMockSshServer
    /// stop and join completion even if scenario assertions fail or scenario construction panics.
    pub async fn run_scoped_agent_scenario<A, S, F, Fut>(agent: A, server: S, scenario: F)
    where
        A: IntoAgentHandle,
        S: IntoMockServer,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let agent = agent.into_agent_handle();
        let server = server.into_mock_server();

        let fut_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(scenario));
        let scenario_task = match fut_res {
            Ok(fut) => Some(tokio::spawn(fut)),
            Err(construction_panic) => {
                if let Some(ref a) = agent {
                    a.stop().await;
                }
                if let Some(ref s) = server {
                    s.stop().await;
                }
                std::panic::resume_unwind(construction_panic);
            }
        };

        let outcome = if let Some(task) = scenario_task {
            task.await
        } else {
            Ok(())
        };

        if let Some(ref a) = agent {
            a.stop().await;
        }
        if let Some(ref s) = server {
            s.stop().await;
        }

        match outcome {
            Ok(()) => {}
            Err(join_err) => {
                if join_err.is_panic() {
                    std::panic::resume_unwind(join_err.into_panic());
                } else {
                    panic!("Scenario task failed or cancelled: {:?}", join_err);
                }
            }
        }
    }

    fn generate_test_certificate_blob() -> Vec<u8> {
        let mut rng = ssh_key::rand_core::OsRng;
        let ca_key = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
        let subject_key =
            ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();

        let mut cert_builder = ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rng,
            subject_key.public_key(),
            1_600_000_000,
            2_000_000_000,
        )
        .unwrap();
        cert_builder.all_principals_valid().unwrap();
        let cert = cert_builder.sign(&ca_key).unwrap();
        cert.to_bytes().unwrap()
    }

    #[tokio::test]
    async fn test_key_file_auth_positive_lifecycle() {
        let fixtures_root = std::env::var("SHELLAXON_TEST_FIXTURES_DIR").unwrap_or_else(|_| {
            "D:\\irain\\shell_axon\\.agy-worker-state\\ssh-agent-auth-implementation-repair-20261102-02.fixtures"
                .to_string()
        });
        let key_dir = std::path::PathBuf::from(fixtures_root)
            .join(format!("keyfile-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&key_dir).unwrap();
        let key_file_path = key_dir.join("id_ed25519");

        let mut rng = ssh_key::rand_core::OsRng;
        let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
        let openssh_str = sk_priv.to_openssh(ssh_key::LineEnding::LF).unwrap();
        std::fs::write(&key_file_path, openssh_str.as_bytes()).unwrap();

        let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None).unwrap();
        let pubkey = keypair.public_key().clone();

        let expected_pk = pubkey.clone();
        let validator = Arc::new(move |pk: &PublicKey| pk == &expected_pk);
        let server = OwnedMockSshServer::start("any", Some(validator), None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default());

        let host = HostProfile {
            id: "test-keyfile-pos".to_string(),
            name: "test-keyfile-pos".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::KeyFile,
            serial_baud_rate: 115_200,
            key_path: Some(key_file_path.to_string_lossy().to_string()),
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        run_scoped_agent_scenario((), server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-keyfile-pos", &cancel, 1700000010)
                .await;
            assert!(matches!(
                outcome,
                ConnectionAttemptOutcome::Connected { .. }
            ));

            assert!(handler
                .get_session_handle("sess-keyfile-pos")
                .await
                .is_some());
            handler
                .disconnect_session("sess-keyfile-pos")
                .await
                .unwrap();
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_unavailable_endpoint_without_touching_real_pipe() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        // Fake connector returning unavailable endpoint without touching real pipe
        let connector: crate::session::agent::TestAgentConnector =
            Arc::new(|| Box::pin(async { Err("fake named pipe not found".to_string()) }));

        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-agent-unavailable".to_string(),
            name: "test-agent-unavailable".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario((), server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-agent-unavailable", &cancel, 1700000010)
                .await;

            match outcome {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(detail.contains("不可用") || detail.contains("无法连接"));
                    }
                    other => panic!("Expected AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected connection failure, got {:?}", other),
            }
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_zero_identities_fails_honestly() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::ZeroIdentities,
        );
        let (connector, agent_handle) = fake_agent.spawn_connector();

        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-agent-zero-id".to_string(),
            name: "test-agent-zero-id".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(agent_handle, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-agent-zero-id", &cancel, 1700000010)
                .await;

            match outcome {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(
                            detail.contains("未找到任何可用身份"),
                            "detail was: {}",
                            detail
                        );
                    }
                    other => panic!("Expected AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected connection failure, got {:?}", other),
            }
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_cert_only_unsupported_fails_honestly() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let cert_blob = generate_test_certificate_blob();
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::CertOnly { cert_blob },
        );
        let (connector, agent_handle) = fake_agent.spawn_connector();

        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-agent-cert-only".to_string(),
            name: "test-agent-cert-only".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(agent_handle, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-agent-cert-only", &cancel, 1700000010)
                .await;

            match outcome {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(detail.contains("仅包含证书身份"), "detail was: {}", detail);
                        assert!(
                            detail.contains("仅支持普通公钥身份认证"),
                            "detail was: {}",
                            detail
                        );
                    }
                    other => panic!("Expected AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected connection failure, got {:?}", other),
            }
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_sign_refusal_fails_honestly() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let (priv_key, _) = generate_test_agent_key();
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::SignRefusal {
                keys: vec![priv_key],
            },
        );
        let (connector, agent_handle) = fake_agent.spawn_connector();

        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-agent-sign-refusal".to_string(),
            name: "test-agent-sign-refusal".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(agent_handle, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-agent-sign-refusal", &cancel, 1700000010)
                .await;

            match outcome {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(detail.contains("拒绝为公钥签名"), "detail was: {}", detail);
                    }
                    other => panic!("Expected AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected connection failure, got {:?}", other),
            }
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_rejected_identity_then_allowed_ordinary_key_success() {
        let (priv_key1, _pubkey1) = generate_test_agent_key();
        let (priv_key2, pubkey2) = generate_test_agent_key();

        // Server only accepts pubkey2
        let expected_pubkey = pubkey2.clone();
        let validator = Arc::new(move |pk: &PublicKey| pk == &expected_pubkey);

        let server = OwnedMockSshServer::start("any", Some(validator), None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        // Agent provides both keys (Key1 first, Key2 second)
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![priv_key1, priv_key2],
            },
        );
        let (connector, agent_handle) = fake_agent.spawn_connector();

        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-agent-key2-success".to_string(),
            name: "test-agent-key2-success".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(agent_handle, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-agent-key2-success", &cancel, 1700000010)
                .await;

            match outcome {
                ConnectionAttemptOutcome::Connected {
                    session_id,
                    initial_lines,
                } => {
                    assert_eq!(session_id, "sess-agent-key2-success");
                    assert!(!initial_lines.is_empty());
                }
                other => panic!(
                    "Expected successful connection on second key, got {:?}",
                    other
                ),
            }

            assert!(handler
                .get_session_handle("sess-agent-key2-success")
                .await
                .is_some());
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_all_keys_rejected_by_server_fails() {
        let (priv_key1, _) = generate_test_agent_key();
        let (priv_key2, _) = generate_test_agent_key();

        // Server rejects all public keys
        let validator = Arc::new(|_: &PublicKey| false);
        let server = OwnedMockSshServer::start("any", Some(validator), None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![priv_key1, priv_key2],
            },
        );
        let (connector, agent_handle) = fake_agent.spawn_connector();

        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-agent-all-rejected".to_string(),
            name: "test-agent-all-rejected".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(agent_handle, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-agent-all-rejected", &cancel, 1700000010)
                .await;

            match outcome {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(
                            detail.contains("拒绝了 SSH Agent 提供的所有公钥身份认证"),
                            "detail: {}",
                            detail
                        );
                    }
                    other => panic!("Expected AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected connection failure, got {:?}", other),
            }
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_malformed_and_oversized_frames_fail_closed() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        // 1. Oversized frame (> 256 KiB)
        let fake_oversized = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::OversizedFrame,
        );
        let (connector_oversized, handle_oversized) = fake_oversized.spawn_connector();
        let handler_oversized = SshTransportHandler::new(
            known_hosts.clone(),
            secrets.clone(),
            TransportConfig::default(),
        )
        .with_test_agent_connector(connector_oversized);

        let host = HostProfile {
            id: "test-agent-oversized".to_string(),
            name: "test-agent-oversized".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let handle_oversized_for_scenario = handle_oversized.clone();
        let host_oversized = host.clone();
        run_scoped_agent_scenario(handle_oversized_for_scenario, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler_oversized
                .connect(&host_oversized, "sess-agent-oversized", &cancel, 1700000010)
                .await;
            match outcome {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::ProtocolError(msg) => {
                        assert!(
                            msg.contains("超出安全限制") || msg.contains("协议错误"),
                            "msg: {}",
                            msg
                        );
                    }
                    other => {
                        panic!("Expected ProtocolError on oversized frame, got {:?}", other)
                    }
                },
                other => panic!("Expected connection failure, got {:?}", other),
            }
        })
        .await;

        // 2. Malformed / truncated frame
        let server_malformed = OwnedMockSshServer::start("any", None, None, None).await;
        let port_malformed = server_malformed.port;
        let fingerprint_malformed = compute_public_key_fingerprint(&server_malformed.public_key);
        known_hosts
            .trust_host_key(
                "127.0.0.1",
                port_malformed,
                &fingerprint_malformed,
                "ssh-ed25519",
                1700000000,
            )
            .unwrap();

        let fake_malformed = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::MalformedFrame,
        );
        let (connector_malformed, handle_malformed) = fake_malformed.spawn_connector();
        let handler_malformed =
            SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
                .with_test_agent_connector(connector_malformed);

        let mut host_malformed = host;
        host_malformed.id = "test-agent-malformed".to_string();
        host_malformed.name = "test-agent-malformed".to_string();
        host_malformed.port = port_malformed;

        let handle_malformed_for_scenario = handle_malformed.clone();
        run_scoped_agent_scenario(
            handle_malformed_for_scenario,
            server_malformed,
            move || async move {
                let cancel = Arc::new(AtomicBool::new(false));
                let outcome2 = handler_malformed
                    .connect(&host_malformed, "sess-agent-malformed", &cancel, 1700000020)
                    .await;
                match outcome2 {
                    ConnectionAttemptOutcome::Failed { error } => {
                        assert!(matches!(
                            error,
                            TransportError::AuthenticationFailed { .. }
                                | TransportError::ProtocolError(_)
                        ));
                    }
                    other => panic!(
                        "Expected connection failure on malformed frame, got {:?}",
                        other
                    ),
                }
            },
        )
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_timeout_cancel_and_stale_generation_protection_precancel() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let (priv_key, _) = generate_test_agent_key();

        // 1. Cancellation before connect
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![priv_key],
            },
        );
        let (connector, agent_handle) = fake_agent.spawn_connector();

        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-agent-cancel".to_string(),
            name: "test-agent-cancel".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let handler_ref = Arc::new(handler);
        let handler_clone = handler_ref.clone();

        run_scoped_agent_scenario(agent_handle, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(true)); // Pre-cancelled
            let outcome = handler_clone
                .connect(&host, "sess-agent-cancel", &cancel, 1700000010)
                .await;
            assert!(matches!(
                outcome,
                ConnectionAttemptOutcome::Failed {
                    error: TransportError::Cancelled
                }
            ));
            assert!(
                handler_clone
                    .get_session_handle("sess-agent-cancel")
                    .await
                    .is_none(),
                "Expected no stale handle on pre-cancelled connect"
            );
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_timeout_cancel_and_stale_generation_protection_enum_invalidation() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let (priv_key, _) = generate_test_agent_key();

        // 2. Mid-enumeration wait and generation invalidation
        let reached_enum = Arc::new(tokio::sync::Notify::new());
        let pause_enum = Arc::new(tokio::sync::Notify::new());
        let fake_enum_delay = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::DelayedIdentities {
                keys: vec![priv_key],
                pause_notify: pause_enum.clone(),
                reached_notify: Some(reached_enum.clone()),
            },
        );
        let (connector_enum, agent_enum) = fake_enum_delay.spawn_connector();
        let handler_enum =
            SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
                .with_test_agent_connector(connector_enum);

        let host = HostProfile {
            id: "test-agent-cancel".to_string(),
            name: "test-agent-cancel".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let cancel_enum = Arc::new(AtomicBool::new(false));
        let handler_enum_ref = Arc::new(handler_enum);
        let handler_enum_clone = handler_enum_ref.clone();

        run_scoped_agent_scenario(agent_enum, server, move || async move {
            let connect_task = tokio::spawn(async move {
                handler_enum_clone
                    .connect(&host, "sess-agent-mid-enum", &cancel_enum, 1700000015)
                    .await
            });

            // Explicit REACHED-stage acknowledgment: worker has received identities request
            reached_enum.notified().await;
            // Invalidate generation during identity enumeration
            handler_enum_ref
                .disconnect_session("sess-agent-mid-enum")
                .await
                .unwrap();
            // Release pause
            pause_enum.notify_waiters();

            let outcome_enum = connect_task.await.unwrap();
            assert!(matches!(
                outcome_enum,
                ConnectionAttemptOutcome::Failed {
                    error: TransportError::Cancelled
                }
            ));
            assert!(
                handler_enum_ref
                    .get_session_handle("sess-agent-mid-enum")
                    .await
                    .is_none(),
                "Expected no stale handle after mid-enumeration generation invalidation"
            );
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_timeout_cancel_and_stale_generation_protection_presign_cancel() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let (priv_key, _) = generate_test_agent_key();

        // 3. Pre-sign in-flight token cancellation:
        // Must produce ZERO new signing requests!
        let reached_presign = Arc::new(tokio::sync::Notify::new());
        let pause_presign = Arc::new(tokio::sync::Notify::new());
        let fake_agent_presign = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::DelayedIdentities {
                keys: vec![priv_key],
                pause_notify: pause_presign.clone(),
                reached_notify: Some(reached_presign.clone()),
            },
        );
        let (connector_presign, agent_presign) = fake_agent_presign.spawn_connector();
        let handler_presign =
            SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
                .with_test_agent_connector(connector_presign);

        let host = HostProfile {
            id: "test-agent-cancel".to_string(),
            name: "test-agent-cancel".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let cancel_presign = Arc::new(AtomicBool::new(false));
        let cancel_presign_clone = cancel_presign.clone();
        let handler_presign_ref = Arc::new(handler_presign);
        let handler_presign_clone = handler_presign_ref.clone();

        let handle_for_scenario = agent_presign.clone();
        run_scoped_agent_scenario(handle_for_scenario, server, move || async move {
            let presign_connect_task = tokio::spawn(async move {
                handler_presign_clone
                    .connect(
                        &host,
                        "sess-agent-presign-cancel",
                        &cancel_presign_clone,
                        1700000020,
                    )
                    .await
            });

            // Explicit REACHED-stage acknowledgment: worker has received identities request
            reached_presign.notified().await;
            // In-flight token cancellation before sign is ever reached
            cancel_presign.store(true, Ordering::SeqCst);
            // Release identities pause
            pause_presign.notify_waiters();

            let outcome_presign = presign_connect_task.await.unwrap();
            assert!(matches!(
                outcome_presign,
                ConnectionAttemptOutcome::Failed {
                    error: TransportError::Cancelled
                }
            ));
            // PROVE: In-flight token cancellation before sign produced ZERO new signing requests!
            assert_eq!(
                agent_presign.sign_requests_count(),
                0,
                "Expected ZERO signing requests when cancelled before sign release!"
            );
            assert!(
                handler_presign_ref
                    .get_session_handle("sess-agent-presign-cancel")
                    .await
                    .is_none(),
                "Expected no stale handle on in-flight pre-sign cancellation"
            );
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_timeout_cancel_and_stale_generation_protection_sign_invalidation() {
        let (priv_key, _) = generate_test_agent_key();
        let valid_pk = priv_key.public_key().clone();
        let valid_server = OwnedMockSshServer::start(
            "any",
            Some(Arc::new(move |pk: &PublicKey| pk == &valid_pk)),
            None,
            None,
        )
        .await;
        let vport = valid_server.port;
        let vfp = compute_public_key_fingerprint(&valid_server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", vport, &vfp, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        // 4. Delayed-sign with generation invalidation (discard late result, never publish stale session)
        let sign_reached = Arc::new(tokio::sync::Notify::new());
        let sign_pause = Arc::new(tokio::sync::Notify::new());
        let fake_delayed_sign = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::DelayedSign {
                keys: vec![priv_key],
                pause_notify: sign_pause.clone(),
                reached_notify: Some(sign_reached.clone()),
            },
        );
        let (connector_ds, agent_ds) = fake_delayed_sign.spawn_connector();

        let handler_ds = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector_ds);

        let host_ds = HostProfile {
            id: "test-agent-cancel".to_string(),
            name: "test-agent-cancel".to_string(),
            host: "127.0.0.1".to_string(),
            port: vport,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let cancel_ds = Arc::new(AtomicBool::new(false));
        let handler_ds_ref = Arc::new(handler_ds);
        let handler_ds_clone = handler_ds_ref.clone();

        run_scoped_agent_scenario(agent_ds, valid_server, move || async move {
            let ds_task = tokio::spawn(async move {
                handler_ds_clone
                    .connect(&host_ds, "sess-agent-delayed-sign", &cancel_ds, 1700000025)
                    .await
            });

            // Explicit REACHED-stage acknowledgment: agent received MSG_SIGN_REQUEST and is paused
            sign_reached.notified().await;
            // Invalidate generation while sign is being processed
            handler_ds_ref
                .disconnect_session("sess-agent-delayed-sign")
                .await
                .unwrap();
            // Release sign pause so agent replies with signature
            sign_pause.notify_waiters();

            let outcome_ds = ds_task.await.unwrap();
            assert!(matches!(
                outcome_ds,
                ConnectionAttemptOutcome::Failed {
                    error: TransportError::Cancelled
                }
            ));
            // Verify late result was discarded and NO stale handle was published to active_handles
            assert!(
                handler_ds_ref
                    .get_session_handle("sess-agent-delayed-sign")
                    .await
                    .is_none(),
                "Expected no active handle after late delayed-sign reply"
            );
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_timeout_cancel_and_stale_generation_protection_budget_exhaustion() {
        let (k1, _) = generate_test_agent_key();
        let (k2, _) = generate_test_agent_key();
        let (k3, _) = generate_test_agent_key();

        // 5. Total budget exhaustion across multiple identities under single overall deadline
        // Server validator delays 70ms cooperatively on each rejected key (no blocked OS thread timer)
        let slow_server = OwnedMockSshServer::start_custom(
            "any",
            Some(Arc::new(|_: &PublicKey| false)),
            None,
            None,
            None,
            Some(Duration::from_millis(70)),
        )
        .await;
        let sport = slow_server.port;
        let sfp = compute_public_key_fingerprint(&slow_server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", sport, &sfp, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let fake_slow = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![k1, k2, k3],
            },
        );
        let (connector_slow, agent_slow) = fake_slow.spawn_connector();
        let mut slow_cfg = TransportConfig::default();
        // Overall budget: 120ms. With 70ms per key, attempt 1 takes 70ms, attempt 2 hits deadline!
        slow_cfg.timeout = Duration::from_millis(120);

        let handler_slow = SshTransportHandler::new(known_hosts, secrets, slow_cfg)
            .with_test_agent_connector(connector_slow);

        let host_slow = HostProfile {
            id: "test-agent-cancel".to_string(),
            name: "test-agent-cancel".to_string(),
            host: "127.0.0.1".to_string(),
            port: sport,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(agent_slow, slow_server, move || async move {
            let cancel_slow = Arc::new(AtomicBool::new(false));
            let outcome_slow = handler_slow
                .connect(
                    &host_slow,
                    "sess-agent-budget-exhausted",
                    &cancel_slow,
                    1700000030,
                )
                .await;

            match outcome_slow {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(detail.contains("超时"), "detail was: {}", detail);
                    }
                    other => panic!("Expected timeout AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected failure on budget exhaustion, got {:?}", other),
            }
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_timeout_cancel_and_stale_generation_protection_hang_timeout() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        // 6. Timeout on unresponsive hang
        let fake_hang = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Hang,
        );
        let (connector_hang, hang_handle) = fake_hang.spawn_connector();
        let mut cfg = TransportConfig::default();
        cfg.timeout = Duration::from_millis(150);

        let handler_hang = SshTransportHandler::new(known_hosts, secrets, cfg)
            .with_test_agent_connector(connector_hang);

        let host = HostProfile {
            id: "test-agent-cancel".to_string(),
            name: "test-agent-cancel".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(hang_handle, server, move || async move {
            let cancel_fresh = Arc::new(AtomicBool::new(false));
            let outcome_hang = handler_hang
                .connect(&host, "sess-agent-hang", &cancel_fresh, 1700000035)
                .await;
            match outcome_hang {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(detail.contains("超时"), "detail was: {}", detail);
                    }
                    other => panic!("Expected timeout AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected failure on hang, got {:?}", other),
            }
        })
        .await;
    }

    const RSA_SHA512_PREF: &[russh::keys::ssh_key::Algorithm] = &[
        russh::keys::ssh_key::Algorithm::Rsa {
            hash: Some(russh::keys::ssh_key::HashAlg::Sha512),
        },
        russh::keys::ssh_key::Algorithm::Ed25519,
    ];
    const RSA_SHA256_PREF: &[russh::keys::ssh_key::Algorithm] = &[
        russh::keys::ssh_key::Algorithm::Rsa {
            hash: Some(russh::keys::ssh_key::HashAlg::Sha256),
        },
        russh::keys::ssh_key::Algorithm::Ed25519,
    ];
    const RSA_LEGACY_PREF: &[russh::keys::ssh_key::Algorithm] = &[
        russh::keys::ssh_key::Algorithm::Rsa { hash: None },
        russh::keys::ssh_key::Algorithm::Ed25519,
    ];
    const NO_RSA_PREF: &[russh::keys::ssh_key::Algorithm] =
        &[russh::keys::ssh_key::Algorithm::Ed25519];

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_auth_rsa_negotiation_sha512_and_sha256() {
        let (rsa_priv, rsa_pub) = generate_test_rsa_agent_key();
        let expected_rsa = rsa_pub.clone();
        let validator = Arc::new(move |pk: &PublicKey| pk.key_data() == expected_rsa.key_data());

        let secrets = Arc::new(InMemorySecretStore::new());

        // Part 1: Server negotiates SHA512 -> Outgoing RSA signing flag must be 4
        let server_sha512 =
            OwnedMockSshServer::start("any", Some(validator.clone()), Some(RSA_SHA512_PREF), None)
                .await;
        let port_sha512 = server_sha512.port;
        let fp_sha512 = compute_public_key_fingerprint(&server_sha512.public_key);

        let known_hosts_512 = KnownHostsStore::new(None);
        known_hosts_512
            .trust_host_key(
                "127.0.0.1",
                port_sha512,
                &fp_sha512,
                "ssh-ed25519",
                1700000000,
            )
            .unwrap();

        let fake_agent_512 = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![rsa_priv.clone()],
            },
        );
        let (connector_512, handle_512) = fake_agent_512.spawn_connector();
        let handler_512 =
            SshTransportHandler::new(known_hosts_512, secrets.clone(), TransportConfig::default())
                .with_test_agent_connector(connector_512);

        let host_512 = HostProfile {
            id: "test-rsa-sha512".to_string(),
            name: "test-rsa-sha512".to_string(),
            host: "127.0.0.1".to_string(),
            port: port_sha512,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let handle_512_for_scenario = handle_512.clone();
        run_scoped_agent_scenario(handle_512_for_scenario, server_sha512, move || async move {
            let cancel_512 = Arc::new(AtomicBool::new(false));
            let outcome_512 = handler_512
                .connect(&host_512, "sess-rsa-512", &cancel_512, 1700000010)
                .await;
            assert!(matches!(
                outcome_512,
                ConnectionAttemptOutcome::Connected { .. }
            ));
            let flags_512 = handle_512.outgoing_sign_flags().await;
            assert_eq!(
                flags_512,
                vec![4],
                "Expected outgoing RSA signing flags = 4 for SHA-512!"
            );
        })
        .await;

        // Part 2: Server negotiates SHA256 -> Outgoing RSA signing flag must be 2
        let server_sha256 =
            OwnedMockSshServer::start("any", Some(validator), Some(RSA_SHA256_PREF), None).await;
        let port_sha256 = server_sha256.port;
        let fp_sha256 = compute_public_key_fingerprint(&server_sha256.public_key);

        let known_hosts_256 = KnownHostsStore::new(None);
        known_hosts_256
            .trust_host_key(
                "127.0.0.1",
                port_sha256,
                &fp_sha256,
                "ssh-ed25519",
                1700000000,
            )
            .unwrap();

        let fake_agent_256 = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![rsa_priv],
            },
        );
        let (connector_256, handle_256) = fake_agent_256.spawn_connector();
        let handler_256 =
            SshTransportHandler::new(known_hosts_256, secrets, TransportConfig::default())
                .with_test_agent_connector(connector_256);

        let host_256 = HostProfile {
            id: "test-rsa-sha256".to_string(),
            name: "test-rsa-sha256".to_string(),
            host: "127.0.0.1".to_string(),
            port: port_sha256,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let handle_256_for_scenario = handle_256.clone();
        run_scoped_agent_scenario(handle_256_for_scenario, server_sha256, move || async move {
            let cancel_256 = Arc::new(AtomicBool::new(false));
            let outcome_256 = handler_256
                .connect(&host_256, "sess-rsa-256", &cancel_256, 1700000020)
                .await;
            assert!(matches!(
                outcome_256,
                ConnectionAttemptOutcome::Connected { .. }
            ));
            let flags_256 = handle_256.outgoing_sign_flags().await;
            assert_eq!(
                flags_256,
                vec![2],
                "Expected outgoing RSA signing flags = 2 for SHA-256!"
            );
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_auth_rsa_extension_absent_probes_sha2_only() {
        let (rsa_priv, rsa_pub) = generate_test_rsa_agent_key();
        let expected_rsa = rsa_pub.clone();
        let validator = Arc::new(move |pk: &PublicKey| pk.key_data() == expected_rsa.key_data());

        // Server advertises no RSA algorithms in server-sig-algs (extension absent for RSA)
        let server =
            OwnedMockSshServer::start("any", Some(validator), Some(NO_RSA_PREF), None).await;
        let port = server.port;
        let fp = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fp, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![rsa_priv],
            },
        );
        let (connector, handle) = fake_agent.spawn_connector();
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-rsa-probe".to_string(),
            name: "test-rsa-probe".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let handle_for_scenario = handle.clone();
        run_scoped_agent_scenario(handle_for_scenario, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-rsa-probe", &cancel, 1700000010)
                .await;
            assert!(matches!(
                outcome,
                ConnectionAttemptOutcome::Connected { .. }
            ));
            let flags = handle.outgoing_sign_flags().await;
            // MUST PROVE: Probed SHA256 (flags 2), NEVER legacy flag 0!
            assert_eq!(
                flags,
                vec![2],
                "Expected outgoing RSA probe flags = 2 (SHA-256), never 0!"
            );
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_auth_rsa_legacy_only_refuses_flag_0_and_skips() {
        let (rsa_priv, _) = generate_test_rsa_agent_key();
        let (ed_priv, ed_pub) = generate_test_agent_key();

        // Server only accepts Ed25519 pubkey and only advertises legacy ssh-rsa
        let expected_ed = ed_pub.clone();
        let validator = Arc::new(move |pk: &PublicKey| pk == &expected_ed);
        let server =
            OwnedMockSshServer::start("any", Some(validator), Some(RSA_LEGACY_PREF), None).await;
        let port = server.port;
        let fp = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fp, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        // Agent provides RSA key first, then Ed25519 key second
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![rsa_priv, ed_priv],
            },
        );
        let (connector, handle) = fake_agent.spawn_connector();
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-rsa-skip".to_string(),
            name: "test-rsa-skip".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let handle_for_scenario = handle.clone();
        run_scoped_agent_scenario(handle_for_scenario, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-rsa-skip", &cancel, 1700000010)
                .await;
            assert!(matches!(
                outcome,
                ConnectionAttemptOutcome::Connected { .. }
            ));

            let flags = handle.outgoing_sign_flags().await;
            // The RSA key was skipped (never signed with flag 0); only the Ed25519 key was signed!
            assert_eq!(flags, vec![0], "Only the Ed25519 key (hash_flags=0 for non-RSA) should be signed; legacy RSA must have produced zero sign requests!");
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_auth_rsa_all_keys_unsupported_fails_honestly() {
        let (rsa_priv, _) = generate_test_rsa_agent_key();

        // Server only supports legacy ssh-rsa
        let server = OwnedMockSshServer::start("any", None, Some(RSA_LEGACY_PREF), None).await;
        let port = server.port;
        let fp = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fp, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![rsa_priv],
            },
        );
        let (connector, handle) = fake_agent.spawn_connector();
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-rsa-all-unsupported".to_string(),
            name: "test-rsa-all-unsupported".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let handle_for_scenario = handle.clone();
        run_scoped_agent_scenario(handle_for_scenario, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome = handler
                .connect(&host, "sess-rsa-unsupported", &cancel, 1700000010)
                .await;
            match outcome {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(
                            detail.contains("SHA-1") || detail.contains("不支持"),
                            "detail was: {}",
                            detail
                        );
                    }
                    other => panic!("Expected AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected failure on legacy-only RSA, got {:?}", other),
            }

            // ZERO signing requests sent!
            assert_eq!(handle.sign_requests_count(), 0);
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_zero_contact_on_trust_required_or_mismatched_host() {
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;

        let contact_count = Arc::new(AtomicUsize::new(0));
        let contact_count_clone = contact_count.clone();

        let (priv_key, _) = generate_test_agent_key();
        let base_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![priv_key],
            },
        );
        let (base_connector, agent_handle) = base_agent.spawn_connector();

        let tracked_connector: crate::session::agent::TestAgentConnector = Arc::new(move || {
            contact_count_clone.fetch_add(1, Ordering::SeqCst);
            base_connector()
        });

        let secrets = Arc::new(InMemorySecretStore::new());

        // Part A: First trust required (unpinned host key) -> ZERO Agent contact
        let known_hosts_empty = KnownHostsStore::new(None);
        let handler_untrusted = SshTransportHandler::new(
            known_hosts_empty,
            secrets.clone(),
            TransportConfig::default(),
        )
        .with_test_agent_connector(tracked_connector.clone());

        let host = HostProfile {
            id: "test-agent-zero-contact".to_string(),
            name: "test-agent-zero-contact".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(agent_handle, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let outcome_tofu = handler_untrusted
                .connect(&host, "sess-agent-tofu", &cancel, 1700000010)
                .await;
            assert!(matches!(
                outcome_tofu,
                ConnectionAttemptOutcome::FirstTrustRequired { .. }
            ));
            assert_eq!(
                contact_count.load(Ordering::SeqCst),
                0,
                "Agent must NEVER be contacted on FirstTrustRequired!"
            );

            // Part B: Host key changed (mismatched fingerprint) -> ZERO Agent contact
            let known_hosts_mismatch = KnownHostsStore::new(None);
            known_hosts_mismatch
                .trust_host_key(
                    "127.0.0.1",
                    port,
                    "SHA256:wrong_mismatched_key",
                    "ssh-ed25519",
                    1700000000,
                )
                .unwrap();

            let handler_mismatch =
                SshTransportHandler::new(known_hosts_mismatch, secrets, TransportConfig::default())
                    .with_test_agent_connector(tracked_connector);

            let outcome_mismatch = handler_mismatch
                .connect(&host, "sess-agent-mismatch", &cancel, 1700000020)
                .await;
            match outcome_mismatch {
                ConnectionAttemptOutcome::Failed { error } => {
                    assert!(matches!(error, TransportError::HostKeyMismatch { .. }));
                }
                other => panic!("Expected HostKeyMismatch, got {:?}", other),
            }
            assert_eq!(
                contact_count.load(Ordering::SeqCst),
                0,
                "Agent must NEVER be contacted on HostKeyMismatch!"
            );
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_delayed_identities_normal_resume_success() {
        let (priv_key, pubkey) = generate_test_agent_key();
        let expected_pk = pubkey.clone();
        let validator = Arc::new(move |pk: &PublicKey| pk == &expected_pk);

        let server = OwnedMockSshServer::start("any", Some(validator), None, None).await;
        let port = server.port;
        let fingerprint = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let reached_notify = Arc::new(tokio::sync::Notify::new());
        let release_notify = Arc::new(tokio::sync::Notify::new());
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::DelayedIdentities {
                keys: vec![priv_key],
                pause_notify: release_notify.clone(),
                reached_notify: Some(reached_notify.clone()),
            },
        );
        let (connector, agent_handle) = fake_agent.spawn_connector();
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-agent-resume".to_string(),
            name: "test-agent-resume".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        run_scoped_agent_scenario(agent_handle, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let handler_ref = Arc::new(handler);
            let handler_task = handler_ref.clone();

            let connect_task = tokio::spawn(async move {
                handler_task
                    .connect(&host, "sess-agent-resume", &cancel, 1700000010)
                    .await
            });

            // 1. Explicit REACHED acknowledgment
            reached_notify.notified().await;

            // 2. Normal release without invalidation
            release_notify.notify_waiters();

            // 3. Positive assertion: connection succeeds with normal resume
            let outcome = connect_task.await.unwrap();
            assert!(
                matches!(outcome, ConnectionAttemptOutcome::Connected { .. }),
                "Expected successful connection on normal resume after delayed identities, got {:?}",
                outcome
            );
            assert!(handler_ref
                .get_session_handle("sess-agent-resume")
                .await
                .is_some());
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_auth_rsa_negotiation_error_branch() {
        let (rsa_priv, _) = generate_test_rsa_agent_key();

        // Server accepts connection and host key is verified, but aborts session
        // so RSA negotiation encounters a transport error
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let port = server.port;
        let fp = compute_public_key_fingerprint(&server.public_key);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fp, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());

        let reached_enum = Arc::new(tokio::sync::Notify::new());
        let release_enum = Arc::new(tokio::sync::Notify::new());
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::DelayedIdentities {
                keys: vec![rsa_priv],
                pause_notify: release_enum.clone(),
                reached_notify: Some(reached_enum.clone()),
            },
        );
        let (connector, handle) = fake_agent.spawn_connector();
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        let host = HostProfile {
            id: "test-rsa-neg-err".to_string(),
            name: "test-rsa-neg-err".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let handle_for_scenario = handle.clone();
        let server_clone = server.clone();
        run_scoped_agent_scenario(handle_for_scenario, server, move || async move {
            let cancel = Arc::new(AtomicBool::new(false));
            let connect_task = tokio::spawn(async move {
                handler
                    .connect(&host, "sess-rsa-neg-err", &cancel, 1700000010)
                    .await
            });

            // 1. Await identities request: proves SSH connection & KEX completed
            reached_enum.notified().await;

            // 2. Disconnect server sessions so client_handle.best_supported_rsa_hash() fails
            server_clone.disconnect_sessions().await;
            server_clone.abort_sessions().await;

            // 3. Release agent identities
            release_enum.notify_waiters();

            let outcome = connect_task.await.unwrap();
            match outcome {
                ConnectionAttemptOutcome::Failed { error } => match error {
                    TransportError::AuthenticationFailed { method, detail } => {
                        assert_eq!(method, "agent");
                        assert!(
                            detail.contains("RSA 签名算法协商失败"),
                            "Expected detail containing 'RSA 签名算法协商失败', got: {}",
                            detail
                        );
                    }
                    other => panic!("Expected AuthenticationFailed, got {:?}", other),
                },
                other => panic!("Expected failure on RSA negotiation error, got {:?}", other),
            }

            // ZERO signing requests sent
            assert_eq!(handle.sign_requests_count(), 0);
        })
        .await;
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn test_agent_lifecycle_guaranteed_teardown_on_induced_failure() {
        let (priv_key, _) = generate_test_agent_key();
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![priv_key.clone()],
            },
        );
        let (connector, agent_handle) = fake_agent.spawn_connector();
        let server = OwnedMockSshServer::start("any", None, None, None).await;
        let server_port = server.port;

        let host = HostProfile {
            id: "test-lifecycle-teardown".to_string(),
            name: "test-lifecycle-teardown".to_string(),
            host: "127.0.0.1".to_string(),
            port: server_port,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let known_hosts = KnownHostsStore::new(None);
        let fp = compute_public_key_fingerprint(&server.public_key);
        known_hosts
            .trust_host_key("127.0.0.1", server_port, &fp, "ssh-ed25519", 1700000000)
            .unwrap();
        let secrets = Arc::new(InMemorySecretStore::new());
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default())
            .with_test_agent_connector(connector);

        // Path 1 (Induced Failure): run scenario through scoped runner that simulates induced panic
        let cancel = Arc::new(AtomicBool::new(false));
        let agent_for_failure = agent_handle.clone();
        let failure_join = tokio::spawn(run_scoped_agent_scenario(
            agent_for_failure,
            server,
            move || async move {
                let _ = handler
                    .connect(&host, "sess-lifecycle-fail", &cancel, 1700000010)
                    .await;
                panic!("Induced scenario assertion failure for lifecycle verification");
            },
        ))
        .await;

        assert!(failure_join.is_err(), "Expected scenario task to fail");
        assert!(
            failure_join.unwrap_err().is_panic(),
            "Expected panic unwinding"
        );

        // Guaranteed teardown check: agent workers and mock server tasks finished, listener socket released
        assert!(
            agent_handle.are_all_workers_finished(),
            "All agent workers must be finished"
        );
        assert!(
            agent_handle.completed_workers_count() > 0,
            "Workers must have completed"
        );
        let socket_check = tokio::net::TcpStream::connect(("127.0.0.1", server_port)).await;
        assert!(
            socket_check.is_err(),
            "Mock SSH server socket must be released on failure teardown"
        );

        // Path 2 (Success Path): verify the same scoped runner covers the normal success path
        let fake_agent_ok = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![priv_key],
            },
        );
        let (connector_ok, agent_handle_ok) = fake_agent_ok.spawn_connector();
        let server_ok = OwnedMockSshServer::start("any", None, None, None).await;
        let server_port_ok = server_ok.port;

        let host_ok = HostProfile {
            id: "test-lifecycle-success".to_string(),
            name: "test-lifecycle-success".to_string(),
            host: "127.0.0.1".to_string(),
            port: server_port_ok,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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

        let known_hosts_ok = KnownHostsStore::new(None);
        let fp_ok = compute_public_key_fingerprint(&server_ok.public_key);
        known_hosts_ok
            .trust_host_key(
                "127.0.0.1",
                server_port_ok,
                &fp_ok,
                "ssh-ed25519",
                1700000000,
            )
            .unwrap();
        let secrets_ok = Arc::new(InMemorySecretStore::new());
        let handler_ok =
            SshTransportHandler::new(known_hosts_ok, secrets_ok, TransportConfig::default())
                .with_test_agent_connector(connector_ok);

        let cancel_ok = Arc::new(AtomicBool::new(false));
        let agent_for_success = agent_handle_ok.clone();
        run_scoped_agent_scenario(agent_for_success, server_ok, move || async move {
            let outcome = handler_ok
                .connect(&host_ok, "sess-lifecycle-ok", &cancel_ok, 1700000020)
                .await;
            assert!(matches!(
                outcome,
                ConnectionAttemptOutcome::Connected { .. }
            ));
        })
        .await;

        assert!(agent_handle_ok.are_all_workers_finished());
        assert!(agent_handle_ok.completed_workers_count() > 0);
        let socket_check_ok = tokio::net::TcpStream::connect(("127.0.0.1", server_port_ok)).await;
        assert!(
            socket_check_ok.is_err(),
            "Mock SSH server socket must be released on success path"
        );
    }

    #[tokio::test]
    async fn test_fake_agent_handle_repeat_and_concurrent_stop() {
        let (priv_key, _) = generate_test_agent_key();
        let fake_agent = crate::session::agent::tests::FakeSshAgent::new(
            crate::session::agent::tests::FakeAgentBehavior::Normal {
                keys: vec![priv_key],
            },
        );
        let (connector, handle) = fake_agent.spawn_connector();

        // 1. Initial state before any worker spawned: must not report vacuous completion
        assert!(!handle.are_all_workers_finished());
        assert_eq!(handle.total_workers_spawned(), 0);
        assert_eq!(handle.completed_workers_count(), 0);

        // 2. Spawn a worker via client connect
        let client_fut = connector();
        let _client = client_fut.await.expect("agent client connect");
        assert_eq!(handle.total_workers_spawned(), 1);

        // 3. First stop call
        handle.stop().await;
        assert!(handle.are_all_workers_finished());
        assert_eq!(handle.completed_workers_count(), 1);

        // 4. Sequential repeated stop calls: single-consumer join-once semantics
        // Must be safe, idempotent, and never re-poll consumed JoinHandles
        handle.stop().await;
        handle.stop().await;
        assert!(handle.are_all_workers_finished());
        assert_eq!(handle.completed_workers_count(), 1);

        // 5. Concurrent stop calls across tasks
        let h1 = handle.clone();
        let h2 = handle.clone();
        let (r1, r2) = tokio::join!(
            tokio::spawn(async move { h1.stop().await }),
            tokio::spawn(async move { h2.stop().await }),
        );
        assert!(r1.is_ok());
        assert!(r2.is_ok());
        assert!(handle.are_all_workers_finished());
        assert_eq!(handle.completed_workers_count(), 1);
    }

    #[tokio::test]
    #[cfg(not(windows))]
    async fn test_agent_auth_rejected_on_non_windows_platform() {
        let known_hosts = KnownHostsStore::new(None);
        let secrets = Arc::new(InMemorySecretStore::new());
        let handler = SshTransportHandler::new(known_hosts, secrets, TransportConfig::default());
        let host = HostProfile {
            id: "test-agent-non-windows".to_string(),
            name: "test-agent-non-windows".to_string(),
            host: "127.0.0.1".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Agent,
            serial_baud_rate: 115_200,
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
            .connect(&host, "sess-agent-non-win", &cancel, 1700000000)
            .await;
        match outcome {
            ConnectionAttemptOutcome::Failed { error } => {
                assert!(matches!(error, TransportError::UnsupportedAuthMethod(_)));
            }
            other => panic!(
                "Expected UnsupportedAuthMethod on non-Windows, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_atomic_sftp_gate_lifecycle_and_single_ownership() {
        let gate = AtomicSftpGate::new();
        assert_eq!(gate.state(), AtomicSftpGateState::Idle);

        // Transition Idle -> Opening
        assert!(gate.try_start_opening().is_ok());
        assert_eq!(gate.state(), AtomicSftpGateState::Opening);

        // Concurrent/second open fails with Busy
        assert_eq!(gate.try_start_opening(), Err(AtomicGateError::Busy));

        // Release opening to idle (e.g. pre-dispatch refusal)
        assert!(gate.release_opening_to_idle().is_ok());
        assert_eq!(gate.state(), AtomicSftpGateState::Idle);

        // Re-acquire to Opening then mark Acquired
        assert!(gate.try_start_opening().is_ok());
        assert!(gate.mark_acquired().is_ok());
        assert_eq!(gate.state(), AtomicSftpGateState::Acquired);

        // Busy while acquired
        assert_eq!(gate.try_start_opening(), Err(AtomicGateError::Busy));

        // Release acquired back to Idle
        assert!(gate.release_acquired().is_ok());
        assert_eq!(gate.state(), AtomicSftpGateState::Idle);

        // Test sticky indeterminate
        assert!(gate.try_start_opening().is_ok());
        gate.mark_indeterminate();
        assert_eq!(gate.state(), AtomicSftpGateState::Indeterminate);

        // Indeterminate rejects subsequent attempts and cannot be released to idle or acquired
        assert_eq!(
            gate.try_start_opening(),
            Err(AtomicGateError::Indeterminate)
        );
        assert_eq!(
            gate.release_opening_to_idle(),
            Err(AtomicGateError::Indeterminate)
        );
        assert_eq!(gate.release_acquired(), Err(AtomicGateError::Indeterminate));
        assert_eq!(gate.state(), AtomicSftpGateState::Indeterminate);
    }

    #[test]
    fn test_cloned_handle_shares_gate_while_fresh_handle_gets_new_gate() {
        let gate = Arc::new(AtomicSftpGate::new());
        assert_eq!(gate.state(), AtomicSftpGateState::Idle);

        // Cloned Arc shares state
        let gate_clone = Arc::clone(&gate);
        assert!(gate.try_start_opening().is_ok());
        assert_eq!(gate_clone.state(), AtomicSftpGateState::Opening);
        assert_eq!(gate_clone.try_start_opening(), Err(AtomicGateError::Busy));

        gate.mark_indeterminate();
        assert_eq!(gate_clone.state(), AtomicSftpGateState::Indeterminate);

        // A new handle gets a completely fresh gate
        let fresh_gate = AtomicSftpGate::new();
        assert_eq!(fresh_gate.state(), AtomicSftpGateState::Idle);
        assert!(fresh_gate.try_start_opening().is_ok());

        // Old gate was never reset
        assert_eq!(gate.state(), AtomicSftpGateState::Indeterminate);
    }
}
