#![allow(
    dead_code,
    private_interfaces,
    clippy::match_like_matches_macro,
    clippy::too_many_arguments
)]

//! Private test-local suite for jump host positive routing and companion key mismatch.
//!
//! Validates:
//! 1. Successful end-to-end connect_with_jump through an authentic jump host proxying
//!    direct-tcpip to a real SSH target listener.
//! 2. Route proof: target logical destination (127.0.0.2:port) mapped strictly by the jump host
//!    to its own target listener (127.0.0.1:port), with direct-tcpip destination recording,
//!    distinct synthetic credentials, target exec round trip, and non-zero forwarded bytes.
//! 3. Lifecycle teardown: stale generation disconnect returns false leaving route live;
//!    valid disconnect tears down both target and upstream handles and stops all fixture tasks.
//! 4. Companion test: trusted jump with mismatched target fingerprint fails closed before target
//!    auth or exec is ever attempted, retaining no handles or upstream maps.

use super::*;
use crate::hosts::model::{AuthMethod, HostProfile, HostProtocol};
use crate::session::known_hosts::KnownHostsStore;
use crate::settings::secrets::InMemorySecretStore;
use russh::keys::PublicKey;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SCENARIO_TIMEOUT: Duration = Duration::from_secs(15);
const TASK_JOIN_GRACE: Duration = Duration::from_millis(500);
const TASK_REAP_TIMEOUT: Duration = Duration::from_millis(500);
const DISCONNECT_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectTcpipRecord {
    host_to_connect: String,
    port_to_connect: u32,
    originator_address: String,
    originator_port: u32,
    accepted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TaskJoinOutcome {
    CompletedNormally,
    AbortedGracefully,
    Panicked(String),
    Failed(String),
    ReapTimedOut,
}

async fn finish_and_join_task(
    mut handle: tokio::task::JoinHandle<()>,
    grace: Duration,
    reap_timeout: Duration,
) -> TaskJoinOutcome {
    tokio::select! {
        res = &mut handle => {
            match res {
                Ok(()) => TaskJoinOutcome::CompletedNormally,
                Err(e) if e.is_panic() => TaskJoinOutcome::Panicked(extract_panic_message(e)),
                Err(e) if e.is_cancelled() => TaskJoinOutcome::AbortedGracefully,
                Err(e) => TaskJoinOutcome::Failed(e.to_string()),
            }
        }
        _ = tokio::time::sleep(grace) => {
            handle.abort();
            match tokio::time::timeout(reap_timeout, &mut handle).await {
                Ok(Ok(())) => TaskJoinOutcome::CompletedNormally,
                Ok(Err(e)) if e.is_cancelled() => TaskJoinOutcome::AbortedGracefully,
                Ok(Err(e)) if e.is_panic() => TaskJoinOutcome::Panicked(extract_panic_message(e)),
                Ok(Err(e)) => TaskJoinOutcome::Failed(e.to_string()),
                Err(_) => TaskJoinOutcome::ReapTimedOut,
            }
        }
    }
}

fn extract_panic_message(err: tokio::task::JoinError) -> String {
    if let Ok(payload) = err.try_into_panic() {
        if let Some(msg) = payload.downcast_ref::<&str>() {
            (*msg).to_string()
        } else if let Some(msg) = payload.downcast_ref::<String>() {
            msg.clone()
        } else {
            "Task panicked with non-string payload".to_string()
        }
    } else {
        "Task panicked".to_string()
    }
}

#[derive(Debug, Clone)]
struct FixtureTeardownReport {
    listener_outcome: Option<TaskJoinOutcome>,
    session_outcomes: Vec<TaskJoinOutcome>,
    proxy_outcomes: Vec<TaskJoinOutcome>,
    disconnect_timeouts: usize,
}

impl FixtureTeardownReport {
    fn is_clean(&self) -> bool {
        let listener_ok = match &self.listener_outcome {
            Some(TaskJoinOutcome::CompletedNormally | TaskJoinOutcome::AbortedGracefully) => true,
            None => true,
            _ => false,
        };
        let sessions_ok = self.session_outcomes.iter().all(|o| match o {
            TaskJoinOutcome::CompletedNormally | TaskJoinOutcome::AbortedGracefully => true,
            _ => false,
        });
        let proxies_ok = self.proxy_outcomes.iter().all(|o| match o {
            TaskJoinOutcome::CompletedNormally | TaskJoinOutcome::AbortedGracefully => true,
            _ => false,
        });
        listener_ok && sessions_ok && proxies_ok && self.disconnect_timeouts == 0
    }

    fn all_proxies_completed_normally(&self) -> bool {
        !self.proxy_outcomes.is_empty()
            && self
                .proxy_outcomes
                .iter()
                .all(|o| matches!(o, TaskJoinOutcome::CompletedNormally))
    }
}

#[derive(Debug, Clone)]
struct TeardownReport {
    jump_report: FixtureTeardownReport,
    target_report: FixtureTeardownReport,
}

impl TeardownReport {
    fn is_clean(&self) -> bool {
        self.jump_report.is_clean() && self.target_report.is_clean()
    }
}

#[derive(Debug, Clone)]
struct ProxyTaskReport {
    from_client: Option<u64>,
    from_target: Option<u64>,
    completed_at: tokio::time::Instant,
    error: Option<(std::io::ErrorKind, String)>,
    is_expected_shutdown: bool,
}

fn is_expected_intentional_shutdown_io(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
    )
}

struct CountedTcpStream {
    inner: tokio::net::TcpStream,
    byte_counter: Arc<AtomicU64>,
}

impl CountedTcpStream {
    fn new(inner: tokio::net::TcpStream, byte_counter: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            byte_counter,
        }
    }
}

impl tokio::io::AsyncRead for CountedTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len() - before;
            if n > 0 {
                self.byte_counter.fetch_add(n as u64, Ordering::SeqCst);
            }
        }
        res
    }
}

impl tokio::io::AsyncWrite for CountedTcpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                self.byte_counter.fetch_add(*n as u64, Ordering::SeqCst);
            }
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct JumpServerHandler {
    expected_user: String,
    expected_password: String,
    expected_logical_host: String,
    expected_logical_port: u32,
    target_real_port: u16,
    auth_attempts: Arc<Mutex<Vec<(String, String)>>>,
    direct_tcpip_requests: Arc<Mutex<Vec<DirectTcpipRecord>>>,
    forwarded_bytes_total: Arc<AtomicU64>,
    executed_commands: Arc<Mutex<Vec<String>>>,
    proxy_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    proxy_completed_normally: Arc<AtomicUsize>,
    proxy_done_notify: Arc<tokio::sync::Notify>,
    proxy_reports: Arc<Mutex<Vec<ProxyTaskReport>>>,
}

impl russh::server::Handler for JumpServerHandler {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        self.auth_attempts
            .lock()
            .unwrap()
            .push((user.to_string(), password.to_string()));
        if user == self.expected_user && password == self.expected_password {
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
        Ok(russh::server::Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<russh::server::Msg>,
        _session: &mut russh::server::Session,
    ) -> Result<bool, Self::Error> {
        // Jump host should not execute commands directly in this suite
        Ok(false)
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        _session: &mut russh::server::Session,
    ) -> Result<bool, Self::Error> {
        let is_expected = host_to_connect == self.expected_logical_host
            && port_to_connect == self.expected_logical_port;

        self.direct_tcpip_requests
            .lock()
            .unwrap()
            .push(DirectTcpipRecord {
                host_to_connect: host_to_connect.to_string(),
                port_to_connect,
                originator_address: originator_address.to_string(),
                originator_port,
                accepted: is_expected,
            });

        if !is_expected {
            return Ok(false);
        }

        let target_addr = format!("127.0.0.1:{}", self.target_real_port);
        let target_stream = match tokio::net::TcpStream::connect(&target_addr).await {
            Ok(stream) => stream,
            Err(_) => {
                let _ = channel.eof().await;
                return Ok(false);
            }
        };
        let _ = target_stream.set_nodelay(true);

        let mut channel_stream = channel.into_stream();
        let bytes_counter = self.forwarded_bytes_total.clone();
        let normal_counter = self.proxy_completed_normally.clone();
        let done_notify = self.proxy_done_notify.clone();
        let reports_clone = self.proxy_reports.clone();

        let mut counted_target_stream = CountedTcpStream::new(target_stream, bytes_counter);

        let proxy_task = tokio::spawn(async move {
            let copy_res =
                tokio::io::copy_bidirectional(&mut channel_stream, &mut counted_target_stream)
                    .await;
            let completed_at = tokio::time::Instant::now();
            let report = match copy_res {
                Ok((from_client, from_target)) => ProxyTaskReport {
                    from_client: Some(from_client),
                    from_target: Some(from_target),
                    completed_at,
                    error: None,
                    is_expected_shutdown: true,
                },
                Err(err) => {
                    let kind = err.kind();
                    let msg = err.to_string();
                    let expected = is_expected_intentional_shutdown_io(&err);
                    ProxyTaskReport {
                        from_client: None,
                        from_target: None,
                        completed_at,
                        error: Some((kind, msg)),
                        is_expected_shutdown: expected,
                    }
                }
            };
            if report.is_expected_shutdown {
                normal_counter.fetch_add(1, Ordering::SeqCst);
            }
            reports_clone.lock().unwrap().push(report);
            done_notify.notify_waiters();
        });

        self.proxy_tasks.lock().unwrap().push(proxy_task);
        Ok(true)
    }

    async fn channel_eof(
        &mut self,
        channel: russh::ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let _ = session.close(channel);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: russh::ChannelId,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let _ = session.close(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        self.executed_commands.lock().unwrap().push(cmd);
        let _ = session.channel_failure(channel);
        let _ = session.close(channel);
        Ok(())
    }
}

struct JumpServerFixture {
    port: u16,
    public_key: PublicKey,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
    listener_task: Option<tokio::task::JoinHandle<()>>,
    session_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    session_handles: Arc<Mutex<Vec<russh::server::Handle>>>,
    proxy_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    auth_attempts: Arc<Mutex<Vec<(String, String)>>>,
    direct_tcpip_requests: Arc<Mutex<Vec<DirectTcpipRecord>>>,
    forwarded_bytes_total: Arc<AtomicU64>,
    executed_commands: Arc<Mutex<Vec<String>>>,
    proxy_completed_normally: Arc<AtomicUsize>,
    proxy_done_notify: Arc<tokio::sync::Notify>,
    proxy_reports: Arc<Mutex<Vec<ProxyTaskReport>>>,
}

impl JumpServerFixture {
    async fn start(
        expected_user: &str,
        expected_password: &str,
        expected_logical_host: &str,
        expected_logical_port: u32,
        target_real_port: u16,
    ) -> Result<Self, String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("Jump listener bind error: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Jump local_addr error: {e}"))?
            .port();

        let mut rng = ssh_key::rand_core::OsRng;
        let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
            .map_err(|e| format!("Jump keygen error: {e}"))?;
        let openssh_str = sk_priv
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|e| format!("Jump openssh error: {e}"))?;
        let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None)
            .map_err(|e| format!("Jump decode key error: {e}"))?;
        let public_key = keypair.public_key().clone();

        let server_config = Arc::new(russh::server::Config {
            auth_rejection_time: Duration::from_millis(10),
            keys: vec![keypair],
            ..Default::default()
        });

        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let mut shutdown_rx = shutdown_tx.subscribe();

        let session_handles = Arc::new(Mutex::new(Vec::new()));
        let session_tasks = Arc::new(Mutex::new(Vec::new()));
        let proxy_tasks = Arc::new(Mutex::new(Vec::new()));
        let auth_attempts = Arc::new(Mutex::new(Vec::new()));
        let direct_tcpip_requests = Arc::new(Mutex::new(Vec::new()));
        let forwarded_bytes_total = Arc::new(AtomicU64::new(0));
        let executed_commands = Arc::new(Mutex::new(Vec::new()));
        let proxy_completed_normally = Arc::new(AtomicUsize::new(0));
        let proxy_done_notify = Arc::new(tokio::sync::Notify::new());
        let proxy_reports = Arc::new(Mutex::new(Vec::new()));

        let handles_clone = session_handles.clone();
        let tasks_clone = session_tasks.clone();
        let proxy_tasks_clone = proxy_tasks.clone();
        let auth_attempts_clone = auth_attempts.clone();
        let direct_tcpip_requests_clone = direct_tcpip_requests.clone();
        let forwarded_bytes_clone = forwarded_bytes_total.clone();
        let executed_commands_clone = executed_commands.clone();
        let normal_counter_clone = proxy_completed_normally.clone();
        let done_notify_clone = proxy_done_notify.clone();
        let proxy_reports_clone = proxy_reports.clone();

        let expected_user_s = expected_user.to_string();
        let expected_password_s = expected_password.to_string();
        let expected_logical_host_s = expected_logical_host.to_string();

        let listener_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.recv() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _peer_addr)) => {
                                let cfg = server_config.clone();
                                let handler = JumpServerHandler {
                                    expected_user: expected_user_s.clone(),
                                    expected_password: expected_password_s.clone(),
                                    expected_logical_host: expected_logical_host_s.clone(),
                                    expected_logical_port,
                                    target_real_port,
                                    auth_attempts: auth_attempts_clone.clone(),
                                    direct_tcpip_requests: direct_tcpip_requests_clone.clone(),
                                    forwarded_bytes_total: forwarded_bytes_clone.clone(),
                                    executed_commands: executed_commands_clone.clone(),
                                    proxy_tasks: proxy_tasks_clone.clone(),
                                    proxy_completed_normally: normal_counter_clone.clone(),
                                    proxy_done_notify: done_notify_clone.clone(),
                                    proxy_reports: proxy_reports_clone.clone(),
                                };
                                let handles_inner = handles_clone.clone();
                                let session_handle = tokio::spawn(async move {
                                    if let Ok(session) = russh::server::run_stream(cfg, stream, handler).await {
                                        handles_inner.lock().unwrap().push(session.handle());
                                        let _ = session.await;
                                    }
                                });
                                tasks_clone.lock().unwrap().push(session_handle);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            port,
            public_key,
            shutdown_tx,
            listener_task: Some(listener_task),
            session_tasks,
            session_handles,
            proxy_tasks,
            auth_attempts,
            direct_tcpip_requests,
            forwarded_bytes_total,
            executed_commands,
            proxy_completed_normally,
            proxy_done_notify,
            proxy_reports,
        })
    }

    async fn stop(&mut self) -> FixtureTeardownReport {
        // 1. Signal shutdown to listener
        let _ = self.shutdown_tx.send(());

        // 2. Stop and join listener task BEFORE snapshotting session handles
        let listener_outcome = if let Some(task) = self.listener_task.take() {
            Some(finish_and_join_task(task, TASK_JOIN_GRACE, TASK_REAP_TIMEOUT).await)
        } else {
            None
        };

        // 3. Snapshot and disconnect session handles with bound
        let handles: Vec<russh::server::Handle> = {
            let mut lock = self.session_handles.lock().unwrap();
            lock.drain(..).collect()
        };
        let mut disconnect_timeouts = 0;
        for h in handles {
            if tokio::time::timeout(
                DISCONNECT_TIMEOUT,
                h.disconnect(
                    russh::Disconnect::ByApplication,
                    "server shutdown".to_string(),
                    "en".to_string(),
                ),
            )
            .await
            .is_err()
            {
                disconnect_timeouts += 1;
            }
        }

        // 4. Drain and join session tasks
        let sessions: Vec<tokio::task::JoinHandle<()>> = {
            let mut lock = self.session_tasks.lock().unwrap();
            lock.drain(..).collect()
        };
        let mut session_outcomes = Vec::with_capacity(sessions.len());
        for s in sessions {
            session_outcomes
                .push(finish_and_join_task(s, TASK_JOIN_GRACE, TASK_REAP_TIMEOUT).await);
        }

        // 5. Drain and join proxy tasks
        let proxies: Vec<tokio::task::JoinHandle<()>> = {
            let mut lock = self.proxy_tasks.lock().unwrap();
            lock.drain(..).collect()
        };
        let mut proxy_outcomes = Vec::with_capacity(proxies.len());
        for p in proxies {
            proxy_outcomes.push(finish_and_join_task(p, TASK_JOIN_GRACE, TASK_REAP_TIMEOUT).await);
        }

        FixtureTeardownReport {
            listener_outcome,
            session_outcomes,
            proxy_outcomes,
            disconnect_timeouts,
        }
    }
}

#[derive(Clone)]
struct TargetServerHandler {
    expected_user: String,
    expected_password: String,
    exec_stdout_marker: Vec<u8>,
    auth_attempts: Arc<Mutex<Vec<(String, String)>>>,
    executed_commands: Arc<Mutex<Vec<String>>>,
}

impl russh::server::Handler for TargetServerHandler {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        self.auth_attempts
            .lock()
            .unwrap()
            .push((user.to_string(), password.to_string()));
        if user == self.expected_user && password == self.expected_password {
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
        Ok(russh::server::Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<russh::server::Msg>,
        _session: &mut russh::server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).to_string();
        self.executed_commands.lock().unwrap().push(cmd);
        session.channel_success(channel)?;
        let _ = session.data(channel, self.exec_stdout_marker.clone());
        let _ = session.exit_status_request(channel, 0);
        let _ = session.close(channel);
        Ok(())
    }
}

struct TargetServerFixture {
    port: u16,
    public_key: PublicKey,
    shutdown_tx: tokio::sync::broadcast::Sender<()>,
    listener_task: Option<tokio::task::JoinHandle<()>>,
    session_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    session_handles: Arc<Mutex<Vec<russh::server::Handle>>>,
    auth_attempts: Arc<Mutex<Vec<(String, String)>>>,
    executed_commands: Arc<Mutex<Vec<String>>>,
}

impl TargetServerFixture {
    async fn start(
        expected_user: &str,
        expected_password: &str,
        exec_stdout_marker: Vec<u8>,
    ) -> Result<Self, String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("Target listener bind error: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Target local_addr error: {e}"))?
            .port();

        let mut rng = ssh_key::rand_core::OsRng;
        let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
            .map_err(|e| format!("Target keygen error: {e}"))?;
        let openssh_str = sk_priv
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|e| format!("Target openssh error: {e}"))?;
        let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None)
            .map_err(|e| format!("Target decode key error: {e}"))?;
        let public_key = keypair.public_key().clone();

        let server_config = Arc::new(russh::server::Config {
            auth_rejection_time: Duration::from_millis(10),
            keys: vec![keypair],
            ..Default::default()
        });

        let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
        let mut shutdown_rx = shutdown_tx.subscribe();

        let session_handles = Arc::new(Mutex::new(Vec::new()));
        let session_tasks = Arc::new(Mutex::new(Vec::new()));
        let auth_attempts = Arc::new(Mutex::new(Vec::new()));
        let executed_commands = Arc::new(Mutex::new(Vec::new()));

        let handles_clone = session_handles.clone();
        let tasks_clone = session_tasks.clone();
        let auth_attempts_clone = auth_attempts.clone();
        let executed_commands_clone = executed_commands.clone();

        let expected_user_s = expected_user.to_string();
        let expected_password_s = expected_password.to_string();

        let listener_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.recv() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _peer_addr)) => {
                                let cfg = server_config.clone();
                                let handler = TargetServerHandler {
                                    expected_user: expected_user_s.clone(),
                                    expected_password: expected_password_s.clone(),
                                    exec_stdout_marker: exec_stdout_marker.clone(),
                                    auth_attempts: auth_attempts_clone.clone(),
                                    executed_commands: executed_commands_clone.clone(),
                                };
                                let handles_inner = handles_clone.clone();
                                let session_handle = tokio::spawn(async move {
                                    if let Ok(session) = russh::server::run_stream(cfg, stream, handler).await {
                                        handles_inner.lock().unwrap().push(session.handle());
                                        let _ = session.await;
                                    }
                                });
                                tasks_clone.lock().unwrap().push(session_handle);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            port,
            public_key,
            shutdown_tx,
            listener_task: Some(listener_task),
            session_tasks,
            session_handles,
            auth_attempts,
            executed_commands,
        })
    }

    async fn stop(&mut self) -> FixtureTeardownReport {
        // 1. Signal shutdown to listener
        let _ = self.shutdown_tx.send(());

        // 2. Stop and join listener task BEFORE snapshotting session handles
        let listener_outcome = if let Some(task) = self.listener_task.take() {
            Some(finish_and_join_task(task, TASK_JOIN_GRACE, TASK_REAP_TIMEOUT).await)
        } else {
            None
        };

        // 3. Snapshot and disconnect session handles with bound
        let handles: Vec<russh::server::Handle> = {
            let mut lock = self.session_handles.lock().unwrap();
            lock.drain(..).collect()
        };
        let mut disconnect_timeouts = 0;
        for h in handles {
            if tokio::time::timeout(
                DISCONNECT_TIMEOUT,
                h.disconnect(
                    russh::Disconnect::ByApplication,
                    "server shutdown".to_string(),
                    "en".to_string(),
                ),
            )
            .await
            .is_err()
            {
                disconnect_timeouts += 1;
            }
        }

        // 4. Drain and join session tasks
        let sessions: Vec<tokio::task::JoinHandle<()>> = {
            let mut lock = self.session_tasks.lock().unwrap();
            lock.drain(..).collect()
        };
        let mut session_outcomes = Vec::with_capacity(sessions.len());
        for s in sessions {
            session_outcomes
                .push(finish_and_join_task(s, TASK_JOIN_GRACE, TASK_REAP_TIMEOUT).await);
        }

        FixtureTeardownReport {
            listener_outcome,
            session_outcomes,
            proxy_outcomes: Vec::new(),
            disconnect_timeouts,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ScenarioOutcome {
    Success,
    Panicked(String),
    TimedOut(Duration),
    ReapTimedOut,
    Cancelled,
    Failed(String),
}

#[allow(dead_code)]
impl ScenarioOutcome {
    fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }
}

#[derive(Debug, Clone)]
struct ScenarioReport {
    outcome: ScenarioOutcome,
    teardown: TeardownReport,
}

#[allow(dead_code)]
impl ScenarioReport {
    fn is_clean(&self) -> bool {
        self.teardown.is_clean()
    }

    fn is_success(&self) -> bool {
        self.outcome.is_success() && self.teardown.is_clean()
    }
}

impl std::ops::Deref for ScenarioReport {
    type Target = TeardownReport;

    fn deref(&self) -> &Self::Target {
        &self.teardown
    }
}

#[derive(Clone)]
struct JumpScenarioContext {
    handler: Arc<SshTransportHandler>,
    known_hosts: KnownHostsStore,
    secret_store: Arc<InMemorySecretStore>,
    jump_profile: HostProfile,
    target_profile: HostProfile,
    jump_port: u16,
    target_port: u16,
    jump_key: PublicKey,
    target_key: PublicKey,
    jump_auth_attempts: Arc<Mutex<Vec<(String, String)>>>,
    jump_direct_tcpip_requests: Arc<Mutex<Vec<DirectTcpipRecord>>>,
    jump_forwarded_bytes: Arc<AtomicU64>,
    jump_executed_commands: Arc<Mutex<Vec<String>>>,
    jump_proxy_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    jump_proxy_reports: Arc<Mutex<Vec<ProxyTaskReport>>>,
    jump_proxy_normal_completions: Arc<AtomicUsize>,
    jump_proxy_done_notify: Arc<tokio::sync::Notify>,
    target_auth_attempts: Arc<Mutex<Vec<(String, String)>>>,
    target_executed_commands: Arc<Mutex<Vec<String>>>,
}

impl JumpScenarioContext {
    async fn await_jump_proxy_normal_completion(
        &self,
        expected_count: usize,
        timeout: Duration,
    ) -> Result<usize, String> {
        let start = tokio::time::Instant::now();
        loop {
            {
                let reports = self.jump_proxy_reports.lock().unwrap();
                for r in reports.iter() {
                    if !r.is_expected_shutdown {
                        if let Some((kind, msg)) = &r.error {
                            return Err(format!(
                                "Proxy task terminated with unexpected I/O error: kind={kind:?}, message='{msg}'"
                            ));
                        } else {
                            return Err("Proxy task terminated unexpectedly without error details"
                                .to_string());
                        }
                    }
                }
            }

            let count = self.jump_proxy_normal_completions.load(Ordering::SeqCst);
            if count >= expected_count {
                let all_finished = {
                    let tasks = self.jump_proxy_tasks.lock().unwrap();
                    !tasks.is_empty() && tasks.iter().all(|t| t.is_finished())
                };
                if all_finished {
                    return Ok(count);
                }
            }

            if start.elapsed() >= timeout {
                let reports_summary = {
                    let reports = self.jump_proxy_reports.lock().unwrap();
                    format!("{reports:?}")
                };
                return Err(format!(
                    "Timed out after {timeout:?} waiting for {expected_count} proxy completions (observed {count}, reports: {reports_summary})"
                ));
            }

            tokio::select! {
                _ = self.jump_proxy_done_notify.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
        }
    }
}

async fn run_jump_scenario<F, Fut>(scenario_timeout: Duration, scenario: F) -> ScenarioReport
where
    F: FnOnce(JumpScenarioContext) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut target_server = TargetServerFixture::start(
        "target_positive_user",
        "TargetPositivePass2026!",
        b"JUMP_TARGET_EXEC_OK\n".to_vec(),
    )
    .await
    .expect("Failed to start target server fixture");

    let target_port = target_server.port;
    let target_key = target_server.public_key.clone();

    // Safe setup: if second fixture creation fails, dispose target server first
    let mut jump_server = match JumpServerFixture::start(
        "jump_positive_user",
        "JumpPositivePass2026!",
        "127.0.0.2",
        target_port as u32,
        target_port,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            let target_report = target_server.stop().await;
            panic!(
                "Failed to start jump server fixture: {e}; target teardown clean={}",
                target_report.is_clean()
            );
        }
    };

    let jump_port = jump_server.port;
    let jump_key = jump_server.public_key.clone();

    let jump_auth_attempts = jump_server.auth_attempts.clone();
    let jump_direct_tcpip_requests = jump_server.direct_tcpip_requests.clone();
    let jump_forwarded_bytes = jump_server.forwarded_bytes_total.clone();
    let jump_executed_commands = jump_server.executed_commands.clone();
    let jump_proxy_tasks = jump_server.proxy_tasks.clone();
    let jump_proxy_reports = jump_server.proxy_reports.clone();
    let jump_proxy_normal_completions = jump_server.proxy_completed_normally.clone();
    let jump_proxy_done_notify = jump_server.proxy_done_notify.clone();

    let target_auth_attempts = target_server.auth_attempts.clone();
    let target_executed_commands = target_server.executed_commands.clone();

    let known_hosts = KnownHostsStore::new(None);
    let secret_store = Arc::new(InMemorySecretStore::new());

    let handler = Arc::new(SshTransportHandler::new(
        known_hosts.clone(),
        secret_store.clone(),
        TransportConfig {
            timeout: Duration::from_secs(5),
            retry_attempts: 1,
        },
    ));

    let jump_profile = HostProfile {
        id: "jump-bastion-id".to_string(),
        name: "jump-bastion".to_string(),
        host: "127.0.0.1".to_string(),
        port: jump_port,
        protocol: HostProtocol::Ssh,
        username: "jump_positive_user".to_string(),
        auth_method: AuthMethod::Password,
        serial_baud_rate: 115_200,
        key_path: None,
        group: "bastion".to_string(),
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
        &jump_profile,
        "JumpPositivePass2026!",
    )
    .unwrap();

    let target_profile = HostProfile {
        id: "target-internal-id".to_string(),
        name: "target-internal".to_string(),
        host: "127.0.0.2".to_string(),
        port: target_port,
        protocol: HostProtocol::Ssh,
        username: "target_positive_user".to_string(),
        auth_method: AuthMethod::Password,
        serial_baud_rate: 115_200,
        key_path: None,
        group: "internal".to_string(),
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
        &target_profile,
        "TargetPositivePass2026!",
    )
    .unwrap();

    let ctx = JumpScenarioContext {
        handler,
        known_hosts,
        secret_store,
        jump_profile,
        target_profile,
        jump_port,
        target_port,
        jump_key,
        target_key,
        jump_auth_attempts,
        jump_direct_tcpip_requests,
        jump_forwarded_bytes,
        jump_executed_commands,
        jump_proxy_tasks,
        jump_proxy_reports,
        jump_proxy_normal_completions,
        jump_proxy_done_notify,
        target_auth_attempts,
        target_executed_commands,
    };

    let mut scenario_task = tokio::spawn(async move {
        scenario(ctx).await;
    });

    let outcome = tokio::select! {
        join_res = &mut scenario_task => {
            match join_res {
                Ok(()) => ScenarioOutcome::Success,
                Err(join_err) => {
                    if join_err.is_panic() {
                        ScenarioOutcome::Panicked(extract_panic_message(join_err))
                    } else if join_err.is_cancelled() {
                        ScenarioOutcome::Cancelled
                    } else {
                        ScenarioOutcome::Failed(join_err.to_string())
                    }
                }
            }
        }
        _ = tokio::time::sleep(scenario_timeout) => {
            scenario_task.abort();
            match tokio::time::timeout(TASK_REAP_TIMEOUT, scenario_task).await {
                Ok(Ok(())) => ScenarioOutcome::TimedOut(scenario_timeout),
                Ok(Err(join_err)) if join_err.is_cancelled() => {
                    ScenarioOutcome::TimedOut(scenario_timeout)
                }
                Ok(Err(join_err)) if join_err.is_panic() => {
                    ScenarioOutcome::Panicked(extract_panic_message(join_err))
                }
                Ok(Err(join_err)) => ScenarioOutcome::Failed(join_err.to_string()),
                Err(_) => ScenarioOutcome::ReapTimedOut,
            }
        }
    };

    // Teardown ownership remains strictly with outer runner
    let jump_report = jump_server.stop().await;
    let target_report = target_server.stop().await;

    let teardown = TeardownReport {
        jump_report,
        target_report,
    };

    ScenarioReport { outcome, teardown }
}

#[tokio::test]
async fn test_jump_host_positive_routed_connection_and_exec() {
    let teardown_report = run_jump_scenario(SCENARIO_TIMEOUT, |ctx| async move {
        let jump_fp = compute_public_key_fingerprint(&ctx.jump_key);
        let target_fp = compute_public_key_fingerprint(&ctx.target_key);

        ctx.known_hosts
            .trust_host_key(
                "127.0.0.1",
                ctx.jump_port,
                &jump_fp,
                "ssh-ed25519",
                1700000000,
            )
            .expect("Trust jump host key");
        ctx.known_hosts
            .trust_host_key(
                "127.0.0.2",
                ctx.target_port,
                &target_fp,
                "ssh-ed25519",
                1700000000,
            )
            .expect("Trust target host key");

        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = ctx
            .handler
            .connect_with_jump(
                &ctx.target_profile,
                Some(&ctx.jump_profile),
                "sess-jump-pos",
                &cancel,
                1700000000,
            )
            .await;

        match &outcome {
            ConnectionAttemptOutcome::Connected {
                session_id,
                initial_lines,
            } => {
                assert_eq!(session_id, "sess-jump-pos");
                let trace_found = initial_lines.iter().any(|line| {
                    line.content.contains("经由跳板机")
                        && line.content.contains("jump-bastion")
                        && line.content.contains("direct-tcpip")
                });
                assert!(
                    trace_found,
                    "Terminal lines must include jump hop notification, got: {initial_lines:?}"
                );
            }
            other => panic!("Expected Connected outcome for positive jump connect, got: {other:?}"),
        }

        let target_handle = ctx
            .handler
            .get_session_handle("sess-jump-pos")
            .await
            .expect("Target session handle must be retained");
        assert_eq!(target_handle.session_id, "sess-jump-pos");
        assert_eq!(target_handle.host_id, "target-internal-id");
        assert_eq!(target_handle.host, "127.0.0.2");
        assert_eq!(target_handle.port, ctx.target_port);
        let current_gen = ctx.handler.get_session_generation("sess-jump-pos").await;
        assert_eq!(target_handle.generation, current_gen);

        let upstream_handle = ctx
            .handler
            .get_session_handle("sess-jump-pos#jump")
            .await
            .expect("Upstream jump handle must be retained");
        assert_eq!(upstream_handle.session_id, "sess-jump-pos#jump");
        assert_eq!(upstream_handle.host_id, "jump-bastion-id");
        assert_eq!(upstream_handle.host, "127.0.0.1");
        assert_eq!(upstream_handle.port, ctx.jump_port);
        assert!(
            !Arc::ptr_eq(&target_handle, &upstream_handle),
            "Target handle and upstream handle must be distinct"
        );

        {
            let upstreams = ctx.handler.jump_upstreams.lock().await;
            assert_eq!(
                upstreams.get("sess-jump-pos").map(|s| s.as_str()),
                Some("sess-jump-pos#jump")
            );
        }

        let exec_res = target_handle
            .exec_bounded(
                "echo JUMP_ROUTE_VERIFY",
                "target-internal-id",
                current_gen,
                Duration::from_secs(5),
                1024 * 1024,
            )
            .await
            .expect("exec_bounded over routed jump connection should succeed");

        assert_eq!(exec_res.exit_status, 0);
        assert_eq!(exec_res.stdout, "JUMP_TARGET_EXEC_OK\n");
        assert!(exec_res.stderr.is_empty());

        {
            let target_auths = ctx.target_auth_attempts.lock().unwrap();
            assert_eq!(
                target_auths.len(),
                1,
                "Target server must have received exactly one auth attempt"
            );
            assert_eq!(target_auths[0].0, "target_positive_user");
            assert_eq!(target_auths[0].1, "TargetPositivePass2026!");
        }
        {
            let target_cmds = ctx.target_executed_commands.lock().unwrap();
            assert_eq!(
                target_cmds.len(),
                1,
                "Target server must have received exactly one exec command so far"
            );
            assert_eq!(target_cmds[0], "echo JUMP_ROUTE_VERIFY");
        }

        {
            let jump_auths = ctx.jump_auth_attempts.lock().unwrap();
            assert_eq!(
                jump_auths.len(),
                1,
                "Jump server must have received exactly one auth attempt"
            );
            assert_eq!(jump_auths[0].0, "jump_positive_user");
            assert_eq!(jump_auths[0].1, "JumpPositivePass2026!");
        }
        {
            let jump_cmds = ctx.jump_executed_commands.lock().unwrap();
            assert!(
                jump_cmds.is_empty(),
                "Jump server must NOT receive any exec commands"
            );
        }
        {
            let jump_routes = ctx.jump_direct_tcpip_requests.lock().unwrap();
            assert_eq!(
                jump_routes.len(),
                1,
                "Jump server must have received exactly one direct-tcpip request"
            );
            assert_eq!(jump_routes[0].host_to_connect, "127.0.0.2");
            assert_eq!(jump_routes[0].port_to_connect, ctx.target_port as u32);
            assert!(jump_routes[0].accepted);
        }

        let stale_disc = ctx
            .handler
            .disconnect_session_generation("sess-jump-pos", current_gen + 999)
            .await
            .expect("stale disconnect call");
        assert!(
            !stale_disc,
            "Stale generation disconnect must return false"
        );
        assert!(
            ctx.handler
                .get_session_handle("sess-jump-pos")
                .await
                .is_some(),
            "Target session handle must remain live after stale disconnect"
        );
        assert!(
            ctx.handler
                .get_session_handle("sess-jump-pos#jump")
                .await
                .is_some(),
            "Upstream handle must remain live after stale disconnect"
        );

        // Defect 4: Perform bounded target exec round trip AFTER stale disconnect
        let post_stale_exec = target_handle
            .exec_bounded(
                "echo JUMP_STALE_VERIFY",
                "target-internal-id",
                current_gen,
                Duration::from_secs(5),
                1024 * 1024,
            )
            .await
            .expect("exec_bounded over routed jump connection should succeed after stale disconnect");

        assert_eq!(post_stale_exec.exit_status, 0);
        assert_eq!(post_stale_exec.stdout, "JUMP_TARGET_EXEC_OK\n");
        assert!(post_stale_exec.stderr.is_empty());

        // Adjust expected target command count precisely (now 2 commands)
        {
            let target_cmds = ctx.target_executed_commands.lock().unwrap();
            assert_eq!(
                target_cmds.len(),
                2,
                "Target server must have received exactly two exec commands"
            );
            assert_eq!(target_cmds[0], "echo JUMP_ROUTE_VERIFY");
            assert_eq!(target_cmds[1], "echo JUMP_STALE_VERIFY");
        }
        {
            let jump_cmds = ctx.jump_executed_commands.lock().unwrap();
            assert!(
                jump_cmds.is_empty(),
                "Jump server must still receive NO exec commands"
            );
        }

        {
            let proxy_tasks = ctx.jump_proxy_tasks.lock().unwrap();
            assert_eq!(
                proxy_tasks.len(),
                1,
                "Exactly one proxy task must have been spawned for the routed connection"
            );
            assert!(
                !proxy_tasks[0].is_finished(),
                "Proxy task must still be running after second target exec and before intentional disconnect"
            );
        }
        {
            let reports = ctx.jump_proxy_reports.lock().unwrap();
            assert!(
                reports.is_empty(),
                "Proxy task must have no completed or error report before intentional disconnect, got: {reports:?}"
            );
        }
        assert_eq!(
            ctx.jump_proxy_normal_completions.load(Ordering::SeqCst),
            0,
            "Proxy normal completions must be zero before intentional disconnect"
        );

        let disconnect_start = tokio::time::Instant::now();
        let disc = ctx
            .handler
            .disconnect_session("sess-jump-pos")
            .await
            .expect("current disconnect call");
        assert!(disc, "Current session disconnect must return true");
        assert!(
            ctx.handler
                .get_session_handle("sess-jump-pos")
                .await
                .is_none(),
            "Target handle must be removed from active handles"
        );
        assert!(
            ctx.handler
                .get_session_handle("sess-jump-pos#jump")
                .await
                .is_none(),
            "Upstream handle must be removed from active handles"
        );
        assert!(
            target_handle.is_disconnected(),
            "Target handle must be marked disconnected"
        );
        assert!(
            upstream_handle.is_disconnected(),
            "Upstream handle must be marked disconnected"
        );
        {
            let upstreams = ctx.handler.jump_upstreams.lock().await;
            assert!(
                !upstreams.contains_key("sess-jump-pos"),
                "Upstream mapping must be removed"
            );
        }

        // Defect 1: Await real normal proxy completion after current disconnect
        // before asserting forwarded bytes > 0.
        ctx.await_jump_proxy_normal_completion(1, Duration::from_secs(3))
            .await
            .expect("Jump proxy task must complete normally after current disconnect");

        {
            let reports = ctx.jump_proxy_reports.lock().unwrap();
            assert_eq!(
                reports.len(),
                1,
                "Expected exactly one proxy task report for positive route"
            );
            let report = &reports[0];
            assert!(
                report.is_expected_shutdown,
                "Proxy task must complete with expected intentional shutdown: {:?}",
                report
            );
            assert!(
                report.completed_at >= disconnect_start,
                "Proxy completion instant ({:?}) must be >= disconnect start instant ({:?})",
                report.completed_at,
                disconnect_start
            );
            println!("Observed positive jump proxy report: {report:?}");
        }

        let fwd_bytes = ctx.jump_forwarded_bytes.load(Ordering::SeqCst);
        assert!(
            fwd_bytes > 0,
            "Jump server must have forwarded non-zero bytes (SSH handshake and exec data), got {fwd_bytes}"
        );
    })
    .await;

    assert_eq!(
        teardown_report.outcome,
        ScenarioOutcome::Success,
        "Positive routed scenario body must succeed: {:?}",
        teardown_report.outcome
    );
    assert!(
        teardown_report.is_clean(),
        "Teardown must be clean: {teardown_report:?}"
    );
    assert!(
        teardown_report.jump_report.all_proxies_completed_normally(),
        "Positive proxy must finish normally for route teardown proof: {teardown_report:?}"
    );
}

#[tokio::test]
async fn test_jump_host_companion_target_key_mismatch_fails_closed() {
    let teardown_report = run_jump_scenario(SCENARIO_TIMEOUT, |ctx| async move {
        let jump_fp = compute_public_key_fingerprint(&ctx.jump_key);
        let real_target_fp = compute_public_key_fingerprint(&ctx.target_key);
        let bogus_target_fp = "SHA256:0000000000000000000000000000000000000000000";

        ctx.known_hosts
            .trust_host_key(
                "127.0.0.1",
                ctx.jump_port,
                &jump_fp,
                "ssh-ed25519",
                1700000000,
            )
            .expect("Trust jump host key");
        ctx.known_hosts
            .trust_host_key(
                "127.0.0.2",
                ctx.target_port,
                bogus_target_fp,
                "ssh-ed25519",
                1700000000,
            )
            .expect("Trust mismatched target host key");

        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = ctx
            .handler
            .connect_with_jump(
                &ctx.target_profile,
                Some(&ctx.jump_profile),
                "sess-jump-mismatch",
                &cancel,
                1700000000,
            )
            .await;

        match outcome {
            ConnectionAttemptOutcome::Failed { error } => match error {
                TransportError::HostKeyMismatch { expected, actual } => {
                    assert_eq!(expected, bogus_target_fp);
                    assert_eq!(actual, real_target_fp);
                }
                other => panic!("Expected HostKeyMismatch error, got: {other:?}"),
            },
            other => panic!("Expected Failed outcome for mismatched target key, got: {other:?}"),
        }

        {
            let jump_routes = ctx.jump_direct_tcpip_requests.lock().unwrap();
            assert_eq!(
                jump_routes.len(),
                1,
                "Hop route must have been requested through jump host"
            );
            assert_eq!(jump_routes[0].host_to_connect, "127.0.0.2");
            assert_eq!(jump_routes[0].port_to_connect, ctx.target_port as u32);
            assert!(jump_routes[0].accepted);
        }

        {
            let target_auths = ctx.target_auth_attempts.lock().unwrap();
            assert!(
                target_auths.is_empty(),
                "Target auth must NEVER be called when target host key verification fails closed"
            );
        }
        {
            let target_cmds = ctx.target_executed_commands.lock().unwrap();
            assert!(
                target_cmds.is_empty(),
                "Target exec must NEVER be called when target host key verification fails closed"
            );
        }

        assert!(
            ctx.handler
                .get_session_handle("sess-jump-mismatch")
                .await
                .is_none(),
            "Target handle must not be retained"
        );
        assert!(
            ctx.handler
                .get_session_handle("sess-jump-mismatch#jump")
                .await
                .is_none(),
            "Upstream handle must be cleaned up"
        );
        {
            let upstreams = ctx.handler.jump_upstreams.lock().await;
            assert!(
                !upstreams.contains_key("sess-jump-mismatch"),
                "No jump upstream mapping should exist"
            );
        }
    })
    .await;

    assert_eq!(
        teardown_report.outcome,
        ScenarioOutcome::Success,
        "Target key mismatch scenario body must succeed: {:?}",
        teardown_report.outcome
    );
    assert!(
        teardown_report.is_clean(),
        "Teardown must be clean after target key mismatch failure: {teardown_report:?}"
    );
}

#[tokio::test]
async fn test_jump_host_scenario_panic_guarantees_outer_teardown() {
    const INDUCED_PANIC_MSG: &str = "Induced scenario assertion failure for teardown verification";

    let report = run_jump_scenario(SCENARIO_TIMEOUT, |_ctx| async move {
        panic!("{}", INDUCED_PANIC_MSG);
    })
    .await;

    match &report.outcome {
        ScenarioOutcome::Panicked(msg) => {
            assert!(
                msg.contains(INDUCED_PANIC_MSG),
                "Expected induced panic message '{INDUCED_PANIC_MSG}', got: '{msg}'"
            );
        }
        other => panic!("Expected Panicked outcome, got: {other:?}"),
    }

    assert!(
        report.teardown.is_clean(),
        "Outer teardown must be clean after scenario panic: {:?}",
        report.teardown
    );
    assert!(
        report.teardown.jump_report.listener_outcome.is_some(),
        "Jump listener must be stopped and joined"
    );
    assert!(
        report.teardown.target_report.listener_outcome.is_some(),
        "Target listener must be stopped and joined"
    );
    assert_eq!(
        report.teardown.jump_report.disconnect_timeouts, 0,
        "No disconnect timeouts on jump server"
    );
    assert_eq!(
        report.teardown.target_report.disconnect_timeouts, 0,
        "No disconnect timeouts on target server"
    );
}

/// A two-hop chain must carry the target handshake through both jump hosts and
/// tear every upstream session down when the target disconnects.
#[tokio::test]
async fn test_multi_hop_chain_routes_and_tears_down() {
    let mut target = TargetServerFixture::start(
        "chain_target_user",
        "TargetChainPass2026!",
        b"CHAIN_MARKER\n".to_vec(),
    )
    .await
    .expect("target fixture");
    let mut jump_b = JumpServerFixture::start(
        "chain_jump_b",
        "JumpBPass2026!",
        "127.0.0.1",
        target.port as u32,
        target.port,
    )
    .await
    .expect("jump B fixture");
    let mut jump_c = JumpServerFixture::start(
        "chain_jump_c",
        "JumpCPass2026!",
        "127.0.0.1",
        jump_b.port as u32,
        jump_b.port,
    )
    .await
    .expect("jump C fixture");

    let known_hosts = KnownHostsStore::new(None);
    let now = 1_700_000_000;
    for (port, key) in [
        (target.port, &target.public_key),
        (jump_b.port, &jump_b.public_key),
        (jump_c.port, &jump_c.public_key),
    ] {
        known_hosts
            .trust_host_key(
                "127.0.0.1",
                port,
                &compute_public_key_fingerprint(key),
                "ssh-ed25519",
                now,
            )
            .expect("trust chain host key");
    }

    let secrets = Arc::new(InMemorySecretStore::new());
    let handler = Arc::new(SshTransportHandler::new(
        known_hosts,
        secrets,
        TransportConfig {
            timeout: Duration::from_secs(5),
            retry_attempts: 1,
        },
    ));

    let profile = |id: &str, name: &str, port: u16, user: &str| HostProfile {
        id: id.to_string(),
        name: name.to_string(),
        host: "127.0.0.1".to_string(),
        port,
        protocol: HostProtocol::Ssh,
        username: user.to_string(),
        auth_method: AuthMethod::Password,
        serial_baud_rate: 115_200,
        key_path: None,
        group: "chain".to_string(),
        os: "Linux".to_string(),
        notes: String::new(),
        is_favorite: false,
        is_demo: false,
        latency_ms: 1,
        created_at_utc: 0,
        updated_at_utc: 0,
    };
    let target_profile = profile(
        "chain-target",
        "chain-target",
        target.port,
        "chain_target_user",
    );
    let jump_b_profile = profile("chain-jump-b", "chain-jump-b", jump_b.port, "chain_jump_b");
    let jump_c_profile = profile("chain-jump-c", "chain-jump-c", jump_c.port, "chain_jump_c");
    for (host, password) in [
        (&target_profile, "TargetChainPass2026!"),
        (&jump_b_profile, "JumpBPass2026!"),
        (&jump_c_profile, "JumpCPass2026!"),
    ] {
        crate::settings::secrets::set_bound_host_password(
            handler.secret_store.as_ref(),
            host,
            password,
        )
        .expect("store chain credential");
    }

    let cancel = Arc::new(AtomicBool::new(false));
    let outcome = handler
        .connect_with_chain(
            &target_profile,
            &[jump_b_profile, jump_c_profile],
            "sess-chain",
            &cancel,
            now,
        )
        .await;

    match &outcome {
        ConnectionAttemptOutcome::Connected { initial_lines, .. } => {
            let trace = initial_lines
                .iter()
                .map(|line| line.content.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                trace.contains("chain-jump-b") && trace.contains("chain-jump-c"),
                "target trace must name both hops: {trace}"
            );
        }
        other => panic!("expected Connected chain outcome, got {other:?}"),
    }

    let target_handle = handler
        .get_session_handle("sess-chain")
        .await
        .expect("target handle");
    let generation = target_handle.generation;
    let exec = target_handle
        .exec_bounded(
            "echo CHAIN",
            "chain-target",
            generation,
            Duration::from_secs(5),
            64 * 1024,
        )
        .await
        .expect("exec through chain");
    assert!(
        exec.stdout.contains("CHAIN_MARKER"),
        "exec output did not traverse the chain"
    );

    assert!(
        handler
            .get_session_handle("sess-chain#jump-1")
            .await
            .is_some(),
        "far jump handle must exist"
    );
    assert!(
        handler
            .get_session_handle("sess-chain#jump-2")
            .await
            .is_some(),
        "near jump handle must exist"
    );
    {
        let upstreams = handler.jump_upstreams.lock().await;
        assert_eq!(
            upstreams.get("sess-chain").map(String::as_str),
            Some("sess-chain#jump-2")
        );
        assert_eq!(
            upstreams.get("sess-chain#jump-2").map(String::as_str),
            Some("sess-chain#jump-1")
        );
    }

    handler
        .disconnect_session("sess-chain")
        .await
        .expect("disconnect chain");
    for session_id in ["sess-chain", "sess-chain#jump-1", "sess-chain#jump-2"] {
        assert!(
            handler.get_session_handle(session_id).await.is_none(),
            "chain session {session_id} must be torn down"
        );
    }
    assert!(handler.jump_upstreams.lock().await.is_empty());

    let b_report = jump_b.stop().await;
    let c_report = jump_c.stop().await;
    let target_report = target.stop().await;
    assert!(b_report.is_clean(), "jump B teardown: {b_report:?}");
    assert!(c_report.is_clean(), "jump C teardown: {c_report:?}");
    assert!(
        target_report.is_clean(),
        "target teardown: {target_report:?}"
    );
}

#[tokio::test]
async fn test_jump_host_scenario_timeout_guarantees_outer_teardown() {
    struct DropDetector(Arc<AtomicBool>);
    impl Drop for DropDetector {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let started = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));

    let started_clone = started.clone();
    let dropped_clone = dropped.clone();
    let scenario_timeout = Duration::from_millis(50);

    let report = run_jump_scenario(scenario_timeout, |_ctx| async move {
        let _guard = DropDetector(dropped_clone);
        started_clone.store(true, Ordering::SeqCst);
        std::future::pending::<()>().await;
    })
    .await;

    assert!(
        started.load(Ordering::SeqCst),
        "Scenario body must have started before timing out"
    );
    assert_eq!(
        report.outcome,
        ScenarioOutcome::TimedOut(scenario_timeout),
        "Runner must report TimedOut outcome for expired scenario"
    );
    assert!(
        dropped.load(Ordering::SeqCst),
        "Scenario body must be dropped and joined on abort reap"
    );
    assert!(
        report.teardown.is_clean(),
        "Outer teardown must be clean after scenario timeout: {:?}",
        report.teardown
    );
    assert!(
        report.teardown.jump_report.listener_outcome.is_some(),
        "Jump listener must be stopped and joined"
    );
    assert!(
        report.teardown.target_report.listener_outcome.is_some(),
        "Target listener must be stopped and joined"
    );
    assert_eq!(
        report.teardown.jump_report.disconnect_timeouts, 0,
        "No disconnect timeouts on jump server"
    );
    assert_eq!(
        report.teardown.target_report.disconnect_timeouts, 0,
        "No disconnect timeouts on target server"
    );
}
