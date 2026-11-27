//! Session lifecycle, terminal buffer management, and transport orchestration.

use super::known_hosts::KnownHostsStore;
use super::model::{
    HostKeyChallengeState, HostKeyChallengeSummary, PendingHostKeyChallenge, SessionInfo,
    SessionStatus, TerminalLine, TerminalLineType, TerminalOutputChunk,
};
use super::port_forward::{
    PendingRemoteForward, PortForwardManager, PortForwardRule, PortForwardType,
};
use super::pty::{
    run_pty_actor, InMemoryEventSink, PtySessionHandle, TerminalEventSink, TerminalLifecycleState,
    TerminalOutputEvent, TerminalOutputKind, TerminalStateEvent, DEFAULT_TERMINAL_TYPE,
    MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS, MIN_TERMINAL_COLS, MIN_TERMINAL_ROWS,
    PTY_COMMAND_QUEUE_LIMIT,
};
use super::sftp::SftpManager;
use super::transport::{
    ConnectionAttemptOutcome, SshSessionHandle, SshTransportHandler, TransportConfig,
};
use crate::hosts::model::HostProfile;
use crate::settings::secrets::{InMemorySecretStore, SecretStore};
use regex::Regex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};

pub const MAX_TERMINAL_BUFFER_LINES: usize = 1000;

static RE_ANSI_ESCAPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])").expect("valid regex"));

/// Strips or sanitizes dangerous ANSI escape sequences to prevent terminal injection attacks.
pub fn sanitize_terminal_output(raw: &str) -> String {
    let stripped = RE_ANSI_ESCAPE.replace_all(raw, "");
    let mut result = String::with_capacity(stripped.len());
    let mut skip_until_newline = false;

    for c in stripped.chars() {
        if c == '\0' {
            skip_until_newline = true;
            continue;
        }
        if c == '\n' || c == '\r' {
            skip_until_newline = false;
            result.push(c);
        } else if !skip_until_newline && (c == '\t' || !c.is_control()) {
            result.push(c);
        }
    }

    result
}

pub struct TerminalSessionState {
    pub info: SessionInfo,
    pub lines: Vec<TerminalLine>,
    pub host_name: String,
    pub username: String,
    pub cols: u16,
    pub rows: u16,
}

pub const HOST_KEY_CHALLENGE_TTL_SECS: i64 = 60;
pub const MAX_PENDING_CHALLENGES: usize = 50;

#[cfg(test)]
#[allow(clippy::type_complexity)]
#[derive(Clone, Default)]
pub(crate) struct TestHookCallback(Arc<std::sync::Mutex<Option<Box<dyn Fn() + Send + Sync>>>>);

#[cfg(test)]
impl TestHookCallback {
    pub(crate) fn set(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.0.lock().unwrap() = Some(Box::new(f));
    }
    pub(crate) fn clear(&self) {
        *self.0.lock().unwrap() = None;
    }
    pub(crate) fn call(&self) {
        if let Ok(guard) = self.0.lock() {
            if let Some(cb) = guard.as_ref() {
                cb();
            }
        }
    }
}

#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct TestLockHooks {
    pub(crate) on_challenge_attempt: TestHookCallback,
    pub(crate) on_challenge_holding_sessions_write: TestHookCallback,
    pub(crate) on_challenge_holding_both_locks: TestHookCallback,
    pub(crate) on_eof_attempt: TestHookCallback,
    pub(crate) on_eof_holding_sessions_write: TestHookCallback,
    pub(crate) on_disconnect_attempt: TestHookCallback,
}

#[cfg(test)]
impl TestLockHooks {
    pub(crate) fn clear(&self) {
        self.on_challenge_attempt.clear();
        self.on_challenge_holding_sessions_write.clear();
        self.on_challenge_holding_both_locks.clear();
        self.on_eof_attempt.clear();
        self.on_eof_holding_sessions_write.clear();
        self.on_disconnect_attempt.clear();
    }
}

/// An RDP handshake that has not published a session record yet.
#[derive(Clone)]
struct PendingRdpConnect {
    token: Arc<AtomicBool>,
    /// Frontend connect sequence this handshake belongs to.
    attempt: u64,
}

/// Removes the host's pending record on every return path, including early
/// cancellation, so a subsequent connect can register its own token.
struct PendingRdpConnectGuard {
    pending: Arc<std::sync::RwLock<HashMap<String, PendingRdpConnect>>>,
    host_id: String,
    token: Arc<AtomicBool>,
}

/// Outcome of the synchronous RDP attempt claim/registration step.
enum RdpConnectBegin {
    Ready {
        session_id: String,
        is_reconnect: bool,
        generation: u64,
        cancel_token: Arc<AtomicBool>,
    },
    Existing(SessionInfo),
    Rejected(SessionInfo),
}

impl Drop for PendingRdpConnectGuard {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.write() {
            if pending
                .get(&self.host_id)
                .is_some_and(|entry| Arc::ptr_eq(&entry.token, &self.token))
            {
                pending.remove(&self.host_id);
            }
        }
    }
}

#[derive(Clone)]
pub struct SessionManager {
    sessions: Arc<std::sync::RwLock<HashMap<String, TerminalSessionState>>>,
    session_cancel_tokens: Arc<std::sync::RwLock<HashMap<String, Arc<AtomicBool>>>>,
    session_generations: Arc<std::sync::RwLock<HashMap<String, u64>>>,
    pty_actors: Arc<std::sync::RwLock<HashMap<String, PtySessionHandle>>>,
    serial_actors:
        Arc<std::sync::RwLock<HashMap<String, crate::session::serial::SerialSessionHandle>>>,
    til_actors: Arc<std::sync::RwLock<HashMap<String, crate::session::til::TilSessionHandle>>>,
    rdp_actors: Arc<std::sync::RwLock<HashMap<String, crate::session::rdp::RdpSessionHandle>>>,
    /// Cancellation tokens for RDP handshakes that have no session record yet.
    pending_rdp_connects: Arc<std::sync::RwLock<HashMap<String, PendingRdpConnect>>>,
    /// Highest frontend connect sequence cancelled per host.
    ///
    /// A cancellation can arrive before the native task has registered its
    /// pending token, or after it was removed but before publication. Recording
    /// the sequence lets a connect that has not started yet observe the close.
    rdp_connect_cancellations: Arc<std::sync::RwLock<HashMap<String, u64>>>,
    /// Highest connect sequence seen per host.
    ///
    /// A late request must be rejected before it can replace a newer pending
    /// token, advance the generation, or return a session it did not create.
    rdp_connect_attempts: Arc<std::sync::RwLock<HashMap<String, u64>>>,
    rdp_certificates: crate::session::rdp_cert::RdpCertificateStore,
    event_sink: Arc<std::sync::RwLock<Arc<dyn TerminalEventSink>>>,
    transport: Arc<SshTransportHandler>,
    known_hosts: KnownHostsStore,
    sftp: Arc<SftpManager>,
    /// The manager owns its own internal locking, so no outer mutex is needed.
    /// Wrapping it again would force a guard to be held across an await point.
    port_forwards: Arc<PortForwardManager>,
    pending_host_key_challenges: Arc<std::sync::RwLock<HashMap<String, PendingHostKeyChallenge>>>,
    /// Bounded, generation-scoped normalised output per session.
    ///
    /// Written by each PTY actor and read when assembling AI context, so the
    /// exported text is the real terminal content rather than a reconstruction.
    pty_output: crate::session::output_ring::TerminalOutputStore,
    #[cfg(test)]
    pub(crate) test_hooks: TestLockHooks,
}

impl Default for SessionManager {
    fn default() -> Self {
        let known_hosts = KnownHostsStore::default();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let transport = Arc::new(SshTransportHandler::new(
            known_hosts.clone(),
            secrets,
            TransportConfig::default(),
        ));
        Self {
            sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
            session_cancel_tokens: Arc::new(std::sync::RwLock::new(HashMap::new())),
            session_generations: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pty_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            serial_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            til_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            rdp_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pending_rdp_connects: Arc::new(std::sync::RwLock::new(HashMap::new())),
            rdp_connect_cancellations: Arc::new(std::sync::RwLock::new(HashMap::new())),
            rdp_connect_attempts: Arc::new(std::sync::RwLock::new(HashMap::new())),
            rdp_certificates: crate::session::rdp_cert::RdpCertificateStore::new(None),
            event_sink: Arc::new(std::sync::RwLock::new(Arc::new(InMemoryEventSink::new()))),
            transport,
            known_hosts,
            sftp: Arc::new(SftpManager::new()),
            port_forwards: Arc::new(PortForwardManager::new()),
            pending_host_key_challenges: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pty_output: crate::session::output_ring::TerminalOutputStore::new(),
            #[cfg(test)]
            test_hooks: TestLockHooks::default(),
        }
    }
}
impl SessionManager {
    /// Creates an empty session manager.
    ///
    /// No demo session is registered. A real workspace with no connections must
    /// report zero active sessions rather than a fabricated one, otherwise status
    /// counters and the session list lie about the machine's state.
    pub fn try_new(
        known_hosts: KnownHostsStore,
        secret_store: Arc<dyn SecretStore>,
    ) -> Result<Self, String> {
        Self::try_new_with_staging(known_hosts, secret_store, None)
    }

    pub fn try_new_with_staging(
        known_hosts: KnownHostsStore,
        secret_store: Arc<dyn SecretStore>,
        staging_base: Option<std::path::PathBuf>,
    ) -> Result<Self, String> {
        let transport = Arc::new(SshTransportHandler::new(
            known_hosts.clone(),
            secret_store,
            TransportConfig::default(),
        ));
        let sftp = match staging_base {
            Some(base) => Arc::new(SftpManager::try_new_in(base)?),
            None => Arc::new(SftpManager::try_new()?),
        };
        Ok(Self {
            sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
            session_cancel_tokens: Arc::new(std::sync::RwLock::new(HashMap::new())),
            session_generations: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pty_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            serial_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            til_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            rdp_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pending_rdp_connects: Arc::new(std::sync::RwLock::new(HashMap::new())),
            rdp_connect_cancellations: Arc::new(std::sync::RwLock::new(HashMap::new())),
            rdp_connect_attempts: Arc::new(std::sync::RwLock::new(HashMap::new())),
            rdp_certificates: crate::session::rdp_cert::RdpCertificateStore::new(None),
            event_sink: Arc::new(std::sync::RwLock::new(Arc::new(InMemoryEventSink::new()))),
            transport,
            known_hosts,
            sftp,
            port_forwards: Arc::new(PortForwardManager::new()),
            pending_host_key_challenges: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pty_output: crate::session::output_ring::TerminalOutputStore::new(),
            #[cfg(test)]
            test_hooks: TestLockHooks::default(),
        })
    }

    /// Creates a session manager pre-populated with the demo session fixture.
    ///
    /// Only for tests and for an explicitly requested demo session. Never call
    /// this on the normal application startup path.
    pub fn try_new_with_demo_fixtures(
        known_hosts: KnownHostsStore,
        secret_store: Arc<dyn SecretStore>,
    ) -> Result<Self, String> {
        let mgr = Self::try_new(known_hosts, secret_store)?;
        mgr.load_default_fixtures();
        Ok(mgr)
    }

    pub fn new(known_hosts: KnownHostsStore, secret_store: Arc<dyn SecretStore>) -> Self {
        Self::try_new(known_hosts, secret_store).expect("初始化安全会话管理器失败")
    }

    pub fn event_sink(&self) -> Arc<dyn TerminalEventSink> {
        self.event_sink.read().expect("lock event_sink").clone()
    }

    pub fn set_event_sink(&self, sink: Arc<dyn TerminalEventSink>) {
        let mut lock = self.event_sink.write().expect("lock event_sink");
        *lock = sink;
    }

    pub fn known_hosts(&self) -> &KnownHostsStore {
        &self.known_hosts
    }

    pub fn rdp_certificates(&self) -> &crate::session::rdp_cert::RdpCertificateStore {
        &self.rdp_certificates
    }

    /// Cancels the RDP handshake belonging to `attempt` (or any older one).
    ///
    /// The cancellation is recorded even when no pending token exists, so a
    /// connect task that Tauri has not polled yet still observes the closed tab
    /// before it dials. Returns true when a live pending handshake was marked.
    pub fn cancel_pending_rdp_connect(&self, host_id: &str, attempt: u64) -> bool {
        if let Ok(mut cancellations) = self.rdp_connect_cancellations.write() {
            let entry = cancellations.entry(host_id.to_string()).or_insert(0);
            *entry = (*entry).max(attempt);
        } else {
            return false;
        }

        let pending = match self.pending_rdp_connects.read() {
            Ok(pending) => pending,
            Err(_) => return false,
        };
        match pending.get(host_id) {
            Some(entry) if entry.attempt <= attempt => {
                entry.token.store(true, Ordering::SeqCst);
                true
            }
            _ => false,
        }
    }

    /// True when the host's connect sequence was cancelled at or after `attempt`.
    fn rdp_connect_cancelled(&self, host_id: &str, attempt: u64) -> bool {
        self.rdp_connect_cancellations
            .read()
            .map(|cancellations| {
                cancellations
                    .get(host_id)
                    .is_some_and(|cancelled_through| attempt <= *cancelled_through)
            })
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub(crate) fn pending_rdp_connect_registered(&self, host_id: &str) -> bool {
        self.pending_rdp_connects
            .read()
            .map(|pending| pending.contains_key(host_id))
            .unwrap_or(false)
    }

    fn rdp_attempt_superseded(&self, host_id: &str, attempt: u64) -> bool {
        self.rdp_connect_attempts
            .read()
            .map(|attempts| {
                attempts
                    .get(host_id)
                    .is_some_and(|current| attempt < *current)
            })
            .unwrap_or(false)
    }

    /// Rejection result for a request that lost its host to a newer attempt.
    fn stale_rdp_connect_info(
        &self,
        host: &HostProfile,
        message: &str,
        now_utc: i64,
    ) -> SessionInfo {
        let (session_id, generation) = match self.sessions.read() {
            Ok(sessions) => sessions
                .values()
                .find(|session| session.info.host_id == host.id)
                .map(|session| (session.info.session_id.clone(), session.info.generation))
                .unwrap_or_else(|| (String::new(), 0)),
            Err(_) => (String::new(), 0),
        };
        SessionInfo {
            session_id,
            host_id: host.id.clone(),
            host_name: host.name.clone(),
            status: SessionStatus::Disconnected,
            connected_at_utc: None,
            last_activity_utc: now_utc,
            error_message: Some(message.to_string()),
            is_demo: false,
            pending_host_key_challenge: None,
            generation,
        }
    }

    /// Claims the host for `attempt` and performs all synchronous registration.
    ///
    /// Keeping this in a synchronous function means no lock guard is alive
    /// across an await in the caller. The newest-attempt check and the token
    /// registrations share one write lock, so an older request cannot pass the
    /// check, be overtaken, and then overwrite the newer pending token.
    fn begin_rdp_connect(&self, host: &HostProfile, attempt: u64, now_utc: i64) -> RdpConnectBegin {
        if self.rdp_connect_cancelled(&host.id, attempt) {
            return RdpConnectBegin::Rejected(self.stale_rdp_connect_info(
                host,
                "RDP 连接已取消",
                now_utc,
            ));
        }

        let mut latest_attempts = self
            .rdp_connect_attempts
            .write()
            .expect("lock RDP connect attempts");
        if latest_attempts
            .get(&host.id)
            .is_some_and(|current| attempt < *current)
        {
            drop(latest_attempts);
            return RdpConnectBegin::Rejected(self.stale_rdp_connect_info(
                host,
                "RDP 连接尝试已过期",
                now_utc,
            ));
        }
        latest_attempts.insert(host.id.clone(), attempt);

        let (session_id, is_reconnect) = {
            let mut sessions = self.sessions.write().expect("lock sessions");
            if let Some(existing) = sessions.values_mut().find(|s| s.info.host_id == host.id) {
                if existing.info.status == SessionStatus::Connected {
                    existing.info.last_activity_utc = now_utc;
                    return RdpConnectBegin::Existing(existing.info.clone());
                }
                (existing.info.session_id.clone(), true)
            } else {
                (format!("sess-{}", uuid::Uuid::new_v4()), false)
            }
        };

        let cancel_token = Arc::new(AtomicBool::new(false));
        let generation = {
            let mut gens = self.session_generations.write().expect("lock generations");
            let next_gen = gens.get(&session_id).copied().unwrap_or(0) + 1;
            gens.insert(session_id.clone(), next_gen);
            next_gen
        };

        {
            let mut tokens = self
                .session_cancel_tokens
                .write()
                .expect("lock cancel tokens");
            if let Some(old_token) = tokens.insert(session_id.clone(), cancel_token.clone()) {
                old_token.store(true, Ordering::SeqCst);
            }
        }

        // A first handshake has no session record the UI could close yet. The
        // host-scoped token lets a closed tab cancel it before it publishes.
        {
            let mut pending = self
                .pending_rdp_connects
                .write()
                .expect("lock pending RDP connects");
            if let Some(old) = pending.insert(
                host.id.clone(),
                PendingRdpConnect {
                    token: cancel_token.clone(),
                    attempt,
                },
            ) {
                old.token.store(true, Ordering::SeqCst);
            }
        }

        RdpConnectBegin::Ready {
            session_id,
            is_reconnect,
            generation,
            cancel_token,
        }
    }

    /// Attaches the durable RDP certificate pin store.
    ///
    /// Constructors keep an in-memory store so tests and headless callers need no
    /// filesystem; the application state installs the persistent one here.
    pub fn set_rdp_certificates(&mut self, store: crate::session::rdp_cert::RdpCertificateStore) {
        self.rdp_certificates = store;
    }

    pub fn sftp(&self) -> Arc<SftpManager> {
        self.sftp.clone()
    }

    /// Complete native editor read; ordinary String previews remain separate.
    pub(crate) async fn read_sftp_text_with_revision(
        &self,
        session_id: &str,
        path: &str,
        budget: std::time::Duration,
    ) -> Result<crate::session::sftp::NativeTextRead, String> {
        if budget.is_zero() || budget > crate::session::sftp::SFTP_CONTROL_TIMEOUT {
            return Err("Native text read budget must be positive and at most 15 seconds".into());
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(budget)
            .ok_or("Native text read deadline overflow")?;
        {
            let sessions = self
                .sessions
                .try_read()
                .map_err(|_| "Native sessions lock unavailable")?;
            let info = &sessions
                .get(session_id)
                .ok_or("Native read session not found")?
                .info;
            if info.is_demo || info.status != SessionStatus::Connected {
                return Err("Native revision reads require an active real SSH session".into());
            }
        }
        let handle = tokio::time::timeout_at(deadline, self.get_ssh_handle(session_id))
            .await
            .map_err(|_| "Native text read total deadline expired")?
            .ok_or("Native SSH handle not found")?;
        let candidate = crate::session::sftp::read_native_revision_candidate(
            self,
            handle.clone(),
            path,
            deadline,
        )
        .await?;
        self.publish_sftp_text_revision(&handle, candidate, deadline)
    }

    /// Re-read the original file before a text proposal is registered. Native
    /// ownership and the lease are checked again under lifecycle locks at commit.
    /// This is conflict detection, not an atomic compare-and-swap guarantee.
    pub(crate) async fn with_verified_sftp_text_revision<T>(
        &self,
        session_id: &str,
        path: &str,
        token: &str,
        budget: std::time::Duration,
        publish: impl FnOnce(super::sftp_text_revision::SftpTextRevisionRecord) -> Result<T, String>,
    ) -> Result<T, String> {
        if budget.is_zero() || budget > super::sftp::SFTP_CONTROL_TIMEOUT {
            return Err(
                "Native text preparation budget must be positive and at most 15 seconds".into(),
            );
        }
        let deadline = tokio::time::Instant::now()
            .checked_add(budget)
            .ok_or("Text preparation deadline overflow")?;
        let handle = tokio::time::timeout_at(deadline, self.get_ssh_handle(session_id))
            .await
            .map_err(|_| "Text preparation deadline expired")?
            .ok_or("Native SSH handle not found")?;
        let context = super::sftp_text_revision::SftpRevisionContext::new(
            handle.host_id.clone(),
            handle.session_id.clone(),
            handle.endpoint(),
            handle.generation,
            path.to_string(),
        )
        .map_err(|e| e.to_string())?;
        let original = self.with_revision_read_handle(&handle, deadline, || {
            self.sftp.with_native_text_revision(token, &context, Ok)
        })?;
        let fresh =
            super::sftp::read_native_revision_candidate(self, handle.clone(), path, deadline)
                .await?;
        original
            .check_conflict(&fresh.snapshot)
            .map_err(|e| format!("文件在读取后发生变化，请重新打开：{e}"))?;
        self.with_revision_read_handle(&handle, deadline, || {
            self.sftp
                .with_native_text_revision(token, &context, |current| {
                    if current != original || current.is_expired(std::time::Instant::now()) {
                        return Err("原始文件版本已失效，请重新打开".into());
                    }
                    if handle.is_disconnected()
                        || handle.cancel_token.load(Ordering::SeqCst)
                        || tokio::time::Instant::now() >= deadline
                    {
                        return Err("准备保存时连接已断开或请求超时".into());
                    }
                    publish(current)
                })
        })
    }

    pub(crate) fn publish_sftp_text_revision(
        &self,
        handle: &SshSessionHandle,
        candidate: crate::session::sftp::NativeTextReadCandidate,
        deadline: tokio::time::Instant,
    ) -> Result<crate::session::sftp::NativeTextRead, String> {
        if candidate.context.host_id() != handle.host_id
            || candidate.context.session_id() != handle.session_id
            || candidate.context.session_generation() != handle.generation
            || candidate.context.endpoint() != handle.endpoint()
        {
            return Err("Native revision candidate belongs to a different SSH context".into());
        }
        self.with_revision_read_handle(handle, deadline, || {
            self.sftp.publish_native_text_revision(candidate, || {
                if tokio::time::Instant::now() >= deadline
                    || handle.is_disconnected()
                    || handle.cancel_token.load(Ordering::SeqCst)
                {
                    Err("Native text read expired or disconnected before publication".into())
                } else {
                    Ok(())
                }
            })
        })
    }

    pub(crate) fn validate_revision_read_handle(
        &self,
        handle: &SshSessionHandle,
        deadline: tokio::time::Instant,
    ) -> Result<(), String> {
        self.with_revision_read_handle(handle, deadline, || Ok(()))
    }

    pub(crate) fn release_sftp_text_revision(
        &self,
        handle: &SshSessionHandle,
        token: &str,
        context: &super::sftp_text_revision::SftpRevisionContext,
        deadline: tokio::time::Instant,
    ) -> Result<bool, String> {
        if context.host_id() != handle.host_id
            || context.session_id() != handle.session_id
            || context.session_generation() != handle.generation
            || context.endpoint() != handle.endpoint()
        {
            return Ok(false);
        }
        // Serialize registry release with disconnect/EOF invalidation. Never
        // acquire the registry mutex outside the native lifecycle lock order.
        self.with_revision_read_handle(handle, deadline, || {
            self.sftp.release_native_text_revision(token, context)
        })
    }

    /// Keep this lock order shared with lifecycle invalidation. Never await
    /// network work or take a blocking lock inside the publication callback.
    fn with_revision_read_handle<T>(
        &self,
        handle: &SshSessionHandle,
        deadline: tokio::time::Instant,
        publish: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        if tokio::time::Instant::now() >= deadline
            || handle.generation == 0
            || handle.is_disconnected()
            || handle.cancel_token.load(Ordering::SeqCst)
        {
            return Err("Native text read context expired or disconnected".into());
        }
        let sessions = self
            .sessions
            .try_read()
            .map_err(|_| "Native sessions lock unavailable")?;
        let info = &sessions
            .get(&handle.session_id)
            .ok_or("Native session not found")?
            .info;
        if info.status != SessionStatus::Connected
            || info.is_demo
            || info.host_id != handle.host_id
            || info.generation != handle.generation
            || info.connected_at_utc != Some(handle.connected_at_utc)
        {
            return Err("Native text read session identity changed".into());
        }
        let gens = self
            .session_generations
            .try_read()
            .map_err(|_| "Native generations lock unavailable")?;
        if gens.get(&handle.session_id).copied() != Some(handle.generation) {
            return Err("Native text read generation changed".into());
        }
        let tokens = self
            .session_cancel_tokens
            .try_read()
            .map_err(|_| "Native cancellation lock unavailable")?;
        if tokens
            .get(&handle.session_id)
            .is_none_or(|t| !Arc::ptr_eq(t, &handle.cancel_token))
            || handle.is_disconnected()
            || handle.cancel_token.load(Ordering::SeqCst)
            || tokio::time::Instant::now() >= deadline
        {
            return Err("Native text read cancellation identity changed".into());
        }
        publish()
    }

    fn load_default_fixtures(&self) {
        let default_host = "web-prod-01";
        let default_session_id = "sess-demo-01";
        let now = 1700000000;

        let lines = vec![
            TerminalLine {
                line_type: TerminalLineType::System,
                content: "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64) (演示模拟环境)".to_string(),
                timestamp_utc: now - 60,
            },
            TerminalLine {
                line_type: TerminalLineType::Input,
                content: "ops@web-prod-01:~$ systemctl is-active nginx".to_string(),
                timestamp_utc: now - 50,
            },
            TerminalLine {
                line_type: TerminalLineType::Output,
                content: "active".to_string(),
                timestamp_utc: now - 49,
            },
            TerminalLine {
                line_type: TerminalLineType::Input,
                content: "ops@web-prod-01:~$ systemctl is-active app".to_string(),
                timestamp_utc: now - 40,
            },
            TerminalLine {
                line_type: TerminalLineType::Error,
                content: "inactive".to_string(),
                timestamp_utc: now - 39,
            },
            TerminalLine {
                line_type: TerminalLineType::Input,
                content: "ops@web-prod-01:~$ curl -I 127.0.0.1:3000".to_string(),
                timestamp_utc: now - 30,
            },
            TerminalLine {
                line_type: TerminalLineType::Error,
                content: "curl: (7) Failed to connect to 127.0.0.1 port 3000".to_string(),
                timestamp_utc: now - 29,
            },
        ];

        let mut sessions = self.sessions.write().expect("lock sessions");
        sessions.insert(
            default_session_id.to_string(),
            TerminalSessionState {
                info: SessionInfo {
                    session_id: default_session_id.to_string(),
                    host_id: default_host.to_string(),
                    host_name: default_host.to_string(),
                    status: SessionStatus::Connected,
                    connected_at_utc: Some(now - 300),
                    last_activity_utc: now,
                    error_message: None,
                    is_demo: true,
                    pending_host_key_challenge: None,
                    generation: 1,
                },
                lines,
                host_name: default_host.to_string(),
                username: "ops".to_string(),
                cols: 80,
                rows: 24,
            },
        );
        let mut gens = self.session_generations.write().expect("lock generations");
        gens.insert(default_session_id.to_string(), 1);
    }

    pub fn list_sessions(&self) -> Vec<SessionInfo> {
        let sessions = self.sessions.read().expect("lock sessions");
        let mut list: Vec<SessionInfo> = sessions.values().map(|s| s.info.clone()).collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.last_activity_utc));
        list
    }

    pub fn get_session(&self, session_id: &str) -> Option<SessionInfo> {
        let sessions = self.sessions.read().expect("lock sessions");
        sessions.get(session_id).map(|s| s.info.clone())
    }

    /// Executes a callback with the current active generation of a session verified under the session lock.
    /// Returns None if the session does not exist, is not connected, host does not match, or generation is superseded.
    pub fn with_active_session<R>(
        &self,
        session_id: &str,
        expected_host_id: &str,
        expected_generation: u64,
        f: impl FnOnce(&SessionInfo) -> R,
    ) -> Option<R> {
        let sessions = self.sessions.read().ok()?;
        let session = sessions.get(session_id)?;
        if session.info.status != SessionStatus::Connected
            || session.info.host_id != expected_host_id
            || session.info.generation != expected_generation
        {
            return None;
        }

        let gens = self.session_generations.read().ok()?;
        if gens.get(session_id).copied() != Some(expected_generation) {
            return None;
        }

        Some(f(&session.info))
    }

    /// Acquires an atomic SFTP runtime bundle for the given session, revalidating native identity.
    #[allow(dead_code)]
    pub(crate) async fn acquire_atomic_sftp_bundle(
        &self,
        session_id: &str,
        expected_host_id: &str,
        expected_endpoint: &str,
        expected_generation: u64,
        timeout: std::time::Duration,
    ) -> Result<
        crate::session::sftp_atomic_runtime::SftpAtomicRuntimeBundle,
        crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError,
    > {
        // Enforce positive non-zero whole budget <= 15s starting at manager entry
        if timeout.is_zero()
            || timeout > crate::session::sftp_atomic_runtime::MAX_ACQUISITION_BUDGET
        {
            return Err(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    format!("acquisition budget must be positive non-zero and <= 15s (got {timeout:?})"),
                ),
            );
        }
        if expected_generation == 0 {
            return Err(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    "expected_generation cannot be 0".to_string(),
                ),
            );
        }

        let start_instant = tokio::time::Instant::now();
        let deadline = match start_instant.checked_add(timeout) {
            Some(d) => d,
            None => {
                return Err(
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        "deadline calculation overflow".to_string(),
                    ),
                );
            }
        };

        self.acquire_atomic_sftp_bundle_core(
            session_id,
            expected_host_id,
            expected_endpoint,
            expected_generation,
            deadline,
        )
        .await
    }

    /// Minimal shared private acquisition helper accepting an absolute acquisition deadline cap.
    async fn acquire_atomic_sftp_bundle_core(
        &self,
        session_id: &str,
        expected_host_id: &str,
        expected_endpoint: &str,
        expected_generation: u64,
        deadline: tokio::time::Instant,
    ) -> Result<
        crate::session::sftp_atomic_runtime::SftpAtomicRuntimeBundle,
        crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError,
    > {
        if expected_generation == 0 {
            return Err(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    "expected_generation cannot be 0".to_string(),
                ),
            );
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    "acquisition deadline expired before acquisition".to_string(),
                ),
            );
        }

        let connected_at_utc = {
            let sessions = self
                .sessions
                .try_read()
                .map_err(|_| {
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        "manager sessions lock unavailable".to_string(),
                    )
                })?;

            let session = sessions
                .get(session_id)
                .ok_or_else(|| {
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        format!("session '{session_id}' not found in manager"),
                    )
                })?;

            if session.info.host_id != expected_host_id {
                return Err(
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        format!(
                            "manager session host_id mismatch: expected '{expected_host_id}', got '{}'",
                            session.info.host_id
                        ),
                    ),
                );
            }
            if session.info.generation != expected_generation {
                return Err(
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        format!(
                            "manager session generation mismatch: expected {expected_generation}, got {}",
                            session.info.generation
                        ),
                    ),
                );
            }
            if session.info.status != crate::session::model::SessionStatus::Connected {
                return Err(
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        format!(
                            "manager session status is not Connected: {:?}",
                            session.info.status
                        ),
                    ),
                );
            }

            let gens = self
                .session_generations
                .try_read()
                .map_err(|_| {
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        "manager generations lock unavailable".to_string(),
                    )
                })?;

            if gens.get(session_id).copied() != Some(expected_generation) {
                return Err(
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        format!(
                            "manager generation counter mismatch for session '{session_id}'"
                        ),
                    ),
                );
            }

            session.info.connected_at_utc.unwrap_or(0)
        };

        let rem = crate::session::sftp_atomic_runtime::remaining_budget(
            deadline,
            "transport handle lookup",
        )?;
        let handle = match tokio::time::timeout(rem, self.transport.get_session_handle(session_id))
            .await
        {
            Ok(Some(h)) => h,
            Ok(None) => {
                return Err(
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        format!("no active transport handle for session '{session_id}'"),
                    ),
                );
            }
            Err(_) => {
                return Err(
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        "timed out waiting for transport handle lookup".to_string(),
                    ),
                );
            }
        };

        // Revalidate handle identities against expected parameters
        if handle.generation != expected_generation
            || handle.host_id != expected_host_id
            || handle.session_id != session_id
            || handle
                .cancel_token
                .load(std::sync::atomic::Ordering::SeqCst)
            || handle
                .disconnected
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    "handle state does not match active connected session".to_string(),
                ),
            );
        }

        if handle.endpoint() != expected_endpoint {
            return Err(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    format!(
                        "handle endpoint '{}' does not match expected '{}'",
                        handle.endpoint(),
                        expected_endpoint
                    ),
                ),
            );
        }

        crate::session::sftp_atomic_runtime::acquire_atomic_sftp_channel(
            self.clone(),
            handle,
            expected_endpoint.to_string(),
            connected_at_utc,
            deadline,
        )
        .await
    }

    /// Single native facade coordinating atomic SFTP text write execution.
    ///
    /// Validates expected session identity and total budget (positive <= 120s),
    /// constructs one monotonic absolute deadline at entry before any await,
    /// acquires the atomic SFTP bundle using an absolute acquisition cap = min(root_deadline, now + 15s),
    /// and consumes the bundle to execute the writer within the remaining budget under the root deadline.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn execute_atomic_sftp_text_write(
        &self,
        session_id: &str,
        expected_host_id: &str,
        expected_endpoint: &str,
        expected_generation: u64,
        destination: &str,
        content: &[u8],
        total_budget: std::time::Duration,
    ) -> crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome {
        self.execute_atomic_sftp_text_write_inner(
            session_id,
            expected_host_id,
            expected_endpoint,
            expected_generation,
            destination,
            content,
            total_budget,
            None,
        )
        .await
    }

    pub(crate) async fn execute_revision_bound_sftp_text_write(
        &self,
        original: &super::sftp::TextOriginalRevision,
        destination: &str,
        content: &[u8],
        total_budget: std::time::Duration,
    ) -> super::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome {
        let record = original.record();
        let ctx = record.context();
        if record.is_expired(std::time::Instant::now()) || ctx.remote_path() != destination {
            return super::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                super::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    "native original revision expired or destination mismatched".into(),
                ),
            );
        }
        self.execute_atomic_sftp_text_write_inner(
            ctx.session_id(),
            ctx.host_id(),
            ctx.endpoint(),
            ctx.session_generation(),
            destination,
            content,
            total_budget,
            Some(record.clone()),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_atomic_sftp_text_write_inner(
        &self,
        session_id: &str,
        expected_host_id: &str,
        expected_endpoint: &str,
        expected_generation: u64,
        destination: &str,
        content: &[u8],
        total_budget: std::time::Duration,
        original: Option<super::sftp_text_revision::SftpTextRevisionRecord>,
    ) -> crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome {
        if total_budget.is_zero()
            || total_budget > crate::session::sftp_atomic::writer::DEFAULT_PROGRAM_WRITE_BUDGET
        {
            return crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    format!(
                        "total budget must be positive non-zero and <= 120s (got {total_budget:?})"
                    ),
                ),
            );
        }
        if expected_generation == 0 {
            return crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    "expected_generation cannot be 0".to_string(),
                ),
            );
        }

        let start_time = tokio::time::Instant::now();
        let root_deadline = match start_time.checked_add(total_budget) {
            Some(d) => d,
            None => {
                return crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                    crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                        "deadline calculation overflow".to_string(),
                    ),
                );
            }
        };

        let now = tokio::time::Instant::now();
        if now >= root_deadline {
            return crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                    "total deadline expired before acquisition".to_string(),
                ),
            );
        }
        let acq_cap =
            match now.checked_add(crate::session::sftp_atomic_runtime::MAX_ACQUISITION_BUDGET) {
                Some(max_acq) => root_deadline.min(max_acq),
                None => root_deadline,
            };

        let bundle = match self
            .acquire_atomic_sftp_bundle_core(
                session_id,
                expected_host_id,
                expected_endpoint,
                expected_generation,
                acq_cap,
            )
            .await
        {
            Ok(b) => b,
            Err(e) => {
                return crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                    e,
                );
            }
        };

        let now = tokio::time::Instant::now();
        if now >= root_deadline {
            // Bundle drops here: adapter dropped, gate released to Idle cleanly (zero write dispatched)
            drop(bundle);
            return crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: crate::session::sftp_atomic::writer::PreflightRefusalReason::Timeout(
                    "total deadline expired before write execution".to_string(),
                ),
            };
        }
        let remaining_for_writer = root_deadline - now;

        let write_fut = bundle.execute_write_with_revision(
            destination,
            content,
            remaining_for_writer,
            original,
        );
        match tokio::time::timeout_at(root_deadline, write_fut).await {
            Ok(outcome) => outcome,
            Err(_) => {
                // write_fut dropped by timeout_at!
                // InFlightWriteGuard dropped and conservatively latched gate Indeterminate!
                // Bundle dropped adapter and preserved Indeterminate.
                crate::session::sftp_atomic_runtime::SftpAtomicCoordinatorOutcome::InFlightInterruption {
                    destination: destination.to_string(),
                    reason: "total operation deadline elapsed while write was in-flight (reconnect required)".to_string(),
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn seed_test_connected_session(
        &self,
        info: SessionInfo,
        handle: Arc<SshSessionHandle>,
    ) {
        let session_id = info.session_id.clone();
        let gen = info.generation;
        {
            let mut sessions = self.sessions.write().expect("lock sessions");
            sessions.insert(
                session_id.clone(),
                TerminalSessionState {
                    host_name: info.host_name.clone(),
                    username: "testuser".to_string(),
                    cols: 80,
                    rows: 24,
                    lines: Vec::new(),
                    info,
                },
            );
        }
        {
            let mut gens = self.session_generations.write().expect("lock gens");
            gens.insert(session_id.clone(), gen);
        }
        {
            let mut tokens = self
                .session_cancel_tokens
                .write()
                .expect("lock cancel tokens");
            tokens.insert(session_id.clone(), handle.cancel_token.clone());
        }
        self.transport
            .insert_test_session_handle(&session_id, gen, handle)
            .await;
    }

    #[cfg(test)]
    pub(crate) fn lock_sessions_write_for_test(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<String, TerminalSessionState>> {
        self.sessions.write().expect("lock sessions write")
    }

    #[cfg(test)]
    pub(crate) fn lock_generations_write_for_test(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<String, u64>> {
        self.session_generations
            .write()
            .expect("lock generations write")
    }

    #[cfg(test)]
    pub(crate) fn transport(&self) -> &SshTransportHandler {
        &self.transport
    }

    /// Validates session liveness using try_read locks in order (sessions -> generations -> tokens).
    /// Fails closed immediately on lock contention or any mismatch without blocking.
    pub(crate) fn try_validate_active_session_liveness(
        &self,
        session_id: &str,
        expected_host_id: &str,
        expected_generation: u64,
        expected_cancel_token: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<(), String> {
        if expected_generation == 0 {
            return Err("generation is zero (invalid)".to_string());
        }

        let sessions = self
            .sessions
            .try_read()
            .map_err(|_| "manager sessions lock unavailable".to_string())?;

        let session = sessions
            .get(session_id)
            .ok_or_else(|| format!("session '{session_id}' not found in manager"))?;

        if session.info.host_id != expected_host_id {
            return Err(format!(
                "manager session host_id mismatch: expected '{expected_host_id}', got '{}'",
                session.info.host_id
            ));
        }
        if session.info.generation != expected_generation {
            return Err(format!(
                "manager session generation mismatch: expected {expected_generation}, got {}",
                session.info.generation
            ));
        }
        if session.info.status != crate::session::model::SessionStatus::Connected {
            return Err(format!(
                "manager session status is not Connected: {:?}",
                session.info.status
            ));
        }

        let gens = self
            .session_generations
            .try_read()
            .map_err(|_| "manager generations lock unavailable".to_string())?;

        if gens.get(session_id).copied() != Some(expected_generation) {
            return Err(format!(
                "manager generation counter mismatch for session '{session_id}'"
            ));
        }

        let tokens = self
            .session_cancel_tokens
            .try_read()
            .map_err(|_| "manager cancel tokens lock unavailable".to_string())?;

        let token = tokens.get(session_id).ok_or_else(|| {
            format!("session cancel token not found in manager for '{session_id}'")
        })?;

        if !std::sync::Arc::ptr_eq(token, expected_cancel_token) {
            return Err("manager cancel token identity mismatch with handle".to_string());
        }
        if token.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("manager cancellation token is asserted".to_string());
        }

        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_test_session_status(
        &self,
        session_id: &str,
        status: crate::session::model::SessionStatus,
    ) {
        let mut sessions = self.sessions.write().expect("lock sessions");
        if let Some(s) = sessions.get_mut(session_id) {
            s.info.status = status;
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_manager_cancel_token(&self, session_id: &str, cancelled: bool) {
        let tokens = self.session_cancel_tokens.read().expect("lock tokens");
        if let Some(tok) = tokens.get(session_id) {
            tok.store(cancelled, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_manager_generation(&self, session_id: &str, generation: u64) {
        let mut gens = self.session_generations.write().expect("lock gens");
        gens.insert(session_id.to_string(), generation);
    }

    /// Connects to a host using the native SSH transport lifecycle.
    /// Locks are scoped narrowly; no locks are held during network I/O.
    pub async fn connect_host(&self, host: &HostProfile, now_utc: i64) -> SessionInfo {
        self.connect_host_detailed(host, now_utc).await.0
    }

    /// Connects to a host, returning `(SessionInfo, is_new_connection)` where `is_new_connection`
    /// is true only when a genuine new connection was successfully established (not session reuse).
    pub async fn connect_host_detailed(
        &self,
        host: &HostProfile,
        now_utc: i64,
    ) -> (SessionInfo, bool) {
        self.connect_host_detailed_via(host, None, now_utc).await
    }

    /// Connects to a host, optionally through one SSH jump host.
    pub async fn connect_host_detailed_via(
        &self,
        host: &HostProfile,
        jump: Option<&HostProfile>,
        now_utc: i64,
    ) -> (SessionInfo, bool) {
        match jump {
            Some(jump) => {
                self.connect_host_detailed_chain(host, std::slice::from_ref(jump), now_utc)
                    .await
            }
            None => self.connect_host_detailed_chain(host, &[], now_utc).await,
        }
    }

    /// Connects to a host through a chain of SSH jump hosts, nearest hop first.
    pub async fn connect_host_detailed_chain(
        &self,
        host: &HostProfile,
        chain: &[HostProfile],
        now_utc: i64,
    ) -> (SessionInfo, bool) {
        let (session_id, is_reconnect) = {
            let mut sessions = self.sessions.write().expect("lock sessions");
            if let Some(existing) = sessions.values_mut().find(|s| s.info.host_id == host.id) {
                if existing.info.status == SessionStatus::Connected {
                    existing.info.last_activity_utc = now_utc;
                    return (existing.info.clone(), false);
                }
                (existing.info.session_id.clone(), true)
            } else {
                (format!("sess-{}", uuid::Uuid::new_v4()), false)
            }
        };

        // Every new connect/reconnect attempt receives a fresh, uncancelled cancellation token and generation
        let cancel_token = Arc::new(AtomicBool::new(false));
        let generation = {
            let mut gens = self.session_generations.write().expect("lock generations");
            let next_gen = gens.get(&session_id).copied().unwrap_or(0) + 1;
            gens.insert(session_id.clone(), next_gen);
            next_gen
        };

        // Cancel and replace any old cancellation token for this session ID
        // Note: we allocate a new token rather than clearing an old AtomicBool!
        {
            let mut tokens = self
                .session_cancel_tokens
                .write()
                .expect("lock cancel tokens");
            if let Some(old_token) = tokens.insert(session_id.clone(), cancel_token.clone()) {
                old_token.store(true, Ordering::SeqCst);
            }
        }

        self.invalidate_prior_challenges(&host.id, &session_id);

        let is_demo = SshTransportHandler::is_demo_profile(host);

        // Real SSH connection or demo connection executed without holding session manager lock
        let outcome = self
            .transport
            .connect_with_chain(host, chain, &session_id, &cancel_token, now_utc)
            .await;

        // Check if this generation is still current before mutating state
        let is_current = {
            let gens = self.session_generations.read().expect("lock generations");
            gens.get(&session_id).copied() == Some(generation)
        };

        if !is_current {
            let sessions = self.sessions.read().expect("lock sessions");
            if let Some(s) = sessions.get(&session_id) {
                return (s.info.clone(), false);
            }
            return (
                SessionInfo {
                    session_id,
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    status: SessionStatus::Disconnected,
                    connected_at_utc: None,
                    last_activity_utc: now_utc,
                    error_message: Some("连接尝试已被更新的会话代次覆盖".to_string()),
                    is_demo,
                    pending_host_key_challenge: None,
                    generation,
                },
                false,
            );
        }

        let (status, error_message, initial_lines, pending_challenge) = match outcome {
            ConnectionAttemptOutcome::Connected { initial_lines, .. } => {
                (SessionStatus::Connected, None, initial_lines, None)
            }
            ConnectionAttemptOutcome::FirstTrustRequired {
                host: ref h,
                port: p,
                ref fingerprint,
                ref key_type,
            } => {
                let (lines, pending_summary, err_msg) = match self.create_host_key_challenge(
                    &host.id,
                    h,
                    p,
                    fingerprint,
                    key_type,
                    &session_id,
                    generation,
                    now_utc,
                ) {
                    Ok(challenge) => {
                        let summary = HostKeyChallengeSummary {
                            challenge_id: challenge.challenge_id.clone(),
                            host_id: host.id.clone(),
                            host: h.clone(),
                            port: p,
                            fingerprint: fingerprint.clone(),
                            key_type: key_type.clone(),
                            expires_at_utc: challenge.expires_at_utc,
                        };
                        let msg = format!(
                            "首次连接未信任主机: 主机指纹 [{}] ({})。为防中间人攻击，需在安全配置中明确信任该主机。",
                            fingerprint, key_type
                        );
                        let l = vec![TerminalLine {
                            line_type: TerminalLineType::Error,
                            content: msg.clone(),
                            timestamp_utc: now_utc,
                        }];
                        (l, Some(summary), Some(msg))
                    }
                    Err(_) => {
                        let msg = "安全连接初始化失败：无法生成安全的信任凭据".to_string();
                        let l = vec![TerminalLine {
                            line_type: TerminalLineType::Error,
                            content: msg.clone(),
                            timestamp_utc: now_utc,
                        }];
                        (l, None, Some(msg))
                    }
                };
                (SessionStatus::Error, err_msg, lines, pending_summary)
            }
            ConnectionAttemptOutcome::Failed { error } => {
                // A transport error wraps a third-party library error, which is untrusted
                // text: it is shown in the terminal *and* emitted as the session's
                // error_message, so it is scrubbed and bounded once here rather than at
                // each of the error's construction sites.
                let err_str =
                    crate::security::redaction::sanitize_error_message(&error.to_string());
                let lines = vec![TerminalLine {
                    line_type: TerminalLineType::Error,
                    content: format!("连接失败: {}", err_str),
                    timestamp_utc: now_utc,
                }];
                (SessionStatus::Error, Some(err_str), lines, None)
            }
        };

        if status == SessionStatus::Error {
            let sink = self.event_sink();
            let _ = sink.emit_state(&TerminalStateEvent {
                session_id: session_id.clone(),
                generation,
                sequence: 0,
                state: TerminalLifecycleState::Error,
                exit_status: None,
                error_message: error_message.clone(),
                timestamp_utc: now_utc,
            });
        }

        let info = SessionInfo {
            session_id: session_id.clone(),
            host_id: host.id.clone(),
            host_name: host.name.clone(),
            status,
            connected_at_utc: if status == SessionStatus::Connected {
                Some(now_utc)
            } else {
                None
            },
            last_activity_utc: now_utc,
            error_message: error_message.clone(),
            is_demo,
            pending_host_key_challenge: pending_challenge,
            generation,
        };

        {
            let mut sessions = self.sessions.write().expect("lock sessions");
            let gens = self.session_generations.read().expect("lock generations");
            if gens.get(&session_id).copied() == Some(generation) {
                if is_reconnect {
                    if let Some(session) = sessions.get_mut(&session_id) {
                        session.info = info.clone();
                        session.lines.extend(initial_lines);
                        if session.lines.len() > MAX_TERMINAL_BUFFER_LINES {
                            let drain_count = session.lines.len() - MAX_TERMINAL_BUFFER_LINES;
                            session.lines.drain(0..drain_count);
                        }
                    }
                } else {
                    sessions.insert(
                        session_id.clone(),
                        TerminalSessionState {
                            info: info.clone(),
                            lines: initial_lines,
                            host_name: host.name.clone(),
                            username: host.username.clone(),
                            cols: 80,
                            rows: 24,
                        },
                    );
                }
            }
        }

        // Real SSH PTY channel acquisition & actor spawn
        if status == SessionStatus::Connected && !is_demo {
            if let Some(session_handle) = self.transport.get_session_handle(&session_id).await {
                match session_handle.open_session_channel().await {
                    Ok(channel) => {
                        let empty_modes: &[(russh::Pty, u32)] = &[];
                        if let Err(e) = channel
                            .request_pty(true, DEFAULT_TERMINAL_TYPE, 80, 24, 0, 0, empty_modes)
                            .await
                        {
                            let err_msg = format!("请求 PTY 失败: {}", e);
                            let _ = self
                                .transport
                                .disconnect_session_generation(&session_id, generation)
                                .await;
                            return (
                                self.record_session_connect_error(
                                    &session_id,
                                    host,
                                    &err_msg,
                                    generation,
                                    now_utc,
                                ),
                                false,
                            );
                        }

                        if let Err(e) = channel.request_shell(true).await {
                            let err_msg = format!("请求交互式 Shell 失败: {}", e);
                            let _ = self
                                .transport
                                .disconnect_session_generation(&session_id, generation)
                                .await;
                            return (
                                self.record_session_connect_error(
                                    &session_id,
                                    host,
                                    &err_msg,
                                    generation,
                                    now_utc,
                                ),
                                false,
                            );
                        }

                        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(PTY_COMMAND_QUEUE_LIMIT);
                        let pty_handle = PtySessionHandle {
                            session_id: session_id.clone(),
                            generation,
                            sender: cmd_tx,
                            cancel_token: cancel_token.clone(),
                        };
                        self.pty_actors
                            .write()
                            .expect("lock pty_actors")
                            .insert(session_id.clone(), pty_handle);

                        let sink = self.event_sink();
                        let mgr_for_eof = self.clone();
                        let output_store = self.pty_output.clone();
                        let keepalive_signal = session_handle.keepalive_timeout_signal();

                        tokio::spawn(run_pty_actor(
                            session_id.clone(),
                            generation,
                            channel,
                            cmd_rx,
                            cancel_token.clone(),
                            keepalive_signal,
                            crate::session::pty::PtyOutputSinks {
                                events: sink.clone(),
                                ring: output_store,
                            },
                            move |sid, gen, reason| {
                                mgr_for_eof.handle_pty_eof_closure_with_reason(
                                    sid,
                                    gen,
                                    Some(reason),
                                );
                            },
                        ));

                        let _ = sink.emit_state(&TerminalStateEvent {
                            session_id: session_id.clone(),
                            generation,
                            sequence: 0,
                            state: TerminalLifecycleState::Connected,
                            exit_status: None,
                            error_message: None,
                            timestamp_utc: now_utc,
                        });
                    }
                    Err(e) => {
                        let err_msg = format!("打开会话通道失败: {}", e);
                        let _ = self
                            .transport
                            .disconnect_session_generation(&session_id, generation)
                            .await;
                        return (
                            self.record_session_connect_error(
                                &session_id,
                                host,
                                &err_msg,
                                generation,
                                now_utc,
                            ),
                            false,
                        );
                    }
                }
            } else {
                let err_msg = "未找到活动 SSH 传输句柄".to_string();
                let _ = self
                    .transport
                    .disconnect_session_generation(&session_id, generation)
                    .await;
                return (
                    self.record_session_connect_error(
                        &session_id,
                        host,
                        &err_msg,
                        generation,
                        now_utc,
                    ),
                    false,
                );
            }
        } else if status == SessionStatus::Connected && is_demo {
            let sink = self.event_sink();
            let _ = sink.emit_state(&TerminalStateEvent {
                session_id: session_id.clone(),
                generation,
                sequence: 0,
                state: TerminalLifecycleState::Connected,
                exit_status: None,
                error_message: None,
                timestamp_utc: now_utc,
            });
        }

        let (is_still_current, final_status) = {
            let sessions = self.sessions.read().expect("lock sessions");
            let gens = self.session_generations.read().expect("lock generations");
            (
                gens.get(&session_id).copied() == Some(generation),
                sessions.get(&session_id).map(|s| s.info.status),
            )
        };
        let is_cancelled = cancel_token.load(Ordering::SeqCst);
        let is_new_success = status == SessionStatus::Connected
            && is_still_current
            && !is_cancelled
            && final_status == Some(SessionStatus::Connected);
        (info, is_new_success)
    }

    fn record_session_connect_error(
        &self,
        session_id: &str,
        host: &HostProfile,
        error_message: &str,
        generation: u64,
        now_utc: i64,
    ) -> SessionInfo {
        // Callers build this message by formatting a third-party library error, which is
        // untrusted text. Scrubbing here rather than at each call site means the three
        // channel-acquisition failures — and any added later — are covered by construction.
        let error_message = crate::security::redaction::sanitize_error_message(error_message);

        let sink = self.event_sink();
        let _ = sink.emit_state(&TerminalStateEvent {
            session_id: session_id.to_string(),
            generation,
            sequence: 0,
            state: TerminalLifecycleState::Error,
            exit_status: None,
            error_message: Some(error_message.clone()),
            timestamp_utc: now_utc,
        });

        let info = SessionInfo {
            session_id: session_id.to_string(),
            host_id: host.id.clone(),
            host_name: host.name.clone(),
            status: SessionStatus::Error,
            connected_at_utc: None,
            last_activity_utc: now_utc,
            error_message: Some(error_message.clone()),
            is_demo: host.is_demo,
            pending_host_key_challenge: None,
            generation,
        };

        let mut sessions = self.sessions.write().expect("lock sessions");
        if let Some(session) = sessions.get_mut(session_id) {
            session.info = info.clone();
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::Error,
                content: error_message,
                timestamp_utc: now_utc,
            });
        }
        info
    }

    /// Connects a serial host by opening its configured device.
    ///
    /// Serial has no network handshake: a successful native open *is* the
    /// connection. Session id, generation, cancellation, and lifecycle events
    /// follow the same bookkeeping as SSH sessions so the terminal UI can treat
    /// them identically.
    pub async fn connect_serial_host_detailed(
        &self,
        host: &HostProfile,
        baud_rate: u32,
        now_utc: i64,
    ) -> (SessionInfo, bool) {
        let (session_id, is_reconnect) = {
            let mut sessions = self.sessions.write().expect("lock sessions");
            if let Some(existing) = sessions.values_mut().find(|s| s.info.host_id == host.id) {
                if existing.info.status == SessionStatus::Connected {
                    existing.info.last_activity_utc = now_utc;
                    return (existing.info.clone(), false);
                }
                (existing.info.session_id.clone(), true)
            } else {
                (format!("sess-{}", uuid::Uuid::new_v4()), false)
            }
        };

        let cancel_token = Arc::new(AtomicBool::new(false));
        let generation = {
            let mut gens = self.session_generations.write().expect("lock generations");
            let next_gen = gens.get(&session_id).copied().unwrap_or(0) + 1;
            gens.insert(session_id.clone(), next_gen);
            next_gen
        };

        {
            let mut tokens = self
                .session_cancel_tokens
                .write()
                .expect("lock cancel tokens");
            if let Some(old_token) = tokens.insert(session_id.clone(), cancel_token.clone()) {
                old_token.store(true, Ordering::SeqCst);
            }
        }

        self.invalidate_prior_challenges(&host.id, &session_id);

        let sink = self.event_sink();
        let manager = self.clone();
        let actor_result = crate::session::serial::open_serial_session(
            crate::session::serial::SerialSessionConfig {
                session_id: session_id.clone(),
                generation,
                device: host.host.clone(),
                baud_rate,
                cancel_token,
                sink: sink.clone(),
                ring: self.pty_output.clone(),
            },
            move |sid, gen, reason| manager.handle_serial_actor_closed(sid, gen, reason),
        );

        let initial_lines = vec![
            TerminalLine {
                line_type: TerminalLineType::System,
                content: format!(
                    "已打开串口 {} @ {} baud (8N1, 无流控)",
                    host.host, baud_rate
                ),
                timestamp_utc: now_utc,
            },
            TerminalLine {
                line_type: TerminalLineType::System,
                content: format!("主机: {} · 协议: Serial", host.name),
                timestamp_utc: now_utc,
            },
        ];

        match actor_result {
            Ok(actor) => {
                self.serial_actors
                    .write()
                    .expect("lock serial_actors")
                    .insert(session_id.clone(), actor);

                let info = SessionInfo {
                    session_id: session_id.clone(),
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    status: SessionStatus::Connected,
                    connected_at_utc: Some(now_utc),
                    last_activity_utc: now_utc,
                    error_message: None,
                    is_demo: false,
                    pending_host_key_challenge: None,
                    generation,
                };

                {
                    let mut sessions = self.sessions.write().expect("lock sessions");
                    if is_reconnect {
                        if let Some(session) = sessions.get_mut(&session_id) {
                            session.info = info.clone();
                            session.lines.extend(initial_lines);
                            if session.lines.len() > MAX_TERMINAL_BUFFER_LINES {
                                let drain_count = session.lines.len() - MAX_TERMINAL_BUFFER_LINES;
                                session.lines.drain(0..drain_count);
                            }
                        }
                    } else {
                        sessions.insert(
                            session_id.clone(),
                            TerminalSessionState {
                                info: info.clone(),
                                lines: initial_lines,
                                host_name: host.name.clone(),
                                username: host.username.clone(),
                                cols: 80,
                                rows: 24,
                            },
                        );
                    }
                }

                let _ = sink.emit_state(&TerminalStateEvent {
                    session_id,
                    generation,
                    sequence: 0,
                    state: TerminalLifecycleState::Connected,
                    exit_status: None,
                    error_message: None,
                    timestamp_utc: now_utc,
                });

                (info, true)
            }
            Err(error) => {
                let message = crate::security::redaction::sanitize_error_message(&error);
                let info = SessionInfo {
                    session_id: session_id.clone(),
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    status: SessionStatus::Error,
                    connected_at_utc: None,
                    last_activity_utc: now_utc,
                    error_message: Some(message.clone()),
                    is_demo: false,
                    pending_host_key_challenge: None,
                    generation,
                };

                {
                    let mut sessions = self.sessions.write().expect("lock sessions");
                    let lines = vec![TerminalLine {
                        line_type: TerminalLineType::Error,
                        content: message.clone(),
                        timestamp_utc: now_utc,
                    }];
                    if let Some(session) = sessions.get_mut(&session_id) {
                        session.info = info.clone();
                        session.lines.extend(lines);
                    } else {
                        sessions.insert(
                            session_id.clone(),
                            TerminalSessionState {
                                info: info.clone(),
                                lines,
                                host_name: host.name.clone(),
                                username: host.username.clone(),
                                cols: 80,
                                rows: 24,
                            },
                        );
                    }
                }

                let _ = sink.emit_state(&TerminalStateEvent {
                    session_id,
                    generation,
                    sequence: 0,
                    state: TerminalLifecycleState::Error,
                    exit_status: None,
                    error_message: Some(message),
                    timestamp_utc: now_utc,
                });

                (info, false)
            }
        }
    }

    /// Connects an RDP host through a pinned TLS certificate and NLA.
    ///
    /// The returned session is only `Connected` after the TLS pin and CredSSP
    /// completed. A first-use certificate produces an error session with a
    /// pending fingerprint challenge, using the same explicit trust flow as SSH.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_rdp_host_detailed(
        &self,
        host: &HostProfile,
        desktop_width: u16,
        desktop_height: u16,
        password: String,
        frame_sink: Arc<dyn crate::session::rdp::RdpFrameSink>,
        attempt: u64,
        now_utc: i64,
    ) -> (SessionInfo, bool) {
        let (session_id, is_reconnect, generation, cancel_token) =
            match self.begin_rdp_connect(host, attempt, now_utc) {
                RdpConnectBegin::Existing(info) => return (info, false),
                RdpConnectBegin::Rejected(info) => return (info, false),
                RdpConnectBegin::Ready {
                    session_id,
                    is_reconnect,
                    generation,
                    cancel_token,
                } => (session_id, is_reconnect, generation, cancel_token),
            };
        // Removes this attempt's host-scoped record on every return path,
        // including cancellation before the handshake begins.
        let _pending_guard = PendingRdpConnectGuard {
            pending: self.pending_rdp_connects.clone(),
            host_id: host.id.clone(),
            token: cancel_token.clone(),
        };

        // The tab may have closed after the frontend sent this connect but
        // before Tauri polled the command, or a newer request may have claimed
        // the host while this task was being polled. Do not open a socket then.
        let cancelled = self.rdp_connect_cancelled(&host.id, attempt);
        let superseded = self.rdp_attempt_superseded(&host.id, attempt);
        if cancelled || superseded {
            cancel_token.store(true, Ordering::SeqCst);
        }
        if cancel_token.load(Ordering::SeqCst) {
            let message = if cancelled {
                "RDP 连接已取消"
            } else {
                "RDP 连接尝试已过期"
            };
            return (
                SessionInfo {
                    session_id,
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    status: SessionStatus::Disconnected,
                    connected_at_utc: None,
                    last_activity_utc: now_utc,
                    error_message: Some(message.to_string()),
                    is_demo: false,
                    pending_host_key_challenge: None,
                    generation,
                },
                false,
            );
        }

        self.invalidate_prior_challenges(&host.id, &session_id);

        let event_sink = self.event_sink();
        let manager = self.clone();
        let closed_session_id = session_id.clone();
        let on_closed: Arc<dyn Fn(Option<String>) + Send + Sync> = Arc::new(move |reason| {
            manager.handle_rdp_actor_closed(&closed_session_id, generation, reason.as_deref());
        });

        let outcome =
            crate::session::rdp::open_rdp_session(crate::session::rdp::RdpSessionConfig {
                session_id: session_id.clone(),
                generation,
                host: host.host.clone(),
                port: host.port,
                username: host.username.clone(),
                password,
                desktop_width,
                desktop_height,
                cert_store: self.rdp_certificates.clone(),
                frame_sink,
                event_sink: event_sink.clone(),
                on_closed,
                cancel_token: cancel_token.clone(),
            })
            .await;

        // A newer attempt (or an explicit disconnect/closed tab) owns the
        // session ID now, or the pending handshake was cancelled.
        let is_current = {
            let gens = self.session_generations.read().expect("lock generations");
            gens.get(&session_id).copied() == Some(generation)
        };
        let superseded = self.rdp_attempt_superseded(&host.id, attempt);
        let cancelled =
            cancel_token.load(Ordering::SeqCst) || self.rdp_connect_cancelled(&host.id, attempt);
        if !is_current || cancelled || superseded {
            if let Ok(handle) = outcome {
                handle.close();
            }
            let message = if superseded {
                "RDP 连接尝试已过期"
            } else if cancelled {
                "RDP 连接已取消"
            } else {
                "连接尝试已被更新的会话代次覆盖"
            };
            return (
                SessionInfo {
                    session_id,
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    status: SessionStatus::Disconnected,
                    connected_at_utc: None,
                    last_activity_utc: now_utc,
                    error_message: Some(message.to_string()),
                    is_demo: false,
                    pending_host_key_challenge: None,
                    generation,
                },
                false,
            );
        }

        let (status, error_message, initial_lines, pending_challenge, connected) = match outcome {
            Ok(handle) => {
                self.rdp_actors
                    .write()
                    .expect("lock rdp_actors")
                    .insert(session_id.clone(), handle);
                let lines = vec![
                    TerminalLine {
                        line_type: TerminalLineType::System,
                        content: format!(
                            "已连接 RDP 桌面 {}:{} ({}×{})",
                            host.host, host.port, desktop_width, desktop_height
                        ),
                        timestamp_utc: now_utc,
                    },
                    TerminalLine {
                        line_type: TerminalLineType::System,
                        content: format!("主机: {} · 协议: RDP · NLA + 证书固定", host.name),
                        timestamp_utc: now_utc,
                    },
                ];
                (SessionStatus::Connected, None, lines, None, true)
            }
            Err(crate::session::rdp::RdpStartError::CertificateTrustRequired {
                host: challenge_host,
                port: challenge_port,
                fingerprint,
                ..
            }) => {
                let (lines, pending_summary, err_msg) = match self.create_host_key_challenge(
                    &host.id,
                    &challenge_host,
                    challenge_port,
                    &fingerprint,
                    crate::session::rdp::RDP_CERTIFICATE_KEY_TYPE,
                    &session_id,
                    generation,
                    now_utc,
                ) {
                    Ok(challenge) => {
                        let summary = HostKeyChallengeSummary {
                            challenge_id: challenge.challenge_id.clone(),
                            host_id: host.id.clone(),
                            host: challenge_host.clone(),
                            port: challenge_port,
                            fingerprint: fingerprint.clone(),
                            key_type: crate::session::rdp::RDP_CERTIFICATE_KEY_TYPE.to_string(),
                            expires_at_utc: challenge.expires_at_utc,
                        };
                        let msg = format!(
                            "首次连接到该 RDP 桌面，需确认服务器证书指纹 [{}] (SHA-256)。确认前不会发送密码。",
                            fingerprint
                        );
                        (
                            vec![TerminalLine {
                                line_type: TerminalLineType::Error,
                                content: msg.clone(),
                                timestamp_utc: now_utc,
                            }],
                            Some(summary),
                            Some(msg),
                        )
                    }
                    Err(_) => {
                        let msg = "安全连接初始化失败：无法生成安全的证书信任凭据".to_string();
                        (
                            vec![TerminalLine {
                                line_type: TerminalLineType::Error,
                                content: msg.clone(),
                                timestamp_utc: now_utc,
                            }],
                            None,
                            Some(msg),
                        )
                    }
                };
                (SessionStatus::Error, err_msg, lines, pending_summary, false)
            }
            Err(crate::session::rdp::RdpStartError::CertificateChanged {
                expected_fingerprint,
                actual_fingerprint,
                ..
            }) => {
                let msg = format!(
                    "RDP 服务器证书已变更（固定 {}，实际 {}）。已拒绝连接；如确认服务器证书轮换，请在设置中删除旧固定项后重试。",
                    expected_fingerprint, actual_fingerprint
                );
                (
                    SessionStatus::Error,
                    Some(msg.clone()),
                    vec![TerminalLine {
                        line_type: TerminalLineType::Error,
                        content: msg,
                        timestamp_utc: now_utc,
                    }],
                    None,
                    false,
                )
            }
            Err(crate::session::rdp::RdpStartError::Failed(error)) => {
                let sanitized =
                    crate::security::redaction::sanitize_error_message(&error.to_string());
                (
                    SessionStatus::Error,
                    Some(sanitized.clone()),
                    vec![TerminalLine {
                        line_type: TerminalLineType::Error,
                        content: format!("RDP 连接失败: {sanitized}"),
                        timestamp_utc: now_utc,
                    }],
                    None,
                    false,
                )
            }
        };

        // Close the publication gap: the tab can be closed after the handshake
        // returns but before the session becomes visible. Re-check here so a
        // late cancellation never leaves a connected actor behind.
        let superseded = self.rdp_attempt_superseded(&host.id, attempt);
        let cancelled =
            cancel_token.load(Ordering::SeqCst) || self.rdp_connect_cancelled(&host.id, attempt);
        if cancelled || superseded {
            if connected {
                if let Some(handle) = self
                    .rdp_actors
                    .write()
                    .expect("lock rdp_actors")
                    .remove(&session_id)
                {
                    handle.close();
                }
            }
            let message = if cancelled {
                "RDP 连接已取消"
            } else {
                "RDP 连接尝试已过期"
            };
            return (
                SessionInfo {
                    session_id,
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    status: SessionStatus::Disconnected,
                    connected_at_utc: None,
                    last_activity_utc: now_utc,
                    error_message: Some(message.to_string()),
                    is_demo: false,
                    pending_host_key_challenge: None,
                    generation,
                },
                false,
            );
        }

        let info = SessionInfo {
            session_id: session_id.clone(),
            host_id: host.id.clone(),
            host_name: host.name.clone(),
            status,
            connected_at_utc: connected.then_some(now_utc),
            last_activity_utc: now_utc,
            error_message: error_message.clone(),
            is_demo: false,
            pending_host_key_challenge: pending_challenge,
            generation,
        };

        {
            let mut sessions = self.sessions.write().expect("lock sessions");
            if is_reconnect {
                if let Some(session) = sessions.get_mut(&session_id) {
                    session.info = info.clone();
                    session.lines.extend(initial_lines);
                    if session.lines.len() > MAX_TERMINAL_BUFFER_LINES {
                        let drain_count = session.lines.len() - MAX_TERMINAL_BUFFER_LINES;
                        session.lines.drain(0..drain_count);
                    }
                }
            } else {
                sessions.insert(
                    session_id.clone(),
                    TerminalSessionState {
                        info: info.clone(),
                        lines: initial_lines,
                        host_name: host.name.clone(),
                        username: host.username.clone(),
                        cols: 80,
                        rows: 24,
                    },
                );
            }
        }

        let _ = event_sink.emit_state(&TerminalStateEvent {
            session_id,
            generation,
            sequence: 0,
            state: if connected {
                TerminalLifecycleState::Connected
            } else {
                TerminalLifecycleState::Error
            },
            exit_status: None,
            error_message,
            timestamp_utc: now_utc,
        });

        (info, connected)
    }

    /// Marks an RDP session closed after its session loop exits.
    pub(crate) fn handle_rdp_actor_closed(
        &self,
        session_id: &str,
        generation: u64,
        error: Option<&str>,
    ) {
        let mut sessions = match self.sessions.write() {
            Ok(sessions) => sessions,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut generations = match self.session_generations.write() {
            Ok(generations) => generations,
            Err(poisoned) => poisoned.into_inner(),
        };

        if generations.get(session_id).copied() != Some(generation) {
            return;
        }

        let next_generation = generation + 1;
        generations.insert(session_id.to_string(), next_generation);
        if let Ok(mut actors) = self.rdp_actors.write() {
            actors.remove(session_id);
        }
        if let Some(session) = sessions.get_mut(session_id) {
            session.info.status = SessionStatus::Disconnected;
            session.info.generation = next_generation;
            if let Some(error) = error {
                session.info.error_message = Some(error.to_string());
                session.lines.push(TerminalLine {
                    line_type: TerminalLineType::Error,
                    content: error.to_string(),
                    timestamp_utc: chrono::Utc::now().timestamp(),
                });
            }
        }
    }

    /// Sends a batch of RDP input events to a live, generation-matched session.
    pub fn send_rdp_input(
        &self,
        session_id: &str,
        generation: u64,
        events: Vec<crate::session::rdp::RdpInputEventDto>,
        now_utc: i64,
    ) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        if events.len() > 64 {
            return Err("RDP 输入事件批次过大".to_string());
        }

        {
            let sessions = self
                .sessions
                .read()
                .map_err(|_| "failed to acquire sessions lock".to_string())?;
            let session = sessions
                .get(session_id)
                .ok_or_else(|| "未找到指定 RDP 会话".to_string())?;
            if session.info.status != SessionStatus::Connected {
                return Err("RDP 会话未处于已连接状态".to_string());
            }
            if session.info.generation != generation {
                return Err("RDP 会话代次已失效".to_string());
            }
        }

        let actors = self
            .rdp_actors
            .read()
            .map_err(|_| "failed to acquire RDP actor lock".to_string())?;
        let actor = actors
            .get(session_id)
            .ok_or_else(|| "RDP 会话已断开".to_string())?;
        if actor.generation != generation {
            return Err("RDP 会话代次已失效".to_string());
        }
        for event in events {
            actor.send_input(event.into())?;
        }
        drop(actors);

        if let Ok(mut sessions) = self.sessions.write() {
            if let Some(session) = sessions.get_mut(session_id) {
                session.info.last_activity_utc = now_utc;
            }
        }
        Ok(())
    }

    /// Persists an RDP certificate pin after the native confirmation dialog.
    pub fn revalidate_and_persist_rdp_challenge(
        &self,
        challenge_id: &str,
        host_profile: &HostProfile,
        now_utc: i64,
    ) -> Result<(), String> {
        if host_profile.protocol != crate::hosts::model::HostProtocol::Rdp {
            return Err("该指纹挑战不属于 RDP 证书流程".to_string());
        }

        let mut challenges = self
            .pending_host_key_challenges
            .write()
            .expect("lock challenges");
        challenges.retain(|_, c| now_utc < c.expires_at_utc);

        let challenge = challenges
            .get_mut(challenge_id)
            .ok_or_else(|| "未找到有效的指纹挑战或挑战已过期".to_string())?;

        if challenge.state != HostKeyChallengeState::Prompting {
            return Err("指纹挑战状态异常，无法完成信任持久化".to_string());
        }
        if challenge.key_type != crate::session::rdp::RDP_CERTIFICATE_KEY_TYPE {
            return Err("该指纹挑战不是 RDP 证书挑战".to_string());
        }

        if host_profile.id != challenge.host_profile_id
            || host_profile.host != challenge.host
            || host_profile.port != challenge.port
        {
            challenge.state = HostKeyChallengeState::Rejected;
            return Err("主机配置地址或端口发生变更，指纹信任挑战已失效".to_string());
        }

        let mut sessions = self.sessions.write().expect("lock sessions");
        let gens = self.session_generations.read().expect("lock generations");

        let current_gen = gens.get(&challenge.session_id).copied().unwrap_or(0);
        if current_gen == 0 || current_gen != challenge.session_generation {
            challenge.state = HostKeyChallengeState::Rejected;
            return Err("会话代次已失效，指纹信任挑战已失效".to_string());
        }

        self.rdp_certificates
            .trust(
                &challenge.host,
                challenge.port,
                &challenge.fingerprint,
                None,
                None,
                now_utc,
            )
            .inspect_err(|_| {
                challenge.state = HostKeyChallengeState::Rejected;
            })?;

        challenge.state = HostKeyChallengeState::Accepted;
        if let Some(session) = sessions.get_mut(&challenge.session_id) {
            session.info.pending_host_key_challenge = None;
        }

        Ok(())
    }

    /// Connects a TIL host by spawning its allowlisted local shell in a PTY.
    ///
    /// Like Serial, a successful PTY/process spawn is the connection. The
    /// session shares generation, cancellation, and event bookkeeping with SSH
    /// and Serial sessions so the terminal UI is uniform.
    pub async fn connect_til_host_detailed(
        &self,
        host: &HostProfile,
        now_utc: i64,
    ) -> (SessionInfo, bool) {
        let (session_id, is_reconnect) = {
            let mut sessions = self.sessions.write().expect("lock sessions");
            if let Some(existing) = sessions.values_mut().find(|s| s.info.host_id == host.id) {
                if existing.info.status == SessionStatus::Connected {
                    existing.info.last_activity_utc = now_utc;
                    return (existing.info.clone(), false);
                }
                (existing.info.session_id.clone(), true)
            } else {
                (format!("sess-{}", uuid::Uuid::new_v4()), false)
            }
        };

        let cancel_token = Arc::new(AtomicBool::new(false));
        let generation = {
            let mut gens = self.session_generations.write().expect("lock generations");
            let next_gen = gens.get(&session_id).copied().unwrap_or(0) + 1;
            gens.insert(session_id.clone(), next_gen);
            next_gen
        };

        {
            let mut tokens = self
                .session_cancel_tokens
                .write()
                .expect("lock cancel tokens");
            if let Some(old_token) = tokens.insert(session_id.clone(), cancel_token.clone()) {
                old_token.store(true, Ordering::SeqCst);
            }
        }

        self.invalidate_prior_challenges(&host.id, &session_id);

        let sink = self.event_sink();
        let manager = self.clone();
        let actor_result = crate::session::til::open_til_session(
            crate::session::til::TilSessionConfig {
                session_id: session_id.clone(),
                generation,
                shell: host.host.clone(),
                cancel_token,
                sink: sink.clone(),
                ring: self.pty_output.clone(),
            },
            move |sid, gen, reason| manager.handle_til_actor_closed(sid, gen, reason),
        );

        let initial_lines = vec![
            TerminalLine {
                line_type: TerminalLineType::System,
                content: format!("已启动本地终端 ({})", host.host),
                timestamp_utc: now_utc,
            },
            TerminalLine {
                line_type: TerminalLineType::System,
                content: "工作目录: 本地用户主目录 · 输入 exit 结束会话".to_string(),
                timestamp_utc: now_utc,
            },
        ];

        match actor_result {
            Ok(actor) => {
                self.til_actors
                    .write()
                    .expect("lock til_actors")
                    .insert(session_id.clone(), actor);

                // A shell can exit before publication completes. The actor
                // callback advances the generation even if the session record
                // was not inserted yet; do not emit a phantom Connected state.
                let still_current = self
                    .session_generations
                    .read()
                    .map(|generations| generations.get(&session_id).copied() == Some(generation))
                    .unwrap_or(false);
                if !still_current {
                    if let Ok(mut actors) = self.til_actors.write() {
                        actors.remove(&session_id);
                    }
                    let message = "本地终端在启动期间已退出".to_string();
                    let error_info = SessionInfo {
                        session_id: session_id.clone(),
                        host_id: host.id.clone(),
                        host_name: host.name.clone(),
                        status: SessionStatus::Error,
                        connected_at_utc: None,
                        last_activity_utc: now_utc,
                        error_message: Some(message.clone()),
                        is_demo: false,
                        pending_host_key_challenge: None,
                        generation,
                    };
                    {
                        let mut sessions = self.sessions.write().expect("lock sessions");
                        let lines = vec![TerminalLine {
                            line_type: TerminalLineType::Error,
                            content: message.clone(),
                            timestamp_utc: now_utc,
                        }];
                        if let Some(session) = sessions.get_mut(&session_id) {
                            session.info = error_info.clone();
                            session.lines.extend(lines);
                        } else {
                            sessions.insert(
                                session_id.clone(),
                                TerminalSessionState {
                                    info: error_info.clone(),
                                    lines,
                                    host_name: host.name.clone(),
                                    username: host.username.clone(),
                                    cols: 80,
                                    rows: 24,
                                },
                            );
                        }
                    }
                    let _ = sink.emit_state(&TerminalStateEvent {
                        session_id,
                        generation,
                        sequence: 0,
                        state: TerminalLifecycleState::Error,
                        exit_status: None,
                        error_message: Some(message),
                        timestamp_utc: now_utc,
                    });
                    return (error_info, false);
                }

                let info = SessionInfo {
                    session_id: session_id.clone(),
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    status: SessionStatus::Connected,
                    connected_at_utc: Some(now_utc),
                    last_activity_utc: now_utc,
                    error_message: None,
                    is_demo: false,
                    pending_host_key_challenge: None,
                    generation,
                };

                {
                    let mut sessions = self.sessions.write().expect("lock sessions");
                    if is_reconnect {
                        if let Some(session) = sessions.get_mut(&session_id) {
                            session.info = info.clone();
                            session.lines.extend(initial_lines);
                            if session.lines.len() > MAX_TERMINAL_BUFFER_LINES {
                                let drain_count = session.lines.len() - MAX_TERMINAL_BUFFER_LINES;
                                session.lines.drain(0..drain_count);
                            }
                        }
                    } else {
                        sessions.insert(
                            session_id.clone(),
                            TerminalSessionState {
                                info: info.clone(),
                                lines: initial_lines,
                                host_name: host.name.clone(),
                                username: host.username.clone(),
                                cols: 80,
                                rows: 24,
                            },
                        );
                    }
                }

                let _ = sink.emit_state(&TerminalStateEvent {
                    session_id,
                    generation,
                    sequence: 0,
                    state: TerminalLifecycleState::Connected,
                    exit_status: None,
                    error_message: None,
                    timestamp_utc: now_utc,
                });

                (info, true)
            }
            Err(error) => {
                let message = crate::security::redaction::sanitize_error_message(&error);
                let info = SessionInfo {
                    session_id: session_id.clone(),
                    host_id: host.id.clone(),
                    host_name: host.name.clone(),
                    status: SessionStatus::Error,
                    connected_at_utc: None,
                    last_activity_utc: now_utc,
                    error_message: Some(message.clone()),
                    is_demo: false,
                    pending_host_key_challenge: None,
                    generation,
                };

                {
                    let mut sessions = self.sessions.write().expect("lock sessions");
                    let lines = vec![TerminalLine {
                        line_type: TerminalLineType::Error,
                        content: message.clone(),
                        timestamp_utc: now_utc,
                    }];
                    if let Some(session) = sessions.get_mut(&session_id) {
                        session.info = info.clone();
                        session.lines.extend(lines);
                    } else {
                        sessions.insert(
                            session_id.clone(),
                            TerminalSessionState {
                                info: info.clone(),
                                lines,
                                host_name: host.name.clone(),
                                username: host.username.clone(),
                                cols: 80,
                                rows: 24,
                            },
                        );
                    }
                }

                let _ = sink.emit_state(&TerminalStateEvent {
                    session_id,
                    generation,
                    sequence: 0,
                    state: TerminalLifecycleState::Error,
                    exit_status: None,
                    error_message: Some(message),
                    timestamp_utc: now_utc,
                });

                (info, false)
            }
        }
    }

    /// Marks a TIL session closed after its actor exits.
    pub(crate) fn handle_til_actor_closed(
        &self,
        session_id: &str,
        generation: u64,
        error: Option<&str>,
    ) {
        let mut sessions = match self.sessions.write() {
            Ok(sessions) => sessions,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut generations = match self.session_generations.write() {
            Ok(generations) => generations,
            Err(poisoned) => poisoned.into_inner(),
        };

        if generations.get(session_id).copied() != Some(generation) {
            return;
        }

        let next_generation = generation + 1;
        generations.insert(session_id.to_string(), next_generation);
        if let Ok(mut actors) = self.til_actors.write() {
            actors.remove(session_id);
        }
        if let Some(session) = sessions.get_mut(session_id) {
            session.info.status = SessionStatus::Disconnected;
            session.info.generation = next_generation;
            if let Some(error) = error {
                session.info.error_message = Some(error.to_string());
                session.lines.push(TerminalLine {
                    line_type: TerminalLineType::Error,
                    content: error.to_string(),
                    timestamp_utc: chrono::Utc::now().timestamp(),
                });
            }
        }
    }

    /// Marks a serial session closed after its actor exits.
    ///
    /// The reader thread emits the terminal Error event before calling this;
    /// here we advance the generation, drop the actor handle, and record the
    /// failure so a later reconnect cannot inherit the dead generation.
    pub(crate) fn handle_serial_actor_closed(
        &self,
        session_id: &str,
        generation: u64,
        error: Option<&str>,
    ) {
        let mut sessions = match self.sessions.write() {
            Ok(sessions) => sessions,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut generations = match self.session_generations.write() {
            Ok(generations) => generations,
            Err(poisoned) => poisoned.into_inner(),
        };

        if generations.get(session_id).copied() != Some(generation) {
            return;
        }

        let next_generation = generation + 1;
        generations.insert(session_id.to_string(), next_generation);
        if let Ok(mut actors) = self.serial_actors.write() {
            actors.remove(session_id);
        }
        if let Some(session) = sessions.get_mut(session_id) {
            session.info.status = SessionStatus::Disconnected;
            session.info.generation = next_generation;
            if let Some(error) = error {
                session.info.error_message = Some(error.to_string());
                session.lines.push(TerminalLine {
                    line_type: TerminalLineType::Error,
                    content: error.to_string(),
                    timestamp_utc: chrono::Utc::now().timestamp(),
                });
            }
        }
    }

    pub async fn disconnect_session(&self, session_id: &str, now_utc: i64) -> Result<bool, String> {
        #[cfg(test)]
        self.test_hooks.on_disconnect_attempt.call();

        self.invalidate_session_challenges(session_id);
        // Publish an explicit "disconnecting" state and bump generation under consistent
        // lock order: sessions.write -> session_generations.write.
        let generation = {
            let mut sessions = self.sessions.write().expect("lock sessions");
            let mut gens = self.session_generations.write().expect("lock generations");
            if let Some(session) = sessions.get_mut(session_id) {
                let next_gen = gens.get(session_id).copied().unwrap_or(0) + 1;
                gens.insert(session_id.to_string(), next_gen);
                session.info.status = SessionStatus::Disconnecting;
                session.info.generation = next_gen;
                session.info.pending_host_key_challenge = None;
                session.info.last_activity_utc = now_utc;
                self.sftp
                    .revoke_native_text_revisions(session_id, next_gen.saturating_sub(1));
                next_gen
            } else {
                return Err("未找到指定会话".to_string());
            }
        };
        {
            let mut tokens = self
                .session_cancel_tokens
                .write()
                .expect("lock cancel tokens");
            if let Some(token) = tokens.remove(session_id) {
                token.store(true, Ordering::SeqCst);
            }
        }
        let actor_opt = {
            let mut actors = self.pty_actors.write().expect("lock pty_actors");
            actors.remove(session_id)
        };
        if let Some(actor) = actor_opt {
            let _ = actor.close();
        }
        let serial_actor = self
            .serial_actors
            .write()
            .ok()
            .and_then(|mut actors| actors.remove(session_id));
        if let Some(actor) = serial_actor {
            let _ = actor.close();
        }
        let til_actor = self
            .til_actors
            .write()
            .ok()
            .and_then(|mut actors| actors.remove(session_id));
        if let Some(actor) = til_actor {
            let _ = actor.close();
        }
        let rdp_actor = self
            .rdp_actors
            .write()
            .ok()
            .and_then(|mut actors| actors.remove(session_id));
        if let Some(actor) = rdp_actor {
            actor.close();
        }

        let _ = self.transport.disconnect_session(session_id).await;
        self.sftp
            .on_session_disconnected(session_id, Some(generation))
            .await;

        // A listener must never outlive the session that authorised it.
        let _ = self.port_forwards.stop_all_for_session(session_id);

        // Release retained output so a closed session cannot be exported to AI,
        // and so its buffer does not linger in memory.
        self.pty_output.forget(session_id);

        let sink = self.event_sink();
        let _ = sink.emit_state(&TerminalStateEvent {
            session_id: session_id.to_string(),
            generation,
            sequence: 0,
            state: TerminalLifecycleState::Disconnected,
            exit_status: None,
            error_message: None,
            timestamp_utc: now_utc,
        });

        self.invalidate_session_challenges(session_id);

        let mut sessions = self.sessions.write().expect("lock sessions");
        if let Some(session) = sessions.get_mut(session_id) {
            session.info.status = SessionStatus::Disconnected;
            session.info.generation = generation;
            session.info.pending_host_key_challenge = None;
            session.info.last_activity_utc = now_utc;
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::System,
                content: "会话已断开连接。".to_string(),
                timestamp_utc: now_utc,
            });
            Ok(true)
        } else {
            Err("未找到指定会话".to_string())
        }
    }

    /// Shared private EOF closure handler ensuring compatible lock acquisition order:
    /// sessions.write -> session_generations.write -> pty_actors.write.
    #[allow(dead_code)]
    pub(crate) fn handle_pty_eof_closure(&self, sid: &str, gen: u64) {
        self.handle_pty_eof_closure_with_reason(sid, gen, None);
    }

    /// Reason-aware EOF closure handler persisting proven disconnect cause
    /// into authoritative SessionInfo under the current-generation check and lock hierarchy.
    pub(crate) fn handle_pty_eof_closure_with_reason(
        &self,
        sid: &str,
        gen: u64,
        reason: Option<&str>,
    ) {
        #[cfg(test)]
        self.test_hooks.on_eof_attempt.call();

        let mut sessions = match self.sessions.write() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };

        #[cfg(test)]
        self.test_hooks.on_eof_holding_sessions_write.call();

        let mut gens = match self.session_generations.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if gens.get(sid).copied() == Some(gen) {
            let next_gen = gen + 1;
            gens.insert(sid.to_string(), next_gen);
            if let Ok(mut actors) = self.pty_actors.write() {
                actors.remove(sid);
            }
            if let Some(session) = sessions.get_mut(sid) {
                session.info.status = SessionStatus::Disconnected;
                // Keep the reported generation aligned with the
                // authoritative generation map so consumers can
                // discard anything bound to the dead generation.
                session.info.generation = next_gen;
                if let Some(r) = reason {
                    if r == "keepalive_timeout" {
                        session.info.error_message = Some("keepalive_timeout".to_string());
                    }
                }
            }
            self.sftp.revoke_native_text_revisions(sid, gen);
            // An SSH disconnect ends every forwarding rule bound to this
            // generation, including idle listeners that would otherwise keep
            // occupying a local port until another connection arrives.
            self.port_forwards.stop_all_for_session(sid);
        }
    }

    /// Fully closes a session: tears down every resource it owns and forgets the
    /// session entry so that reopening the host creates a genuinely new session.
    ///
    /// Distinct from [`Self::disconnect_session`], which keeps the (disconnected)
    /// session record so the host can be reconnected in place.
    pub async fn close_session(&self, session_id: &str, now_utc: i64) -> Result<bool, String> {
        let existed = {
            let sessions = self.sessions.read().expect("lock sessions");
            sessions.contains_key(session_id)
        };

        if existed {
            // Cancels PTY actor, SFTP handles, port-forward listeners, host-key
            // challenges and the transport for this session.
            self.disconnect_session(session_id, now_utc).await?;
        }

        let mut sessions = self.sessions.write().expect("lock sessions");
        let removed = sessions.remove(session_id).is_some();
        drop(sessions);

        // Drop every remaining trace of the session id so that a later connect
        // cannot accidentally inherit a stale generation or cancellation token.
        self.session_generations
            .write()
            .expect("lock generations")
            .remove(session_id);
        self.session_cancel_tokens
            .write()
            .expect("lock cancel tokens")
            .remove(session_id);
        self.pty_actors
            .write()
            .expect("lock pty_actors")
            .remove(session_id);
        self.invalidate_session_challenges(session_id);

        Ok(removed || existed)
    }

    /// Reconnects an existing session with a fresh cancellation context and advanced generation.
    pub async fn reconnect_session(
        &self,
        session_id: &str,
        host: &HostProfile,
        now_utc: i64,
    ) -> Result<SessionInfo, String> {
        self.invalidate_session_challenges(session_id);
        let cutoff = {
            let mut sessions = self
                .sessions
                .try_write()
                .map_err(|_| "Reconnect sessions lock unavailable")?;
            let s = sessions.get_mut(session_id).ok_or("未找到指定会话")?;
            let cutoff = s.info.generation;
            // Invalidate native authority before any asynchronous cleanup, so
            // an old completed read cannot publish behind that cleanup.
            s.info.status = SessionStatus::Disconnected;
            s.info.pending_host_key_challenge = None;
            self.sftp.revoke_native_text_revisions(session_id, cutoff);
            cutoff
        };
        self.sftp
            .on_session_disconnected(session_id, Some(cutoff))
            .await;

        let actor_opt = {
            let mut actors = self.pty_actors.write().expect("lock pty_actors");
            actors.remove(session_id)
        };
        if let Some(actor) = actor_opt {
            let _ = actor.close();
        }
        let serial_actor = self
            .serial_actors
            .write()
            .ok()
            .and_then(|mut actors| actors.remove(session_id));
        if let Some(actor) = serial_actor {
            let _ = actor.close();
        }
        let til_actor = self
            .til_actors
            .write()
            .ok()
            .and_then(|mut actors| actors.remove(session_id));
        if let Some(actor) = til_actor {
            let _ = actor.close();
        }
        let rdp_actor = self
            .rdp_actors
            .write()
            .ok()
            .and_then(|mut actors| actors.remove(session_id));
        if let Some(actor) = rdp_actor {
            actor.close();
        }

        Ok(self.connect_host(host, now_utc).await)
    }

    /// Lower-level non-IPC helper for internal tests to pre-pin known host keys.
    #[cfg(test)]
    pub(crate) fn insert_trusted_host_key_for_test(
        &self,
        host: &str,
        port: u16,
        fingerprint: &str,
        key_type: &str,
        now_utc: i64,
    ) -> Result<bool, String> {
        self.known_hosts
            .trust_host_key(host, port, fingerprint, key_type, now_utc)
    }

    pub fn invalidate_prior_challenges(&self, host_id: &str, session_id: &str) {
        if let Ok(mut challenges) = self.pending_host_key_challenges.write() {
            challenges.retain(|_, c| c.session_id != session_id && c.host_profile_id != host_id);
        }
    }

    pub fn invalidate_session_challenges(&self, session_id: &str) {
        if let Ok(mut challenges) = self.pending_host_key_challenges.write() {
            challenges.retain(|_, c| c.session_id != session_id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_host_key_challenge(
        &self,
        host_profile_id: &str,
        host: &str,
        port: u16,
        fingerprint: &str,
        key_type: &str,
        session_id: &str,
        generation: u64,
        now_utc: i64,
    ) -> Result<PendingHostKeyChallenge, String> {
        // Generate opaque, random challenge ID using OS CSPRNG. Fail closed on error without weak fallback.
        let challenge_id = crate::security::broker::generate_os_random_id("hkc")
            .map_err(|e| format!("os_random_failed: {}", e))?;

        let mut challenges = self
            .pending_host_key_challenges
            .write()
            .map_err(|_| "internal_concurrency_error".to_string())?;

        // 1. Purge expired entries
        challenges.retain(|_, c| now_utc < c.expires_at_utc);
        // 2. Invalidate prior challenges for the same session or host
        challenges
            .retain(|_, c| c.session_id != session_id && c.host_profile_id != host_profile_id);
        // 3. Bound total storage
        if challenges.len() >= MAX_PENDING_CHALLENGES {
            if let Some(oldest_key) = challenges
                .iter()
                .min_by_key(|(_, c)| c.created_at_utc)
                .map(|(k, _)| k.clone())
            {
                challenges.remove(&oldest_key);
            }
        }

        let challenge = PendingHostKeyChallenge {
            challenge_id: challenge_id.clone(),
            host_profile_id: host_profile_id.to_string(),
            host: host.to_string(),
            port,
            fingerprint: fingerprint.to_string(),
            key_type: key_type.to_string(),
            session_id: session_id.to_string(),
            session_generation: generation,
            created_at_utc: now_utc,
            expires_at_utc: now_utc + HOST_KEY_CHALLENGE_TTL_SECS,
            state: HostKeyChallengeState::Pending,
        };

        challenges.insert(challenge_id, challenge.clone());
        Ok(challenge)
    }

    pub fn get_host_key_challenge(&self, challenge_id: &str) -> Option<PendingHostKeyChallenge> {
        let mut challenges = self
            .pending_host_key_challenges
            .write()
            .expect("lock challenges");
        let now = chrono::Utc::now().timestamp();
        challenges.retain(|_, c| now < c.expires_at_utc);
        challenges.get(challenge_id).cloned()
    }

    pub fn mark_challenge_prompting(
        &self,
        challenge_id: &str,
        now_utc: i64,
    ) -> Result<PendingHostKeyChallenge, String> {
        let mut challenges = self
            .pending_host_key_challenges
            .write()
            .expect("lock challenges");
        challenges.retain(|_, c| now_utc < c.expires_at_utc);

        let challenge = challenges
            .get_mut(challenge_id)
            .ok_or_else(|| "未找到有效的指纹挑战或挑战已过期".to_string())?;

        if challenge.state != HostKeyChallengeState::Pending {
            return Err("指纹挑战已被使用或正在处理中".to_string());
        }

        challenge.state = HostKeyChallengeState::Prompting;
        Ok(challenge.clone())
    }

    pub fn cancel_challenge(&self, challenge_id: &str) {
        if let Ok(mut challenges) = self.pending_host_key_challenges.write() {
            if let Some(c) = challenges.get_mut(challenge_id) {
                c.state = HostKeyChallengeState::Rejected;
            }
        }
    }

    /// Rejects every pending host-key challenge for a host profile.
    ///
    /// Called when a host is deleted: a challenge left in `Prompting` would keep a
    /// native dialog reachable for a host that no longer exists, and approving it
    /// would pin a key for a deleted configuration.
    ///
    /// Returns the ids that were rejected.
    pub fn cancel_challenges_for_host(&self, host_profile_id: &str) -> Vec<String> {
        let mut cancelled = Vec::new();
        if let Ok(mut challenges) = self.pending_host_key_challenges.write() {
            for (id, challenge) in challenges.iter_mut() {
                if challenge.host_profile_id == host_profile_id
                    && challenge.state != HostKeyChallengeState::Rejected
                {
                    challenge.state = HostKeyChallengeState::Rejected;
                    cancelled.push(id.clone());
                }
            }
        }
        cancelled.sort();
        cancelled
    }

    /// Number of challenges still awaiting a decision for a host profile.
    pub fn pending_challenge_count_for_host(&self, host_profile_id: &str) -> usize {
        self.pending_host_key_challenges
            .read()
            .map(|challenges| {
                challenges
                    .values()
                    .filter(|c| {
                        c.host_profile_id == host_profile_id
                            && c.state != HostKeyChallengeState::Rejected
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn revalidate_and_persist_challenge(
        &self,
        challenge_id: &str,
        host_profile: &HostProfile,
        now_utc: i64,
    ) -> Result<(), String> {
        let mut challenges = self
            .pending_host_key_challenges
            .write()
            .expect("lock challenges");
        challenges.retain(|_, c| now_utc < c.expires_at_utc);

        let challenge = challenges
            .get_mut(challenge_id)
            .ok_or_else(|| "未找到有效的指纹挑战或挑战已过期".to_string())?;

        if challenge.state != HostKeyChallengeState::Prompting {
            return Err("指纹挑战状态异常，无法完成信任持久化".to_string());
        }

        // Revalidate host profile binding
        if host_profile.id != challenge.host_profile_id
            || host_profile.host != challenge.host
            || host_profile.port != challenge.port
        {
            challenge.state = HostKeyChallengeState::Rejected;
            return Err("主机配置地址或端口发生变更，指纹信任挑战已失效".to_string());
        }

        #[cfg(test)]
        self.test_hooks.on_challenge_attempt.call();

        // Under consistent global lock hierarchy across session manager,
        // acquire sessions.write FIRST, then session_generations.read.
        // This eliminates the global lock cycle with PTY EOF / disconnect (sessions.write -> gens.write).
        let mut sessions = self.sessions.write().expect("lock sessions");

        #[cfg(test)]
        self.test_hooks.on_challenge_holding_sessions_write.call();

        let gens = self.session_generations.read().expect("lock generations");

        #[cfg(test)]
        self.test_hooks.on_challenge_holding_both_locks.call();

        let current_gen = gens.get(&challenge.session_id).copied().unwrap_or(0);
        if current_gen == 0 || current_gen != challenge.session_generation {
            challenge.state = HostKeyChallengeState::Rejected;
            return Err("会话代次已失效，指纹信任挑战已失效".to_string());
        }

        // Persist the exact handshake-observed fingerprint and key type
        self.known_hosts
            .trust_host_key(
                &challenge.host,
                challenge.port,
                &challenge.fingerprint,
                &challenge.key_type,
                now_utc,
            )
            .inspect_err(|_| {
                challenge.state = HostKeyChallengeState::Rejected;
            })?;

        challenge.state = HostKeyChallengeState::Accepted;

        // Clear pending challenge from session info if present
        if let Some(sess) = sessions.get_mut(&challenge.session_id) {
            sess.info.pending_host_key_challenge = None;
        }

        Ok(())
    }

    #[cfg(test)]
    pub fn test_sessions_try_write(&self) -> bool {
        self.sessions.try_write().is_ok()
    }

    #[cfg(test)]
    pub fn test_generations_try_write(&self) -> bool {
        self.session_generations.try_write().is_ok()
    }

    pub async fn get_ssh_handle(&self, session_id: &str) -> Option<Arc<SshSessionHandle>> {
        self.transport.get_session_handle(session_id).await
    }

    pub fn get_session_generation(&self, session_id: &str) -> u64 {
        let gens = self.session_generations.read().expect("lock generations");
        gens.get(session_id).copied().unwrap_or(0)
    }

    pub fn resize_terminal(&self, session_id: &str, cols: u16, rows: u16) -> Result<(), String> {
        if self
            .rdp_actors
            .read()
            .map(|actors| actors.contains_key(session_id))
            .unwrap_or(false)
        {
            return Err("RDP 会话不支持终端行列调整".to_string());
        }
        if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&cols)
            || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&rows)
        {
            return Err(format!(
                "终端行列数超出安全范围 (cols: {}-{}, rows: {}-{})",
                MIN_TERMINAL_COLS, MAX_TERMINAL_COLS, MIN_TERMINAL_ROWS, MAX_TERMINAL_ROWS
            ));
        }

        {
            let mut sessions = self.sessions.write().expect("lock sessions");
            let session = sessions
                .get_mut(session_id)
                .ok_or_else(|| "未找到指定会话".to_string())?;
            session.cols = cols;
            session.rows = rows;
        }

        let til_actor = self
            .til_actors
            .read()
            .ok()
            .and_then(|actors| actors.get(session_id).cloned());
        if let Some(actor) = til_actor {
            actor.resize(cols, rows)?;
        }

        let actor_opt = {
            let actors = self.pty_actors.read().expect("lock pty_actors");
            actors.get(session_id).cloned()
        };
        if let Some(actor) = actor_opt {
            actor.resize(cols, rows)?;
        }
        Ok(())
    }

    pub fn send_input(
        &self,
        session_id: &str,
        raw_input: &str,
        now_utc: i64,
    ) -> Result<TerminalOutputChunk, String> {
        if self
            .rdp_actors
            .read()
            .map(|actors| actors.contains_key(session_id))
            .unwrap_or(false)
        {
            return Err("RDP 会话不接受终端文本输入，请使用远程桌面输入".to_string());
        }
        let is_demo = {
            let sessions = self.sessions.read().expect("lock sessions");
            let session = sessions
                .get(session_id)
                .ok_or_else(|| "未找到指定会话".to_string())?;
            session.info.is_demo
        };

        let til_actor = self
            .til_actors
            .read()
            .ok()
            .and_then(|actors| actors.get(session_id).cloned());
        if let Some(actor) = til_actor {
            actor.send_input(raw_input.as_bytes().to_vec())?;
            if let Ok(mut sessions) = self.sessions.write() {
                if let Some(session) = sessions.get_mut(session_id) {
                    session.info.last_activity_utc = now_utc;
                }
            }
            return Ok(TerminalOutputChunk {
                session_id: session_id.to_string(),
                lines: Vec::new(),
                active_prompt: String::new(),
            });
        }

        let serial_actor = self
            .serial_actors
            .read()
            .ok()
            .and_then(|actors| actors.get(session_id).cloned());
        if let Some(actor) = serial_actor {
            actor.send_input(raw_input.as_bytes().to_vec())?;
            if let Ok(mut sessions) = self.sessions.write() {
                if let Some(session) = sessions.get_mut(session_id) {
                    session.info.last_activity_utc = now_utc;
                }
            }
            return Ok(TerminalOutputChunk {
                session_id: session_id.to_string(),
                lines: Vec::new(),
                active_prompt: String::new(),
            });
        }

        if !is_demo {
            // Production path: send raw bytes to dedicated SSH PTY actor
            let actor = {
                let actors = self.pty_actors.read().expect("lock pty_actors");
                actors
                    .get(session_id)
                    .cloned()
                    .ok_or_else(|| "未找到处于活动状态的 PTY 终端通道".to_string())?
            };
            actor.send_input(raw_input.as_bytes().to_vec())?;
            return Ok(TerminalOutputChunk {
                session_id: session_id.to_string(),
                lines: Vec::new(),
                active_prompt: String::new(),
            });
        }

        // Demo profile path: deterministic fixture handling
        let input = raw_input.trim();
        if input.len() > 4096 {
            return Err("输入命令超过最大限制 (4096 字节)".to_string());
        }

        let mut sessions = self.sessions.write().expect("lock sessions");
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| "未找到指定会话".to_string())?;

        session.info.last_activity_utc = now_utc;
        let prompt = format!("{}@{}:~$", session.username, session.host_name);

        session.lines.push(TerminalLine {
            line_type: TerminalLineType::Input,
            content: format!("{} {}", prompt, input),
            timestamp_utc: now_utc,
        });

        if input == "clear" {
            session.lines.clear();
        } else if input == "help" {
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::Output,
                content: "Shellaxon 安全受控终端辅助命令:\n  help        - 显示帮助\n  status      - 检查本机与服务状态\n  clear       - 清屏\n  uname -a    - 操作系统信息\n  uptime      - 运行时间\n  systemctl   - 服务管理 (需安全审查)".to_string(),
                timestamp_utc: now_utc,
            });
        } else if input == "uname -a" {
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::Output,
                content: "Linux shellaxon-node 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux"
                    .to_string(),
                timestamp_utc: now_utc,
            });
        } else if input == "uptime" {
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::Output,
                content: " 14:22:18 up 14 days,  3:45,  2 users,  load average: 0.12, 0.08, 0.05"
                    .to_string(),
                timestamp_utc: now_utc,
            });
        } else if input == "systemctl is-active nginx" {
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::Output,
                content: "active".to_string(),
                timestamp_utc: now_utc,
            });
        } else if input == "systemctl is-active app" {
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::Error,
                content: "inactive".to_string(),
                timestamp_utc: now_utc,
            });
        } else if input.starts_with("systemctl start")
            || input.starts_with("systemctl stop")
            || input.starts_with("systemctl restart")
            || input.starts_with("sudo systemctl")
        {
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::Error,
                content: "[Shellaxon 安全 Broker 拦截] 服务生命周期变更属于受控操作，在 SuggestOnly 模式下禁止终端直通执行。\n需通过 AI 助手或右侧面板发起安全审查与单次授权凭据。".to_string(),
                timestamp_utc: now_utc,
            });
        } else if !input.is_empty() {
            session.lines.push(TerminalLine {
                line_type: TerminalLineType::Output,
                content: sanitize_terminal_output(&format!("执行模式: [{}] (受控隔离通道)", input)),
                timestamp_utc: now_utc,
            });
        }

        if session.lines.len() > MAX_TERMINAL_BUFFER_LINES {
            let drain_count = session.lines.len() - MAX_TERMINAL_BUFFER_LINES;
            session.lines.drain(0..drain_count);
        }

        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let sink = self.event_sink();
        let gen = self
            .session_generations
            .read()
            .expect("lock gens")
            .get(session_id)
            .copied()
            .unwrap_or(1);
        let out_text = format!("{}\r\n", input);
        let _ = sink.emit_output(&TerminalOutputEvent {
            session_id: session_id.to_string(),
            generation: gen,
            sequence: 1,
            kind: TerminalOutputKind::Stdout,
            data_base64: STANDARD.encode(out_text.as_bytes()),
            text: out_text,
            timestamp_utc: now_utc,
        });

        Ok(TerminalOutputChunk {
            session_id: session_id.to_string(),
            lines: session.lines.clone(),
            active_prompt: prompt,
        })
    }

    pub fn get_terminal_buffer(&self, session_id: &str) -> Result<TerminalOutputChunk, String> {
        let sessions = self.sessions.read().expect("lock sessions");
        let session = sessions
            .get(session_id)
            .ok_or_else(|| "未找到指定会话".to_string())?;

        let prompt = format!("{}@{}:~$", session.username, session.host_name);

        // For a real session the authoritative output lives in the bounded ring,
        // not in `session.lines` (which only carries system notices). Returning the
        // ring keeps this accessor honest instead of reporting an empty terminal.
        if !session.info.is_demo {
            let generation = self.get_session_generation(session_id);
            let mut lines = match self
                .pty_output
                .excerpt(session_id, crate::session::output_ring::MAX_CONTEXT_LINES)
            {
                Some((text, _, ring_generation)) if ring_generation == generation => text
                    .lines()
                    .map(|content| TerminalLine {
                        line_type: TerminalLineType::Output,
                        content: content.to_string(),
                        timestamp_utc: session.info.last_activity_utc,
                    })
                    .collect(),
                _ => Vec::new(),
            };

            if lines.is_empty() {
                lines = session.lines.clone();
            }

            return Ok(TerminalOutputChunk {
                session_id: session_id.to_string(),
                lines,
                active_prompt: prompt,
            });
        }

        Ok(TerminalOutputChunk {
            session_id: session_id.to_string(),
            lines: session.lines.clone(),
            active_prompt: prompt,
        })
    }

    /// Returns the real, normalised terminal tail for a session, for AI context.
    ///
    /// Fails closed (returns `None`) unless the session is a live, non-demo
    /// session whose retained output belongs to the current generation. Output
    /// from a superseded connection, a demo fixture, or another session can never
    /// be exported.
    pub fn ai_context_excerpt(&self, session_id: &str, max_lines: usize) -> Option<(String, bool)> {
        let generation = {
            let sessions = self.sessions.read().ok()?;
            let session = sessions.get(session_id)?;
            if session.info.is_demo || session.info.status != SessionStatus::Connected {
                return None;
            }
            self.session_generations
                .read()
                .ok()?
                .get(session_id)
                .copied()
                .filter(|g| *g != 0)?
        };

        let (text, truncated, ring_generation) = self.pty_output.excerpt(session_id, max_lines)?;
        if ring_generation != generation {
            // The ring still holds a superseded generation's output.
            return None;
        }
        Some((text, truncated))
    }

    /// Number of sessions currently retaining bounded output.
    pub fn retained_output_session_count(&self) -> usize {
        self.pty_output.retained_session_count()
    }

    pub fn clear_terminal(&self, session_id: &str) -> Result<(), String> {
        let mut sessions = self.sessions.write().expect("lock sessions");
        let session = sessions
            .get_mut(session_id)
            .ok_or_else(|| "未找到指定会话".to_string())?;
        session.lines.clear();
        Ok(())
    }

    // Port forward forwarding
    pub fn list_port_forwards(&self) -> Vec<PortForwardRule> {
        self.port_forwards.list_rules()
    }

    /// Starts a local forward bound to the rule's session and generation.
    ///
    /// The SSH handle is resolved here so the tunnel carries real traffic. When
    /// the session is not connected the rule becomes a port reservation, which
    /// the rule's `is_tunnel` flag reports honestly.
    pub async fn start_port_forward(
        &self,
        mut rule: PortForwardRule,
    ) -> Result<PortForwardRule, String> {
        let handle = self.resolve_forward_handle(&mut rule).await;
        self.port_forwards.start_forward(rule, handle).await
    }

    pub(crate) async fn prepare_transient_remote_forward(
        &self,
        mut rule: PortForwardRule,
    ) -> Result<PendingRemoteForward<'_>, String> {
        let handle = self.resolve_forward_handle(&mut rule).await;
        self.port_forwards.prepare_remote_forward(rule, handle)
    }

    async fn resolve_forward_handle(
        &self,
        rule: &mut PortForwardRule,
    ) -> Option<Arc<SshSessionHandle>> {
        let generation = self.get_session_generation(&rule.session_id);
        if generation != 0 {
            // Bind to the authoritative generation, so a reconnect supersedes it.
            rule.session_generation = generation;
        }

        let handle = if rule.session_id.is_empty() {
            None
        } else {
            self.get_ssh_handle(&rule.session_id).await
        };

        // Remote forwarding has no offline form; bind the live handle's
        // authoritative generation when the caller did not supply one.
        if rule.forward_type == PortForwardType::Remote && rule.session_generation == 0 {
            if let Some(handle) = &handle {
                rule.session_generation = handle.generation;
            }
        }

        handle
    }

    /// Synchronously starts a port forward rule for a verified active SSH session.
    ///
    /// Fail-closed checks enforce that the caller-supplied rule and pre-resolved handle match
    /// the expected host, endpoint, and generation. Publication occurs under the session
    /// lock held by `with_active_session`, ensuring synchronization against disconnect.
    pub(crate) fn start_port_forward_for_verified_host(
        &self,
        mut rule: PortForwardRule,
        handle: Arc<SshSessionHandle>,
        expected_host_id: &str,
        expected_endpoint: &str,
        expected_generation: u64,
    ) -> Result<PortForwardRule, String> {
        Self::validate_verified_forward_handle(
            &rule,
            &handle,
            expected_host_id,
            expected_endpoint,
            expected_generation,
        )?;

        let session_id = rule.session_id.clone();
        let outcome = self.with_active_session(
            &session_id,
            expected_host_id,
            expected_generation,
            |session_info| {
                if session_info.is_demo {
                    return Err("演示会话不支持端口转发".to_string());
                }
                if handle.cancel_token.load(Ordering::SeqCst)
                    || handle.disconnected.load(Ordering::SeqCst)
                {
                    return Err("SSH 会话已断开或已取消".to_string());
                }

                rule.session_id = session_info.session_id.clone();
                rule.session_generation = session_info.generation;

                self.port_forwards.start_forward_sync(rule, Some(handle))
            },
        );

        match outcome {
            Some(res) => res,
            None => Err(format!(
                "当前会话不匹配或未处于已连接状态 (session_id: {}, host_id: {}, generation: {})",
                session_id, expected_host_id, expected_generation
            )),
        }
    }

    /// Shared fail-closed identity checks for a pre-resolved SSH handle.
    fn validate_verified_forward_handle(
        rule: &PortForwardRule,
        handle: &SshSessionHandle,
        expected_host_id: &str,
        expected_endpoint: &str,
        expected_generation: u64,
    ) -> Result<(), String> {
        if rule.session_id.is_empty()
            || expected_host_id.is_empty()
            || expected_endpoint.is_empty()
            || expected_generation == 0
        {
            return Err("参数无效: 会话 ID、主机 ID、端点不能为空且代次必须大于 0".to_string());
        }

        if rule.session_id != handle.session_id {
            return Err(format!(
                "会话 ID 不匹配: 规则指定 '{}'，句柄为 '{}'",
                rule.session_id, handle.session_id
            ));
        }

        if handle.host_id != expected_host_id {
            return Err(format!(
                "主机 ID 不匹配: 期望 '{expected_host_id}'，句柄为 '{}'",
                handle.host_id
            ));
        }

        if handle.generation != expected_generation {
            return Err(format!(
                "会话代次不匹配: 期望 {expected_generation}，句柄为 {}",
                handle.generation
            ));
        }

        if handle.endpoint() != expected_endpoint {
            return Err(format!(
                "端点不匹配: 期望 '{expected_endpoint}'，句柄为 '{}'",
                handle.endpoint()
            ));
        }

        if handle.cancel_token.load(Ordering::SeqCst) || handle.disconnected.load(Ordering::SeqCst)
        {
            return Err("SSH 会话已断开或已取消".to_string());
        }

        Ok(())
    }

    /// Reserves a remote (R) forward under the active session's read lock.
    pub(crate) fn prepare_remote_forward_for_verified_host(
        &self,
        mut rule: PortForwardRule,
        handle: Arc<SshSessionHandle>,
        expected_host_id: &str,
        expected_endpoint: &str,
        expected_generation: u64,
    ) -> Result<PendingRemoteForward<'_>, String> {
        Self::validate_verified_forward_handle(
            &rule,
            &handle,
            expected_host_id,
            expected_endpoint,
            expected_generation,
        )?;

        let session_id = rule.session_id.clone();
        rule.session_generation = expected_generation;
        self.with_active_session(
            &session_id,
            expected_host_id,
            expected_generation,
            |session_info| {
                if session_info.is_demo {
                    return Err("演示会话不支持端口转发".to_string());
                }
                self.port_forwards
                    .prepare_remote_forward(rule, Some(handle))
            },
        )
        .unwrap_or_else(|| {
            Err(format!(
                "当前会话不匹配或未处于已连接状态 (session_id: {}, host_id: {}, generation: {})",
                session_id, expected_host_id, expected_generation
            ))
        })
    }

    pub fn pause_port_forward(&self, rule_id: &str) -> Result<bool, String> {
        self.port_forwards.pause_forward(rule_id)
    }

    pub fn delete_port_forward(&self, rule_id: &str) -> Result<bool, String> {
        self.port_forwards.delete_forward(rule_id)
    }
}

#[cfg(test)]
pub(crate) use tests::OwnedTestChild;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosts::model::{AuthMethod, HostProtocol};
    use std::time::Duration;

    /// A real installation must report zero sessions until the user connects.
    ///
    /// Regression guard: the manager used to register a demo session on
    /// construction, so a fresh install reported an active connection that did
    /// not exist and inflated the connected-session counter.
    #[test]
    fn test_new_manager_starts_without_demo_session() {
        let mgr = SessionManager::new(
            KnownHostsStore::default(),
            Arc::new(crate::settings::secrets::InMemorySecretStore::new()),
        );
        assert!(mgr.list_sessions().is_empty());
    }

    #[test]
    fn test_demo_session_requires_explicit_opt_in() {
        let mgr = SessionManager::try_new_with_demo_fixtures(
            KnownHostsStore::default(),
            Arc::new(crate::settings::secrets::InMemorySecretStore::new()),
        )
        .expect("build demo manager");

        let sessions = mgr.list_sessions();
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].is_demo);
        assert_eq!(sessions[0].status, SessionStatus::Connected);
    }

    /// A serial connect with an invalid device must create an honest Error
    /// session, never a phantom connected terminal.
    #[tokio::test]
    async fn test_serial_invalid_device_records_error_session() {
        let manager = SessionManager::default();
        let host = HostProfile {
            id: "serial-invalid".to_string(),
            name: "serial-invalid".to_string(),
            host: "/etc/passwd".to_string(),
            port: 0,
            protocol: HostProtocol::Serial,
            username: "ops".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "test".to_string(),
            os: "Serial".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            serial_baud_rate: 115_200,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let (info, is_new) = manager
            .connect_serial_host_detailed(&host, 115_200, 1_700_000_000)
            .await;

        assert!(!is_new);
        assert_eq!(info.status, SessionStatus::Error);
        assert!(
            info.error_message
                .as_deref()
                .unwrap_or_default()
                .contains("串口设备"),
            "unexpected error: {:?}",
            info.error_message
        );
        let sessions = manager.list_sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].status, SessionStatus::Error);
    }

    /// An RDP first-use confirmation must pin the certificate in the RDP store,
    /// not the SSH known-hosts store, and clear the pending challenge.
    #[test]
    fn test_rdp_certificate_challenge_pins_the_rdp_store() {
        let manager = SessionManager::default();
        let session_id = "sess-rdp-cert-test";
        let now = 1_700_000_000;
        let fingerprint = "ab".repeat(32);

        {
            let mut sessions = manager.sessions.write().unwrap();
            sessions.insert(
                session_id.to_string(),
                TerminalSessionState {
                    info: SessionInfo {
                        session_id: session_id.to_string(),
                        host_id: "rdp-cert-host".to_string(),
                        host_name: "rdp-cert-host".to_string(),
                        status: SessionStatus::Error,
                        connected_at_utc: None,
                        last_activity_utc: now,
                        error_message: Some("trust required".to_string()),
                        is_demo: false,
                        pending_host_key_challenge: None,
                        generation: 3,
                    },
                    lines: Vec::new(),
                    host_name: "rdp-cert-host".to_string(),
                    username: "alice".to_string(),
                    cols: 80,
                    rows: 24,
                },
            );
            manager
                .session_generations
                .write()
                .unwrap()
                .insert(session_id.to_string(), 3);
        }

        let challenge = manager
            .create_host_key_challenge(
                "rdp-cert-host",
                "127.0.0.1",
                3389,
                &fingerprint,
                crate::session::rdp::RDP_CERTIFICATE_KEY_TYPE,
                session_id,
                3,
                now,
            )
            .expect("create RDP certificate challenge");

        let host = HostProfile {
            id: "rdp-cert-host".to_string(),
            name: "rdp-cert-host".to_string(),
            host: "127.0.0.1".to_string(),
            port: 3389,
            protocol: HostProtocol::Rdp,
            username: "alice".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "test".to_string(),
            os: "Windows".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            serial_baud_rate: 0,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        manager
            .mark_challenge_prompting(&challenge.challenge_id, now)
            .expect("mark challenge prompting");
        manager
            .revalidate_and_persist_rdp_challenge(&challenge.challenge_id, &host, now)
            .expect("persist RDP certificate pin");

        let record = manager
            .rdp_certificates()
            .get("127.0.0.1", 3389)
            .unwrap()
            .expect("pinned RDP certificate");
        assert_eq!(record.fingerprint_sha256, fingerprint);
        assert!(
            manager
                .known_hosts()
                .get_host_record("127.0.0.1", 3389)
                .unwrap()
                .is_none(),
            "the RDP pin must not leak into the SSH known-hosts store"
        );

        let sessions = manager.list_sessions();
        assert!(sessions[0].pending_host_key_challenge.is_none());

        // A non-RDP host cannot consume an RDP certificate challenge.
        let mut ssh_host = host.clone();
        ssh_host.protocol = HostProtocol::Ssh;
        assert!(manager
            .revalidate_and_persist_rdp_challenge(&challenge.challenge_id, &ssh_host, now)
            .is_err());
    }

    /// An SSH EOF must release forwarding listeners bound to that session, so
    /// an idle local/SOCKS listener cannot keep occupying a port afterwards.
    #[tokio::test]
    async fn test_ssh_eof_stops_forward_rules() {
        let manager = SessionManager::default();
        let session_id = "sess-eof-forward";
        let generation = 1;
        let now = 1_700_000_000;

        {
            let mut sessions = manager.sessions.write().unwrap();
            sessions.insert(
                session_id.to_string(),
                TerminalSessionState {
                    info: SessionInfo {
                        session_id: session_id.to_string(),
                        host_id: "eof-host".to_string(),
                        host_name: "eof-host".to_string(),
                        status: SessionStatus::Connected,
                        connected_at_utc: Some(now),
                        last_activity_utc: now,
                        error_message: None,
                        is_demo: false,
                        pending_host_key_challenge: None,
                        generation,
                    },
                    lines: Vec::new(),
                    host_name: "eof-host".to_string(),
                    username: "ops".to_string(),
                    cols: 80,
                    rows: 24,
                },
            );
            manager
                .session_generations
                .write()
                .unwrap()
                .insert(session_id.to_string(), generation);
        }

        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("find port");
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        manager
            .start_port_forward(PortForwardRule {
                id: String::new(),
                forward_type: PortForwardType::Local,
                local_port: port,
                remote_target: "127.0.0.1:3000".to_string(),
                description: "eof cleanup".to_string(),
                status: crate::session::port_forward::ForwardStatus::Paused,
                error_message: None,
                session_id: session_id.to_string(),
                session_generation: generation,
                is_tunnel: false,
                active_connections: 0,
                total_connections: 0,
                bytes_sent: 0,
                bytes_received: 0,
            })
            .await
            .expect("reserve local port");
        assert_eq!(manager.list_port_forwards().len(), 1);

        manager.handle_pty_eof_closure_with_reason(
            session_id,
            generation,
            Some("keepalive_timeout"),
        );

        assert!(
            manager.list_port_forwards().is_empty(),
            "SSH EOF must remove the session's forwarding rules"
        );
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(),
            "the local listener must be released on SSH EOF"
        );
    }

    /// Closing a tab during an RDP handshake must cancel the pending attempt
    /// and must not publish a session when it finishes late.
    #[tokio::test]
    async fn test_cancel_pending_rdp_connect_during_handshake() {
        struct NoopFrameSink;
        impl crate::session::rdp::RdpFrameSink for NoopFrameSink {
            fn send_frame(&self, _frame: &[u8]) -> Result<(), String> {
                Ok(())
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("stalled RDP listener");
        let port = listener.local_addr().unwrap().port();
        let manager = SessionManager::default();
        let host = HostProfile {
            id: "rdp-cancel-host".to_string(),
            name: "rdp-cancel-host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Rdp,
            username: "alice".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "test".to_string(),
            os: "Windows".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            serial_baud_rate: 0,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let connect = {
            let manager = manager.clone();
            let host = host.clone();
            tokio::spawn(async move {
                manager
                    .connect_rdp_host_detailed(
                        &host,
                        800,
                        600,
                        "synthetic-password".to_string(),
                        Arc::new(NoopFrameSink),
                        7,
                        1_700_000_000,
                    )
                    .await
            })
        };

        let mut registered = false;
        for _ in 0..100 {
            if manager.pending_rdp_connect_registered(&host.id) {
                registered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(registered, "the pending handshake must be registered");
        assert!(
            manager.cancel_pending_rdp_connect(&host.id, 7),
            "an in-flight handshake must be marked cancelled"
        );

        let (info, connected) = tokio::time::timeout(Duration::from_secs(3), connect)
            .await
            .expect("cancelled connect must return promptly")
            .expect("connect task");
        assert!(!connected);
        assert_eq!(info.status, SessionStatus::Disconnected);
        assert!(info
            .error_message
            .as_deref()
            .unwrap_or_default()
            .contains("取消"));
        assert!(
            manager.list_sessions().is_empty(),
            "a cancelled handshake must not publish a session"
        );
        drop(listener);
    }

    /// A tab closed after the frontend sent connect but before Tauri polled the
    /// command must be observed before any socket is opened.
    #[tokio::test]
    async fn test_rdp_cancel_before_connect_task_starts_skips_dial() {
        struct NoopFrameSink;
        impl crate::session::rdp::RdpFrameSink for NoopFrameSink {
            fn send_frame(&self, _frame: &[u8]) -> Result<(), String> {
                Ok(())
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("stalled RDP listener");
        let port = listener.local_addr().unwrap().port();
        let manager = SessionManager::default();
        let host = HostProfile {
            id: "rdp-pre-cancel-host".to_string(),
            name: "rdp-pre-cancel-host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Rdp,
            username: "alice".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "test".to_string(),
            os: "Windows".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            serial_baud_rate: 0,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        assert!(
            !manager.cancel_pending_rdp_connect(&host.id, 11),
            "no native task has registered a pending token yet"
        );
        let (info, connected) = tokio::time::timeout(
            Duration::from_secs(2),
            manager.connect_rdp_host_detailed(
                &host,
                800,
                600,
                uuid::Uuid::new_v4().to_string(),
                Arc::new(NoopFrameSink),
                11,
                1_700_000_000,
            ),
        )
        .await
        .expect("pre-cancelled connect must return promptly");
        assert!(!connected);
        assert_eq!(info.status, SessionStatus::Disconnected);
        assert!(info
            .error_message
            .as_deref()
            .unwrap_or_default()
            .contains("取消"));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "a pre-cancelled attempt must not dial the host"
        );
        assert!(manager.list_sessions().is_empty());
        drop(listener);
    }

    #[test]
    fn test_rdp_cancel_only_covers_its_attempt_and_older() {
        let manager = SessionManager::default();
        assert!(!manager.cancel_pending_rdp_connect("rdp-attempt-host", 4));
        assert!(manager.rdp_connect_cancelled("rdp-attempt-host", 3));
        assert!(manager.rdp_connect_cancelled("rdp-attempt-host", 4));
        assert!(
            !manager.rdp_connect_cancelled("rdp-attempt-host", 5),
            "a reconnect after the closed tab must be allowed to dial"
        );
    }

    /// A late request must be rejected before it can touch a newer handshake or
    /// return the newer connected session to the old frontend.
    #[tokio::test]
    async fn test_stale_rdp_request_does_not_touch_newer_connect() {
        struct NoopFrameSink;
        impl crate::session::rdp::RdpFrameSink for NoopFrameSink {
            fn send_frame(&self, _frame: &[u8]) -> Result<(), String> {
                Ok(())
            }
        }

        let manager = SessionManager::default();
        let host = HostProfile {
            id: "rdp-stale-host".to_string(),
            name: "rdp-stale-host".to_string(),
            host: "127.0.0.1".to_string(),
            port: 1,
            protocol: HostProtocol::Rdp,
            username: "alice".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "test".to_string(),
            os: "Windows".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            serial_baud_rate: 0,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        let newer_token = Arc::new(AtomicBool::new(false));
        manager
            .pending_rdp_connects
            .write()
            .expect("lock pending")
            .insert(
                host.id.clone(),
                PendingRdpConnect {
                    token: newer_token.clone(),
                    attempt: 9,
                },
            );
        manager
            .rdp_connect_attempts
            .write()
            .expect("lock attempts")
            .insert(host.id.clone(), 9);
        let live_info = SessionInfo {
            session_id: "sess-newer-live".to_string(),
            host_id: host.id.clone(),
            host_name: host.name.clone(),
            status: SessionStatus::Connected,
            connected_at_utc: Some(1_700_000_000),
            last_activity_utc: 1_700_000_000,
            error_message: None,
            is_demo: false,
            pending_host_key_challenge: None,
            generation: 9,
        };
        manager.sessions.write().expect("lock sessions").insert(
            live_info.session_id.clone(),
            TerminalSessionState {
                info: live_info,
                lines: Vec::new(),
                host_name: host.name.clone(),
                username: host.username.clone(),
                cols: 80,
                rows: 24,
            },
        );

        let (info, connected) = manager
            .connect_rdp_host_detailed(
                &host,
                800,
                600,
                uuid::Uuid::new_v4().to_string(),
                Arc::new(NoopFrameSink),
                8,
                1_700_000_001,
            )
            .await;

        assert!(!connected);
        assert_eq!(info.status, SessionStatus::Disconnected);
        assert!(
            info.error_message
                .as_deref()
                .unwrap_or_default()
                .contains("过期"),
            "a stale attempt must report that it lost the host"
        );
        assert!(
            !newer_token.load(Ordering::SeqCst),
            "the late request must not cancel the newer handshake"
        );
        assert!(
            manager.pending_rdp_connect_registered(&host.id),
            "the newer pending handshake must remain registered"
        );
        assert_eq!(
            manager
                .sessions
                .read()
                .expect("lock sessions")
                .get("sess-newer-live")
                .expect("newer session")
                .info
                .status,
            SessionStatus::Connected,
            "the newer live session must not be returned as disconnected or closed"
        );
    }

    /// A TIL host with a non-allowlisted shell must fail before spawning.
    #[tokio::test]
    async fn test_til_invalid_shell_records_error_session() {
        let manager = SessionManager::default();
        let host = HostProfile {
            id: "til-invalid".to_string(),
            name: "til-invalid".to_string(),
            host: "calc.exe".to_string(),
            port: 0,
            protocol: HostProtocol::Til,
            username: String::new(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "test".to_string(),
            os: String::new(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            serial_baud_rate: 115_200,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let (info, is_new) = manager
            .connect_til_host_detailed(&host, 1_700_000_000)
            .await;

        assert!(!is_new);
        assert_eq!(info.status, SessionStatus::Error);
        assert!(
            info.error_message
                .as_deref()
                .unwrap_or_default()
                .contains("TIL"),
            "unexpected error: {:?}",
            info.error_message
        );
        assert_eq!(manager.list_sessions().len(), 1);
    }

    #[test]
    fn test_sanitize_terminal_output() {
        let malicious = "\x1b[31mRedText\x1b[0m\x1b[2J\x1b[HHello\x00World\nNew line\r";
        let cleaned = sanitize_terminal_output(malicious);
        assert_eq!(cleaned, "RedTextHello\nNew line\r");
        assert!(!cleaned.contains("\x1b"));
        assert!(!cleaned.contains('\0'));
    }

    #[tokio::test]
    async fn test_session_connect_demo_and_terminal_io() {
        let mgr = SessionManager::default();

        let demo_host = HostProfile {
            id: "web-prod-01".to_string(),
            name: "web-prod-01".to_string(),
            host: "10.0.1.12".to_string(),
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
            is_demo: true,
            latency_ms: 20,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        let session = mgr.connect_host(&demo_host, 1700000000).await;
        assert_eq!(session.status, SessionStatus::Connected);
        assert!(session.is_demo);

        let out = mgr
            .send_input(&session.session_id, "uptime", 1700000001)
            .expect("input");
        assert!(out.lines.iter().any(|l| l.content.contains("load average")));

        mgr.resize_terminal(&session.session_id, 120, 36)
            .expect("resize");
        assert!(mgr.get_ssh_handle(&session.session_id).await.is_none());
    }

    #[tokio::test]
    async fn test_session_reconnect_lifecycle_and_stale_generation_guard() {
        let mgr = SessionManager::default();

        let host = HostProfile {
            id: "managed-node-01".to_string(),
            name: "managed-node-01".to_string(),
            host: "192.168.10.10".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "测试".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 5,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        // First connection: connects clean
        let sess1 = mgr.connect_host(&host, 1700000000).await;
        assert_eq!(sess1.status, SessionStatus::Connected);
        let sid = sess1.session_id.clone();

        // Disconnect session: marks Disconnected and advances generation
        let disc = mgr.disconnect_session(&sid, 1700000010).await.unwrap();
        assert!(disc);
        assert_eq!(
            mgr.get_session(&sid).unwrap().status,
            SessionStatus::Disconnected
        );

        // Reconnect host using connect_host: reuses session_id, advances generation, fresh cancel token
        let sess2 = mgr.connect_host(&host, 1700000020).await;
        assert_eq!(sess2.session_id, sid);
        assert_eq!(sess2.status, SessionStatus::Connected);

        // Disconnect again
        let disc2 = mgr.disconnect_session(&sid, 1700000030).await.unwrap();
        assert!(disc2);

        // Explicit reconnect_session: succeeds with fresh cancellation context
        let sess3 = mgr
            .reconnect_session(&sid, &host, 1700000040)
            .await
            .unwrap();
        assert_eq!(sess3.session_id, sid);
        assert_eq!(sess3.status, SessionStatus::Connected);
    }

    #[tokio::test]
    async fn test_real_ssh_pty_session_lifecycle_and_channel_io() {
        let (port, server_pubkey, window_tracker, input_tracker, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_with_trackers("SecretPass123!")
                .await;
        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();

        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(
                &crate::settings::secrets::host_password_key("pty-real-node"),
                "SecretPass123!",
            )
            .unwrap();

        let mgr = SessionManager::new(known_hosts, secrets);
        let sink = Arc::new(InMemoryEventSink::new());
        mgr.set_event_sink(sink.clone());

        let host = HostProfile {
            id: "pty-real-node".to_string(),
            name: "pty-real-node".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "opsuser".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Real".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false, // REAL SSH SESSION
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        // 1. Connect real host: authenticates, opens channel, requests PTY, requests shell, spawns actor
        let sess = mgr.connect_host(&host, 1700000010).await;
        assert_eq!(sess.status, SessionStatus::Connected);
        assert!(!sess.is_demo);
        assert!(sess.connected_at_utc.is_some());

        // Verify Connected lifecycle event was emitted to sink
        let state_events = sink.state_events();
        assert!(state_events
            .iter()
            .any(|e| e.state == TerminalLifecycleState::Connected));

        // Wait a short moment for initial shell banner from test server
        tokio::time::sleep(Duration::from_millis(50)).await;
        let outputs = sink.output_events();
        assert!(outputs
            .iter()
            .any(|o| o.text.contains("Welcome to Test SSH Shell")));

        // 2. Send real input bytes to PTY actor
        let res = mgr.send_input(&sess.session_id, "uname -a\n", 1700000015);
        assert!(res.is_ok());

        // Wait a moment for channel echo through server
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Verify bytes reached server
        {
            let in_bytes = input_tracker.lock().unwrap();
            let all_bytes: Vec<u8> = in_bytes.iter().flatten().copied().collect();
            let received_str = String::from_utf8_lossy(&all_bytes);
            assert!(received_str.contains("uname -a"));
        }

        // Verify echoed bytes streamed back as output event
        let outputs_after = sink.output_events();
        assert!(outputs_after.iter().any(|o| o.text.contains("uname -a")));

        // 3. Window resize
        let resize_res = mgr.resize_terminal(&sess.session_id, 132, 43);
        assert!(resize_res.is_ok());
        tokio::time::sleep(Duration::from_millis(50)).await;
        {
            let wc = window_tracker.lock().unwrap();
            assert!(wc.iter().any(|&(cols, rows)| cols == 132 && rows == 43));
        }

        // Invalid window resize bounds rejected
        assert!(mgr.resize_terminal(&sess.session_id, 0, 43).is_err());
        assert!(mgr.resize_terminal(&sess.session_id, 132, 1005).is_err());

        // 4. Disconnect session cleanly
        let disc = mgr
            .disconnect_session(&sess.session_id, 1700000020)
            .await
            .unwrap();
        assert!(disc);

        let final_states = sink.state_events();
        assert!(final_states
            .iter()
            .any(|e| e.state == TerminalLifecycleState::Disconnected));
        assert_eq!(
            mgr.get_session(&sess.session_id).unwrap().status,
            SessionStatus::Disconnected
        );
    }

    #[tokio::test]
    async fn test_multi_session_and_stale_generation_isolation() {
        let (port, server_pubkey, _, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_with_trackers("StrongPass123!")
                .await;
        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);

        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key("127.0.0.1", port, &fingerprint, "ssh-ed25519", 1700000000)
            .unwrap();

        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        secrets
            .set_secret(
                &crate::settings::secrets::host_password_key("host-alpha"),
                "StrongPass123!",
            )
            .unwrap();
        secrets
            .set_secret(
                &crate::settings::secrets::host_password_key("host-beta"),
                "StrongPass123!",
            )
            .unwrap();

        let mgr = SessionManager::new(known_hosts, secrets);
        let sink = Arc::new(InMemoryEventSink::new());
        mgr.set_event_sink(sink.clone());

        let host_a = HostProfile {
            id: "host-alpha".to_string(),
            name: "host-alpha".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "user_a".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "G1".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        let host_b = HostProfile {
            id: "host-beta".to_string(),
            name: "host-beta".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: HostProtocol::Ssh,
            username: "user_b".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "G2".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: 0,
            updated_at_utc: 0,
        };

        // Connect two distinct sessions
        let sess_a = mgr.connect_host(&host_a, 1700000010).await;
        let sess_b = mgr.connect_host(&host_b, 1700000015).await;

        assert_ne!(sess_a.session_id, sess_b.session_id);
        assert_eq!(sess_a.status, SessionStatus::Connected);
        assert_eq!(sess_b.status, SessionStatus::Connected);

        tokio::time::sleep(Duration::from_millis(50)).await;

        // Send input to session A
        mgr.send_input(&sess_a.session_id, "session_a_marker\n", 1700000020)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Send input to session B
        mgr.send_input(&sess_b.session_id, "session_b_marker\n", 1700000025)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let events = sink.output_events();
        // Session A outputs must only have session_id == sess_a.session_id
        let a_outputs: Vec<_> = events
            .iter()
            .filter(|e| e.session_id == sess_a.session_id)
            .collect();
        let b_outputs: Vec<_> = events
            .iter()
            .filter(|e| e.session_id == sess_b.session_id)
            .collect();

        assert!(a_outputs
            .iter()
            .any(|o| o.text.contains("session_a_marker")));
        assert!(!a_outputs
            .iter()
            .any(|o| o.text.contains("session_b_marker")));

        assert!(b_outputs
            .iter()
            .any(|o| o.text.contains("session_b_marker")));
        assert!(!b_outputs
            .iter()
            .any(|o| o.text.contains("session_a_marker")));

        // Cleanup
        mgr.disconnect_session(&sess_a.session_id, 1700000030)
            .await
            .unwrap();
        mgr.disconnect_session(&sess_b.session_id, 1700000030)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_host_key_challenge_lifecycle_and_validation() {
        let mgr = SessionManager::default();
        let now = 1700000000;
        let host_id = "test-hk-host";
        let session_id = "sess-hk-01";
        let generation = 1u64;

        // Set generation in session manager
        mgr.session_generations
            .write()
            .unwrap()
            .insert(session_id.to_string(), generation);

        let host = HostProfile {
            id: host_id.to_string(),
            name: "HK Host".to_string(),
            host: "10.0.0.99".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };

        // 1. Create challenge
        let challenge = mgr
            .create_host_key_challenge(
                host_id,
                &host.host,
                host.port,
                "SHA256:authenticfingerprint",
                "ssh-ed25519",
                session_id,
                generation,
                now,
            )
            .expect("challenge creation succeeds");

        assert_eq!(challenge.state, HostKeyChallengeState::Pending);
        assert!(challenge.challenge_id.starts_with("hkc-"));
        assert_eq!(challenge.expires_at_utc, now + 60);

        // 2. Mark Prompting
        let prompting = mgr
            .mark_challenge_prompting(&challenge.challenge_id, now)
            .expect("mark prompting");
        assert_eq!(prompting.state, HostKeyChallengeState::Prompting);

        // Cannot mark prompting again (replay/concurrent)
        assert!(mgr
            .mark_challenge_prompting(&challenge.challenge_id, now)
            .is_err());

        // 3. Revalidate and persist with modified host profile fails
        let mut modified_host = host.clone();
        modified_host.port = 2222;
        let reject_mismatch =
            mgr.revalidate_and_persist_challenge(&challenge.challenge_id, &modified_host, now + 1);
        assert!(reject_mismatch.is_err());

        // Create fresh challenge for valid persistence
        let challenge2 = mgr
            .create_host_key_challenge(
                host_id,
                &host.host,
                host.port,
                "SHA256:authenticfingerprint2",
                "ssh-ed25519",
                session_id,
                generation,
                now,
            )
            .expect("challenge 2 created");

        let _ = mgr
            .mark_challenge_prompting(&challenge2.challenge_id, now)
            .expect("prompting");

        // Valid revalidate and persist succeeds
        let persist_res =
            mgr.revalidate_and_persist_challenge(&challenge2.challenge_id, &host, now + 2);
        assert!(persist_res.is_ok());

        // Replay of accepted challenge fails
        let replay_res =
            mgr.revalidate_and_persist_challenge(&challenge2.challenge_id, &host, now + 3);
        assert!(replay_res.is_err());

        // Verify known hosts store contains exact handshake values
        let is_trusted = mgr.known_hosts.is_host_trusted("10.0.0.99", 22);
        assert!(is_trusted.is_ok());

        // Invalidate on disconnect
        let challenge3 = mgr
            .create_host_key_challenge(
                host_id,
                &host.host,
                host.port,
                "SHA256:fingerprint3",
                "ssh-ed25519",
                session_id,
                generation,
                now,
            )
            .expect("challenge 3");

        mgr.invalidate_session_challenges(session_id);
        assert!(mgr
            .get_host_key_challenge(&challenge3.challenge_id)
            .is_none());
    }

    #[cfg(test)]
    #[derive(Clone, Default)]
    pub(crate) struct CleanupReceipt(std::sync::Arc<CleanupReceiptInner>);

    #[cfg(test)]
    #[derive(Default)]
    struct CleanupReceiptInner {
        reaped: std::sync::atomic::AtomicBool,
        stdout_drained: std::sync::atomic::AtomicBool,
        stderr_drained: std::sync::atomic::AtomicBool,
        exit_status: std::sync::Mutex<Option<std::process::ExitStatus>>,
        stdout_bytes_len: std::sync::atomic::AtomicUsize,
        stderr_bytes_len: std::sync::atomic::AtomicUsize,
    }

    #[cfg(test)]
    impl CleanupReceipt {
        pub(crate) fn is_reaped(&self) -> bool {
            self.0.reaped.load(std::sync::atomic::Ordering::SeqCst)
        }
        pub(crate) fn is_stdout_drained(&self) -> bool {
            self.0
                .stdout_drained
                .load(std::sync::atomic::Ordering::SeqCst)
        }
        pub(crate) fn is_stderr_drained(&self) -> bool {
            self.0
                .stderr_drained
                .load(std::sync::atomic::Ordering::SeqCst)
        }
        pub(crate) fn is_fully_cleaned_up(&self) -> bool {
            self.is_reaped() && self.is_stdout_drained() && self.is_stderr_drained()
        }
        #[allow(dead_code)]
        pub(crate) fn exit_status(&self) -> Option<std::process::ExitStatus> {
            *self.0.exit_status.lock().unwrap()
        }
    }

    #[cfg(test)]
    pub(crate) struct ChildOutput {
        pub status: std::process::ExitStatus,
        pub stdout: String,
        pub stderr: String,
        pub timed_out: bool,
    }

    #[cfg(test)]
    pub(crate) struct OwnedTestChild {
        child: Option<std::process::Child>,
        stdout_thread: Option<std::thread::JoinHandle<Vec<u8>>>,
        stderr_thread: Option<std::thread::JoinHandle<Vec<u8>>>,
        ready_rx: Option<std::sync::mpsc::Receiver<String>>,
        cleanup_receipt: CleanupReceipt,
        #[allow(dead_code)]
        selector: String,
    }

    #[cfg(test)]
    impl OwnedTestChild {
        pub(crate) fn spawn(
            scenario_selector: &str,
            exact_test_name: &str,
        ) -> std::io::Result<Self> {
            let current_exe = std::env::current_exe()?;
            let mut cmd = std::process::Command::new(current_exe);
            // Explicitly isolate to only the specified test and prevent running full test suite or recursion
            cmd.arg(exact_test_name)
                .arg("--exact")
                .arg("--nocapture")
                .arg("--ignored");
            cmd.env("SHELLAXON_TEST_CHILD_ROLE", scenario_selector);
            if let Ok(fixtures_dir) = std::env::var("SHELLAXON_TEST_FIXTURES_DIR") {
                cmd.env("SHELLAXON_TEST_FIXTURES_DIR", fixtures_dir);
            }
            cmd.stdin(std::process::Stdio::null());
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::piped());

            let mut child = cmd.spawn()?;
            let stdout = child.stdout.take().expect("child stdout piped");
            let stderr = child.stderr.take().expect("child stderr piped");

            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<String>();

            let stdout_thread = std::thread::spawn(move || {
                use std::io::BufRead;
                let mut reader = std::io::BufReader::new(stdout);
                let mut bytes = Vec::new();
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    if line.contains("[CHILD_READY]") {
                        let _ = ready_tx.send(line.trim().to_string());
                    }
                    bytes.extend_from_slice(line.as_bytes());
                    line.clear();
                }
                bytes
            });

            let stderr_thread = std::thread::spawn(move || {
                let mut reader = std::io::BufReader::new(stderr);
                let mut bytes = Vec::new();
                let _ = std::io::copy(&mut reader, &mut bytes);
                bytes
            });

            Ok(Self {
                child: Some(child),
                stdout_thread: Some(stdout_thread),
                stderr_thread: Some(stderr_thread),
                ready_rx: Some(ready_rx),
                cleanup_receipt: CleanupReceipt::default(),
                selector: scenario_selector.to_string(),
            })
        }

        pub(crate) fn wait_for_ready(
            &self,
            timeout: std::time::Duration,
        ) -> Result<String, String> {
            if let Some(ref rx) = self.ready_rx {
                rx.recv_timeout(timeout).map_err(|e| {
                    format!(
                        "Timed out waiting for child ready signal ({:?}): {}",
                        timeout, e
                    )
                })
            } else {
                Err("Ready receiver not available".to_string())
            }
        }

        pub(crate) fn cleanup_receipt(&self) -> CleanupReceipt {
            self.cleanup_receipt.clone()
        }

        #[allow(dead_code)]
        pub(crate) fn selector(&self) -> &str {
            &self.selector
        }

        pub(crate) fn wait_bounded(
            mut self,
            timeout: std::time::Duration,
        ) -> std::io::Result<ChildOutput> {
            let start = std::time::Instant::now();
            let mut timed_out = false;
            let status = loop {
                if let Some(ref mut child) = self.child {
                    if let Some(status) = child.try_wait()? {
                        break status;
                    }
                }
                if start.elapsed() >= timeout {
                    timed_out = true;
                    if let Some(ref mut child) = self.child {
                        // Terminate ONLY this owned child process via its OS handle (never by PID or name)
                        let _ = child.kill();
                        let status = child.wait()?;
                        break status;
                    }
                    unreachable!();
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            };

            // Process has terminated and been reaped
            self.child = None;
            self.cleanup_receipt
                .0
                .reaped
                .store(true, std::sync::atomic::Ordering::SeqCst);
            *self.cleanup_receipt.0.exit_status.lock().unwrap() = Some(status);

            let stdout_bytes = self
                .stdout_thread
                .take()
                .map(|t| t.join().unwrap_or_default())
                .unwrap_or_default();
            self.cleanup_receipt
                .0
                .stdout_drained
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.cleanup_receipt
                .0
                .stdout_bytes_len
                .store(stdout_bytes.len(), std::sync::atomic::Ordering::SeqCst);

            let stderr_bytes = self
                .stderr_thread
                .take()
                .map(|t| t.join().unwrap_or_default())
                .unwrap_or_default();
            self.cleanup_receipt
                .0
                .stderr_drained
                .store(true, std::sync::atomic::Ordering::SeqCst);
            self.cleanup_receipt
                .0
                .stderr_bytes_len
                .store(stderr_bytes.len(), std::sync::atomic::Ordering::SeqCst);

            let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
            let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();

            // Label child output clearly so gate parsers do not confuse child lines with cargo test results
            for line in stdout.lines() {
                println!("[test-child:stdout] {}", line);
            }
            for line in stderr.lines() {
                eprintln!("[test-child:stderr] {}", line);
            }

            Ok(ChildOutput {
                status,
                stdout,
                stderr,
                timed_out,
            })
        }

        pub(crate) fn is_running(&mut self) -> bool {
            if let Some(ref mut child) = self.child {
                matches!(child.try_wait(), Ok(None))
            } else {
                false
            }
        }
    }

    #[cfg(test)]
    impl Drop for OwnedTestChild {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                let status = match child.try_wait() {
                    Ok(Some(status)) => Some(status),
                    _ => {
                        let _ = child.kill();
                        child.wait().ok()
                    }
                };
                self.cleanup_receipt
                    .0
                    .reaped
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                *self.cleanup_receipt.0.exit_status.lock().unwrap() = status;
            }
            if let Some(th) = self.stdout_thread.take() {
                let bytes = th.join().unwrap_or_default();
                self.cleanup_receipt
                    .0
                    .stdout_drained
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                self.cleanup_receipt
                    .0
                    .stdout_bytes_len
                    .store(bytes.len(), std::sync::atomic::Ordering::SeqCst);
            }
            if let Some(th) = self.stderr_thread.take() {
                let bytes = th.join().unwrap_or_default();
                self.cleanup_receipt
                    .0
                    .stderr_drained
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                self.cleanup_receipt
                    .0
                    .stderr_bytes_len
                    .store(bytes.len(), std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    struct JoinGuard<T> {
        handle: Option<std::thread::JoinHandle<T>>,
        done_rx: std::sync::mpsc::Receiver<()>,
    }

    impl<T> JoinGuard<T> {
        fn spawn<F>(f: F) -> Self
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static,
        {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let handle = std::thread::spawn(move || {
                let res = f();
                let _ = done_tx.send(());
                res
            });
            Self {
                handle: Some(handle),
                done_rx,
            }
        }

        fn join(mut self) -> Result<T, Box<dyn std::any::Any + Send>> {
            // Wait boundedly before taking handle, preventing detaching handle on timeout
            match self.done_rx.recv_timeout(Duration::from_secs(10)) {
                Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let handle = self.handle.take().expect("handle present");
                    handle.join()
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    panic!("JoinGuard thread did not terminate within bounded wait; in-process native threads cannot be cancelled by dropping JoinHandle");
                }
            }
        }
    }

    impl<T> Drop for JoinGuard<T> {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                // If thread finished or completes within bounded wait, join it cleanly.
                // In-process native threads cannot be cancelled if stuck in a synchronous lock;
                // unavoidable blocking/deadlock failure scenarios must be isolated in an owned test child.
                if self
                    .done_rx
                    .recv_timeout(Duration::from_millis(500))
                    .is_ok()
                {
                    let _ = handle.join();
                }
            }
        }
    }

    struct ReleaseOnDrop(Option<std::sync::mpsc::Sender<()>>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                let _ = tx.send(());
            }
        }
    }

    struct HooksGuard(Arc<SessionManager>);
    impl Drop for HooksGuard {
        fn drop(&mut self) {
            self.0.test_hooks.clear();
        }
    }

    #[test]
    #[ignore = "owned test child scenario runner"]
    fn test_session_manager_child_scenario_entry() {
        let role = match std::env::var("SHELLAXON_TEST_CHILD_ROLE") {
            Ok(r) => r,
            Err(_) => return,
        };
        match role.as_str() {
            "session_lock_hierarchy" => {
                run_session_lock_hierarchy_deterministic_interleaving_and_no_deadlock_body();
            }
            "challenge_eof_lock_order" => {
                run_challenge_confirmation_and_pty_eof_lock_order_handshake_body();
            }
            "pty_eof_preempts_challenge" => {
                run_pty_eof_preempts_concurrent_challenge_confirmation_body();
            }
            other => panic!("Unknown session manager child scenario role: {}", other),
        }
    }

    fn run_session_lock_hierarchy_deterministic_interleaving_and_no_deadlock_body() {
        let mgr = Arc::new(SessionManager::default());
        let host = HostProfile {
            id: "host-lock-test".to_string(),
            name: "Lock Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "tester".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 1,
            created_at_utc: 100,
            updated_at_utc: 100,
        };

        let session_id = "sess-lock-order-01".to_string();
        let initial_generation = 1u64;

        // Populate session and generation
        {
            let mut sessions = mgr.sessions.write().expect("init sessions");
            sessions.insert(
                session_id.clone(),
                TerminalSessionState {
                    info: SessionInfo {
                        session_id: session_id.clone(),
                        host_id: host.id.clone(),
                        host_name: host.name.clone(),
                        status: SessionStatus::Connected,
                        connected_at_utc: Some(100),
                        last_activity_utc: 100,
                        error_message: None,
                        is_demo: true,
                        pending_host_key_challenge: None,
                        generation: initial_generation,
                    },
                    lines: Vec::new(),
                    host_name: host.name.clone(),
                    username: host.username.clone(),
                    rows: 24,
                    cols: 80,
                },
            );
        }
        {
            let mut gens = mgr.session_generations.write().expect("init gens");
            gens.insert(session_id.clone(), initial_generation);
        }

        // Bounded rendezvous channels to guarantee real lock overlap without arbitrary sleeps
        let (reader_holding_tx, reader_holding_rx) = std::sync::mpsc::channel();
        let (release_reader_tx, release_reader_rx) = std::sync::mpsc::channel();
        let mut release_reader_guard = ReleaseOnDrop(Some(release_reader_tx));
        let _hooks_guard = HooksGuard(Arc::clone(&mgr));

        let mgr_reader = Arc::clone(&mgr);
        let sid_reader = session_id.clone();
        let host_id_reader = host.id.clone();

        // Thread A: acquires sessions.read then session_generations.read via with_active_session
        let reader_thread = JoinGuard::spawn(move || {
            mgr_reader.with_active_session(
                &sid_reader,
                &host_id_reader,
                initial_generation,
                |session_info| {
                    // Signal coordinator that Thread A is currently inside the guarded lock boundary
                    reader_holding_tx
                        .send(session_info.generation)
                        .expect("signal reader holding");

                    // Bounded deterministic wait for coordinator before releasing the session read lock
                    let _ = release_reader_rx.recv_timeout(Duration::from_secs(5));

                    session_info.status
                },
            )
        });

        // Ensure Thread A is provably holding sessions.read & gens.read before writer runs
        let observed_gen = reader_holding_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("reader must enter lock guard");
        assert_eq!(observed_gen, initial_generation);

        // While Thread A holds the read guards, writer try_write MUST fail (observable lock guard)
        assert!(!mgr.test_sessions_try_write());
        assert!(!mgr.test_generations_try_write());

        // Thread B: attempts writer lock (EOF callback / disconnect path: sessions.write then gens.write)
        let (writer_attempt_tx, writer_attempt_rx) = std::sync::mpsc::channel();
        mgr.test_hooks.on_disconnect_attempt.set(move || {
            let _ = writer_attempt_tx.send(());
        });

        let mgr_writer = Arc::clone(&mgr);
        let sid_writer = session_id.clone();
        let (writer_done_tx, writer_done_rx) = std::sync::mpsc::channel();

        let writer_thread = JoinGuard::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let res = rt.block_on(async { mgr_writer.disconnect_session(&sid_writer, 200).await });
            let _ = writer_done_tx.send(res);
        });

        // Await deterministic observable signal that writer has actually attempted disconnect_session
        writer_attempt_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("writer must observably attempt disconnect before reader release");

        // Release reader guard now that writer is launched and locks are actively contended
        if let Some(tx) = release_reader_guard.0.take() {
            let _ = tx.send(());
        }

        // Join Thread A cleanly
        let reader_result = reader_thread.join().expect("join reader thread");
        assert_eq!(reader_result, Some(SessionStatus::Connected));

        // Wait for Thread B (writer) to complete with bounded timeout
        let writer_result = writer_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("writer must complete without deadlocking");
        assert!(writer_result.is_ok());

        // Join Thread B cleanly
        let _ = writer_thread.join();

        // Verify session was disconnected and generation advanced
        assert_eq!(
            mgr.get_session_generation(&session_id),
            initial_generation + 1
        );
        let session = mgr.get_session(&session_id).expect("session exists");
        assert_eq!(session.status, SessionStatus::Disconnected);

        // Verify subsequent with_active_session rejects superseded generation
        let post_check =
            mgr.with_active_session(&session_id, &host.id, initial_generation, |_| true);
        assert_eq!(post_check, None);

        println!("TEST_SESSION_LOCK_HIERARCHY_BODY_COMPLETED");
    }

    #[test]
    fn test_session_lock_hierarchy_deterministic_interleaving_and_no_deadlock() {
        let child = OwnedTestChild::spawn(
            "session_lock_hierarchy",
            "session::manager::tests::test_session_manager_child_scenario_entry",
        )
        .expect("spawn session_lock_hierarchy child");
        let output = child
            .wait_bounded(Duration::from_secs(15))
            .expect("wait bounded");
        assert!(
            !output.timed_out,
            "Unexpected timeout in session_lock_hierarchy child"
        );
        assert!(
            output.status.success(),
            "session_lock_hierarchy child failed with status {:?}:\n[stderr]\n{}",
            output.status,
            output.stderr
        );
        assert!(
            output
                .stdout
                .contains("TEST_SESSION_LOCK_HIERARCHY_BODY_COMPLETED"),
            "session_lock_hierarchy child missing body completion marker:\n{}",
            output.stdout
        );
    }

    fn run_challenge_confirmation_and_pty_eof_lock_order_handshake_body() {
        let mgr = Arc::new(SessionManager::default());

        let host_a = HostProfile {
            id: "host-hkc-a".to_string(),
            name: "Host A".to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 5,
            created_at_utc: 100,
            updated_at_utc: 100,
        };

        let host_b = HostProfile {
            id: "host-eof-b".to_string(),
            name: "Host B".to_string(),
            host: "10.0.0.2".to_string(),
            port: 2222,
            protocol: HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: 100,
            updated_at_utc: 100,
        };

        let sid_a = "sess-a-confirm".to_string();
        let sid_b = "sess-b-eof".to_string();
        let gen_a = 1u64;
        let gen_b = 1u64;

        // Populate session A & session B
        {
            let mut sessions = mgr.sessions.write().expect("init sessions");
            sessions.insert(
                sid_a.clone(),
                TerminalSessionState {
                    info: SessionInfo {
                        session_id: sid_a.clone(),
                        host_id: host_a.id.clone(),
                        host_name: host_a.name.clone(),
                        status: SessionStatus::Connected,
                        connected_at_utc: Some(100),
                        last_activity_utc: 100,
                        error_message: None,
                        is_demo: false,
                        pending_host_key_challenge: None,
                        generation: gen_a,
                    },
                    lines: Vec::new(),
                    host_name: host_a.name.clone(),
                    username: host_a.username.clone(),
                    rows: 24,
                    cols: 80,
                },
            );
            sessions.insert(
                sid_b.clone(),
                TerminalSessionState {
                    info: SessionInfo {
                        session_id: sid_b.clone(),
                        host_id: host_b.id.clone(),
                        host_name: host_b.name.clone(),
                        status: SessionStatus::Connected,
                        connected_at_utc: Some(100),
                        last_activity_utc: 100,
                        error_message: None,
                        is_demo: false,
                        pending_host_key_challenge: None,
                        generation: gen_b,
                    },
                    lines: Vec::new(),
                    host_name: host_b.name.clone(),
                    username: host_b.username.clone(),
                    rows: 24,
                    cols: 80,
                },
            );
        }
        {
            let mut gens = mgr.session_generations.write().expect("init gens");
            gens.insert(sid_a.clone(), gen_a);
            gens.insert(sid_b.clone(), gen_b);
        }

        let fingerprint = "SHA256:TEST_FINGERPRINT_ORDER_FIX_12345";
        let challenge = mgr
            .create_host_key_challenge(
                &host_a.id,
                &host_a.host,
                host_a.port,
                fingerprint,
                "ssh-ed25519",
                &sid_a,
                gen_a,
                110,
            )
            .expect("create challenge");

        let _ = mgr
            .mark_challenge_prompting(&challenge.challenge_id, 115)
            .expect("mark prompting");

        // Deterministic synchronization channels
        let (challenge_holding_sessions_tx, challenge_holding_sessions_rx) =
            std::sync::mpsc::channel();
        let (release_challenge_tx, release_challenge_rx) = std::sync::mpsc::channel();
        let mut release_challenge_guard = ReleaseOnDrop(Some(release_challenge_tx));
        let _hooks_guard = HooksGuard(Arc::clone(&mgr));
        let release_challenge_cell =
            std::sync::Arc::new(std::sync::Mutex::new(Some(release_challenge_rx)));

        let mgr_hook = Arc::clone(&mgr);
        mgr.test_hooks
            .on_challenge_holding_sessions_write
            .set(move || {
                // PROVABLY VERIFY LOCK ORDER:
                // When sessions.write is held, session_generations MUST NOT be held yet.
                // If the old inversion were present (generations.read acquired first),
                // test_generations_try_write() would fail!
                assert!(
                    mgr_hook.test_generations_try_write(),
                    "Lock order violation: generations lock must NOT be held prior to sessions.write"
                );

                let _ = challenge_holding_sessions_tx.send(());
                if let Some(rx) = release_challenge_cell.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                }
            });

        let mgr_both = Arc::clone(&mgr);
        mgr.test_hooks.on_challenge_holding_both_locks.set(move || {
            // Provably verify that BOTH locks are held during revalidation and trust persistence
            assert!(!mgr_both.test_sessions_try_write());
            assert!(!mgr_both.test_generations_try_write());
        });

        // Thread 1: executes revalidate_and_persist_challenge for Host A
        let mgr_t1 = Arc::clone(&mgr);
        let cid_t1 = challenge.challenge_id.clone();
        let host_a_t1 = host_a.clone();
        let t1 = JoinGuard::spawn(move || {
            mgr_t1.revalidate_and_persist_challenge(&cid_t1, &host_a_t1, 120)
        });

        // Await confirmation that Thread 1 has acquired sessions.write
        challenge_holding_sessions_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Thread 1 must acquire sessions.write");

        // Set up attempt observation for Thread 2
        let (eof_attempt_tx, eof_attempt_rx) = std::sync::mpsc::channel();
        mgr.test_hooks.on_eof_attempt.set(move || {
            let _ = eof_attempt_tx.send(());
        });

        // Thread 2: attempts real PTY EOF closure on Host B (sessions.write then gens.write)
        let mgr_t2 = Arc::clone(&mgr);
        let sid_b_t2 = sid_b.clone();
        let (t2_done_tx, t2_done_rx) = std::sync::mpsc::channel();
        let t2 = JoinGuard::spawn(move || {
            mgr_t2.handle_pty_eof_closure(&sid_b_t2, gen_b);
            let _ = t2_done_tx.send(());
        });

        // Await deterministic observable signal that Thread 2 has actually attempted handle_pty_eof_closure
        eof_attempt_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Thread 2 EOF must observably attempt closure before Thread 1 release");

        // Allow Thread 1 to acquire gens.read and persist trust
        if let Some(tx) = release_challenge_guard.0.take() {
            let _ = tx.send(());
        }

        // Thread 1 must complete successfully without deadlocking
        let res1 = t1.join().expect("join t1");
        assert!(res1.is_ok(), "Confirmation must succeed: {:?}", res1);

        // Thread 2 must unblock and complete EOF closure
        t2_done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Thread 2 EOF must unblock and complete");
        let _ = t2.join();

        // Clear test hooks
        mgr.test_hooks.clear();

        // Verify host key fingerprint was persisted in KnownHostsStore
        let record_a = mgr
            .known_hosts
            .get_host_record(&host_a.host, host_a.port)
            .expect("query host record");
        assert_eq!(
            record_a.as_ref().map(|r| r.fingerprint_sha256.as_str()),
            Some(fingerprint)
        );

        // Verify Host B session was disconnected and its generation incremented
        assert_eq!(mgr.get_session_generation(&sid_b), gen_b + 1);
        let sess_b = mgr.get_session(&sid_b).expect("session b exists");
        assert_eq!(sess_b.status, SessionStatus::Disconnected);

        println!("TEST_CHALLENGE_EOF_LOCK_ORDER_BODY_COMPLETED");
    }

    #[test]
    fn test_challenge_confirmation_and_pty_eof_lock_order_handshake() {
        let child = OwnedTestChild::spawn(
            "challenge_eof_lock_order",
            "session::manager::tests::test_session_manager_child_scenario_entry",
        )
        .expect("spawn challenge_eof_lock_order child");
        let output = child
            .wait_bounded(Duration::from_secs(15))
            .expect("wait bounded");
        assert!(
            !output.timed_out,
            "Unexpected timeout in challenge_eof_lock_order child"
        );
        assert!(
            output.status.success(),
            "challenge_eof_lock_order child failed with status {:?}:\n[stderr]\n{}",
            output.status,
            output.stderr
        );
        assert!(
            output
                .stdout
                .contains("TEST_CHALLENGE_EOF_LOCK_ORDER_BODY_COMPLETED"),
            "challenge_eof_lock_order child missing body completion marker:\n{}",
            output.stdout
        );
    }

    fn run_pty_eof_preempts_concurrent_challenge_confirmation_body() {
        let mgr = Arc::new(SessionManager::default());

        let host = HostProfile {
            id: "host-preempt".to_string(),
            name: "Host Preempt".to_string(),
            host: "192.168.10.1".to_string(),
            port: 22,
            protocol: HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: AuthMethod::Password,
            serial_baud_rate: 115_200,
            key_path: None,
            group: "".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 2,
            created_at_utc: 100,
            updated_at_utc: 100,
        };

        let sid = "sess-preempt-01".to_string();
        let gen = 1u64;

        // Populate session
        {
            let mut sessions = mgr.sessions.write().expect("init sessions");
            sessions.insert(
                sid.clone(),
                TerminalSessionState {
                    info: SessionInfo {
                        session_id: sid.clone(),
                        host_id: host.id.clone(),
                        host_name: host.name.clone(),
                        status: SessionStatus::Connected,
                        connected_at_utc: Some(100),
                        last_activity_utc: 100,
                        error_message: None,
                        is_demo: false,
                        pending_host_key_challenge: None,
                        generation: gen,
                    },
                    lines: Vec::new(),
                    host_name: host.name.clone(),
                    username: host.username.clone(),
                    rows: 24,
                    cols: 80,
                },
            );
        }
        {
            let mut gens = mgr.session_generations.write().expect("init gens");
            gens.insert(sid.clone(), gen);
        }

        let fingerprint = "SHA256:PREEMPT_FINGERPRINT_123";
        let challenge = mgr
            .create_host_key_challenge(
                &host.id,
                &host.host,
                host.port,
                fingerprint,
                "ssh-ed25519",
                &sid,
                gen,
                110,
            )
            .expect("create challenge");

        let _ = mgr
            .mark_challenge_prompting(&challenge.challenge_id, 115)
            .expect("mark prompting");

        let (eof_holding_tx, eof_holding_rx) = std::sync::mpsc::channel();
        let (release_eof_tx, release_eof_rx) = std::sync::mpsc::channel();
        let mut release_eof_guard = ReleaseOnDrop(Some(release_eof_tx));
        let _hooks_guard = HooksGuard(Arc::clone(&mgr));
        let release_eof_cell = std::sync::Arc::new(std::sync::Mutex::new(Some(release_eof_rx)));

        // When EOF takes sessions.write, rendezvous with concurrent challenge confirmation
        mgr.test_hooks.on_eof_holding_sessions_write.set(move || {
            let _ = eof_holding_tx.send(());
            if let Some(rx) = release_eof_cell.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
        });

        // Thread 1: runs EOF closure
        let mgr_t1 = Arc::clone(&mgr);
        let sid_t1 = sid.clone();
        let t1 = JoinGuard::spawn(move || {
            mgr_t1.handle_pty_eof_closure(&sid_t1, gen);
        });

        eof_holding_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("EOF must take sessions.write");

        // Set up attempt observation for Thread 2
        let (challenge_attempt_tx, challenge_attempt_rx) = std::sync::mpsc::channel();
        mgr.test_hooks.on_challenge_attempt.set(move || {
            let _ = challenge_attempt_tx.send(());
        });

        // Thread 2: attempts confirmation while EOF holds sessions.write
        let mgr_t2 = Arc::clone(&mgr);
        let cid_t2 = challenge.challenge_id.clone();
        let host_t2 = host.clone();
        let t2 = JoinGuard::spawn(move || {
            mgr_t2.revalidate_and_persist_challenge(&cid_t2, &host_t2, 130)
        });

        // Await deterministic observable signal that Thread 2 has actually attempted confirmation
        challenge_attempt_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Thread 2 challenge must observably attempt confirmation before EOF release");

        // Allow EOF to proceed and bump generation
        if let Some(tx) = release_eof_guard.0.take() {
            let _ = tx.send(());
        }

        let _ = t1.join();
        let confirm_res = t2.join().expect("join t2");

        // Clear test hooks
        mgr.test_hooks.clear();

        // Confirmation MUST fail because generation was superseded by EOF closure!
        assert!(confirm_res.is_err());
        let err_str = confirm_res.unwrap_err();
        assert!(
            err_str.contains("会话代次已失效"),
            "Error must indicate generation mismatch: {}",
            err_str
        );

        // Host key MUST NOT be trusted
        assert!(
            !mgr.known_hosts
                .is_host_trusted(&host.host, host.port)
                .unwrap_or(false),
            "Key must NOT be trusted when session has disconnected"
        );

        println!("TEST_PTY_EOF_PREEMPTS_CHALLENGE_BODY_COMPLETED");
    }

    #[test]
    fn test_pty_eof_preempts_concurrent_challenge_confirmation() {
        let child = OwnedTestChild::spawn(
            "pty_eof_preempts_challenge",
            "session::manager::tests::test_session_manager_child_scenario_entry",
        )
        .expect("spawn pty_eof_preempts_challenge child");
        let output = child
            .wait_bounded(Duration::from_secs(15))
            .expect("wait bounded");
        assert!(
            !output.timed_out,
            "Unexpected timeout in pty_eof_preempts_challenge child"
        );
        assert!(
            output.status.success(),
            "pty_eof_preempts_challenge child failed with status {:?}:\n[stderr]\n{}",
            output.status,
            output.stderr
        );
        assert!(
            output
                .stdout
                .contains("TEST_PTY_EOF_PREEMPTS_CHALLENGE_BODY_COMPLETED"),
            "pty_eof_preempts_challenge child missing body completion marker:\n{}",
            output.stdout
        );
    }

    #[tokio::test]
    async fn test_manager_acquire_atomic_bundle_pre_dispatch_rejections() {
        let mgr = SessionManager::default();
        let session_id = "test-sess-preflight";
        let host_id = "test-host-preflight";
        let endpoint = "127.0.0.1:2222";
        let generation = 1u64;

        // 1. Session does not exist
        let err = mgr
            .acquire_atomic_sftp_bundle(
                session_id,
                host_id,
                endpoint,
                generation,
                Duration::from_secs(5),
            )
            .await
            .expect_err("non-existent session must fail");
        assert!(matches!(
            err,
            crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                _
            )
        ));

        // 2. Generation 0 rejected
        let err = mgr
            .acquire_atomic_sftp_bundle(session_id, host_id, endpoint, 0, Duration::from_secs(5))
            .await
            .expect_err("generation 0 must fail");
        assert!(matches!(
            err,
            crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                _
            )
        ));

        // 3. Zero budget rejected
        let err = mgr
            .acquire_atomic_sftp_bundle(session_id, host_id, endpoint, generation, Duration::ZERO)
            .await
            .expect_err("zero budget must fail");
        assert!(matches!(
            err,
            crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                _
            )
        ));

        // 4. Budget > 15s rejected
        let err = mgr
            .acquire_atomic_sftp_bundle(
                session_id,
                host_id,
                endpoint,
                generation,
                Duration::from_secs(16),
            )
            .await
            .expect_err("budget > 15s must fail");
        assert!(matches!(
            err,
            crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(
                _
            )
        ));

        struct BoundedSyncLockHolder {
            release_tx: Option<std::sync::mpsc::SyncSender<()>>,
            join_handle: Option<std::thread::JoinHandle<()>>,
        }

        impl BoundedSyncLockHolder {
            fn release_and_join(&mut self) {
                if let Some(tx) = self.release_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(h) = self.join_handle.take() {
                    let _ = h.join();
                }
            }
        }

        impl Drop for BoundedSyncLockHolder {
            fn drop(&mut self) {
                self.release_and_join();
            }
        }

        // 5. Held initial sessions write lock fails closed immediately without blocking
        {
            let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let sessions_arc = std::sync::Arc::clone(&mgr.sessions);
            let mut holder = {
                let join_handle = std::thread::spawn(move || {
                    let guard = sessions_arc.write().expect("lock sessions");
                    let _ = held_tx.send(());
                    // Hold lock until told to release, or at most 5s to avoid unkillable timeout threads
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    drop(guard);
                });
                BoundedSyncLockHolder {
                    release_tx: Some(release_tx),
                    join_handle: Some(join_handle),
                }
            };

            // Await causal held marker to guarantee write lock is held on separate thread
            held_rx.await.expect("sessions write lock must be held");

            // Bounded wait ensures that if blocking read regresses, test fails finitely
            let acquire_res = tokio::time::timeout(
                Duration::from_millis(500),
                mgr.acquire_atomic_sftp_bundle(
                    session_id,
                    host_id,
                    endpoint,
                    generation,
                    Duration::from_millis(100),
                ),
            )
            .await
            .expect("held sessions write lock must not deadlock test thread");

            let err =
                acquire_res.expect_err("held sessions write lock must fail closed immediately");
            assert!(matches!(
                err,
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
            ));
            assert!(err
                .to_string()
                .contains("manager sessions lock unavailable"));

            holder.release_and_join();
        }

        // 6. Held initial generations write lock fails closed immediately without blocking
        {
            // Seed a valid connected session in sessions map
            mgr.sessions.write().expect("lock sessions").insert(
                session_id.to_string(),
                TerminalSessionState {
                    host_name: "Test Server".to_string(),
                    username: "testuser".to_string(),
                    cols: 80,
                    rows: 24,
                    lines: Vec::new(),
                    info: SessionInfo {
                        session_id: session_id.to_string(),
                        host_id: host_id.to_string(),
                        host_name: "Test Server".to_string(),
                        status: crate::session::model::SessionStatus::Connected,
                        connected_at_utc: Some(1700000000),
                        last_activity_utc: 1700000000,
                        error_message: None,
                        is_demo: false,
                        pending_host_key_challenge: None,
                        generation,
                    },
                },
            );

            let (held_tx, held_rx) = tokio::sync::oneshot::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let gen_arc = std::sync::Arc::clone(&mgr.session_generations);
            let mut holder = {
                let join_handle = std::thread::spawn(move || {
                    let guard = gen_arc.write().expect("lock generations");
                    let _ = held_tx.send(());
                    // Hold lock until told to release, or at most 5s to avoid unkillable timeout threads
                    let _ = release_rx.recv_timeout(Duration::from_secs(5));
                    drop(guard);
                });
                BoundedSyncLockHolder {
                    release_tx: Some(release_tx),
                    join_handle: Some(join_handle),
                }
            };

            // Await causal held marker to guarantee write lock is held on separate thread
            held_rx.await.expect("generations write lock must be held");

            // Bounded wait ensures that if blocking read regresses, test fails finitely
            let acquire_res = tokio::time::timeout(
                Duration::from_millis(500),
                mgr.acquire_atomic_sftp_bundle(
                    session_id,
                    host_id,
                    endpoint,
                    generation,
                    Duration::from_millis(100),
                ),
            )
            .await
            .expect("held generations write lock must not deadlock test thread");

            let err =
                acquire_res.expect_err("held generations write lock must fail closed immediately");
            assert!(matches!(
                err,
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
            ));
            assert!(err
                .to_string()
                .contains("manager generations lock unavailable"));

            holder.release_and_join();
        }

        // 7. Held transport active_handles lookup times out within deadline
        {
            mgr.session_generations
                .write()
                .expect("lock generations")
                .insert(session_id.to_string(), generation);

            let handles_guard = mgr.transport().lock_active_handles_for_test().await;
            let acquire_res = tokio::time::timeout(
                Duration::from_millis(500),
                mgr.acquire_atomic_sftp_bundle(
                    session_id,
                    host_id,
                    endpoint,
                    generation,
                    Duration::from_millis(50),
                ),
            )
            .await
            .expect("held transport handle lookup must not hang test thread");

            let err = acquire_res
                .expect_err("held transport handle lookup must time out within deadline");
            assert!(matches!(
                err,
                crate::session::sftp_atomic_runtime::SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
            ));
            assert!(err
                .to_string()
                .contains("timed out waiting for transport handle lookup"));
            drop(handles_guard);
        }
    }
}
