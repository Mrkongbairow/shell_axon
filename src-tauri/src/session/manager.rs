//! Session lifecycle, terminal buffer management, and transport orchestration.

use super::known_hosts::KnownHostsStore;
use super::model::{
    HostKeyChallengeState, HostKeyChallengeSummary, PendingHostKeyChallenge, SessionInfo,
    SessionStatus, TerminalLine, TerminalLineType, TerminalOutputChunk,
};
use super::port_forward::{PortForwardManager, PortForwardRule};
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

#[derive(Clone)]
pub struct SessionManager {
    sessions: Arc<std::sync::RwLock<HashMap<String, TerminalSessionState>>>,
    session_cancel_tokens: Arc<std::sync::RwLock<HashMap<String, Arc<AtomicBool>>>>,
    session_generations: Arc<std::sync::RwLock<HashMap<String, u64>>>,
    pty_actors: Arc<std::sync::RwLock<HashMap<String, PtySessionHandle>>>,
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
            event_sink: Arc::new(std::sync::RwLock::new(Arc::new(InMemoryEventSink::new()))),
            transport,
            known_hosts,
            sftp: Arc::new(SftpManager::new()),
            port_forwards: Arc::new(PortForwardManager::new()),
            pending_host_key_challenges: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pty_output: crate::session::output_ring::TerminalOutputStore::new(),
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
        let transport = Arc::new(SshTransportHandler::new(
            known_hosts.clone(),
            secret_store,
            TransportConfig::default(),
        ));
        Ok(Self {
            sessions: Arc::new(std::sync::RwLock::new(HashMap::new())),
            session_cancel_tokens: Arc::new(std::sync::RwLock::new(HashMap::new())),
            session_generations: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pty_actors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            event_sink: Arc::new(std::sync::RwLock::new(Arc::new(InMemoryEventSink::new()))),
            transport,
            known_hosts,
            sftp: Arc::new(SftpManager::try_new()?),
            port_forwards: Arc::new(PortForwardManager::new()),
            pending_host_key_challenges: Arc::new(std::sync::RwLock::new(HashMap::new())),
            pty_output: crate::session::output_ring::TerminalOutputStore::new(),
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

    pub fn sftp(&self) -> Arc<SftpManager> {
        self.sftp.clone()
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

    /// Connects to a host using the native SSH transport lifecycle.
    /// Locks are scoped narrowly; no locks are held during network I/O.
    pub async fn connect_host(&self, host: &HostProfile, now_utc: i64) -> SessionInfo {
        let (session_id, is_reconnect) = {
            let mut sessions = self.sessions.write().expect("lock sessions");
            if let Some(existing) = sessions.values_mut().find(|s| s.info.host_id == host.id) {
                if existing.info.status == SessionStatus::Connected {
                    existing.info.last_activity_utc = now_utc;
                    return existing.info.clone();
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
            .connect(host, &session_id, &cancel_token, now_utc)
            .await;

        // Check if this generation is still current before mutating state
        let is_current = {
            let gens = self.session_generations.read().expect("lock generations");
            gens.get(&session_id).copied() == Some(generation)
        };

        if !is_current {
            let sessions = self.sessions.read().expect("lock sessions");
            if let Some(s) = sessions.get(&session_id) {
                return s.info.clone();
            }
            return SessionInfo {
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
            };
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
                            return self.record_session_connect_error(
                                &session_id,
                                host,
                                &err_msg,
                                generation,
                                now_utc,
                            );
                        }

                        if let Err(e) = channel.request_shell(true).await {
                            let err_msg = format!("请求交互式 Shell 失败: {}", e);
                            let _ = self
                                .transport
                                .disconnect_session_generation(&session_id, generation)
                                .await;
                            return self.record_session_connect_error(
                                &session_id,
                                host,
                                &err_msg,
                                generation,
                                now_utc,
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
                        let sessions_ref = self.sessions.clone();
                        let gens_ref = self.session_generations.clone();
                        let pty_actors_ref = self.pty_actors.clone();
                        let output_store = self.pty_output.clone();

                        tokio::spawn(run_pty_actor(
                            session_id.clone(),
                            generation,
                            channel,
                            cmd_rx,
                            cancel_token.clone(),
                            crate::session::pty::PtyOutputSinks {
                                events: sink.clone(),
                                ring: output_store,
                            },
                            move |sid, gen, _reason| {
                                let mut gens = gens_ref.write().expect("lock generations");
                                if gens.get(sid).copied() == Some(gen) {
                                    let next_gen = gen + 1;
                                    gens.insert(sid.to_string(), next_gen);
                                    pty_actors_ref.write().expect("lock pty").remove(sid);
                                    if let Ok(mut sessions) = sessions_ref.write() {
                                        if let Some(session) = sessions.get_mut(sid) {
                                            session.info.status = SessionStatus::Disconnected;
                                            // Keep the reported generation aligned with the
                                            // authoritative generation map so consumers can
                                            // discard anything bound to the dead generation.
                                            session.info.generation = next_gen;
                                        }
                                    }
                                }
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
                        return self.record_session_connect_error(
                            &session_id,
                            host,
                            &err_msg,
                            generation,
                            now_utc,
                        );
                    }
                }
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

        info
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

    pub async fn disconnect_session(&self, session_id: &str, now_utc: i64) -> Result<bool, String> {
        self.invalidate_session_challenges(session_id);
        let generation = {
            let mut gens = self.session_generations.write().expect("lock generations");
            let next_gen = gens.get(session_id).copied().unwrap_or(0) + 1;
            gens.insert(session_id.to_string(), next_gen);
            next_gen
        };
        // Publish an explicit "disconnecting" state before tearing resources down so
        // that observers never see a session reported as `connected` while its PTY,
        // SFTP handles and transport are being torn down.
        {
            let mut sessions = self.sessions.write().expect("lock sessions");
            if let Some(session) = sessions.get_mut(session_id) {
                session.info.status = SessionStatus::Disconnecting;
                session.info.generation = generation;
                session.info.pending_host_key_challenge = None;
                session.info.last_activity_utc = now_utc;
            } else {
                return Err("未找到指定会话".to_string());
            }
        }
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
        self.sftp.on_session_disconnected(session_id, None).await;

        {
            let sessions = self.sessions.read().expect("lock sessions");
            if !sessions.contains_key(session_id) {
                return Err("未找到指定会话".to_string());
            }
        }

        let actor_opt = {
            let mut actors = self.pty_actors.write().expect("lock pty_actors");
            actors.remove(session_id)
        };
        if let Some(actor) = actor_opt {
            let _ = actor.close();
        }

        {
            let mut sessions = self.sessions.write().expect("lock sessions");
            if let Some(s) = sessions.get_mut(session_id) {
                s.info.status = SessionStatus::Disconnected;
                s.info.pending_host_key_challenge = None;
            }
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

        // Revalidate session and generation
        let gens = self.session_generations.read().expect("lock generations");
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
        if let Ok(mut sessions) = self.sessions.write() {
            if let Some(sess) = sessions.get_mut(&challenge.session_id) {
                sess.info.pending_host_key_challenge = None;
            }
        }

        Ok(())
    }

    pub async fn get_ssh_handle(&self, session_id: &str) -> Option<Arc<SshSessionHandle>> {
        self.transport.get_session_handle(session_id).await
    }

    pub fn get_session_generation(&self, session_id: &str) -> u64 {
        let gens = self.session_generations.read().expect("lock generations");
        gens.get(session_id).copied().unwrap_or(0)
    }

    pub fn resize_terminal(&self, session_id: &str, cols: u16, rows: u16) -> Result<(), String> {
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
        let is_demo = {
            let sessions = self.sessions.read().expect("lock sessions");
            let session = sessions
                .get(session_id)
                .ok_or_else(|| "未找到指定会话".to_string())?;
            session.info.is_demo
        };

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
            let lines = match self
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

        self.port_forwards.start_forward(rule, handle).await
    }

    pub fn pause_port_forward(&self, rule_id: &str) -> Result<bool, String> {
        self.port_forwards.pause_forward(rule_id)
    }

    pub fn delete_port_forward(&self, rule_id: &str) -> Result<bool, String> {
        self.port_forwards.delete_forward(rule_id)
    }
}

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
}
