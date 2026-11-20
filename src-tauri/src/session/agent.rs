//! Native Windows OpenSSH Agent integration for SSH authentication.
//!
//! Provides bounded Windows OpenSSH Agent ordinary public-key authentication
//! with single Agent-phase deadline, cancellation checks, and strict security invariants.
//!
//! Non-Windows environments remain explicitly unsupported.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::session::transport::TransportError;
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::client::AgentStream;
use russh::keys::agent::AgentIdentity;

/// Fixed Windows OpenSSH Agent named pipe path.
pub const DEFAULT_OPENSSH_AGENT_NAMED_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Maximum number of ordinary public key identities to attempt per session.
pub const MAX_AGENT_IDENTITIES_ATTEMPT: usize = 10;

/// Default operation timeout for agent connect, identity request, and signing.
pub const DEFAULT_AGENT_OPERATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Dynamic agent stream type implementing russh AgentStream.
pub type DynAgentStream = Box<dyn AgentStream + Send + Unpin + 'static>;

/// Dynamic russh AgentClient.
pub type DynAgentClient = AgentClient<DynAgentStream>;

/// Reason for aborting an in-flight Agent operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortReason {
    Cancelled,
    StaleGeneration,
    DeadlineExceeded,
}

/// Watches for cancellation, session generation invalidation, or deadline expiration during async waits.
/// Returns immediately without holding locks across external I/O or sleeping blindly.
pub async fn watch_cancel_or_stale_or_deadline(
    cancel_token: &AtomicBool,
    session_generations: &tokio::sync::Mutex<std::collections::HashMap<String, u64>>,
    session_id: &str,
    generation: u64,
    deadline: tokio::time::Instant,
) -> AbortReason {
    loop {
        if cancel_token.load(Ordering::SeqCst) {
            return AbortReason::Cancelled;
        }
        {
            let gens = session_generations.lock().await;
            if gens.get(session_id).copied() != Some(generation) {
                return AbortReason::StaleGeneration;
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return AbortReason::DeadlineExceeded;
        }
        let remaining = deadline - now;
        let sleep_duration = remaining.min(Duration::from_millis(15));
        tokio::time::sleep(sleep_duration).await;
    }
}

/// Thread-safe russh Signer implementation that observes cancellation and generation state
/// during waits and immediately before actual signing request release.
pub struct AgentSigner {
    client: Arc<tokio::sync::Mutex<DynAgentClient>>,
    cancel_token: Arc<AtomicBool>,
    session_generations: Arc<tokio::sync::Mutex<std::collections::HashMap<String, u64>>>,
    session_id: String,
    generation: u64,
    deadline: tokio::time::Instant,
}

impl AgentSigner {
    pub fn new(
        client: DynAgentClient,
        cancel_token: Arc<AtomicBool>,
        session_generations: Arc<tokio::sync::Mutex<std::collections::HashMap<String, u64>>>,
        session_id: String,
        generation: u64,
        deadline: tokio::time::Instant,
    ) -> Self {
        Self {
            client: Arc::new(tokio::sync::Mutex::new(client)),
            cancel_token,
            session_generations,
            session_id,
            generation,
            deadline,
        }
    }
}

impl russh::Signer for AgentSigner {
    type Error = russh::AgentAuthError;

    fn auth_sign(
        &mut self,
        key: &AgentIdentity,
        hash_alg: Option<russh::keys::ssh_key::HashAlg>,
        to_sign: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, Self::Error>> + Send {
        let client = Arc::clone(&self.client);
        let key = key.clone();
        let cancel_token = Arc::clone(&self.cancel_token);
        let session_generations = Arc::clone(&self.session_generations);
        let session_id = self.session_id.clone();
        let generation = self.generation;
        let deadline = self.deadline;

        async move {
            // 1. Pre-lock cancellation, generation, and deadline check
            if cancel_token.load(Ordering::SeqCst) {
                return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
            }
            {
                let gens = session_generations.lock().await;
                if gens.get(&session_id).copied() != Some(generation) {
                    return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
            }

            let mut guard = client.lock().await;

            // 2. Barrier check immediately before issuing actual sign_request:
            // if cancelled or invalidated before release, ZERO new signing requests are issued!
            if cancel_token.load(Ordering::SeqCst) {
                return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
            }
            {
                let gens = session_generations.lock().await;
                if gens.get(&session_id).copied() != Some(generation) {
                    return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
            }

            // 3. Issue signing request with bounded context watcher
            let sign_fut = guard.sign_request(&key, hash_alg, to_sign);
            let res = tokio::select! {
                r = sign_fut => r.map_err(Into::into),
                abort = watch_cancel_or_stale_or_deadline(
                    &cancel_token,
                    &session_generations,
                    &session_id,
                    generation,
                    deadline,
                ) => {
                    let _ = abort;
                    return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
                }
            };

            // 4. Honest boundary: an already-issued external signature cannot be unsent.
            // If cancellation or invalidation occurred while awaiting external reply,
            // discard its late result and return error so stale signature is never passed back!
            if cancel_token.load(Ordering::SeqCst) {
                return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
            }
            {
                let gens = session_generations.lock().await;
                if gens.get(&session_id).copied() != Some(generation) {
                    return Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure));
                }
            }

            res
        }
    }
}

#[cfg(test)]
pub type TestAgentConnector = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<DynAgentClient, String>> + Send>,
        > + Send
        + Sync,
>;

#[cfg(test)]
pub(crate) static TEST_AGENT_CONNECTOR: std::sync::Mutex<Option<TestAgentConnector>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
pub struct TestAgentConnectorGuard;

#[cfg(test)]
impl Drop for TestAgentConnectorGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = TEST_AGENT_CONNECTOR.lock() {
            *g = None;
        }
    }
}

#[cfg(test)]
pub fn set_test_agent_connector(connector: TestAgentConnector) -> TestAgentConnectorGuard {
    if let Ok(mut g) = TEST_AGENT_CONNECTOR.lock() {
        *g = Some(connector);
    }
    TestAgentConnectorGuard
}

/// Connects to the platform SSH Agent endpoint under the single Agent-phase deadline with cancellation guards.
pub async fn connect_agent(
    deadline: tokio::time::Instant,
    cancel_token: &Arc<AtomicBool>,
    session_generations: &Arc<tokio::sync::Mutex<std::collections::HashMap<String, u64>>>,
    session_id: &str,
    generation: u64,
    #[cfg(test)] custom_connector: Option<&TestAgentConnector>,
) -> Result<DynAgentClient, TransportError> {
    if cancel_token.load(Ordering::SeqCst) {
        return Err(TransportError::Cancelled);
    }
    {
        let gens = session_generations.lock().await;
        if gens.get(session_id).copied() != Some(generation) {
            return Err(TransportError::Cancelled);
        }
    }
    if tokio::time::Instant::now() >= deadline {
        return Err(TransportError::AuthenticationFailed {
            method: "agent".to_string(),
            detail: "连接 SSH Agent 命名管道超时 (可能管道正忙或未响应)".to_string(),
        });
    }

    #[cfg(test)]
    {
        let connector_opt = custom_connector
            .cloned()
            .or_else(|| TEST_AGENT_CONNECTOR.lock().ok().and_then(|g| g.clone()));

        if let Some(connector) = connector_opt {
            let connect_fut = connector();
            let res = tokio::select! {
                r = connect_fut => r,
                abort = watch_cancel_or_stale_or_deadline(
                    cancel_token,
                    session_generations,
                    session_id,
                    generation,
                    deadline,
                ) => {
                    match abort {
                        AbortReason::Cancelled | AbortReason::StaleGeneration => return Err(TransportError::Cancelled),
                        AbortReason::DeadlineExceeded => return Err(TransportError::AuthenticationFailed {
                            method: "agent".to_string(),
                            detail: "连接 SSH Agent 命名管道超时 (可能管道正忙或未响应)".to_string(),
                        }),
                    }
                }
            };

            match res {
                Ok(client) => Ok(client),
                Err(e) => Err(TransportError::AuthenticationFailed {
                    method: "agent".to_string(),
                    detail: format!("SSH Agent 命名管道不可用 (未运行或无法连接): {}", e),
                }),
            }
        } else {
            // Strict test isolation: never fall through to actual user's named pipe in test builds!
            Err(TransportError::AuthenticationFailed {
                method: "agent".to_string(),
                detail: "测试环境中未配置 Mock SSH Agent 连接器，严禁触碰真实命名管道".to_string(),
            })
        }
    }

    #[cfg(not(windows))]
    {
        let _ = deadline;
        let _ = cancel_token;
        let _ = session_generations;
        let _ = session_id;
        let _ = generation;
        Err(TransportError::UnsupportedAuthMethod(
            "SSH Agent 认证当前仅在 Windows 平台受支持 (命名管道 \\\\.\\pipe\\openssh-ssh-agent)"
                .to_string(),
        ))
    }

    #[cfg(windows)]
    #[cfg(not(test))]
    {
        let connect_fut = AgentClient::connect_named_pipe(DEFAULT_OPENSSH_AGENT_NAMED_PIPE);
        let res = tokio::select! {
            r = connect_fut => r,
            abort = watch_cancel_or_stale_or_deadline(
                cancel_token,
                session_generations,
                session_id,
                generation,
                deadline,
            ) => {
                match abort {
                    AbortReason::Cancelled | AbortReason::StaleGeneration => return Err(TransportError::Cancelled),
                    AbortReason::DeadlineExceeded => return Err(TransportError::AuthenticationFailed {
                        method: "agent".to_string(),
                        detail: "连接 SSH Agent 命名管道超时 (可能管道正忙或未响应)".to_string(),
                    }),
                }
            }
        };

        match res {
            Ok(client) => Ok(client.dynamic()),
            Err(e) => Err(TransportError::AuthenticationFailed {
                method: "agent".to_string(),
                detail: format!("SSH Agent 命名管道不可用 (未运行或无法连接): {}", e),
            }),
        }
    }
}

async fn check_cancelled(
    cancel_token: &AtomicBool,
    session_generations: &tokio::sync::Mutex<std::collections::HashMap<String, u64>>,
    session_id: &str,
    generation: u64,
) -> bool {
    if cancel_token.load(Ordering::SeqCst) {
        return true;
    }
    let gens = session_generations.lock().await;
    gens.get(session_id).copied() != Some(generation)
}

/// Connects to the agent, queries identities, validates that ordinary keys are available,
/// and returns the client handle along with ordinary public keys under the single Agent-phase deadline.
pub async fn prepare_agent_keys(
    deadline: tokio::time::Instant,
    cancel_token: &Arc<AtomicBool>,
    session_generations: &Arc<tokio::sync::Mutex<std::collections::HashMap<String, u64>>>,
    session_id: &str,
    generation: u64,
    #[cfg(test)] custom_connector: Option<&TestAgentConnector>,
) -> Result<(AgentSigner, Vec<(russh::keys::ssh_key::PublicKey, String)>), TransportError> {
    if check_cancelled(cancel_token, session_generations, session_id, generation).await {
        return Err(TransportError::Cancelled);
    }

    // 1. Connect to Windows OpenSSH Agent
    let mut agent_client = connect_agent(
        deadline,
        cancel_token,
        session_generations,
        session_id,
        generation,
        #[cfg(test)]
        custom_connector,
    )
    .await?;

    if check_cancelled(cancel_token, session_generations, session_id, generation).await {
        return Err(TransportError::Cancelled);
    }

    // 2. Request identities under deadline and watcher
    let request_identities_fut = agent_client.request_identities();
    let identities = tokio::select! {
        res = request_identities_fut => match res {
            Ok(ids) => ids,
            Err(russh::keys::Error::AgentProtocolError) => {
                return Err(TransportError::ProtocolError(
                    "SSH Agent 响应协议错误或数据帧超出安全限制 (MAX_FRAME_LEN 256KiB)".to_string(),
                ));
            }
            Err(e) => {
                return Err(TransportError::AuthenticationFailed {
                    method: "agent".to_string(),
                    detail: format!("从 SSH Agent 请求身份列表失败: {}", e),
                });
            }
        },
        abort = watch_cancel_or_stale_or_deadline(
            cancel_token,
            session_generations,
            session_id,
            generation,
            deadline,
        ) => {
            match abort {
                AbortReason::Cancelled | AbortReason::StaleGeneration => return Err(TransportError::Cancelled),
                AbortReason::DeadlineExceeded => return Err(TransportError::AuthenticationFailed {
                    method: "agent".to_string(),
                    detail: "从 SSH Agent 请求身份列表超时".to_string(),
                }),
            }
        }
    };

    if check_cancelled(cancel_token, session_generations, session_id, generation).await {
        return Err(TransportError::Cancelled);
    }

    // 3. Separate ordinary public keys and certificates
    let mut ordinary_keys = Vec::new();
    let mut cert_count = 0usize;

    for identity in identities {
        match identity {
            AgentIdentity::PublicKey { key, comment } => {
                ordinary_keys.push((key, comment));
            }
            AgentIdentity::Certificate { .. } => {
                cert_count += 1;
            }
        }
    }

    if ordinary_keys.is_empty() {
        if cert_count > 0 {
            return Err(TransportError::AuthenticationFailed {
                method: "agent".to_string(),
                detail: format!(
                    "SSH Agent 仅包含证书身份 ({} 个)，当前原生构建仅支持普通公钥身份认证 (不支持证书认证)",
                    cert_count
                ),
            });
        } else {
            return Err(TransportError::AuthenticationFailed {
                method: "agent".to_string(),
                detail: "SSH Agent 中未找到任何可用身份公钥，请先使用 ssh-add 添加密钥".to_string(),
            });
        }
    }

    let signer = AgentSigner::new(
        agent_client,
        cancel_token.clone(),
        session_generations.clone(),
        session_id.to_string(),
        generation,
        deadline,
    );

    Ok((signer, ordinary_keys))
}

#[cfg(test)]
pub mod tests {
    #![allow(clippy::field_reassign_with_default, clippy::vec_init_then_push)]

    use super::*;
    use russh::keys::signature::Signer;
    use russh::keys::ssh_encoding::Encode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const MSG_FAILURE: u8 = 5;
    const MSG_REQUEST_IDENTITIES: u8 = 11;
    const MSG_IDENTITIES_ANSWER: u8 = 12;
    const MSG_SIGN_REQUEST: u8 = 13;
    const MSG_SIGN_RESPONSE: u8 = 14;

    #[derive(Clone)]
    pub enum FakeAgentBehavior {
        Normal {
            keys: Vec<Arc<russh::keys::ssh_key::PrivateKey>>,
        },
        ZeroIdentities,
        CertOnly {
            cert_blob: Vec<u8>,
        },
        SignRefusal {
            keys: Vec<Arc<russh::keys::ssh_key::PrivateKey>>,
        },
        MalformedFrame,
        OversizedFrame,
        Hang,
        DelayedIdentities {
            keys: Vec<Arc<russh::keys::ssh_key::PrivateKey>>,
            pause_notify: Arc<tokio::sync::Notify>,
            reached_notify: Option<Arc<tokio::sync::Notify>>,
        },
        DelayedSign {
            keys: Vec<Arc<russh::keys::ssh_key::PrivateKey>>,
            pause_notify: Arc<tokio::sync::Notify>,
            reached_notify: Option<Arc<tokio::sync::Notify>>,
        },
    }

    #[derive(Debug, Default)]
    struct WorkerTaskState {
        pending_handles: Vec<tokio::task::JoinHandle<()>>,
        completed_count: usize,
        total_spawned: usize,
    }

    /// Owned controller for fake SSH Agent instances with deterministic lifecycle and join completion.
    #[derive(Clone)]
    pub struct FakeAgentHandle {
        shutdown_tx: tokio::sync::broadcast::Sender<()>,
        worker_state: Arc<std::sync::Mutex<WorkerTaskState>>,
        stop_lock: Arc<tokio::sync::Mutex<()>>,
        sign_requests_received: Arc<std::sync::atomic::AtomicUsize>,
        outgoing_sign_flags: Arc<tokio::sync::Mutex<Vec<u32>>>,
    }

    impl FakeAgentHandle {
        /// Explicit owned stop and await all worker tasks to completion on both success and failure paths.
        /// Single-consumer join-once semantics: repeated or concurrent calls safely complete
        /// without polling already-consumed JoinHandles.
        pub async fn stop(&self) {
            let _guard = self.stop_lock.lock().await;
            let _ = self.shutdown_tx.send(());
            let tasks: Vec<tokio::task::JoinHandle<()>> = {
                let mut state = self.worker_state.lock().unwrap();
                std::mem::take(&mut state.pending_handles)
            };
            for mut task in tasks {
                task.abort();
                let _ = (&mut task).await;
                let mut state = self.worker_state.lock().unwrap();
                state.completed_count += 1;
            }
        }

        pub fn sign_requests_count(&self) -> usize {
            self.sign_requests_received.load(Ordering::SeqCst)
        }

        pub async fn outgoing_sign_flags(&self) -> Vec<u32> {
            self.outgoing_sign_flags.lock().await.clone()
        }

        pub fn are_all_workers_finished(&self) -> bool {
            let state = self.worker_state.lock().unwrap();
            state.total_spawned > 0
                && (state.completed_count
                    + state
                        .pending_handles
                        .iter()
                        .filter(|t| t.is_finished())
                        .count())
                    == state.total_spawned
        }

        pub fn total_workers_spawned(&self) -> usize {
            self.worker_state.lock().unwrap().total_spawned
        }

        pub fn completed_workers_count(&self) -> usize {
            self.worker_state.lock().unwrap().completed_count
        }
    }

    pub struct FakeSshAgent {
        behavior: FakeAgentBehavior,
    }

    impl FakeSshAgent {
        pub fn new(behavior: FakeAgentBehavior) -> Self {
            Self { behavior }
        }

        pub fn spawn_connector(self) -> (TestAgentConnector, FakeAgentHandle) {
            let (shutdown_broadcast_tx, _) = tokio::sync::broadcast::channel(1);
            let worker_state = Arc::new(std::sync::Mutex::new(WorkerTaskState::default()));
            let stop_lock = Arc::new(tokio::sync::Mutex::new(()));
            let sign_requests_received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let outgoing_sign_flags = Arc::new(tokio::sync::Mutex::new(Vec::new()));

            let behavior = Arc::new(self.behavior);
            let shutdown_tx_clone = shutdown_broadcast_tx.clone();
            let worker_state_clone = worker_state.clone();
            let signs_count_clone = sign_requests_received.clone();
            let sign_flags_clone = outgoing_sign_flags.clone();

            let connector: TestAgentConnector = Arc::new(move || {
                let behavior = behavior.clone();
                let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
                let mut shutdown_rx = shutdown_tx_clone.subscribe();
                let signs_clone = signs_count_clone.clone();
                let flags_clone = sign_flags_clone.clone();

                let handle = tokio::spawn(async move {
                    tokio::select! {
                        _ = shutdown_rx.recv() => {},
                        _ = async {
                            match &*behavior {
                                FakeAgentBehavior::Hang => {
                                    // Bounded hang: never reply until client disconnects or agent stops
                                    let mut buf = [0u8; 1];
                                    let _ = server_io.read(&mut buf).await;
                                    let _ = tokio::time::sleep(Duration::from_secs(3600)).await;
                                }
                                FakeAgentBehavior::OversizedFrame => {
                                    let mut len_buf = [0u8; 4];
                                    if server_io.read_exact(&mut len_buf).await.is_ok() {
                                        let req_len = u32::from_be_bytes(len_buf) as usize;
                                        let mut req_buf = vec![0u8; req_len];
                                        let _ = server_io.read_exact(&mut req_buf).await;
                                        // Send length header = 300 KiB (> 256 KiB)
                                        let oversized_len: u32 = 300 * 1024;
                                        let _ = server_io.write_all(&oversized_len.to_be_bytes()).await;
                                    }
                                }
                                FakeAgentBehavior::MalformedFrame => {
                                    let mut len_buf = [0u8; 4];
                                    if server_io.read_exact(&mut len_buf).await.is_ok() {
                                        let req_len = u32::from_be_bytes(len_buf) as usize;
                                        let mut req_buf = vec![0u8; req_len];
                                        let _ = server_io.read_exact(&mut req_buf).await;
                                        // Send length = 10, but write only 2 bytes then close
                                        let _ = server_io.write_all(&10u32.to_be_bytes()).await;
                                        let _ = server_io.write_all(&[1, 2]).await;
                                    }
                                }
                                FakeAgentBehavior::ZeroIdentities => {
                                    let mut len_buf = [0u8; 4];
                                    if server_io.read_exact(&mut len_buf).await.is_ok() {
                                        let req_len = u32::from_be_bytes(len_buf) as usize;
                                        let mut req_buf = vec![0u8; req_len];
                                        let _ = server_io.read_exact(&mut req_buf).await;
                                        // IDENTITIES_ANSWER with 0 identities
                                        let mut payload = Vec::new();
                                        payload.push(MSG_IDENTITIES_ANSWER);
                                        0u32.encode(&mut payload).unwrap();
                                        let total_len = payload.len() as u32;
                                        let _ = server_io.write_all(&total_len.to_be_bytes()).await;
                                        let _ = server_io.write_all(&payload).await;
                                    }
                                }
                                FakeAgentBehavior::CertOnly { cert_blob } => {
                                    let mut len_buf = [0u8; 4];
                                    if server_io.read_exact(&mut len_buf).await.is_ok() {
                                        let req_len = u32::from_be_bytes(len_buf) as usize;
                                        let mut req_buf = vec![0u8; req_len];
                                        let _ = server_io.read_exact(&mut req_buf).await;
                                        // IDENTITIES_ANSWER with 1 certificate
                                        let mut payload = Vec::new();
                                        payload.push(MSG_IDENTITIES_ANSWER);
                                        1u32.encode(&mut payload).unwrap();
                                        cert_blob.as_slice().encode(&mut payload).unwrap();
                                        "cert-comment".encode(&mut payload).unwrap();
                                        let total_len = payload.len() as u32;
                                        let _ = server_io.write_all(&total_len.to_be_bytes()).await;
                                        let _ = server_io.write_all(&payload).await;
                                    }
                                }
                                FakeAgentBehavior::DelayedIdentities { keys, pause_notify, reached_notify } => {
                                    let mut len_buf = [0u8; 4];
                                    if server_io.read_exact(&mut len_buf).await.is_ok() {
                                        let req_len = u32::from_be_bytes(len_buf) as usize;
                                        let mut req_buf = vec![0u8; req_len];
                                        if server_io.read_exact(&mut req_buf).await.is_ok() {
                                            if let Some(reached) = reached_notify {
                                                reached.notify_one();
                                            }
                                            pause_notify.notified().await;
                                            if !req_buf.is_empty() && req_buf[0] == MSG_REQUEST_IDENTITIES {
                                                let mut payload = Vec::new();
                                                payload.push(MSG_IDENTITIES_ANSWER);
                                                (keys.len() as u32).encode(&mut payload).unwrap();
                                                for (i, key) in keys.iter().enumerate() {
                                                    let mut key_wire = Vec::new();
                                                    key.public_key().key_data().encode(&mut key_wire).unwrap();
                                                    key_wire.as_slice().encode(&mut payload).unwrap();
                                                    format!("test-key-{}", i + 1).encode(&mut payload).unwrap();
                                                }
                                                let total_len = payload.len() as u32;
                                                if server_io.write_all(&total_len.to_be_bytes()).await.is_ok() {
                                                    let _ = server_io.write_all(&payload).await;
                                                }
                                            }
                                            Self::handle_normal_loop(&mut server_io, keys, false, &signs_clone, &flags_clone, None, None).await;
                                        }
                                    }
                                }
                                FakeAgentBehavior::DelayedSign { keys, pause_notify, reached_notify } => {
                                    Self::handle_normal_loop(&mut server_io, keys, false, &signs_clone, &flags_clone, Some(pause_notify), reached_notify.as_ref()).await;
                                }
                                FakeAgentBehavior::Normal { keys } => {
                                    Self::handle_normal_loop(&mut server_io, keys, false, &signs_clone, &flags_clone, None, None).await;
                                }
                                FakeAgentBehavior::SignRefusal { keys } => {
                                    Self::handle_normal_loop(&mut server_io, keys, true, &signs_clone, &flags_clone, None, None).await;
                                }
                            }
                        } => {}
                    }
                });

                // Synchronously and immediately register worker handle before exposing connector future
                {
                    let mut ws = worker_state_clone.lock().unwrap();
                    ws.pending_handles.push(handle);
                    ws.total_spawned += 1;
                }

                Box::pin(async move {
                    let client = AgentClient::connect(client_io);
                    Ok(client.dynamic())
                })
            });

            let handle = FakeAgentHandle {
                shutdown_tx: shutdown_broadcast_tx,
                worker_state,
                stop_lock,
                sign_requests_received,
                outgoing_sign_flags,
            };

            (connector, handle)
        }

        async fn handle_normal_loop<S: AsyncReadExt + AsyncWriteExt + Unpin>(
            server_io: &mut S,
            keys: &[Arc<russh::keys::ssh_key::PrivateKey>],
            refuse_sign: bool,
            signs_received: &Arc<std::sync::atomic::AtomicUsize>,
            outgoing_sign_flags: &Arc<tokio::sync::Mutex<Vec<u32>>>,
            delay_sign_pause: Option<&Arc<tokio::sync::Notify>>,
            delay_sign_reached: Option<&Arc<tokio::sync::Notify>>,
        ) {
            loop {
                let mut len_buf = [0u8; 4];
                if server_io.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                let req_len = u32::from_be_bytes(len_buf) as usize;
                let mut req_buf = vec![0u8; req_len];
                if server_io.read_exact(&mut req_buf).await.is_err() {
                    break;
                }

                if req_buf.is_empty() {
                    break;
                }

                match req_buf[0] {
                    MSG_REQUEST_IDENTITIES => {
                        let mut payload = Vec::new();
                        payload.push(MSG_IDENTITIES_ANSWER);
                        (keys.len() as u32).encode(&mut payload).unwrap();
                        for (i, key) in keys.iter().enumerate() {
                            let mut key_wire = Vec::new();
                            key.public_key().key_data().encode(&mut key_wire).unwrap();
                            key_wire.as_slice().encode(&mut payload).unwrap();
                            format!("test-key-{}", i + 1).encode(&mut payload).unwrap();
                        }
                        let total_len = payload.len() as u32;
                        if server_io.write_all(&total_len.to_be_bytes()).await.is_err() {
                            break;
                        }
                        if server_io.write_all(&payload).await.is_err() {
                            break;
                        }
                    }
                    MSG_SIGN_REQUEST => {
                        signs_received.fetch_add(1, Ordering::SeqCst);

                        // Parse sign request: [13, key_blob, data_blob, hash_flags]
                        let mut reader = &req_buf[1..];
                        use russh::keys::ssh_encoding::Decode;
                        let key_blob = match bytes::Bytes::decode(&mut reader) {
                            Ok(b) => b,
                            Err(_) => break,
                        };
                        let data_to_sign = match bytes::Bytes::decode(&mut reader) {
                            Ok(d) => d,
                            Err(_) => break,
                        };
                        let hash_flags = u32::decode(&mut reader).unwrap_or_default();

                        {
                            let mut flags = outgoing_sign_flags.lock().await;
                            flags.push(hash_flags);
                        }

                        if let Some(reached) = delay_sign_reached {
                            reached.notify_one();
                        }

                        if let Some(pause) = delay_sign_pause {
                            pause.notified().await;
                        }

                        if refuse_sign {
                            let mut payload = Vec::new();
                            payload.push(MSG_FAILURE);
                            let total_len = payload.len() as u32;
                            let _ = server_io.write_all(&total_len.to_be_bytes()).await;
                            let _ = server_io.write_all(&payload).await;
                            continue;
                        }

                        // Match key
                        let matched_key = keys.iter().find(|k| {
                            let mut wire = Vec::new();
                            k.public_key().key_data().encode(&mut wire).unwrap();
                            wire == key_blob.as_ref()
                        });

                        if let Some(priv_key) = matched_key {
                            let sig_opt = match priv_key.algorithm() {
                                russh::keys::ssh_key::Algorithm::Rsa { .. } => {
                                    if let Some(rsa_key) = priv_key.key_data().rsa() {
                                        let alg_opt = match hash_flags {
                                            4 => Some(russh::keys::ssh_key::HashAlg::Sha512),
                                            2 => Some(russh::keys::ssh_key::HashAlg::Sha256),
                                            _ => None,
                                        };
                                        (rsa_key, alg_opt).try_sign(&data_to_sign).ok()
                                    } else {
                                        None
                                    }
                                }
                                _ => priv_key.try_sign(&data_to_sign).ok(),
                            };

                            let sig: russh::keys::ssh_key::Signature = match sig_opt {
                                Some(s) => s,
                                None => {
                                    let mut payload = Vec::new();
                                    payload.push(MSG_FAILURE);
                                    let total_len = payload.len() as u32;
                                    let _ = server_io.write_all(&total_len.to_be_bytes()).await;
                                    let _ = server_io.write_all(&payload).await;
                                    continue;
                                }
                            };

                            let mut sig_bytes = Vec::new();
                            sig.encode(&mut sig_bytes).unwrap();

                            let mut payload = Vec::new();
                            payload.push(MSG_SIGN_RESPONSE);
                            sig_bytes.as_slice().encode(&mut payload).unwrap();
                            let total_len = payload.len() as u32;
                            if server_io.write_all(&total_len.to_be_bytes()).await.is_err() {
                                break;
                            }
                            if server_io.write_all(&payload).await.is_err() {
                                break;
                            }
                        } else {
                            let mut payload = Vec::new();
                            payload.push(MSG_FAILURE);
                            let total_len = payload.len() as u32;
                            let _ = server_io.write_all(&total_len.to_be_bytes()).await;
                            let _ = server_io.write_all(&payload).await;
                        }
                    }
                    _ => {
                        let mut payload = Vec::new();
                        payload.push(MSG_FAILURE);
                        let total_len = payload.len() as u32;
                        let _ = server_io.write_all(&total_len.to_be_bytes()).await;
                        let _ = server_io.write_all(&payload).await;
                    }
                }
            }
        }
    }
}
