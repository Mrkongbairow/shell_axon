//! Docker-backed end-to-end tests against the real SSH/SFTP fixture.
//!
//! These tests drive the *real* transport layer ([`SshTransportHandler`]) and the
//! real SFTP/PTY actors against the disposable OpenSSH target described in
//! `tests/e2e/README.md` (`tests/e2e/sshd/docker-compose.yml`, loopback:2222).
//! Nothing here is mocked: the assertions observe bytes that crossed a real SSH
//! connection.
//!
//! ## Explicit opt-in
//!
//! Ordinary cargo test runs report these as ignored and never probe a port.
//! The fixture runner sets `SHELLAXON_E2E=1` and selects `--ignored`. A missing
//! fixture or a phase mismatch must fail the requested run.
//!
//! ## Phase-gated host-key tests
//!
//! `host_key_change_after_container_reset_is_refused` needs a *changed* host key,
//! which only happens after `docker compose down -v && up`. That two-phase
//! lifecycle is driven by `tests/e2e/run.sh` through `SHELLAXON_E2E_PHASE`; when
//! running the main suite the runner filters out both phase-specific tests.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use shellaxon_lib::hosts::model::{AuthMethod, HostProfile, HostProtocol};
use shellaxon_lib::security::ids::ProposalId;
use shellaxon_lib::session::known_hosts::KnownHostsStore;
use shellaxon_lib::session::output_ring::{TerminalOutputStore, MAX_CONTEXT_BYTES};
use shellaxon_lib::session::port_forward::{
    ForwardStatus, PortForwardManager, PortForwardRule, PortForwardType,
};
use shellaxon_lib::session::pty::{
    run_pty_actor, InMemoryEventSink, PtyOutputSinks, PtySessionHandle, TerminalEventSink,
    TerminalOutputEvent, TerminalStateEvent,
};
use shellaxon_lib::session::sftp::{InMemorySftpEventSink, SftpManager, UploadTicket};
use shellaxon_lib::session::transport::{
    ConnectionAttemptOutcome, SshSessionHandle, SshTransportHandler, TransportConfig,
    TransportError,
};
use shellaxon_lib::settings::secrets::{
    host_private_key_key, set_bound_host_password, InMemorySecretStore, SecretStore,
};
use tokio::sync::mpsc;

// ---------------------------------------------------------------------------
// Fixture coordinates (overridable for a second container on another port)
// ---------------------------------------------------------------------------

/// Fixture SFTP root, seeded by `tests/e2e/sshd/entrypoint.sh`.
const SFTP_ROOT: &str = "/srv/shellaxon-e2e";

fn e2e_host() -> String {
    std::env::var("SHELLAXON_E2E_HOST").unwrap_or_else(|_| "127.0.0.1".to_string())
}

fn e2e_port() -> u16 {
    let port = std::env::var("SHELLAXON_E2E_PORT").unwrap_or_else(|_| "2222".into());
    port.parse()
        .ok()
        .filter(|p| *p > 1024)
        .expect("Expected an unprivileged local SSH fixture port")
}

fn e2e_user() -> String {
    std::env::var("SHELLAXON_E2E_USER").unwrap_or_else(|_| "shellaxon".to_string())
}

fn e2e_password() -> String {
    std::env::var("SHELLAXON_E2E_PASSWORD").unwrap_or_else(|_| "shellaxon-e2e".to_string())
}

fn forced() -> bool {
    matches!(
        std::env::var("SHELLAXON_E2E").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes")
    )
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn unique(tag: &str) -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    format!("{}-{}", tag, &id[..10])
}

fn require_fixture() {
    assert!(
        forced(),
        "Set SHELLAXON_E2E=1 only for an owned Docker fixture"
    );
    assert_eq!(
        e2e_host(),
        "127.0.0.1",
        "Only the loopback fixture is supported"
    );
}

// ---------------------------------------------------------------------------
// Connection helpers
// ---------------------------------------------------------------------------

/// A live, host-key-trusted connection.
///
/// Only the handle is retained: it is an `Arc` clone, so the session stays alive
/// independently of the `SshTransportHandler` that created it.
struct Conn {
    handle: Arc<SshSessionHandle>,
}

fn base_host() -> HostProfile {
    HostProfile {
        id: "e2e-target".to_string(),
        name: "e2e-target".to_string(),
        host: e2e_host(),
        port: e2e_port(),
        protocol: HostProtocol::Ssh,
        username: e2e_user(),
        auth_method: AuthMethod::Password,
        key_path: None,
        group: "e2e".to_string(),
        os: "Linux".to_string(),
        notes: String::new(),
        is_favorite: false,
        is_demo: false,
        latency_ms: 1,
        serial_baud_rate: 115_200,
        created_at_utc: 0,
        updated_at_utc: 0,
    }
}

fn transport_config() -> TransportConfig {
    TransportConfig {
        timeout: Duration::from_secs(12),
        retry_attempts: 1,
    }
}

/// Human-readable rendering of a connect outcome.
///
/// `ConnectionAttemptOutcome` deliberately does not implement `Debug` (it can
/// carry a live session), so assertions describe it explicitly instead.
fn describe(outcome: &ConnectionAttemptOutcome) -> String {
    match outcome {
        ConnectionAttemptOutcome::Connected { session_id, .. } => {
            format!("Connected({session_id})")
        }
        ConnectionAttemptOutcome::FirstTrustRequired {
            fingerprint,
            key_type,
            ..
        } => format!("FirstTrustRequired({key_type} {fingerprint})"),
        ConnectionAttemptOutcome::Failed { error } => format!("Failed({error})"),
    }
}

/// Connects, performing the explicit first-use trust handshake, and returns the
/// live handle. Panics with the transport error if anything fails.
async fn connect_with(
    session_id: &str,
    auth: AuthMethod,
    password: Option<&str>,
    private_key: Option<&str>,
    key_path: Option<&str>,
) -> Conn {
    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    if let Some(k) = private_key {
        secrets
            .set_secret(&host_private_key_key("e2e-target"), k)
            .expect("store private key");
    }

    let mut host = base_host();
    host.auth_method = auth;
    if let Some(password) = password {
        set_bound_host_password(secrets.as_ref(), &host, password).expect("store password");
    }
    if let Some(p) = key_path {
        host.key_path = Some(p.to_string());
    }

    let handler =
        SshTransportHandler::new(known_hosts.clone(), secrets.clone(), transport_config());

    // First contact: unknown host key must fail closed and ask for trust.
    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, session_id, &cancel, now()).await {
        ConnectionAttemptOutcome::FirstTrustRequired {
            fingerprint,
            key_type,
            ..
        } => {
            known_hosts
                .trust_host_key(&host.host, host.port, &fingerprint, &key_type, now())
                .expect("pin trusted host key");
        }
        ConnectionAttemptOutcome::Connected { .. } => {}
        ConnectionAttemptOutcome::Failed { error } => {
            panic!("e2e setup: connect failed before trust: {error}")
        }
    }

    // Second contact: now trusted.
    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, session_id, &cancel, now()).await {
        ConnectionAttemptOutcome::Connected { .. } => {}
        ConnectionAttemptOutcome::FirstTrustRequired { .. } => {
            panic!("e2e setup: still untrusted after pinning")
        }
        ConnectionAttemptOutcome::Failed { error } => {
            panic!("e2e setup: connect after trust failed: {error}")
        }
    }

    let handle = handler
        .get_session_handle(session_id)
        .await
        .expect("live session handle");
    Conn { handle }
}

async fn connect_password(session_id: &str) -> Conn {
    let password = e2e_password();
    connect_with(
        session_id,
        AuthMethod::Password,
        Some(&password),
        None,
        None,
    )
    .await
}

async fn run_exec(conn: &Conn, command: &str) -> String {
    let out = conn
        .handle
        .exec_bounded(
            command,
            &conn.handle.host_id,
            conn.handle.generation,
            Duration::from_secs(20),
            512 * 1024,
        )
        .await
        .unwrap_or_else(|e| panic!("exec `{command}` failed: {e}"));
    assert_eq!(
        out.exit_status, 0,
        "exec `{command}` exited {}; stderr={}",
        out.exit_status, out.stderr
    );
    out.stdout
}

// ---------------------------------------------------------------------------
// Connection lifecycle
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn password_auth_requires_trust_then_connects() {
    require_fixture();

    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let host = base_host();
    set_bound_host_password(secrets.as_ref(), &host, &e2e_password()).unwrap();
    let handler = SshTransportHandler::new(known_hosts.clone(), secrets, transport_config());

    // First contact: refuse to authenticate until the key is explicitly trusted.
    let cancel = Arc::new(AtomicBool::new(false));
    let fingerprint = match handler.connect(&host, "sess-trust", &cancel, now()).await {
        ConnectionAttemptOutcome::FirstTrustRequired {
            host: h,
            port: p,
            fingerprint,
            key_type,
        } => {
            assert_eq!(h, e2e_host());
            assert_eq!(p, e2e_port());
            assert!(
                fingerprint.starts_with("SHA256:"),
                "fingerprint must be a real SHA256 digest, got {fingerprint}"
            );
            assert_eq!(key_type, "ssh-ed25519");
            fingerprint
        }
        other => panic!("expected FirstTrustRequired, got {}", describe(&other)),
    };
    assert!(
        handler.get_session_handle("sess-trust").await.is_none(),
        "an untrusted host must not leave a live handle"
    );

    // Trust it, then connect for real.
    known_hosts
        .trust_host_key(&host.host, host.port, &fingerprint, "ssh-ed25519", now())
        .unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-trust", &cancel, now()).await {
        ConnectionAttemptOutcome::Connected { session_id, .. } => {
            assert_eq!(session_id, "sess-trust");
        }
        other => panic!("expected Connected after trust, got {}", describe(&other)),
    }
    assert!(handler.get_session_handle("sess-trust").await.is_some());
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn wrong_password_is_reported_honestly() {
    require_fixture();

    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let host = base_host();
    set_bound_host_password(secrets.as_ref(), &host, &e2e_password()).unwrap();
    let handler =
        SshTransportHandler::new(known_hosts.clone(), secrets.clone(), transport_config());

    // Pin the key first (the host-key gate runs before authentication).
    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-badpw", &cancel, now()).await {
        ConnectionAttemptOutcome::FirstTrustRequired {
            fingerprint,
            key_type,
            ..
        } => {
            known_hosts
                .trust_host_key(&host.host, host.port, &fingerprint, &key_type, now())
                .unwrap();
        }
        other => panic!("expected FirstTrustRequired, got {}", describe(&other)),
    }

    // Now supply a wrong password.
    set_bound_host_password(secrets.as_ref(), &host, "definitely-not-the-password").unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-badpw", &cancel, now()).await {
        ConnectionAttemptOutcome::Failed { error } => match error {
            TransportError::AuthenticationFailed { method, detail } => {
                assert_eq!(method, "password");
                assert!(
                    detail.contains("拒绝凭据认证"),
                    "the error must name the cause, got: {detail}"
                );
            }
            other => panic!("expected AuthenticationFailed, got {other:?}"),
        },
        other => panic!("expected a failure, got {}", describe(&other)),
    }
    assert!(handler.get_session_handle("sess-badpw").await.is_none());
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn key_file_auth_succeeds_after_authorized_key_install() {
    require_fixture();

    // Generate a throwaway ed25519 keypair and install its public half over a
    // password session, so key authentication is exercised against the real sshd
    // rather than a stub.
    let mut rng = ssh_key::rand_core::OsRng;
    let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
    let pub_line = sk_priv.public_key().to_openssh().unwrap();
    let priv_openssh = sk_priv
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();

    let setup = connect_password("sess-key-setup").await;
    let install = format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && \
         touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && \
         grep -qxF '{pub_line}' ~/.ssh/authorized_keys || \
         printf '%s\\n' '{pub_line}' >> ~/.ssh/authorized_keys"
    );
    run_exec(&setup, &install).await;

    let conn = connect_with(
        "sess-key-auth",
        AuthMethod::KeyFile,
        None,
        Some(&priv_openssh),
        None,
    )
    .await;
    assert!(
        !conn.handle.is_disconnected(),
        "key-file authentication must yield a live session"
    );
    // Prove the session really works.
    let whoami = run_exec(&conn, "printf %s \"$USER\"").await;
    assert_eq!(whoami.trim(), e2e_user());
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn unauthorized_key_is_reported_honestly() {
    require_fixture();

    // A key that was never installed on the target must be rejected, and the
    // error must name the key-file method.
    let mut rng = ssh_key::rand_core::OsRng;
    let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
    let priv_openssh = sk_priv
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();

    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret(&host_private_key_key("e2e-target"), &priv_openssh)
        .unwrap();
    let handler = SshTransportHandler::new(known_hosts.clone(), secrets, transport_config());

    let mut host = base_host();
    host.auth_method = AuthMethod::KeyFile;

    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-badkey", &cancel, now()).await {
        ConnectionAttemptOutcome::FirstTrustRequired {
            fingerprint,
            key_type,
            ..
        } => {
            known_hosts
                .trust_host_key(&host.host, host.port, &fingerprint, &key_type, now())
                .unwrap();
        }
        other => panic!("expected FirstTrustRequired, got {}", describe(&other)),
    }

    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-badkey", &cancel, now()).await {
        ConnectionAttemptOutcome::Failed { error } => match error {
            TransportError::AuthenticationFailed { method, .. } => {
                assert_eq!(method, "key_file");
            }
            other => panic!("expected AuthenticationFailed, got {other:?}"),
        },
        other => panic!("expected a failure, got {}", describe(&other)),
    }
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn refused_port_is_reported_distinctly() {
    require_fixture();

    // Bind then drop a listener to obtain a port nothing is listening on: the
    // connection attempt must be reported as refused, not as a timeout or a DNS
    // failure.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = listener.local_addr().unwrap().port();
    drop(listener);

    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut host = base_host();
    host.host = "127.0.0.1".to_string();
    host.port = dead_port;
    set_bound_host_password(secrets.as_ref(), &host, &e2e_password()).unwrap();
    let handler = SshTransportHandler::new(known_hosts, secrets, transport_config());

    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-refused", &cancel, now()).await {
        ConnectionAttemptOutcome::Failed { error } => {
            assert!(
                matches!(error, TransportError::ConnectionRefused(..)),
                "expected ConnectionRefused, got {error:?}"
            );
        }
        other => panic!("expected a refused connection, got {}", describe(&other)),
    }
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn dns_failure_is_reported_distinctly() {
    require_fixture();

    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let mut host = base_host();
    // `.invalid` is reserved (RFC 2606) and must never resolve.
    host.host = "shellaxon-e2e.invalid".to_string();
    set_bound_host_password(secrets.as_ref(), &host, &e2e_password()).unwrap();
    let handler = SshTransportHandler::new(known_hosts, secrets, transport_config());

    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-dns", &cancel, now()).await {
        ConnectionAttemptOutcome::Failed { error } => {
            assert!(
                matches!(error, TransportError::DnsResolutionFailed(_)),
                "expected DnsResolutionFailed, got {error:?}"
            );
        }
        other => panic!("expected a DNS failure, got {}", describe(&other)),
    }
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn host_key_mismatch_is_refused_not_autotrusted() {
    require_fixture();

    // Pin a deliberately wrong fingerprint for the real endpoint; the connection
    // must then fail closed instead of trusting whatever the server presents.
    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let host = base_host();
    set_bound_host_password(secrets.as_ref(), &host, &e2e_password()).unwrap();
    let handler = SshTransportHandler::new(known_hosts.clone(), secrets, transport_config());

    known_hosts
        .trust_host_key(
            &host.host,
            host.port,
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "ssh-ed25519",
            now(),
        )
        .unwrap();

    let cancel = Arc::new(AtomicBool::new(false));
    match handler
        .connect(&host, "sess-mismatch", &cancel, now())
        .await
    {
        ConnectionAttemptOutcome::Failed { error } => match error {
            TransportError::HostKeyMismatch { expected, actual } => {
                assert!(expected.starts_with("SHA256:AAAA"));
                assert!(
                    actual.starts_with("SHA256:") && !actual.starts_with("SHA256:AAAA"),
                    "the server's real key must be reported, got {actual}"
                );
            }
            other => panic!("expected HostKeyMismatch, got {other:?}"),
        },
        other => panic!("expected a host-key failure, got {}", describe(&other)),
    }
    assert!(handler.get_session_handle("sess-mismatch").await.is_none());
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn host_key_pin_phase_records_fingerprint() {
    // Phase 1 of the `down -v` host-key-change scenario. The runner captures the
    // printed fingerprint, resets the volumes, then runs the phase-2 test below.
    let phase = std::env::var("SHELLAXON_E2E_PHASE").unwrap_or_default();
    assert_eq!(phase, "pin", "Expected the host-key pin phase");
    require_fixture();

    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let host = base_host();
    set_bound_host_password(secrets.as_ref(), &host, &e2e_password()).unwrap();
    let handler = SshTransportHandler::new(known_hosts.clone(), secrets, transport_config());

    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-pin", &cancel, now()).await {
        ConnectionAttemptOutcome::FirstTrustRequired {
            fingerprint,
            key_type,
            ..
        } => {
            known_hosts
                .trust_host_key(&host.host, host.port, &fingerprint, &key_type, now())
                .unwrap();
            // Machine-readable line consumed by run.sh. The leading newline keeps
            // the marker on its own line: with --nocapture the harness prints
            // "test <name> ... " without a trailing newline before the test runs.
            println!("\nSHELLAXON_E2E_FINGERPRINT={fingerprint}");
            println!("SHELLAXON_E2E_KEYTYPE={key_type}");
        }
        other => panic!(
            "expected FirstTrustRequired on a fresh volume, got {}",
            describe(&other)
        ),
    }
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn host_key_change_after_container_reset_is_refused() {
    // Phase 2: with the *old* fingerprint pinned, a container whose host keys were
    // regenerated (`down -v`) must be refused, never silently re-trusted.
    let phase = std::env::var("SHELLAXON_E2E_PHASE").unwrap_or_default();
    assert_eq!(phase, "changed", "Expected the changed host-key phase");
    require_fixture();

    let old_fingerprint = match std::env::var("SHELLAXON_E2E_OLD_FINGERPRINT") {
        Ok(v) if v.starts_with("SHA256:") => v,
        _ => panic!("SHELLAXON_E2E_OLD_FINGERPRINT must be set by run.sh for the change phase"),
    };

    let known_hosts = KnownHostsStore::new(None);
    let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let host = base_host();
    set_bound_host_password(secrets.as_ref(), &host, &e2e_password()).unwrap();
    let handler = SshTransportHandler::new(known_hosts.clone(), secrets, transport_config());

    known_hosts
        .trust_host_key(
            &host.host,
            host.port,
            &old_fingerprint,
            "ssh-ed25519",
            now(),
        )
        .unwrap();

    let cancel = Arc::new(AtomicBool::new(false));
    match handler.connect(&host, "sess-changed", &cancel, now()).await {
        ConnectionAttemptOutcome::Failed { error } => match error {
            TransportError::HostKeyMismatch { expected, actual } => {
                assert_eq!(expected, old_fingerprint, "the pinned key must be reported");
                assert_ne!(
                    actual, old_fingerprint,
                    "the regenerated key must differ from the pinned one"
                );
            }
            other => panic!("expected HostKeyMismatch after a key change, got {other:?}"),
        },
        ConnectionAttemptOutcome::FirstTrustRequired { .. } => {
            panic!("a changed host key must NOT be treated as first use")
        }
        other => panic!("expected a host-key failure, got {}", describe(&other)),
    }
}

// ---------------------------------------------------------------------------
// PTY
// ---------------------------------------------------------------------------

struct PtyHarness {
    handle: PtySessionHandle,
    sink: Arc<InMemoryEventSink>,
    join: tokio::task::JoinHandle<()>,
}

impl PtyHarness {
    fn text(&self) -> String {
        self.sink
            .output_events()
            .iter()
            .map(|e| e.text.clone())
            .collect()
    }

    fn send(&self, bytes: &[u8]) {
        self.handle
            .send_input(bytes.to_vec())
            .expect("send PTY input");
    }

    async fn wait_for(&self, needle: &str, timeout: Duration) {
        let start = Instant::now();
        loop {
            let seen = self.text();
            if seen.contains(needle) {
                return;
            }
            if start.elapsed() > timeout {
                panic!("timed out waiting for {needle:?}; saw:\n{seen}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn wait_for_any_output(&self, timeout: Duration) {
        let start = Instant::now();
        loop {
            if !self.text().is_empty() {
                return;
            }
            if start.elapsed() > timeout {
                panic!("timed out waiting for the first prompt");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

async fn start_pty(conn: &Conn, session_id: &str, cols: u16, rows: u16) -> PtyHarness {
    let channel = conn
        .handle
        .open_session_channel()
        .await
        .expect("open PTY channel");
    channel
        .request_pty(true, "xterm-256color", cols as u32, rows as u32, 0, 0, &[])
        .await
        .expect("request PTY");
    channel.request_shell(true).await.expect("request shell");

    let (tx, rx) = mpsc::channel(256);
    let sink = Arc::new(InMemoryEventSink::new());
    let ring = TerminalOutputStore::new();
    let cancel = Arc::new(AtomicBool::new(false));

    let sinks = PtyOutputSinks {
        events: sink.clone() as Arc<dyn TerminalEventSink>,
        ring: ring.clone(),
    };
    let join = tokio::spawn(run_pty_actor(
        session_id.to_string(),
        conn.handle.generation,
        channel,
        rx,
        cancel.clone(),
        Arc::new(AtomicBool::new(false)),
        sinks,
        |_, _, _| {},
    ));

    PtyHarness {
        handle: PtySessionHandle {
            session_id: session_id.to_string(),
            generation: conn.handle.generation,
            sender: tx,
            cancel_token: cancel,
        },
        sink,
        join,
    }
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn pty_prompt_and_echo_roundtrip() {
    require_fixture();
    let conn = connect_password("sess-pty-echo").await;
    let pty = start_pty(&conn, "sess-pty-echo", 80, 24).await;

    pty.wait_for_any_output(Duration::from_secs(10)).await;
    let initial = pty.text();
    assert!(
        !initial.is_empty(),
        "the initial PTY stream must produce prompt/banner output"
    );

    // Require genuine remotely computed output absent from the sent command.
    // The sent command sends arithmetic $((987654 + 111111)), so the literal computed
    // token "PTY_COMPUTED_1098765" is not present in the sent input keystrokes.
    let expected = format!("PTY_COMPUTED_{}", 987654 + 111111);
    assert!(
        !initial.contains(&expected),
        "computed sentinel must not be present in initial stream"
    );

    pty.send(b"printf 'PTY_COMPUTED_%d\\n' $((987654 + 111111))\n");
    pty.wait_for(&expected, Duration::from_secs(10)).await;

    let final_output = pty.text();
    assert!(
        final_output.contains(&expected),
        "eventual PTY stream must contain the remotely computed sentinel; saw:\n{final_output}"
    );

    pty.join.abort();
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn pty_unicode_roundtrip() {
    require_fixture();
    let conn = connect_password("sess-pty-unicode").await;
    let pty = start_pty(&conn, "sess-pty-unicode", 80, 24).await;

    pty.wait_for_any_output(Duration::from_secs(10)).await;
    let token = "你好-Shellaxon-✓-日本語";
    pty.send(format!("echo {token}\n").as_bytes());
    pty.wait_for(token, Duration::from_secs(10)).await;

    pty.join.abort();
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn pty_backspace_edits_command_line() {
    require_fixture();
    let conn = connect_password("sess-pty-backspace").await;
    let pty = start_pty(&conn, "sess-pty-backspace", 80, 24).await;

    pty.wait_for_any_output(Duration::from_secs(10)).await;

    // Turn off echo so the assertion observes the *executed* command, not the
    // terminal's echo of the keystrokes.
    pty.send(b"stty -echo\n");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // `abZ` + backspace becomes `ab`, which is not a command: the shell must
    // report a command-not-found for `ab`, and `abZ` must never appear.
    let marker = "abZ";
    pty.send(b"abZ\x7f\n");
    pty.wait_for("not found", Duration::from_secs(10)).await;
    let seen = pty.text();
    assert!(
        !seen.contains(marker),
        "backspace must remove the trailing character; saw:\n{seen}"
    );

    // The shell must still be alive and usable.
    let token = unique("after-bs");
    pty.send(format!("echo {token}\n").as_bytes());
    pty.wait_for(&token, Duration::from_secs(10)).await;

    pty.join.abort();
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn pty_ctrl_c_interrupts_foreground_process() {
    require_fixture();
    let conn = connect_password("sess-pty-ctrlc").await;
    let pty = start_pty(&conn, "sess-pty-ctrlc", 80, 24).await;

    pty.wait_for_any_output(Duration::from_secs(10)).await;

    pty.send(b"sleep 60\n");
    tokio::time::sleep(Duration::from_millis(400)).await;
    pty.send(&[0x03]); // Ctrl+C

    // After the interrupt the shell must accept a new command.
    let token = unique("after-intr");
    pty.send(format!("echo {token}\n").as_bytes());
    pty.wait_for(&token, Duration::from_secs(10)).await;

    pty.join.abort();
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn pty_resize_updates_remote_stty_size() {
    require_fixture();
    let conn = connect_password("sess-pty-resize").await;
    let pty = start_pty(&conn, "sess-pty-resize", 80, 24).await;

    pty.wait_for_any_output(Duration::from_secs(10)).await;

    pty.send(b"stty size\n");
    pty.wait_for("24 80", Duration::from_secs(10)).await;

    pty.handle.resize(100, 40).expect("resize");
    tokio::time::sleep(Duration::from_millis(400)).await;
    pty.send(b"stty size\n");
    pty.wait_for("40 100", Duration::from_secs(10)).await;

    pty.join.abort();
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn pty_exit_reports_clean_disconnect() {
    require_fixture();
    let conn = connect_password("sess-pty-exit").await;
    let pty = start_pty(&conn, "sess-pty-exit", 80, 24).await;

    pty.wait_for_any_output(Duration::from_secs(10)).await;
    pty.send(b"exit\n");

    // A clean exit must terminate the actor without reporting an error.
    let start = Instant::now();
    loop {
        let states = pty.sink.state_events();
        if let Some(last) = states.last() {
            if matches!(
                last.state,
                shellaxon_lib::session::pty::TerminalLifecycleState::Disconnected
            ) {
                assert_eq!(
                    last.exit_status,
                    Some(0),
                    "a clean `exit` must carry exit status 0; full final state: {last:?}"
                );
                assert!(
                    last.error_message.is_none(),
                    "a clean `exit` must not be reported as an error: {:?} (full final state: {last:?})",
                    last.error_message
                );
                break;
            }
        }
        if start.elapsed() > Duration::from_secs(10) {
            panic!("timed out waiting for a clean disconnect after `exit`");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    pty.join.abort();
}

/// A sink that keeps only a running byte count, so the test can prove the
/// pipeline streams rather than accumulating.
#[derive(Default)]
struct CountingSink {
    bytes: AtomicUsize,
}

impl TerminalEventSink for CountingSink {
    fn emit_output(&self, event: &TerminalOutputEvent) -> Result<(), String> {
        self.bytes.fetch_add(event.text.len(), Ordering::SeqCst);
        Ok(())
    }
    fn emit_state(&self, _event: &TerminalStateEvent) -> Result<(), String> {
        Ok(())
    }
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn pty_large_output_is_bounded() {
    require_fixture();
    let conn = connect_password("sess-pty-flood").await;

    let channel = conn
        .handle
        .open_session_channel()
        .await
        .expect("open PTY channel");
    channel
        .request_pty(true, "xterm-256color", 80, 24, 0, 0, &[])
        .await
        .expect("request PTY");
    channel.request_shell(true).await.expect("request shell");

    let (tx, rx) = mpsc::channel(256);
    let sink = Arc::new(CountingSink::default());
    let ring = TerminalOutputStore::new();
    let cancel = Arc::new(AtomicBool::new(false));
    let sinks = PtyOutputSinks {
        events: sink.clone() as Arc<dyn TerminalEventSink>,
        ring: ring.clone(),
    };
    let join = tokio::spawn(run_pty_actor(
        "sess-pty-flood".to_string(),
        conn.handle.generation,
        channel,
        rx,
        cancel.clone(),
        Arc::new(AtomicBool::new(false)),
        sinks,
        |_, _, _| {},
    ));
    let handle = PtySessionHandle {
        session_id: "sess-pty-flood".to_string(),
        generation: conn.handle.generation,
        sender: tx,
        cancel_token: cancel,
    };

    // Flood the terminal.
    handle
        .send_input(b"yes shellaxon-flood\n".to_vec())
        .unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // The stream must have carried a lot of bytes...
    let streamed = sink.bytes.load(Ordering::SeqCst);
    assert!(
        streamed > 256 * 1024,
        "expected the flood to stream well past one ring's worth, saw {streamed} bytes"
    );

    // ...while the retained ring stays bounded.
    let (excerpt, _truncated, _gen) = ring
        .excerpt("sess-pty-flood", 10_000)
        .expect("ring retained for the session");
    assert!(
        excerpt.len() <= MAX_CONTEXT_BYTES,
        "retained output must be bounded to {MAX_CONTEXT_BYTES} bytes, got {}",
        excerpt.len()
    );

    // Interrupt and stop.
    handle.send_input(vec![0x03]).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    join.abort();
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn pty_client_disconnect_is_reported() {
    require_fixture();
    let conn = connect_password("sess-pty-disc").await;
    let pty = start_pty(&conn, "sess-pty-disc", 80, 24).await;
    pty.wait_for_any_output(Duration::from_secs(10)).await;

    // Closing the transport must terminate the actor with a Disconnected state.
    conn.handle.disconnect().await.expect("disconnect");

    let start = Instant::now();
    loop {
        if let Some(last) = pty.sink.state_events().last() {
            if matches!(
                last.state,
                shellaxon_lib::session::pty::TerminalLifecycleState::Disconnected
            ) {
                break;
            }
        }
        if start.elapsed() > Duration::from_secs(10) {
            panic!("timed out waiting for a disconnect to be reported");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    pty.join.abort();
}

// ---------------------------------------------------------------------------
// SFTP
// ---------------------------------------------------------------------------

fn list_names(entries: &[shellaxon_lib::session::sftp::SftpEntry]) -> Vec<String> {
    entries.iter().map(|e| e.name.clone()).collect()
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn sftp_home_resolves_from_server() {
    require_fixture();
    let conn = connect_password("sess-sftp-home").await;

    // The same fixed, code-owned command the production path uses.
    let home = run_exec(&conn, "printf %s \"$HOME\"").await;
    let home = home.trim();
    assert!(
        home.starts_with('/'),
        "the remote home must be an absolute path, got {home:?}"
    );

    // And it must be a real, listable directory on the server.
    let manager = SftpManager::new();
    let entries = manager
        .list_directory(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            home,
        )
        .await
        .unwrap_or_else(|e| panic!("listing the resolved home {home:?} failed: {e}"));
    let _ = list_names(&entries);
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn sftp_list_and_read_real_fixture() {
    require_fixture();
    let conn = connect_password("sess-sftp-list").await;
    let manager = SftpManager::new();

    let entries = manager
        .list_directory(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            SFTP_ROOT,
        )
        .await
        .expect("list fixture root");
    let names = list_names(&entries);
    assert!(
        names.iter().any(|n| n == "readme.txt"),
        "expected readme.txt in {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "nested"),
        "expected nested/ in {names:?}"
    );

    let content = manager
        .read_file(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &format!("{SFTP_ROOT}/readme.txt"),
        )
        .await
        .expect("read readme.txt");
    assert_eq!(content.trim(), "shellaxon-e2e-fixture");
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn sftp_create_rename_delete_roundtrip() {
    require_fixture();
    let conn = connect_password("sess-sftp-crud").await;
    let manager = SftpManager::new();

    let dir = format!("{SFTP_ROOT}/{}", unique("dir"));
    let renamed = format!("{SFTP_ROOT}/{}", unique("renamed"));

    let created = manager
        .execute_create_dir(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &dir,
        )
        .await
        .expect("create dir");
    assert!(created);

    let renamed_ok = manager
        .execute_rename(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &dir,
            &renamed,
        )
        .await
        .expect("rename dir");
    assert!(renamed_ok);

    let deleted = manager
        .execute_delete(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &renamed,
            true,
        )
        .await
        .expect("delete dir");
    assert!(deleted);

    // Confirm it is really gone.
    let entries = manager
        .list_directory(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            SFTP_ROOT,
        )
        .await
        .expect("list after delete");
    let names = list_names(&entries);
    assert!(!names
        .iter()
        .any(|n| n == renamed.rsplit('/').next().unwrap()));
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn sftp_unicode_filename_roundtrip() {
    require_fixture();
    let conn = connect_password("sess-sftp-unicode").await;
    let manager = SftpManager::new();

    let dir = format!("{SFTP_ROOT}/数据库-{}", unique("测试"));
    let created = manager
        .execute_create_dir(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &dir,
        )
        .await
        .expect("create unicode dir");
    assert!(created);

    let entries = manager
        .list_directory(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            SFTP_ROOT,
        )
        .await
        .expect("list after unicode mkdir");
    let leaf = dir.rsplit('/').next().unwrap().to_string();
    assert!(
        list_names(&entries).iter().any(|n| n == &leaf),
        "the unicode directory name must round-trip through the server; saw {:?}",
        list_names(&entries)
    );

    manager
        .execute_delete(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &dir,
            true,
        )
        .await
        .expect("delete unicode dir");
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn sftp_permission_denied_is_reported_honestly() {
    require_fixture();
    let conn = connect_password("sess-sftp-perm").await;
    let manager = SftpManager::new();

    // `/etc` is root-owned; the fixture account cannot create a file there.
    let target = format!("/etc/{}", unique("shellaxon-denied"));
    let result = manager
        .execute_create_file(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &target,
        )
        .await;

    match result {
        Ok(_) => panic!("writing into /etc as a non-root account must not succeed"),
        Err(message) => {
            assert!(
                !message.is_empty(),
                "a permission failure must carry a real message"
            );
            // The error must be a genuine failure report, not a generic panic string.
            assert!(
                message.contains("创建远端文件失败")
                    || message.contains("权限")
                    || message.contains("Permission"),
                "expected an honest permission error, got: {message}"
            );
        }
    }
}

/// Build a staging file of `size` zero bytes and return `(path, sha256_hex)`.
fn make_staging_file(size: u64) -> (PathBuf, String) {
    let path = std::env::temp_dir().join(format!("shellaxon-e2e-{}.bin", unique("stage")));
    let mut file = std::fs::File::create(&path).expect("create staging file");
    use std::io::Write;
    let chunk = vec![0u8; 1 << 20];
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    while written < size {
        let n = std::cmp::min(chunk.len() as u64, size - written) as usize;
        file.write_all(&chunk[..n]).expect("write staging");
        hasher.update(&chunk[..n]);
        written += n as u64;
    }
    file.sync_all().expect("sync staging");
    (path, hex::encode(hasher.finalize()))
}

fn upload_ticket(
    conn: &Conn,
    staging: PathBuf,
    size: u64,
    hash: String,
    remote: String,
) -> UploadTicket {
    UploadTicket {
        ticket_id: unique("ticket"),
        proposal_id: ProposalId::new("e2e-upload"),
        session_id: conn.handle.session_id.clone(),
        session_generation: conn.handle.generation,
        remote_path: remote,
        staging_path: staging,
        size_bytes: size,
        file_hash: hash,
        display_filename: "e2e.bin".to_string(),
        created_at_utc: now(),
    }
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn sftp_upload_then_download_roundtrip() {
    require_fixture();
    let conn = connect_password("sess-sftp-xfer").await;
    let manager = SftpManager::new();
    let sink = Arc::new(InMemorySftpEventSink::new());
    manager.set_event_sink(sink.clone());

    let size: usize = 256 * 1024;
    // Meaningful deterministic nontrivial contents for this selected roundtrip
    let payload: Vec<u8> = (0..size)
        .map(|i| (((i * 31 + 17) ^ (i >> 8)) & 0xff) as u8)
        .collect();

    let staging = std::env::temp_dir().join(format!("shellaxon-e2e-{}.bin", unique("stage")));
    std::fs::write(&staging, &payload).expect("write nontrivial staging file");
    let original_hash = hex::encode(Sha256::digest(&payload));
    let remote = format!("{SFTP_ROOT}/{}", unique("upload"));

    let ticket = upload_ticket(
        &conn,
        staging.clone(),
        size as u64,
        original_hash.clone(),
        remote.clone(),
    );
    let uploaded = manager
        .execute_upload(Some(conn.handle.as_ref()), false, &ticket)
        .await
        .expect("upload");
    assert!(uploaded, "upload must return true on success");

    // Download it back and compare byte-for-byte.
    let dest = std::env::temp_dir().join(format!("shellaxon-e2e-{}.bin", unique("dl")));
    let download_id = manager
        .execute_download(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &remote,
            &dest,
        )
        .await
        .expect("download");

    let events = sink.recorded_events();
    let upload_id = format!("xfer-up-{}", ticket.ticket_id);
    for (direction, id) in [("upload", upload_id), ("download", download_id)] {
        let rows: Vec<_> = events.iter().filter(|e| e.transfer_id == id).collect();
        let (last, progress) = rows.split_last().expect("missing transfer events");
        assert!(!progress.is_empty());
        assert!(progress.iter().all(|e| e.status == "in_progress"));
        assert!(rows.iter().all(|e| e.direction == direction
            && e.session_id == conn.handle.session_id
            && e.generation == conn.handle.generation));
        assert_eq!(last.status, "completed");
        assert_eq!(last.bytes_completed, size as u64);
        assert_eq!(last.bytes_total, size as u64);
        assert_eq!(last.progress_percent, 100);
    }

    let downloaded = std::fs::read(&dest).expect("read downloaded file");
    assert_eq!(
        downloaded.len(),
        size,
        "the downloaded file length must match original size exactly"
    );
    let downloaded_hash = hex::encode(Sha256::digest(&downloaded));
    assert_eq!(
        downloaded_hash, original_hash,
        "freshly computed downloaded SHA256 must match original upload SHA256"
    );
    assert_eq!(
        downloaded, payload,
        "the downloaded bytes must match original nontrivial payload byte-for-byte"
    );

    // Clean up both sides.
    manager
        .execute_delete(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            &remote,
            false,
        )
        .await
        .expect("delete uploaded file");
    let _ = std::fs::remove_file(&staging);
    let _ = std::fs::remove_file(&dest);
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn sftp_cancel_mid_upload_cleans_partial() {
    require_fixture();
    let conn = connect_password("sess-sftp-cancel").await;
    let manager = Arc::new(SftpManager::new());
    let sink = Arc::new(InMemorySftpEventSink::new());
    manager.set_event_sink(sink.clone());

    // A large staging file keeps the transfer in flight long enough to cancel.
    let size = 128 * 1024 * 1024;
    let (staging, hash) = make_staging_file(size);
    let remote = format!("{SFTP_ROOT}/{}", unique("cancel"));

    let ticket = upload_ticket(&conn, staging.clone(), size, hash, remote.clone());
    let transfer_id = format!("xfer-up-{}", ticket.ticket_id);

    let manager_for_task = manager.clone();
    let handle = conn.handle.clone();
    let session_id = conn.handle.session_id.clone();
    let task = tokio::spawn(async move {
        manager_for_task
            .execute_upload(Some(handle.as_ref()), false, &ticket)
            .await
    });

    // Cancel as soon as the transfer is registered.
    let start = Instant::now();
    let mut cancelled = false;
    while start.elapsed() < Duration::from_secs(30) {
        if manager.cancel_transfer(&session_id, &transfer_id) {
            cancelled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let result = task.await.expect("upload task join");
    assert!(cancelled, "the transfer was never observable to cancel");
    let events = sink.recorded_events();
    let (last, progress) = events.split_last().expect("missing upload cancellation");
    assert!(progress.iter().all(|e| e.status == "in_progress"));
    assert_eq!(last.transfer_id, transfer_id);
    assert_eq!(last.status, "cancelled");
    let err = result.expect_err("a cancelled upload must not report success");
    assert!(
        err.contains("取消") || err.contains("断开"),
        "the cancellation must be reported honestly, got: {err}"
    );

    // No orphaned remote temp file, and the target was never created.
    let entries = manager
        .list_directory(
            Some(conn.handle.as_ref()),
            false,
            &conn.handle.session_id,
            conn.handle.generation,
            SFTP_ROOT,
        )
        .await
        .expect("list after cancel");
    let names = list_names(&entries);
    assert!(
        !names.iter().any(|n| n.starts_with(".shellaxon-upload-")),
        "a cancelled upload must clean up its remote temp file; saw {names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|n| n == remote.rsplit('/').next().unwrap()),
        "a cancelled upload must not create the target"
    );

    let _ = std::fs::remove_file(&staging);
}

#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn sftp_disconnect_mid_download_cleans_partial_and_orphans() {
    require_fixture();
    let conn = connect_password("sess-sftp-dl-disc").await;
    let manager = Arc::new(SftpManager::new());
    let sink = Arc::new(InMemorySftpEventSink::new());
    manager.set_event_sink(sink.clone());

    // Create a large remote file directly on the target.
    let remote = format!("{SFTP_ROOT}/{}", unique("big"));
    run_exec(
        &conn,
        &format!("dd if=/dev/zero of={remote} bs=1M count=96 2>/dev/null"),
    )
    .await;

    let dest_dir = std::env::temp_dir().join(format!("shellaxon-e2e-{}", unique("dldir")));
    std::fs::create_dir_all(&dest_dir).expect("create dest dir");
    let dest = dest_dir.join("out.bin");

    let manager_for_task = manager.clone();
    let handle = conn.handle.clone();
    let session_id = conn.handle.session_id.clone();
    let session_id_for_task = session_id.clone();
    let generation = conn.handle.generation;
    let remote_for_task = remote.clone();
    let dest_for_task = dest.clone();
    let task = tokio::spawn(async move {
        manager_for_task
            .execute_download(
                Some(handle.as_ref()),
                false,
                &session_id_for_task,
                generation,
                &remote_for_task,
                &dest_for_task,
            )
            .await
    });

    // Observe an actual chunk before disconnecting, even on slow test machines.
    let start = Instant::now();
    while !task.is_finished() && start.elapsed() < Duration::from_secs(30) {
        if !sink.events.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let disconnected = conn.handle.disconnect().await;
    let result = task.await.expect("download task join");
    disconnected.expect("disconnect");
    let events = sink.recorded_events();
    let (last, progress) = events.split_last().expect("missing download failure");
    assert!(!progress.is_empty());
    assert!(progress.iter().all(|e| e.status == "in_progress"));
    assert_eq!(last.direction, "download");
    assert_eq!(last.status, "failed");
    assert_eq!(
        last.bytes_completed,
        progress.last().unwrap().bytes_completed
    );
    assert!(last.error_message.is_some());
    let err = result.expect_err("a download interrupted by disconnect must not succeed");
    assert!(
        err.contains("取消") || err.contains("断开"),
        "the disconnect must be reported honestly, got: {err}"
    );

    // The partial `.part` file must be gone, and the destination must not exist.
    assert!(
        !dest.exists(),
        "the destination must not be created on a failed download"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&dest_dir)
        .expect("read dest dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert!(
        leftovers.is_empty(),
        "a failed download must clean up its .part file; saw {leftovers:?}"
    );

    // Session teardown must drop every transfer and cached SFTP client so no
    // handle is orphaned.
    manager
        .on_session_disconnected(&session_id, Some(generation))
        .await;
    assert!(
        !manager.cancel_transfer(&session_id, &last.transfer_id),
        "no transfer must remain after session teardown"
    );

    // A stale handle must be refused outright.
    let stale = manager
        .list_directory(
            Some(conn.handle.as_ref()),
            false,
            &session_id,
            generation,
            SFTP_ROOT,
        )
        .await;
    assert!(
        stale.is_err(),
        "a disconnected handle must be refused, got {stale:?}"
    );

    let _ = std::fs::remove_file(&remote);
    let _ = std::fs::remove_dir_all(&dest_dir);
}

// ---------------------------------------------------------------------------
// Port forwarding (real local tunnel over an SSH `direct-tcpip` channel)
// ---------------------------------------------------------------------------
//
// The unit tests in `session::port_forward` and the in-process test in `api.rs`
// exercise the relay against a stub SSH server. These tests drive the *real*
// transport against the fixture's OpenSSH and prove that the bytes coming back
// out of the forwarded port originate from the container's own sshd — i.e. they
// actually crossed the `direct-tcpip` tunnel rather than merely reaching a bound
// loopback socket.
//
// A rule is started against the container's own sshd (`127.0.0.1:22`, seen from
// *inside* the container). Nothing else on the host is reachable that way, so a
// correct SSH identification string is proof the traffic was relayed.

/// Binds an ephemeral loopback port and returns it, releasing the socket again.
fn free_local_port() -> u16 {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe a free port");
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    port
}

/// A local-forward rule whose target is the fixture's own sshd.
fn forward_rule_to_sshd(session_id: &str, generation: u64, local_port: u16) -> PortForwardRule {
    PortForwardRule {
        id: String::new(),
        forward_type: PortForwardType::Local,
        local_port,
        remote_target: "127.0.0.1:22".to_string(),
        description: "e2e local forward".to_string(),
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

/// Connects to `127.0.0.1:port` and returns the first line the peer sends (the
/// SSH identification string), or an empty string if the peer sends nothing or
/// closes before the deadline.
async fn read_ssh_banner(port: u16, timeout: Duration) -> String {
    use tokio::io::AsyncReadExt;

    let mut stream =
        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(("127.0.0.1", port)))
            .await
        {
            Ok(Ok(stream)) => stream,
            // Refused, unreachable, or nothing accepted in time: no banner.
            Ok(Err(_)) | Err(_) => return String::new(),
        };

    let mut collected: Vec<u8> = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break, // EOF
            Ok(Ok(n)) => {
                collected.extend_from_slice(&buf[..n]);
                // The identification string ends at the first LF; stop early once
                // it (or a generous bound) has arrived.
                if collected.contains(&b'\n') || collected.len() >= 200 {
                    break;
                }
            }
            Ok(Err(_)) => break,
            // Timed out with nothing (more) to read.
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&collected).to_string()
}

/// Polls until the loopback port can be bound again.
///
/// Teardown is asynchronous — the accept loop observes cancellation on its next
/// poll and only then drops the listener — so the port is not freed instantly.
async fn wait_until_port_free(port: u16, timeout: Duration) -> bool {
    let start = Instant::now();
    loop {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return true;
        }
        if start.elapsed() > timeout {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Polls until the rule's live counters show the traffic just driven through it.
///
/// The byte counters are updated by the copy task *after* it writes to the local
/// socket, so reading the banner can briefly race ahead of the counter update.
async fn wait_for_tunnel_traffic(
    mgr: &PortForwardManager,
    id: &str,
    timeout: Duration,
) -> Option<PortForwardRule> {
    let start = Instant::now();
    loop {
        if let Some(row) = mgr.list_rules().into_iter().find(|r| r.id == id) {
            if row.total_connections >= 1 && row.bytes_received > 0 {
                return Some(row);
            }
        }
        if start.elapsed() > timeout {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The bytes read from the forwarded port must come from the fixture's OpenSSH,
/// which is only reachable through the tunnel.
#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn local_forward_relays_real_openssh_banner_through_the_tunnel() {
    require_fixture();

    let conn = connect_password("sess-pf-banner").await;
    let mgr = PortForwardManager::new();
    let local_port = free_local_port();

    let started = mgr
        .start_forward(
            forward_rule_to_sshd(&conn.handle.session_id, conn.handle.generation, local_port),
            Some(conn.handle.clone()),
        )
        .await
        .expect("start local forward");

    assert!(started.is_tunnel, "a live session must yield a real tunnel");
    assert_eq!(started.status, ForwardStatus::Active);
    assert_eq!(started.session_generation, conn.handle.generation);

    let banner = read_ssh_banner(local_port, Duration::from_secs(10)).await;
    assert!(
        banner.starts_with("SSH-2.0-"),
        "expected an SSH identification string through the tunnel, got {banner:?}"
    );
    assert!(
        banner.contains("OpenSSH"),
        "the banner must be the fixture's OpenSSH greeting, got {banner:?}"
    );
    // Machine-readable evidence for the run report: the exact bytes that came out
    // of the forwarded loopback port, relayed from the container's own sshd.
    println!("\nSHELLAXON_E2E_PF_LOCAL_PORT={local_port}");
    println!("SHELLAXON_E2E_PF_REMOTE_TARGET=127.0.0.1:22");
    println!("SHELLAXON_E2E_PF_BANNER={}", banner.trim_end());

    // The counters must reflect real traffic, not a bound-but-idle socket.
    let row = wait_for_tunnel_traffic(&mgr, &started.id, Duration::from_secs(10))
        .await
        .expect("the tunnel must report an accepted, traffic-carrying connection");
    assert_eq!(
        row.status,
        ForwardStatus::Active,
        "a working tunnel stays active"
    );

    mgr.delete_forward(&started.id).expect("delete rule");
    assert!(
        wait_until_port_free(local_port, Duration::from_secs(5)).await,
        "deleting the rule must release the loopback port"
    );
}

/// A rule started with no live session binds the port but forwards nothing, and
/// must never look like a working tunnel.
#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn forward_without_a_session_is_a_reservation_not_a_tunnel() {
    require_fixture();

    let mgr = PortForwardManager::new();
    let local_port = free_local_port();

    let started = mgr
        .start_forward(
            forward_rule_to_sshd("sess-pf-reservation", 1, local_port),
            None,
        )
        .await
        .expect("reserve the port");

    assert!(!started.is_tunnel, "no session means no tunnel");
    assert_eq!(started.status, ForwardStatus::Active);

    // The port really is held...
    assert!(
        std::net::TcpListener::bind(("127.0.0.1", local_port)).is_err(),
        "the reservation must hold the loopback port"
    );

    // ...but a connection through it must NOT be presented as a working forward:
    // nothing is relayed, so no SSH banner can come back.
    let banner = read_ssh_banner(local_port, Duration::from_secs(3)).await;
    assert!(
        banner.is_empty(),
        "a reservation must not forward traffic, but returned {banner:?}"
    );
    println!("\nSHELLAXON_E2E_PF_RESERVATION_PORT={local_port}");
    println!("SHELLAXON_E2E_PF_RESERVATION_IS_TUNNEL=false");
    println!("SHELLAXON_E2E_PF_RESERVATION_BANNER_BYTES={}", banner.len());

    // And the counters stay at zero: no connection was ever forwarded.
    let row = mgr
        .list_rules()
        .into_iter()
        .find(|r| r.id == started.id)
        .expect("rule listed");
    assert_eq!(
        row.total_connections, 0,
        "nothing may be counted as forwarded"
    );
    assert_eq!(row.bytes_sent, 0);
    assert_eq!(row.bytes_received, 0);

    mgr.delete_forward(&started.id).expect("delete rule");
    assert!(
        wait_until_port_free(local_port, Duration::from_secs(5)).await,
        "deleting the reservation must release the loopback port"
    );
}

/// Ending the session must release every listener it owned — no orphaned port.
#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn session_teardown_releases_the_forwarded_port() {
    require_fixture();

    let conn = connect_password("sess-pf-teardown").await;
    let mgr = PortForwardManager::new();
    let local_port = free_local_port();
    let session_id = conn.handle.session_id.clone();

    let started = mgr
        .start_forward(
            forward_rule_to_sshd(&session_id, conn.handle.generation, local_port),
            Some(conn.handle.clone()),
        )
        .await
        .expect("start forward");

    // Prove it is a working tunnel before teardown.
    let banner = read_ssh_banner(local_port, Duration::from_secs(10)).await;
    assert!(
        banner.starts_with("SSH-2.0-"),
        "the tunnel must carry traffic before teardown, got {banner:?}"
    );

    // Drop the session, then run the teardown the session manager runs when a
    // session ends (`SessionManager` calls `port_forwards.stop_all_for_session`).
    conn.handle.disconnect().await.expect("disconnect");
    let torn_down = mgr.stop_all_for_session(&session_id);
    assert_eq!(
        torn_down,
        vec![started.id.clone()],
        "teardown must return the rule owned by the session"
    );

    // No orphaned listener: the loopback port is free again.
    assert!(
        wait_until_port_free(local_port, Duration::from_secs(10)).await,
        "the loopback port must be released when the session ends"
    );
    assert!(
        mgr.list_rules().is_empty(),
        "no rule may survive its session teardown"
    );
}

/// Several rules may run at once, and a port conflict is refused rather than
/// silently accepted.
#[tokio::test]
#[ignore = "requires the local Docker fixture via tests/e2e/run.sh"]
async fn concurrent_forwards_and_port_conflict_are_handled() {
    require_fixture();

    let conn = connect_password("sess-pf-multi").await;
    let mgr = PortForwardManager::new();
    let session_id = conn.handle.session_id.clone();
    let generation = conn.handle.generation;

    let port_a = free_local_port();
    let port_b = free_local_port();

    let a = mgr
        .start_forward(
            forward_rule_to_sshd(&session_id, generation, port_a),
            Some(conn.handle.clone()),
        )
        .await
        .expect("start rule A");
    let b = mgr
        .start_forward(
            forward_rule_to_sshd(&session_id, generation, port_b),
            Some(conn.handle.clone()),
        )
        .await
        .expect("start rule B");

    // Both tunnels carry traffic at the same time.
    let (banner_a, banner_b) = tokio::join!(
        read_ssh_banner(port_a, Duration::from_secs(10)),
        read_ssh_banner(port_b, Duration::from_secs(10)),
    );
    assert!(
        banner_a.starts_with("SSH-2.0-"),
        "rule A must carry traffic, got {banner_a:?}"
    );
    assert!(
        banner_b.starts_with("SSH-2.0-"),
        "rule B must carry traffic, got {banner_b:?}"
    );

    // A second rule on an already-bound port is refused.
    let conflict = mgr
        .start_forward(
            forward_rule_to_sshd(&session_id, generation, port_a),
            Some(conn.handle.clone()),
        )
        .await;
    assert!(
        conflict.is_err(),
        "a rule on an already-bound port must be rejected"
    );

    // The surviving rules are unaffected by the rejected one.
    assert_eq!(mgr.list_rules().len(), 2);

    mgr.delete_forward(&a.id).expect("delete A");
    mgr.delete_forward(&b.id).expect("delete B");
    assert!(wait_until_port_free(port_a, Duration::from_secs(5)).await);
    assert!(wait_until_port_free(port_b, Duration::from_secs(5)).await);
}
