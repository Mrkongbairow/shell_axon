//! Real SSH/PTY regressions for a positively identified keepalive timeout.
use super::idle_liveness_tests::SshTestFixture;
use super::*;
use crate::hosts::model::{AuthMethod, HostProfile, HostProtocol};
use crate::session::manager::SessionManager;
use crate::session::model::SessionStatus;
use crate::session::pty::{
    run_pty_actor, InMemoryEventSink, PtyCommand, PtyOutputSinks, TerminalLifecycleState,
    TerminalStateEvent,
};
use futures_util::future::LocalBoxFuture;
use futures_util::FutureExt;
use std::any::Any;
use std::panic::AssertUnwindSafe;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

type Fixture = SshTestFixture<SshClientHandler>;
type SharedClient = Arc<AsyncMutex<russh::client::Handle<SshClientHandler>>>;
type ScenarioResult = Result<(), Box<dyn Any + Send>>;

async fn new_fixture(signal: Arc<AtomicBool>) -> Result<Fixture, String> {
    SshTestFixture::new_with_handler_fn(false, move |server_key| {
        let known_hosts = KnownHostsStore::new(None);
        known_hosts
            .trust_host_key(
                "127.0.0.1",
                22,
                &compute_public_key_fingerprint(server_key),
                server_key.algorithm().as_str(),
                1700000000,
            )
            .expect("pin only the in-memory server key");
        SshClientHandler {
            host: "127.0.0.1".into(),
            port: 22,
            known_hosts,
            now_utc: 1700000000,
            verification_outcome: Arc::new(Mutex::new(None)),
            keepalive_timeout_signalled: signal,
            remote_forwards: Arc::new(crate::session::port_forward::RemoteForwardTable::new()),
        }
    })
    .await
}

struct Actor {
    task: Option<JoinHandle<()>>,
    events: Arc<InMemoryEventSink>,
    reason: Arc<Mutex<Option<String>>>,
    commands: mpsc::Sender<PtyCommand>,
}

impl Actor {
    fn start(
        channel: russh::Channel<russh::client::Msg>,
        cancel: Arc<AtomicBool>,
        signal: Arc<AtomicBool>,
    ) -> Self {
        let events = Arc::new(InMemoryEventSink::new());
        let reason = Arc::new(Mutex::new(None));
        let callback_reason = reason.clone();
        let (commands, receiver) = mpsc::channel(10);
        let task = tokio::spawn(run_pty_actor(
            "sess-disconnect-cause".into(),
            1,
            channel,
            receiver,
            cancel,
            signal,
            PtyOutputSinks {
                events: events.clone(),
                ring: crate::session::output_ring::TerminalOutputStore::new(),
            },
            move |_, _, value| *callback_reason.lock().unwrap() = Some(value.to_owned()),
        ));
        Self {
            task: Some(task),
            events,
            reason,
            commands,
        }
    }

    async fn join(&mut self) {
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            self.task.as_mut().expect("owned actor task"),
        )
        .await
        .expect("actor must terminate within five seconds");
        // The JoinHandle has completed even if its task panicked. Never poll it again.
        self.task.take();
        result.expect("PTY actor must not panic");
    }

    async fn reap(&mut self) -> Result<(), String> {
        let Some(task) = self.task.as_mut() else {
            return Ok(());
        };
        task.abort();
        match tokio::time::timeout(Duration::from_secs(2), task).await {
            Ok(result) => {
                self.task.take();
                match result {
                    Ok(()) => Ok(()),
                    Err(err) if err.is_cancelled() => Ok(()),
                    Err(err) => Err(format!("actor cleanup observed task failure: {err}")),
                }
            }
            Err(_) => Err("aborted actor has not exited; cleanup could not be proved".into()),
        }
    }

    fn final_event(&self) -> TerminalStateEvent {
        let events = self.events.state_events();
        let final_events: Vec<_> = events
            .into_iter()
            .filter(|e| e.state == TerminalLifecycleState::Disconnected)
            .collect();
        assert_eq!(
            final_events.len(),
            1,
            "exactly one final disconnected event"
        );
        final_events.into_iter().next().unwrap()
    }

    fn assert_reason(&self, expected: &str) {
        assert_eq!(self.reason.lock().unwrap().as_deref(), Some(expected));
    }
}

fn finish_scenario(result: ScenarioResult, errors: Vec<String>) {
    if let Err(payload) = result {
        if !errors.is_empty() {
            eprintln!("Secondary teardown failures: {}", errors.join("; "));
        }
        std::panic::resume_unwind(payload);
    }
    assert!(errors.is_empty(), "teardown failed: {}", errors.join("; "));
}

async fn with_fixture<F>(signal: Arc<AtomicBool>, scenario: F)
where
    F: for<'a> FnOnce(&'a mut Fixture, &'a mut Option<Actor>) -> LocalBoxFuture<'a, ()>,
{
    let mut fixture = new_fixture(signal)
        .await
        .expect("authenticated in-memory fixture");
    let mut actor = None;
    // Channel acquisition and every scenario assertion are inside this boundary.
    let result = AssertUnwindSafe(async { scenario(&mut fixture, &mut actor).await })
        .catch_unwind()
        .await;
    let mut errors = Vec::new();
    if let Some(actor) = actor.as_mut() {
        if let Err(err) = actor.reap().await {
            errors.push(err);
        }
    }
    if let Err(err) = fixture.cleanup().await {
        errors.push(err);
    }
    // If the first reap could not finish, closed fixture streams give it one more chance.
    if let Some(actor) = actor.as_mut() {
        if actor.task.is_some() {
            if let Err(err) = actor.reap().await {
                errors.push(err);
            }
        }
    }
    finish_scenario(result, errors);
}

async fn open_channel(fixture: &Fixture) -> russh::Channel<russh::client::Msg> {
    tokio::time::timeout(
        Duration::from_secs(5),
        fixture
            .client_handle
            .as_ref()
            .expect("retained client")
            .channel_open_session(),
    )
    .await
    .expect("bounded channel acquisition")
    .expect("session channel must open")
}

async fn end_transport(fixture: &mut Fixture) {
    // These controls model EOF on each owned stream, rather than just ending
    // the server read half and leaving the client's read future pending.
    fixture.server_closed.store(true, Ordering::SeqCst);
    fixture.client_closed.store(true, Ordering::SeqCst);
    fixture.wake_all();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        fixture.client_handle.as_mut().expect("retained client"),
    )
    .await
    .expect("forced transport EOF must terminate the client session");
    fixture.client_completed = true;
    fixture.client_handle.take();
    assert!(
        !matches!(result, Err(russh::Error::KeepaliveTimeout)),
        "forced EOF must not be mistaken for a real keepalive timeout"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn test_disconnect_cause_real_keepalive_timeout_e2e_pty_event_and_callback() {
    let signal = Arc::new(AtomicBool::new(false));
    with_fixture(signal.clone(), move |fixture, actor| Box::pin(async move {
        let channel = open_channel(fixture).await;
        *actor = Some(Actor::start(channel, Arc::new(AtomicBool::new(false)), signal.clone()));
        fixture.gate.store(true, Ordering::SeqCst);
        fixture.pause_time();
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(130), fixture.client_handle.as_mut().unwrap(),
        ).await.expect("bounded keepalive timeout");
        fixture.client_completed = true;
        fixture.client_handle.take();
        assert!(matches!(result, Err(russh::Error::KeepaliveTimeout)), "actual native error: {result:?}");
        assert!((Duration::from_secs(90)..=Duration::from_secs(130)).contains(&start.elapsed()));
        assert!(signal.load(Ordering::SeqCst), "production handler must publish the cause");
        let actor = actor.as_mut().unwrap();
        actor.join().await;
        let final_event = actor.final_event();
        assert_eq!(final_event.error_message.as_deref(), Some("keepalive_timeout"));
        assert_eq!(final_event.exit_status, None);
        actor.assert_reason("keepalive_timeout");
    })).await;
}

#[tokio::test]
async fn test_disconnect_cause_handler_signal_isolation_on_unrelated_disconnect_reasons() {
    use russh::client::{DisconnectReason, Handler};
    let signal = Arc::new(AtomicBool::new(false));
    let mut handler = SshClientHandler {
        host: "127.0.0.1".into(),
        port: 22,
        known_hosts: KnownHostsStore::new(None),
        now_utc: 1700000000,
        verification_outcome: Arc::new(Mutex::new(None)),
        keepalive_timeout_signalled: signal.clone(),
        remote_forwards: Arc::new(crate::session::port_forward::RemoteForwardTable::new()),
    };
    let remote = russh::client::RemoteDisconnectInfo {
        reason_code: russh::Disconnect::ByApplication,
        message: "arbitrary keepalive_timeout banner".into(),
        lang_tag: "en".into(),
    };
    assert!(handler
        .disconnected(DisconnectReason::ReceivedDisconnect(remote))
        .await
        .is_ok());
    assert!(!signal.load(Ordering::SeqCst));
    let result = handler
        .disconnected(DisconnectReason::Error(russh::Error::InactivityTimeout))
        .await;
    assert!(matches!(result, Err(russh::Error::InactivityTimeout)));
    assert!(!signal.load(Ordering::SeqCst));
    let result = handler
        .disconnected(DisconnectReason::Error(russh::Error::Disconnect))
        .await;
    assert!(matches!(result, Err(russh::Error::Disconnect)));
    assert!(!signal.load(Ordering::SeqCst));
    let result = handler
        .disconnected(DisconnectReason::Error(russh::Error::KeepaliveTimeout))
        .await;
    assert!(matches!(result, Err(russh::Error::KeepaliveTimeout)));
    assert!(signal.load(Ordering::SeqCst));
}

fn wrap_client(
    fixture: &mut Fixture,
    signal: Arc<AtomicBool>,
    generation: u64,
) -> (Arc<SshSessionHandle>, SharedClient) {
    let client = Arc::new(AsyncMutex::new(
        fixture.client_handle.take().expect("real client handle"),
    ));
    let handle = SshSessionHandle::new_test_handle_with_cause(
        "sess-fresh".into(),
        "host-fresh".into(),
        "127.0.0.1".into(),
        22,
        client.clone(),
        Arc::new(AtomicBool::new(false)),
        generation,
        1700000000,
        Arc::new(AtomicBool::new(false)),
        signal,
    );
    (handle, client)
}

fn restore_client(fixture: &mut Fixture, owner: Option<SharedClient>) -> Result<(), String> {
    if let Some(owner) = owner {
        let mutex = Arc::try_unwrap(owner)
            .map_err(|_| "unexpected client owner retained after scenario")?;
        fixture.client_handle = Some(mutex.into_inner());
    }
    Ok(())
}

#[tokio::test]
async fn test_disconnect_cause_fresh_handle_and_reconnect_signal_isolation() {
    let signal1 = Arc::new(AtomicBool::new(false));
    let signal2 = Arc::new(AtomicBool::new(false));
    let mut fixture1 = new_fixture(signal1.clone())
        .await
        .expect("first real connection");
    let mut fixture2 = None;
    let mut client1 = None;
    let mut client2 = None;
    let result = AssertUnwindSafe(async {
        // A second setup failure still reaches cleanup of the first connection.
        fixture2 = Some(
            new_fixture(signal2.clone())
                .await
                .expect("second real connection"),
        );
        let (handle1, owner1) = wrap_client(&mut fixture1, signal1.clone(), 1);
        client1 = Some(owner1);
        let (handle2, owner2) = wrap_client(fixture2.as_mut().unwrap(), signal2.clone(), 2);
        client2 = Some(owner2);
        let clone1 = handle1.clone();
        assert!(!handle1.is_keepalive_timeout_signalled());
        assert!(!handle2.is_keepalive_timeout_signalled());
        signal1.store(true, Ordering::SeqCst);
        assert!(handle1.is_keepalive_timeout_signalled());
        assert!(clone1.is_keepalive_timeout_signalled());
        assert!(!handle2.is_keepalive_timeout_signalled());
    })
    .catch_unwind()
    .await;
    let mut errors = Vec::new();
    if let Err(err) = restore_client(&mut fixture1, client1) {
        errors.push(err);
    }
    if let Some(fixture2) = fixture2.as_mut() {
        if let Err(err) = restore_client(fixture2, client2) {
            errors.push(err);
        }
        if let Err(err) = fixture2.cleanup().await {
            errors.push(err);
        }
    }
    if let Err(err) = fixture1.cleanup().await {
        errors.push(err);
    }
    finish_scenario(result, errors);
}

#[tokio::test]
async fn test_disconnect_cause_pty_unknown_eof_remains_generic_channel_stream_ended() {
    let signal = Arc::new(AtomicBool::new(false));
    with_fixture(signal.clone(), move |fixture, actor| {
        Box::pin(async move {
            let channel = open_channel(fixture).await;
            *actor = Some(Actor::start(
                channel,
                Arc::new(AtomicBool::new(false)),
                signal,
            ));
            end_transport(fixture).await;
            let actor = actor.as_mut().unwrap();
            actor.join().await;
            let final_event = actor.final_event();
            assert_eq!(
                final_event.error_message.as_deref(),
                Some("channel_stream_ended")
            );
            assert_eq!(final_event.exit_status, None);
            actor.assert_reason("channel_stream_ended");
        })
    })
    .await;
}

#[tokio::test]
async fn test_disconnect_cause_pty_exit_status_precedence_over_keepalive_signal() {
    for code in [0, 42] {
        let signal = Arc::new(AtomicBool::new(false));
        with_fixture(signal.clone(), move |fixture, actor| {
            Box::pin(async move {
                let channel = open_channel(fixture).await;
                // This fixture opens exactly one channel; each peer allocates its first channel ID.
                let channel_id = channel.id();
                *actor = Some(Actor::start(
                    channel,
                    Arc::new(AtomicBool::new(false)),
                    signal.clone(),
                ));
                fixture
                    .server_session
                    .as_ref()
                    .unwrap()
                    .handle()
                    .exit_status_request(channel_id, code)
                    .await
                    .expect("send status on the actor's channel");
                let actor = actor.as_mut().unwrap();
                tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        if actor.events.state_events().iter().any(|event| {
                            event.state == TerminalLifecycleState::Exit
                                && event.exit_status == Some(code)
                        }) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                })
                .await
                .expect("actor must observe the actual ExitStatus before transport EOF");
                signal.store(true, Ordering::SeqCst);
                end_transport(fixture).await;
                actor.join().await;
                let final_event = actor.final_event();
                assert_eq!(final_event.exit_status, Some(code));
                assert_eq!(final_event.error_message, None);
                actor.assert_reason("channel_stream_ended");
            })
        })
        .await;
    }
}

#[tokio::test]
async fn test_disconnect_cause_pty_cancellation_precedence_in_none_branch_and_command() {
    for explicit_command in [true, false] {
        let signal = Arc::new(AtomicBool::new(true));
        with_fixture(signal.clone(), move |fixture, actor| {
            Box::pin(async move {
                let channel = open_channel(fixture).await;
                let cancel = Arc::new(AtomicBool::new(false));
                *actor = Some(Actor::start(channel, cancel.clone(), signal));
                if explicit_command {
                    actor
                        .as_ref()
                        .unwrap()
                        .commands
                        .send(PtyCommand::Close)
                        .await
                        .expect("explicit close");
                } else {
                    // Give the actor an opportunity to wait for remote messages, then cancel and end transport.
                    tokio::task::yield_now().await;
                    cancel.store(true, Ordering::SeqCst);
                    fixture.server_closed.store(true, Ordering::SeqCst);
                    fixture.wake_all();
                }
                let actor = actor.as_mut().unwrap();
                actor.join().await;
                assert_eq!(actor.final_event().error_message, None);
                actor.assert_reason(if explicit_command {
                    "closed_by_command"
                } else {
                    "cancelled_by_user"
                });
            })
        })
        .await;
    }
}

#[tokio::test]
async fn test_disconnect_cause_manager_generation_retention_and_stale_rejection() {
    let mgr = SessionManager::default();
    let host = HostProfile {
        id: "disconnect-cause-demo".into(),
        name: "Memory-only test".into(),
        host: "127.0.0.1".into(),
        port: 22,
        protocol: HostProtocol::Ssh,
        username: "test-user".into(),
        auth_method: AuthMethod::Password,
        serial_baud_rate: 115_200,
        key_path: None,
        group: "".into(),
        os: "Linux".into(),
        notes: "".into(),
        is_favorite: false,
        is_demo: true,
        latency_ms: 0,
        created_at_utc: 1700000000,
        updated_at_utc: 1700000000,
    };
    let connected = mgr.connect_host(&host, 1700000000).await;
    assert_eq!(connected.status, SessionStatus::Connected);
    assert_eq!(connected.generation, 1);
    assert_eq!(connected.error_message, None);
    let sid = &connected.session_id;
    mgr.handle_pty_eof_closure_with_reason(sid, 1, Some("keepalive_timeout"));
    let refreshed = mgr
        .get_session(sid)
        .expect("authoritative session survives");
    assert_eq!(refreshed.status, SessionStatus::Disconnected);
    assert_eq!(refreshed.generation, 2);
    assert_eq!(
        refreshed.error_message.as_deref(),
        Some("keepalive_timeout")
    );
    let listed = mgr
        .list_sessions()
        .into_iter()
        .find(|s| s.session_id == *sid)
        .unwrap();
    assert_eq!(listed.error_message.as_deref(), Some("keepalive_timeout"));
    mgr.handle_pty_eof_closure_with_reason(sid, 1, Some("stale cause"));
    mgr.handle_pty_eof_closure(sid, 1);
    assert_eq!(
        mgr.get_session(sid).unwrap().error_message,
        refreshed.error_message
    );
    let reconnected = mgr.connect_host(&host, 1700000100).await;
    assert_eq!(reconnected.session_id, *sid);
    assert_eq!(reconnected.status, SessionStatus::Connected);
    assert_eq!(reconnected.generation, 3);
    assert_eq!(reconnected.error_message, None);
    mgr.handle_pty_eof_closure_with_reason(sid, 1, Some("keepalive_timeout"));
    let after_stale = mgr.get_session(sid).unwrap();
    assert_eq!(after_stale.status, SessionStatus::Connected);
    assert_eq!(after_stale.generation, 3);
    assert_eq!(after_stale.error_message, None);
}
