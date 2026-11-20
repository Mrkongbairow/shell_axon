#![allow(
    dead_code,
    private_interfaces,
    clippy::assertions_on_constants,
    clippy::too_many_arguments
)]

//! Regression tests for SSH transport idle liveness and keepalive timeout detection.
//!
//! Validates:
//! 1. Silent interactive SSH sessions remain healthy well past 300s via transport keepalives.
//! 2. Unresponsive remote peers are detected boundedly by `russh::Error::KeepaliveTimeout` (~120s)
//!    strictly before the 300s inactivity fallback, with both stream endpoints held open.
//! 3. Test fixture guarantees session/stream cleanup and virtual-time restoration
//!    on both success and assertion failure without masking panics.

use super::*;
use futures_util::future::LocalBoxFuture;
use futures_util::FutureExt;
use std::future::Future;
use std::io;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Minimal client handler for in-memory integration testing.
struct TestClientHandler;

impl russh::client::Handler for TestClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// Stream wrapper that signals when the underlying transport stream is dropped,
/// and supports test-controlled closure to cleanly drive peer reader/writers to EOF/error.
struct TrackedStream<S> {
    inner: S,
    closed: Arc<AtomicBool>,
    read_waker: Arc<Mutex<Option<Waker>>>,
    write_waker: Arc<Mutex<Option<Waker>>>,
    drop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    drop_flag: Arc<AtomicBool>,
}

impl<S> TrackedStream<S> {
    fn new(
        inner: S,
        closed: Arc<AtomicBool>,
        read_waker: Arc<Mutex<Option<Waker>>>,
        write_waker: Arc<Mutex<Option<Waker>>>,
        drop_tx: tokio::sync::oneshot::Sender<()>,
        drop_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            closed,
            read_waker,
            write_waker,
            drop_tx: Some(drop_tx),
            drop_flag,
        }
    }
}

impl<S> Drop for TrackedStream<S> {
    fn drop(&mut self) {
        self.drop_flag.store(true, Ordering::SeqCst);
        if let Some(tx) = self.drop_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(()));
        }
        if let Ok(mut lock) = self.read_waker.lock() {
            *lock = Some(cx.waker().clone());
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client stream closed by test control",
            )));
        }
        if let Ok(mut lock) = self.write_waker.lock() {
            *lock = Some(cx.waker().clone());
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Bounded test stream wrapper that suppresses reads and writes on demand
/// without closing or dropping the underlying transport stream, supports test-controlled
/// closure to drive sessions to EOF/error, and signals on drop.
struct GatedStream<S> {
    inner: S,
    suppressed: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    read_waker: Arc<Mutex<Option<Waker>>>,
    write_waker: Arc<Mutex<Option<Waker>>>,
    flush_waker: Arc<Mutex<Option<Waker>>>,
    drop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    drop_flag: Arc<AtomicBool>,
}

impl<S> GatedStream<S> {
    fn new(
        inner: S,
        suppressed: Arc<AtomicBool>,
        closed: Arc<AtomicBool>,
        read_waker: Arc<Mutex<Option<Waker>>>,
        write_waker: Arc<Mutex<Option<Waker>>>,
        flush_waker: Arc<Mutex<Option<Waker>>>,
        drop_tx: tokio::sync::oneshot::Sender<()>,
        drop_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            suppressed,
            closed,
            read_waker,
            write_waker,
            flush_waker,
            drop_tx: Some(drop_tx),
            drop_flag,
        }
    }
}

impl<S> Drop for GatedStream<S> {
    fn drop(&mut self) {
        self.drop_flag.store(true, Ordering::SeqCst);
        if let Some(tx) = self.drop_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GatedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(()));
        }
        if self.suppressed.load(Ordering::SeqCst) {
            if let Ok(mut lock) = self.read_waker.lock() {
                *lock = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GatedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "server stream closed by test control",
            )));
        }
        if self.suppressed.load(Ordering::SeqCst) {
            if let Ok(mut lock) = self.write_waker.lock() {
                *lock = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(()));
        }
        if self.suppressed.load(Ordering::SeqCst) {
            if let Ok(mut lock) = self.flush_waker.lock() {
                *lock = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Constructs a transient Ed25519 in-process server configuration.
fn make_test_server_config() -> (Arc<russh::server::Config>, PublicKey) {
    let mut rng = ssh_key::rand_core::OsRng;
    let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
        .expect("in-memory keypair generation should succeed");
    let openssh_str = sk_priv
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("keypair openssh serialization should succeed");
    let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None)
        .expect("decoding generated keypair should succeed");
    let public_key = keypair.public_key().clone();

    let server_config = russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        keys: vec![keypair],
        ..Default::default()
    };
    (Arc::new(server_config), public_key)
}

/// Owned test-only SSH fixture retaining real server and client handles and streams.
pub(crate) struct SshTestFixture<H = TestClientHandler>
where
    H: russh::client::Handler<Error = russh::Error> + Send + 'static,
{
    pub(crate) server_session:
        Option<russh::server::RunningSession<super::tests::TestServerHandler>>,
    pub(crate) client_handle: Option<russh::client::Handle<H>>,
    pub(crate) client_completed: bool,
    pub(crate) gate: Arc<AtomicBool>,
    pub(crate) server_closed: Arc<AtomicBool>,
    pub(crate) client_closed: Arc<AtomicBool>,
    pub(crate) server_read_waker: Arc<Mutex<Option<Waker>>>,
    pub(crate) server_write_waker: Arc<Mutex<Option<Waker>>>,
    pub(crate) server_flush_waker: Arc<Mutex<Option<Waker>>>,
    pub(crate) client_read_waker: Arc<Mutex<Option<Waker>>>,
    pub(crate) client_write_waker: Arc<Mutex<Option<Waker>>>,
    pub(crate) client_drop_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    pub(crate) server_drop_rx: Option<tokio::sync::oneshot::Receiver<()>>,
    pub(crate) client_drop_flag: Arc<AtomicBool>,
    pub(crate) server_drop_flag: Arc<AtomicBool>,
    pub(crate) time_paused: bool,
    pub(crate) input_bytes: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl SshTestFixture<TestClientHandler> {
    /// Constructs and authenticates an in-memory SSH session pair with default TestClientHandler.
    pub(crate) async fn new(with_gate: bool) -> Result<Self, String> {
        Self::new_with_handler_fn(with_gate, |_| TestClientHandler).await
    }
}

impl<H> SshTestFixture<H>
where
    H: russh::client::Handler<Error = russh::Error> + Send + 'static,
{
    /// Constructs and authenticates an in-memory SSH session pair using a custom handler factory.
    /// Handshake futures are joined concurrently to prevent peer SSH-ID deadlocks,
    /// storing outcomes outside cancellable join future to prevent detached tasks on timeout.
    pub(crate) async fn new_with_handler_fn<F>(
        with_gate: bool,
        make_handler: F,
    ) -> Result<Self, String>
    where
        F: FnOnce(&PublicKey) -> H,
    {
        let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
        let (server_config, pubkey) = make_test_server_config();
        let client_handler = make_handler(&pubkey);

        let input_bytes = Arc::new(Mutex::new(Vec::new()));
        let server_handler = super::tests::TestServerHandler {
            expected_password: "test-password".to_string(),
            window_changes: Arc::new(Mutex::new(Vec::new())),
            input_bytes: input_bytes.clone(),
            executed_commands: Arc::new(Mutex::new(Vec::new())),
            exec_responder: None,
            pubkey_validator: None,
            auth_reached: None,
            auth_pause: None,
            auth_delay: None,
            forwarded_listeners: Arc::new(Mutex::new(HashMap::new())),
        };

        let gate = Arc::new(AtomicBool::new(false));
        let server_closed = Arc::new(AtomicBool::new(false));
        let client_closed = Arc::new(AtomicBool::new(false));

        let server_read_waker = Arc::new(Mutex::new(None));
        let server_write_waker = Arc::new(Mutex::new(None));
        let server_flush_waker = Arc::new(Mutex::new(None));
        let client_read_waker = Arc::new(Mutex::new(None));
        let client_write_waker = Arc::new(Mutex::new(None));

        let (client_drop_tx, client_drop_rx) = tokio::sync::oneshot::channel();
        let (server_drop_tx, server_drop_rx) = tokio::sync::oneshot::channel();

        let client_drop_flag = Arc::new(AtomicBool::new(false));
        let server_drop_flag = Arc::new(AtomicBool::new(false));

        let tracked_client = TrackedStream::new(
            client_stream,
            client_closed.clone(),
            client_read_waker.clone(),
            client_write_waker.clone(),
            client_drop_tx,
            client_drop_flag.clone(),
        );
        let gated_server = GatedStream::new(
            server_stream,
            gate.clone(),
            server_closed.clone(),
            server_read_waker.clone(),
            server_write_waker.clone(),
            server_flush_waker.clone(),
            server_drop_tx,
            server_drop_flag.clone(),
        );

        let client_config = Arc::new(super::build_russh_client_config());

        // Slots to preserve partial results outside the cancellable timeout future
        let server_slot = Arc::new(Mutex::new(None));
        let client_slot = Arc::new(Mutex::new(None));

        let s_slot = server_slot.clone();
        let c_slot = client_slot.clone();

        let server_fut = russh::server::run_stream(server_config, gated_server, server_handler);
        let client_fut =
            russh::client::connect_stream(client_config, tracked_client, client_handler);

        let server_wrap = async move {
            let res = server_fut.await;
            *s_slot.lock().unwrap() = Some(res);
        };
        let client_wrap = async move {
            let res = client_fut.await;
            *c_slot.lock().unwrap() = Some(res);
        };

        let handshake_timed = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(server_wrap, client_wrap)
        })
        .await;

        let server_outcome = server_slot.lock().unwrap().take();
        let client_outcome = client_slot.lock().unwrap().take();

        let (server_session, server_err) = match server_outcome {
            Some(Ok(sess)) => (Some(sess), None),
            Some(Err(e)) => (None, Some(format!("server run_stream error: {e}"))),
            None => (
                None,
                Some("server run_stream did not complete within handshake deadline".to_string()),
            ),
        };

        let (client_handle, client_err) = match client_outcome {
            Some(Ok(handle)) => (Some(handle), None),
            Some(Err(e)) => (None, Some(format!("client connect_stream error: {e}"))),
            None => (
                None,
                Some(
                    "client connect_stream did not complete within handshake deadline".to_string(),
                ),
            ),
        };

        let mut fixture = Self {
            server_session,
            client_handle,
            client_completed: false,
            gate,
            server_closed,
            client_closed,
            server_read_waker,
            server_write_waker,
            server_flush_waker,
            client_read_waker,
            client_write_waker,
            client_drop_rx: Some(client_drop_rx),
            server_drop_rx: Some(server_drop_rx),
            client_drop_flag,
            server_drop_flag,
            time_paused: false,
            input_bytes,
        };

        if handshake_timed.is_err() || server_err.is_some() || client_err.is_some() {
            let cleanup_res = fixture.cleanup().await;
            let mut err_parts = Vec::new();
            if handshake_timed.is_err() {
                err_parts.push("handshake timed out after 10s".to_string());
            }
            if let Some(se) = server_err {
                err_parts.push(se);
            }
            if let Some(ce) = client_err {
                err_parts.push(ce);
            }
            if let Err(cleanup_err) = cleanup_res {
                err_parts.push(format!("secondary cleanup error: {cleanup_err}"));
            }
            return Err(err_parts.join("; "));
        }

        let auth_res = fixture
            .client_handle
            .as_mut()
            .unwrap()
            .authenticate_password("test-user", "test-password")
            .await;

        match auth_res {
            Ok(res) if res.success() => {
                if with_gate {
                    fixture.gate.store(true, Ordering::SeqCst);
                }
                Ok(fixture)
            }
            Ok(_) => {
                let cleanup_res = fixture.cleanup().await;
                let secondary = cleanup_res
                    .err()
                    .map(|e| format!("; secondary cleanup error: {e}"))
                    .unwrap_or_default();
                Err(format!(
                    "password authentication rejected by server{secondary}"
                ))
            }
            Err(e) => {
                let cleanup_res = fixture.cleanup().await;
                let secondary = cleanup_res
                    .err()
                    .map(|ce| format!("; secondary cleanup error: {ce}"))
                    .unwrap_or_default();
                Err(format!("password authentication error: {e}{secondary}"))
            }
        }
    }

    /// Pauses virtual time and tracks owned pause state for truthful restoration.
    pub(crate) fn pause_time(&mut self) {
        if !self.time_paused {
            tokio::time::pause();
            self.time_paused = true;
        }
    }

    /// Restores virtual time only if this fixture paused it.
    pub(crate) fn resume_time_if_paused(&mut self) {
        if self.time_paused {
            tokio::time::resume();
            self.time_paused = false;
        }
    }

    /// Wakes all registered read/write/flush wakers to ensure blocked futures make progress.
    pub(crate) fn wake_all(&self) {
        if let Ok(mut lock) = self.server_read_waker.lock() {
            if let Some(waker) = lock.take() {
                waker.wake();
            }
        }
        if let Ok(mut lock) = self.server_write_waker.lock() {
            if let Some(waker) = lock.take() {
                waker.wake();
            }
        }
        if let Ok(mut lock) = self.server_flush_waker.lock() {
            if let Some(waker) = lock.take() {
                waker.wake();
            }
        }
        if let Ok(mut lock) = self.client_read_waker.lock() {
            if let Some(waker) = lock.take() {
                waker.wake();
            }
        }
        if let Ok(mut lock) = self.client_write_waker.lock() {
            if let Some(waker) = lock.take() {
                waker.wake();
            }
        }
    }

    /// Polls the client handle future synchronously to check for terminal outcome
    /// without consuming or detaching the fixture-owned handle until completion.
    /// On terminal completion, records completion state and relinquishes client handle
    /// so subsequent teardown does not repoll the already-finished JoinHandle.
    pub(crate) fn poll_client(&mut self) -> Option<Result<(), russh::Error>> {
        if self.client_completed {
            return None;
        }

        let polled = futures_util::future::poll_fn(|cx| {
            if let Some(client) = self.client_handle.as_mut() {
                match Pin::new(client).poll(cx) {
                    Poll::Ready(res) => Poll::Ready(Some(res)),
                    Poll::Pending => Poll::Ready(None),
                }
            } else {
                Poll::Ready(None)
            }
        })
        .now_or_never()
        .flatten();

        if let Some(res) = polled {
            self.client_completed = true;
            let _ = self.client_handle.take();
            return Some(res);
        }
        None
    }

    /// Authoritative teardown: un-suppresses gated streams, wakes all wakers,
    /// requests normal client disconnect if active, triggers test stream-close control
    /// to drive owned I/O to EOF/error, boundedly awaits real session futures (skipping
    /// already-completed client handles), restores virtual time if paused, and proves
    /// transport streams are dropped with genuine Ok(Ok(())) acknowledgement.
    pub(crate) async fn cleanup(&mut self) -> Result<(), String> {
        // 1. Reopen gated I/O and wake any pending wakers
        self.gate.store(false, Ordering::SeqCst);
        self.wake_all();

        // 2. Request normal client disconnect if handle is still open and not completed
        if !self.client_completed {
            if let Some(client) = self.client_handle.as_mut() {
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    client.disconnect(russh::Disconnect::ByApplication, "test teardown", "en"),
                )
                .await;
            }
        }

        // 3. Signal stream-close control to drive any remaining in-flight I/O to EOF/broken pipe
        self.client_closed.store(true, Ordering::SeqCst);
        self.server_closed.store(true, Ordering::SeqCst);
        self.wake_all();

        // 4. Boundedly await real client session future (if not already completed)
        if !self.client_completed {
            if let Some(client) = self.client_handle.take() {
                let client_res = tokio::time::timeout(Duration::from_secs(2), client).await;
                self.client_completed = true;
                match client_res {
                    Ok(Ok(())) => {}
                    Ok(Err(_russh_err)) => {
                        // Expected protocol termination error on teardown / disconnect / EOF
                    }
                    Err(_) => {
                        return Err(
                            "timed out waiting for client session termination during cleanup"
                                .to_string(),
                        );
                    }
                }
            }
        }

        // 5. Boundedly await real server session future
        if let Some(server) = self.server_session.take() {
            let server_res = tokio::time::timeout(Duration::from_secs(2), server).await;
            match server_res {
                Ok(Ok(())) => {}
                Ok(Err(_russh_err)) => {
                    // Expected protocol termination error on teardown / disconnect / EOF
                }
                Err(_) => {
                    return Err(
                        "timed out waiting for server session termination during cleanup"
                            .to_string(),
                    );
                }
            }
        }

        // 6. Restore virtual time only if this fixture paused it
        self.resume_time_if_paused();

        // 7. Prove actual transport streams are dropped with Ok(Ok(())) acknowledgement
        if let Some(rx) = self.client_drop_rx.take() {
            let res = tokio::time::timeout(Duration::from_secs(2), rx).await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    return Err(
                        "client transport stream drop channel closed without drop acknowledgement"
                            .to_string(),
                    );
                }
                Err(_) => {
                    return Err(
                        "timed out waiting for client transport stream drop acknowledgement"
                            .to_string(),
                    );
                }
            }
        }
        if !self.client_drop_flag.load(Ordering::SeqCst) {
            return Err("client transport stream drop flag was not set during cleanup".to_string());
        }

        if let Some(rx) = self.server_drop_rx.take() {
            let res = tokio::time::timeout(Duration::from_secs(2), rx).await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    return Err(
                        "server transport stream drop channel closed without drop acknowledgement"
                            .to_string(),
                    );
                }
                Err(_) => {
                    return Err(
                        "timed out waiting for server transport stream drop acknowledgement"
                            .to_string(),
                    );
                }
            }
        }
        if !self.server_drop_flag.load(Ordering::SeqCst) {
            return Err("server transport stream drop flag was not set during cleanup".to_string());
        }

        Ok(())
    }
}

/// Executes a borrowed scenario inside `catch_unwind()` while keeping fixture-owned handles
/// alive through panics, ensuring deterministic cleanup before re-raising panics.
async fn run_fixture_test<F>(with_gate: bool, scenario: F)
where
    F: for<'a> FnOnce(&'a mut SshTestFixture) -> LocalBoxFuture<'a, ()>,
{
    let mut fixture = SshTestFixture::new(with_gate)
        .await
        .expect("fixture setup must succeed");

    let scenario_result = AssertUnwindSafe(async {
        scenario(&mut fixture).await;
    })
    .catch_unwind()
    .await;

    let cleanup_result = fixture.cleanup().await;

    if let Err(cleanup_err) = cleanup_result {
        if let Err(panic_payload) = scenario_result {
            eprintln!("Secondary cleanup failure after scenario panic: {cleanup_err}");
            std::panic::resume_unwind(panic_payload);
        } else {
            panic!("fixture cleanup failed: {cleanup_err}");
        }
    }

    if let Err(panic_payload) = scenario_result {
        std::panic::resume_unwind(panic_payload);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn test_idle_connection_sustained_past_300s_with_keepalives() {
    run_fixture_test(false, |fixture| {
        Box::pin(async move {
            // Pause virtual time after handshake and authentication are fully established
            fixture.pause_time();

            // Progress virtual time in small steps (10 seconds each) to >600s (>300s threshold).
            // Synchronize packet processing so server and client process keepalives naturally.
            for step in 1..=60 {
                tokio::time::advance(Duration::from_secs(10)).await;
                tokio::task::yield_now().await;
                assert!(
                    !fixture.client_handle.as_ref().unwrap().is_closed(),
                    "client connection must remain open at step {step} ({}s virtual time)",
                    step * 10
                );
            }

            // Prove actual usability with a real channel roundtrip after 600 virtual seconds
            let client_handle = fixture.client_handle.as_ref().unwrap();
            let mut channel = client_handle
                .channel_open_session()
                .await
                .expect("channel_open_session should succeed after 600s idle");

            channel
                .data(&b"idle_liveness_ping"[..])
                .await
                .expect("sending data over channel must succeed");

            let mut received = Vec::new();
            for _ in 0..20 {
                tokio::task::yield_now().await;
                tokio::time::advance(Duration::from_millis(50)).await;
                match tokio::time::timeout(Duration::from_millis(200), channel.wait()).await {
                    Ok(Some(russh::ChannelMsg::Data { data })) => {
                        received.extend_from_slice(&data);
                        if received.len() >= b"idle_liveness_ping".len() {
                            break;
                        }
                    }
                    Ok(Some(russh::ChannelMsg::Eof))
                    | Ok(Some(russh::ChannelMsg::Close))
                    | Ok(None) => break,
                    Err(_) => {}
                    _ => {}
                }
            }

            assert_eq!(
                &received[..],
                b"idle_liveness_ping",
                "channel roundtrip must successfully echo transmitted payload after idle period"
            );

            // Put server_bytes assertion in a separate lexical scope before later awaits
            {
                let server_bytes = fixture.input_bytes.lock().unwrap();
                assert!(
                    server_bytes
                        .iter()
                        .any(|b| b.as_slice() == b"idle_liveness_ping"),
                    "server must have recorded the channel ping data"
                );
            }

            let _ = channel.close().await;
        })
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn test_unresponsive_peer_detected_by_keepalive_timeout_before_inactivity_fallback() {
    run_fixture_test(true, |fixture| {
        Box::pin(async move {
            // Pause virtual time after gate is already suppressing server responses
            fixture.pause_time();

            // Let the runtime advance only after all ready protocol work has settled.
            // Fixed advance/yield loops can move timers past their observation point.
            let started = tokio::time::Instant::now();
            let terminal = tokio::time::timeout(
                Duration::from_secs(130),
                fixture
                    .client_handle
                    .as_mut()
                    .expect("authenticated client handle must be retained"),
            )
            .await;
            let elapsed = started.elapsed();
            let client_result = match terminal {
                Ok(result) => {
                    fixture.client_completed = true;
                    fixture.client_handle.take();
                    result
                }
                Err(_) => panic!("client did not terminate within the keepalive bound"),
            };

            // 1. Timeout must occur before 300s fallback
            assert!(
                elapsed < Duration::from_secs(300),
                "Timeout must trigger before 300s inactivity fallback (occurred at {elapsed:?})"
            );

            // 2. The timer was armed before auth completed; permit its subsecond phase.
            assert!(
                elapsed >= Duration::from_secs(119) && elapsed <= Duration::from_secs(130),
                "Timeout must trigger on the fourth unresponded interval (~120s, strictly < 300s), triggered at {elapsed:?}"
            );

            // 3. Client returns russh::Error::KeepaliveTimeout
            match client_result {
                Err(russh::Error::KeepaliveTimeout) => {}
                other => {
                    panic!("Expected russh::Error::KeepaliveTimeout, got: {other:?}");
                }
            }

            // 4. Assert peer stream was still held open when timeout was observed
            assert!(
                fixture.gate.load(Ordering::SeqCst),
                "Gated stream was still suppressing while held open"
            );
            assert!(
                !fixture.server_drop_flag.load(Ordering::SeqCst),
                "Server transport stream drop flag must indicate stream is still held open"
            );
            assert!(
                fixture
                    .server_drop_rx
                    .as_mut()
                    .map(|rx| rx.try_recv() == Err(tokio::sync::oneshot::error::TryRecvError::Empty))
                    .unwrap_or(false),
                "Server drop channel must be in pending Empty state, proving stream is still held open"
            );
        })
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn test_fixture_cleanup_on_pre_pause_assertion_failure_reclaims_streams() {
    let client_probe = Arc::new(Mutex::new(None));
    let server_probe = Arc::new(Mutex::new(None));
    let c_holder = client_probe.clone();
    let s_holder = server_probe.clone();

    // Scenario executes through the real run_fixture_test failure path and fails BEFORE pause_time()
    let scenario_res = AssertUnwindSafe(async {
        run_fixture_test(false, |fixture| {
            *c_holder.lock().unwrap() = Some(fixture.client_drop_flag.clone());
            *s_holder.lock().unwrap() = Some(fixture.server_drop_flag.clone());
            Box::pin(async move {
                assert!(false, "intentional pre-pause assertion failure");
            })
        })
        .await;
    })
    .catch_unwind()
    .await;

    assert!(scenario_res.is_err(), "scenario must fail with panic");
    let panic_payload = scenario_res.unwrap_err();
    let panic_msg = panic_payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic_payload.downcast_ref::<String>().map(|s| s.as_str()))
        .unwrap_or("");
    assert!(
        panic_msg.contains("intentional pre-pause assertion failure"),
        "panic message must be preserved without alteration"
    );

    // Observe actual client and server transport stream drop completion after cleanup
    let c_flag = client_probe
        .lock()
        .unwrap()
        .take()
        .expect("client drop probe must be recorded");
    let s_flag = server_probe
        .lock()
        .unwrap()
        .take()
        .expect("server drop probe must be recorded");
    assert!(
        c_flag.load(Ordering::SeqCst),
        "client transport stream must be dropped after pre-pause failure cleanup"
    );
    assert!(
        s_flag.load(Ordering::SeqCst),
        "server transport stream must be dropped after pre-pause failure cleanup"
    );

    // Verify virtual time can be paused and resumed cleanly (actual Tokio virtual-time state)
    tokio::time::pause();
    tokio::time::resume();
}

#[tokio::test(flavor = "current_thread")]
async fn test_fixture_cleanup_on_post_pause_assertion_failure_reclaims_streams() {
    let client_probe = Arc::new(Mutex::new(None));
    let server_probe = Arc::new(Mutex::new(None));
    let c_holder = client_probe.clone();
    let s_holder = server_probe.clone();

    // Scenario executes through the real run_fixture_test failure path and fails AFTER pause_time()
    let scenario_res = AssertUnwindSafe(async {
        run_fixture_test(false, |fixture| {
            fixture.pause_time();
            *c_holder.lock().unwrap() = Some(fixture.client_drop_flag.clone());
            *s_holder.lock().unwrap() = Some(fixture.server_drop_flag.clone());
            Box::pin(async move {
                assert!(false, "intentional post-pause assertion failure");
            })
        })
        .await;
    })
    .catch_unwind()
    .await;

    assert!(scenario_res.is_err(), "scenario must fail with panic");
    let panic_payload = scenario_res.unwrap_err();
    let panic_msg = panic_payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic_payload.downcast_ref::<String>().map(|s| s.as_str()))
        .unwrap_or("");
    assert!(
        panic_msg.contains("intentional post-pause assertion failure"),
        "panic message must be preserved without alteration"
    );

    // Observe actual client and server transport stream drop completion after cleanup
    let c_flag = client_probe
        .lock()
        .unwrap()
        .take()
        .expect("client drop probe must be recorded");
    let s_flag = server_probe
        .lock()
        .unwrap()
        .take()
        .expect("server drop probe must be recorded");
    assert!(
        c_flag.load(Ordering::SeqCst),
        "client transport stream must be dropped after post-pause failure cleanup"
    );
    assert!(
        s_flag.load(Ordering::SeqCst),
        "server transport stream must be dropped after post-pause failure cleanup"
    );

    // Verify virtual time was restored after failure cleanup and can be paused/resumed again (actual Tokio state)
    tokio::time::pause();
    tokio::time::resume();
}
