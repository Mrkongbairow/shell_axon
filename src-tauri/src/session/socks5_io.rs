// The dynamic-forward runtime now consumes this negotiation adapter. A few
// error-inspection helpers are exercised only by tests, so keep the
// unused-surface lint off for those items (see SOCKS5 progress doc).
#![allow(dead_code)]

//! Private SOCKS5 stream negotiation adapter.
//!
//! Scope & Guarantees
//! ------------------
//! - Implements the private stream negotiation adapter connecting an async stream
//!   to the pure standard library SOCKS5 protocol core (`socks5.rs`).
//! - Performs greeting negotiation, method selection reply (`[05, 00]` or `[05, FF]`),
//!   and CONNECT request reading.
//! - Enforces a single caller-owned absolute deadline and caller-owned cancellation
//!   future over the entire handshake (read, method write, flush). No per-step budget resets.
//! - Exact bounded reads leave pipelined application payload in the SAME supplied stream.
//! - Does NOT send any CONNECT reply (success/failure) in this slice; channel authority
//!   and CONNECT replies belong to the subsequent runtime.
//! - Pure tokio async IO: creates/spawns no tasks or threads. Drops inner pending IO
//!   on cancellation, timeout, or error. Borrowed stream ownership remains with caller.

use std::fmt;
use std::future::Future;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep_until, Instant};

/// Terminal error encountered during SOCKS5 stream negotiation.
#[derive(Debug)]
pub(crate) enum NegotiationError {
    /// The caller-provided absolute deadline expired.
    Timeout,
    /// The caller-provided cancellation future resolved.
    Cancelled,
    /// An underlying IO error occurred.
    Io(std::io::Error),
    /// A SOCKS5 protocol framing or validation error occurred.
    Protocol(super::socks5::ProtocolError),
    /// No acceptable authentication methods were offered by the client (reply 05 FF was sent).
    NoAcceptableMethods,
}

impl fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => write!(f, "SOCKS5 negotiation timed out"),
            Self::Cancelled => write!(f, "SOCKS5 negotiation cancelled"),
            Self::Io(err) => write!(f, "SOCKS5 negotiation IO error: {err}"),
            Self::Protocol(err) => write!(f, "SOCKS5 negotiation protocol error: {err}"),
            Self::NoAcceptableMethods => {
                write!(f, "no acceptable SOCKS5 authentication methods offered")
            }
        }
    }
}

impl std::error::Error for NegotiationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Protocol(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for NegotiationError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<super::socks5::ProtocolError> for NegotiationError {
    fn from(err: super::socks5::ProtocolError) -> Self {
        Self::Protocol(err)
    }
}

impl NegotiationError {
    /// Returns the underlying IO error kind if this error is an IO error.
    pub(crate) fn io_kind(&self) -> Option<std::io::ErrorKind> {
        match self {
            Self::Io(err) => Some(err.kind()),
            _ => None,
        }
    }
}

/// Negotiates SOCKS5 greeting and reads the CONNECT request from `stream`.
///
/// A single caller-owned absolute `deadline` and `cancel` future cover the entire
/// operation (reads, method write, and flush). Cancellation and deadline take precedence
/// over polling stream IO.
///
/// Trailing bytes after the CONNECT request remain unread in `stream`.
pub(crate) async fn negotiate_socks5_stream<S, C>(
    stream: &mut S,
    deadline: Instant,
    cancel: C,
) -> Result<super::socks5::ConnectRequest, NegotiationError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: Future<Output = ()>,
{
    tokio::pin!(cancel);
    let deadline_sleep = sleep_until(deadline);
    tokio::pin!(deadline_sleep);

    tokio::select! {
        biased;
        _ = &mut cancel => Err(NegotiationError::Cancelled),
        _ = async {
            if Instant::now() < deadline {
                (&mut deadline_sleep).await;
            }
        } => Err(NegotiationError::Timeout),
        res = handshake_inner(stream) => res,
    }
}

/// Internal handshake implementation without outer timeout/cancellation select.
async fn handshake_inner<S>(
    stream: &mut S,
) -> Result<super::socks5::ConnectRequest, NegotiationError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 1. Read client greeting frame
    let mut greeting_buf = [0u8; super::socks5::MAX_GREETING_LEN];
    let greeting = read_frame(
        stream,
        &mut greeting_buf,
        super::socks5::parse_client_greeting,
    )
    .await?;

    // 2. Select authentication method
    let selection = greeting.select_method();
    let reply = selection.to_wire();
    stream.write_all(&reply).await?;
    stream.flush().await?;

    if selection == super::socks5::MethodSelection::NoAcceptable {
        return Err(NegotiationError::NoAcceptableMethods);
    }

    // 3. Read CONNECT request frame
    let mut req_buf = [0u8; super::socks5::MAX_REQUEST_LEN];
    let request = read_frame(stream, &mut req_buf, super::socks5::parse_connect_request).await?;

    Ok(request)
}

/// Reads bounded ranges into `buf` until `parse` completes.
///
/// Never reads beyond `required_total`, preserving subsequent pipelined payload.
async fn read_frame<S, T, P>(
    stream: &mut S,
    buf: &mut [u8],
    parse: P,
) -> Result<T, NegotiationError>
where
    S: AsyncRead + Unpin,
    P: Fn(&[u8]) -> Result<super::socks5::ParseOutcome<T>, super::socks5::ProtocolError>,
{
    let mut current_len = 0;
    loop {
        match parse(&buf[..current_len])? {
            super::socks5::ParseOutcome::Complete { data, consumed } => {
                debug_assert_eq!(consumed, current_len);
                return Ok(data);
            }
            super::socks5::ParseOutcome::NeedMore { required_total } => {
                if required_total > buf.len() || required_total <= current_len {
                    return Err(NegotiationError::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid required frame length",
                    )));
                }
                let n = stream.read(&mut buf[current_len..required_total]).await?;
                if n == 0 {
                    return Err(NegotiationError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading frame",
                    )));
                }
                current_len += n;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::field_reassign_with_default)]

    use super::*;
    use crate::session::socks5::{AddressKind, ProtocolError};
    use std::future;
    use std::net::Ipv6Addr;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::ReadBuf;

    async fn bounded_test<F: Future<Output = ()>>(body: F) {
        tokio::time::timeout(Duration::from_secs(30), body)
            .await
            .expect("test guard exceeded");
    }

    #[derive(Default, Clone)]
    struct TestStreamConfig {
        block_write: bool,
        block_flush: bool,
        read_err: Option<std::io::ErrorKind>,
        write_err: Option<std::io::ErrorKind>,
        flush_err: Option<std::io::ErrorKind>,
    }

    struct TestStream<S> {
        inner: S,
        config: TestStreamConfig,
        poll_read_count: usize,
        poll_write_count: usize,
        poll_flush_count: usize,
        bytes_read: usize,
    }

    impl<S> TestStream<S> {
        fn new(inner: S) -> Self {
            Self {
                inner,
                config: TestStreamConfig::default(),
                poll_read_count: 0,
                poll_write_count: 0,
                poll_flush_count: 0,
                bytes_read: 0,
            }
        }

        fn with_config(inner: S, config: TestStreamConfig) -> Self {
            Self {
                inner,
                config,
                poll_read_count: 0,
                poll_write_count: 0,
                poll_flush_count: 0,
                bytes_read: 0,
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for TestStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.poll_read_count += 1;
            if let Some(kind) = self.config.read_err {
                return Poll::Ready(Err(std::io::Error::from(kind)));
            }
            let before = buf.filled().len();
            let res = Pin::new(&mut self.inner).poll_read(cx, buf);
            let after = buf.filled().len();
            self.bytes_read += after.saturating_sub(before);
            res
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for TestStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.poll_write_count += 1;
            if let Some(kind) = self.config.write_err {
                return Poll::Ready(Err(std::io::Error::from(kind)));
            }
            if self.config.block_write {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.poll_flush_count += 1;
            if let Some(kind) = self.config.flush_err {
                return Poll::Ready(Err(std::io::Error::from(kind)));
            }
            if self.config.block_flush {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_valid_targets_ipv4_ipv6_domain() {
        bounded_test(async {
            let cases: Vec<(Vec<u8>, AddressKind, String, u16)> = vec![
                // IPv4: 192.168.1.10:443
                (
                    vec![0x05, 0x01, 0x00, 0x01, 192, 168, 1, 10, 0x01, 0xBB],
                    AddressKind::IPv4,
                    "192.168.1.10".to_string(),
                    443,
                ),
                // IPv6: [2001:db8::1]:80
                (
                    {
                        let mut v = vec![0x05, 0x01, 0x00, 0x04];
                        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
                        v.extend_from_slice(&ip.octets());
                        v.extend_from_slice(&80u16.to_be_bytes());
                        v
                    },
                    AddressKind::IPv6,
                    "2001:db8::1".to_string(),
                    80,
                ),
                // Domain: myhost.example.org:8080
                (
                    {
                        let domain = b"myhost.example.org";
                        let mut v = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
                        v.extend_from_slice(domain);
                        v.extend_from_slice(&8080u16.to_be_bytes());
                        v
                    },
                    AddressKind::Domain,
                    "myhost.example.org".to_string(),
                    8080,
                ),
            ];

            for (req_bytes, expected_kind, expected_host, expected_port) in cases {
                let (mut client, mut server) = tokio::io::duplex(1024);
                let deadline = Instant::now() + Duration::from_secs(10);

                let client_fut = async {
                    // Send greeting with 2 methods: 0x02, 0x00
                    client.write_all(&[0x05, 0x02, 0x02, 0x00]).await.unwrap();

                    // Read method reply: must be exactly [05, 00]
                    let mut method_reply = [0u8; 2];
                    client.read_exact(&mut method_reply).await.unwrap();
                    assert_eq!(method_reply, [0x05, 0x00]);

                    // Send CONNECT request
                    client.write_all(&req_bytes).await.unwrap();

                    // Client verifies that server writes NO further bytes (no CONNECT success reply)
                    let mut extra_byte = [0u8; 1];
                    let read_more = tokio::time::timeout(
                        Duration::from_millis(50),
                        client.read(&mut extra_byte),
                    )
                    .await;
                    assert!(
                        read_more.is_err(),
                        "server must not send any CONNECT response reply in this slice"
                    );
                };

                let server_fut = async {
                    negotiate_socks5_stream(&mut server, deadline, future::pending::<()>()).await
                };

                let (_, server_res) = tokio::join!(client_fut, server_fut);
                let req = server_res.expect("negotiation must succeed for valid target");
                assert_eq!(req.address_kind(), expected_kind);
                assert_eq!(req.host_str(), expected_host);
                assert_eq!(req.port(), expected_port);
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_fragmented_flow_and_pipelined_payload_preserved() {
        bounded_test(async {
            let (mut client, server) = tokio::io::duplex(4096);
            let mut tracked = TestStream::new(server);
            let deadline = Instant::now() + Duration::from_secs(10);

            let greeting_bytes = [0x05, 0x01, 0x00];
            let domain = b"api.internal.service";
            let mut request_bytes = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
            request_bytes.extend_from_slice(domain);
            request_bytes.extend_from_slice(&9000u16.to_be_bytes());

            let payload = b"GET /health HTTP/1.1\r\nHost: api.internal.service\r\n\r\n";

            let expected_greeting_len = greeting_bytes.len();
            let expected_request_len = request_bytes.len();
            let expected_handshake_bytes = expected_greeting_len + expected_request_len;

            let client_fut = async {
                // Send greeting one byte at a time
                for &b in &greeting_bytes {
                    client.write_all(&[b]).await.unwrap();
                    tokio::task::yield_now().await;
                }

                // Read method reply
                let mut reply = [0u8; 2];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [0x05, 0x00]);

                // Send request one byte at a time
                for &b in &request_bytes {
                    client.write_all(&[b]).await.unwrap();
                    tokio::task::yield_now().await;
                }

                // Immediately write pipelined payload into client stream
                client.write_all(payload).await.unwrap();
                client.flush().await.unwrap();
            };

            let server_fut = async {
                negotiate_socks5_stream(&mut tracked, deadline, future::pending::<()>()).await
            };

            let (_, server_res) = tokio::join!(client_fut, server_fut);
            let req = server_res.expect("negotiation should succeed");
            assert_eq!(req.host_str(), "api.internal.service");
            assert_eq!(req.port(), 9000);

            // Assert: observed read count before payload drain EXACTLY equals greeting + request bytes
            assert_eq!(
                tracked.bytes_read, expected_handshake_bytes,
                "adapter must have read exactly greeting + request bytes without touching payload"
            );

            // Now, from the SAME server stream, drain the pipelined payload
            let mut received_payload = vec![0u8; payload.len()];
            tracked.read_exact(&mut received_payload).await.unwrap();
            assert_eq!(received_payload, payload);

            // After payload drain, bytes_read increased by exactly payload.len()
            assert_eq!(tracked.bytes_read, expected_handshake_bytes + payload.len());
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_no_acceptable_methods() {
        bounded_test(async {
            let (mut client, mut server) = tokio::io::duplex(1024);
            let deadline = Instant::now() + Duration::from_secs(10);

            let client_fut = async {
                // Client offers only method 0x02 (Username/Password), no 0x00
                client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();

                let mut reply = [0u8; 2];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [0x05, 0xFF], "must flush rejection reply 05 FF");
            };

            let server_fut = async {
                negotiate_socks5_stream(&mut server, deadline, future::pending::<()>()).await
            };

            let (_, server_res) = tokio::join!(client_fut, server_fut);
            match server_res {
                Err(NegotiationError::NoAcceptableMethods) => {}
                other => panic!("expected NoAcceptableMethods, got {other:?}"),
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_bad_greeting_invalid_version_or_count() {
        bounded_test(async {
            let bad_greetings: Vec<(&'static [u8], ProtocolError)> = vec![
                (&[0x04, 0x01, 0x00], ProtocolError::InvalidVersion(4)),
                (&[0x06, 0x01, 0x00], ProtocolError::InvalidVersion(6)),
                (&[0x05, 0x00], ProtocolError::EmptyMethods),
            ];

            for (bytes, expected_err) in bad_greetings {
                let (mut client, mut server) = tokio::io::duplex(1024);
                let deadline = Instant::now() + Duration::from_secs(10);

                let client_fut = async {
                    client.write_all(bytes).await.unwrap();

                    // Client asserts server wrote NO bytes (no fabricated reply)
                    let mut reply_byte = [0u8; 1];
                    let read_res = tokio::time::timeout(
                        Duration::from_millis(50),
                        client.read(&mut reply_byte),
                    )
                    .await;
                    assert!(
                        read_res.is_err(),
                        "must not write any reply on bad greeting"
                    );
                };

                let server_fut = async {
                    negotiate_socks5_stream(&mut server, deadline, future::pending::<()>()).await
                };

                let (_, server_res) = tokio::join!(client_fut, server_fut);
                match server_res {
                    Err(NegotiationError::Protocol(err)) => {
                        assert_eq!(err, expected_err);
                    }
                    other => panic!("expected Protocol({expected_err:?}), got {other:?}"),
                }
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_bad_request_fields_after_method_ack() {
        bounded_test(async {
            let bad_requests: Vec<(Vec<u8>, ProtocolError)> = vec![
                // Unsupported command: BIND (0x02)
                (
                    vec![0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50],
                    ProtocolError::UnsupportedCommand(2),
                ),
                // Unsupported command: UDP ASSOCIATE (0x03)
                (
                    vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50],
                    ProtocolError::UnsupportedCommand(3),
                ),
                // Invalid reserved byte: 0x01
                (
                    vec![0x05, 0x01, 0x01, 0x01, 127, 0, 0, 1, 0x00, 0x50],
                    ProtocolError::InvalidReserved(1),
                ),
                // Unsupported address type: 0x09
                (
                    vec![0x05, 0x01, 0x00, 0x09, 127, 0, 0, 1, 0x00, 0x50],
                    ProtocolError::UnsupportedAddressType(9),
                ),
                // Empty domain hostname (len 0)
                (
                    vec![0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50],
                    ProtocolError::EmptyHostname,
                ),
                // Invalid hostname byte: space (0x20)
                (
                    vec![0x05, 0x01, 0x00, 0x03, 0x03, b'a', b' ', b'b', 0x00, 0x50],
                    ProtocolError::InvalidHostnameByte(b' '),
                ),
                // Zero port
                (
                    vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00],
                    ProtocolError::ZeroPort,
                ),
            ];

            for (req_bytes, expected_err) in bad_requests {
                let (mut client, mut server) = tokio::io::duplex(1024);
                let deadline = Instant::now() + Duration::from_secs(10);

                let client_fut = async {
                    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();

                    // Client receives method ack [05, 00]
                    let mut reply = [0u8; 2];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply, [0x05, 0x00]);

                    // Send bad request
                    client.write_all(&req_bytes).await.unwrap();

                    // Client checks no CONNECT reply was sent
                    let mut extra = [0u8; 1];
                    let read_res =
                        tokio::time::timeout(Duration::from_millis(50), client.read(&mut extra))
                            .await;
                    assert!(
                        read_res.is_err(),
                        "no CONNECT response reply should be sent"
                    );
                };

                let server_fut = async {
                    negotiate_socks5_stream(&mut server, deadline, future::pending::<()>()).await
                };

                let (_, server_res) = tokio::join!(client_fut, server_fut);
                match server_res {
                    Err(NegotiationError::Protocol(err)) => {
                        assert_eq!(err, expected_err);
                    }
                    other => panic!("expected Protocol({expected_err:?}), got {other:?}"),
                }
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_partial_request_invalid_fields_rejected_before_deadline() {
        bounded_test(async {
            let cases: Vec<(Vec<u8>, ProtocolError)> = vec![
                // Partial request with unsupported command BIND (0x02) - only 2 bytes sent
                (vec![0x05, 0x02], ProtocolError::UnsupportedCommand(2)),
                // Partial domain request with invalid hostname byte NUL - only 7 bytes sent
                (
                    vec![0x05, 0x01, 0x00, 0x03, 0x05, b'a', 0x00],
                    ProtocolError::InvalidHostnameByte(0),
                ),
            ];

            for (partial_req, expected_err) in cases {
                let (mut client, mut server) = tokio::io::duplex(1024);
                let start_time = Instant::now();
                let deadline = start_time + Duration::from_secs(10);

                let client_fut = async {
                    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                    let mut reply = [0u8; 2];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply, [0x05, 0x00]);

                    client.write_all(&partial_req).await.unwrap();
                    // Leave client stream alive and send nothing further
                };

                let server_fut = async {
                    negotiate_socks5_stream(&mut server, deadline, future::pending::<()>()).await
                };

                let (_, server_res) = tokio::join!(client_fut, server_fut);
                match server_res {
                    Err(NegotiationError::Protocol(err)) => {
                        assert_eq!(err, expected_err);
                    }
                    other => panic!("expected Protocol({expected_err:?}), got {other:?}"),
                }

                assert!(
                    Instant::now() - start_time < Duration::from_secs(10),
                    "known bad partial request must fail immediately, not wait until deadline"
                );
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_eof_mid_greeting_and_mid_request() {
        bounded_test(async {
            let eof_cases: Vec<(Option<&'static [u8]>, &'static [u8])> = vec![
                // EOF mid-greeting header (only 1 byte sent)
                (None, &[0x05]),
                // EOF mid-greeting methods (header declared 2 methods, only 1 sent)
                (None, &[0x05, 0x02, 0x00]),
                // EOF mid-request header (greeting completed, only 3 bytes of request)
                (Some(&[0x05, 0x01, 0x00]), &[0x05, 0x01, 0x00]),
                // EOF mid-request IPv4 (greeting completed, 7 of 10 bytes of request)
                (
                    Some(&[0x05, 0x01, 0x00]),
                    &[0x05, 0x01, 0x00, 0x01, 10, 0, 0],
                ),
                // EOF mid-request domain (greeting completed, declared 5 bytes, only 2 sent)
                (
                    Some(&[0x05, 0x01, 0x00]),
                    &[0x05, 0x01, 0x00, 0x03, 0x05, b'h', b'i'],
                ),
            ];

            for (greeting, partial) in eof_cases {
                let (mut client, mut server) = tokio::io::duplex(1024);
                let deadline = Instant::now() + Duration::from_secs(10);

                let client_fut = async {
                    if let Some(greet) = greeting {
                        client.write_all(greet).await.unwrap();
                        let mut reply = [0u8; 2];
                        client.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply, [0x05, 0x00]);
                    }
                    client.write_all(partial).await.unwrap();
                    // Drop client stream to simulate EOF
                    drop(client);
                };

                let server_fut = async {
                    negotiate_socks5_stream(&mut server, deadline, future::pending::<()>()).await
                };

                let (_, server_res) = tokio::join!(client_fut, server_fut);
                match server_res {
                    Err(NegotiationError::Io(err)) => {
                        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
                    }
                    other => panic!("expected Io(UnexpectedEof), got {other:?}"),
                }
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_injected_io_failures() {
        bounded_test(async {
            // 1. Read failure
            {
                let (_client, server) = tokio::io::duplex(1024);
                let mut config = TestStreamConfig::default();
                config.read_err = Some(std::io::ErrorKind::ConnectionReset);
                let mut tracked = TestStream::with_config(server, config);

                let deadline = Instant::now() + Duration::from_secs(10);
                let res =
                    negotiate_socks5_stream(&mut tracked, deadline, future::pending::<()>()).await;
                match res {
                    Err(NegotiationError::Io(err)) => {
                        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
                    }
                    other => panic!("expected Io(ConnectionReset), got {other:?}"),
                }
            }

            // 2. Write failure during method reply
            {
                let (mut client, server) = tokio::io::duplex(1024);
                let mut config = TestStreamConfig::default();
                config.write_err = Some(std::io::ErrorKind::BrokenPipe);
                let mut tracked = TestStream::with_config(server, config);

                let deadline = Instant::now() + Duration::from_secs(10);
                let client_fut = async {
                    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                };
                let server_fut = async {
                    negotiate_socks5_stream(&mut tracked, deadline, future::pending::<()>()).await
                };

                let (_, res) = tokio::join!(client_fut, server_fut);
                match res {
                    Err(NegotiationError::Io(err)) => {
                        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
                    }
                    other => panic!("expected Io(BrokenPipe), got {other:?}"),
                }
            }

            // 3. Flush failure during method reply
            {
                let (mut client, server) = tokio::io::duplex(1024);
                let mut config = TestStreamConfig::default();
                config.flush_err = Some(std::io::ErrorKind::PermissionDenied);
                let mut tracked = TestStream::with_config(server, config);

                let deadline = Instant::now() + Duration::from_secs(10);
                let client_fut = async {
                    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                };
                let server_fut = async {
                    negotiate_socks5_stream(&mut tracked, deadline, future::pending::<()>()).await
                };

                let (_, res) = tokio::join!(client_fut, server_fut);
                match res {
                    Err(NegotiationError::Io(err)) => {
                        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
                    }
                    other => panic!("expected Io(PermissionDenied), got {other:?}"),
                }
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_absolute_budget_across_phases_does_not_reset() {
        bounded_test(async {
            let (mut client, mut server) = tokio::io::duplex(1024);
            let start_time = Instant::now();
            let deadline = start_time + Duration::from_secs(10);

            let client_fut = async {
                // Send greeting at t=0
                client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                let mut reply = [0u8; 2];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [0x05, 0x00]);

                // Client pauses for 4 seconds
                tokio::time::sleep(Duration::from_secs(4)).await;

                // Client makes partial progress at t=4s (sends 2 bytes of request header)
                client.write_all(&[0x05, 0x01]).await.unwrap();

                // Client stalls completely, sending nothing more
            };

            let server_fut = async {
                negotiate_socks5_stream(&mut server, deadline, future::pending::<()>()).await
            };

            let outer_guard = tokio::time::timeout(Duration::from_secs(20), async {
                let (_, res) = tokio::join!(client_fut, server_fut);
                res
            });

            let res = outer_guard.await.expect("test timed out - hang detected");
            match res {
                Err(NegotiationError::Timeout) => {}
                other => panic!("expected Timeout, got {other:?}"),
            }

            let elapsed = Instant::now() - start_time;
            // Budget was 10s total. If it reset at t=4s, elapsed would be 14s.
            assert_eq!(
                elapsed,
                Duration::from_secs(10),
                "server must complete at exactly original deadline (10s), not reset per phase"
            );
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_blocked_method_write_expires_at_deadline() {
        bounded_test(async {
            let (mut client, server) = tokio::io::duplex(1024);
            let mut config = TestStreamConfig::default();
            config.block_write = true;
            let mut tracked = TestStream::with_config(server, config);

            let start_time = Instant::now();
            let deadline = start_time + Duration::from_secs(10);

            let client_fut = async {
                client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            };

            let server_fut = async {
                negotiate_socks5_stream(&mut tracked, deadline, future::pending::<()>()).await
            };

            // Independent deadline + 1s guard (11s)
            let guard = tokio::time::timeout(Duration::from_secs(11), async {
                let (_, res) = tokio::join!(client_fut, server_fut);
                res
            });

            let res = guard.await.expect("outer guard fired: test hung");
            match res {
                Err(NegotiationError::Timeout) => {}
                other => panic!("expected inner Timeout, got {other:?}"),
            }

            // Verify fixture progress: poll_write must have been reached
            assert!(
                tracked.poll_write_count >= 1,
                "intended write phase must have been reached before timing out"
            );
            assert_eq!(Instant::now() - start_time, Duration::from_secs(10));
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_blocked_method_flush_expires_at_deadline() {
        bounded_test(async {
            let (mut client, server) = tokio::io::duplex(1024);
            let mut config = TestStreamConfig::default();
            config.block_flush = true;
            let mut tracked = TestStream::with_config(server, config);

            let start_time = Instant::now();
            let deadline = start_time + Duration::from_secs(10);

            let client_fut = async {
                client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            };

            let server_fut = async {
                negotiate_socks5_stream(&mut tracked, deadline, future::pending::<()>()).await
            };

            // Independent deadline + 1s guard (11s)
            let guard = tokio::time::timeout(Duration::from_secs(11), async {
                let (_, res) = tokio::join!(client_fut, server_fut);
                res
            });

            let res = guard.await.expect("outer guard fired: test hung");
            match res {
                Err(NegotiationError::Timeout) => {}
                other => panic!("expected inner Timeout, got {other:?}"),
            }

            // Verify fixture progress: poll_flush must have been reached
            assert!(
                tracked.poll_flush_count >= 1,
                "intended flush phase must have been reached before timing out"
            );
            assert_eq!(Instant::now() - start_time, Duration::from_secs(10));
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_ready_cancel_and_expired_deadline_zero_io_polls() {
        bounded_test(async {
            // 1. Ready cancel: zero IO polls
            {
                let (_client, server) = tokio::io::duplex(1024);
                let mut tracked = TestStream::new(server);
                let deadline = Instant::now() + Duration::from_secs(10);
                let cancel = future::ready(());

                let res = negotiate_socks5_stream(&mut tracked, deadline, cancel).await;
                match res {
                    Err(NegotiationError::Cancelled) => {}
                    other => panic!("expected Cancelled, got {other:?}"),
                }
                assert_eq!(
                    tracked.poll_read_count, 0,
                    "must perform 0 read polls on ready cancel"
                );
                assert_eq!(
                    tracked.poll_write_count, 0,
                    "must perform 0 write polls on ready cancel"
                );
                assert_eq!(
                    tracked.poll_flush_count, 0,
                    "must perform 0 flush polls on ready cancel"
                );
            }

            // 2. Expired deadline: zero IO polls
            {
                let (_client, server) = tokio::io::duplex(1024);
                let mut tracked = TestStream::new(server);
                let deadline = Instant::now(); // already at deadline
                let cancel = future::pending::<()>();

                let res = negotiate_socks5_stream(&mut tracked, deadline, cancel).await;
                match res {
                    Err(NegotiationError::Timeout) => {}
                    other => panic!("expected Timeout, got {other:?}"),
                }
                assert_eq!(
                    tracked.poll_read_count, 0,
                    "must perform 0 read polls on expired deadline"
                );
                assert_eq!(
                    tracked.poll_write_count, 0,
                    "must perform 0 write polls on expired deadline"
                );
                assert_eq!(
                    tracked.poll_flush_count, 0,
                    "must perform 0 flush polls on expired deadline"
                );
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_cancellation_during_pending_phases() {
        bounded_test(async {
            // A. Cancellation during pending greeting read
            {
                let (_client, server) = tokio::io::duplex(1024);
                let mut tracked = TestStream::new(server);
                let deadline = Instant::now() + Duration::from_secs(10);
                let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
                let cancel = async move {
                    let _ = cancel_rx.await;
                };

                let cancel_driver = async {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let _ = cancel_tx.send(());
                };
                let server_fut =
                    async { negotiate_socks5_stream(&mut tracked, deadline, cancel).await };

                let (_, res) = tokio::join!(cancel_driver, server_fut);
                match res {
                    Err(NegotiationError::Cancelled) => {}
                    other => panic!("expected Cancelled, got {other:?}"),
                }
                assert!(
                    tracked.poll_read_count >= 1,
                    "must have polled read while waiting for greeting"
                );
                let reads_at_cancel = tracked.poll_read_count;
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert_eq!(
                    tracked.poll_read_count, reads_at_cancel,
                    "no IO polls after cancellation"
                );
            }

            // B. Cancellation during pending method write
            {
                let (mut client, server) = tokio::io::duplex(1024);
                let mut config = TestStreamConfig::default();
                config.block_write = true;
                let mut tracked = TestStream::with_config(server, config);

                let deadline = Instant::now() + Duration::from_secs(10);
                let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
                let cancel = async move {
                    let _ = cancel_rx.await;
                };

                let client_fut = async {
                    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let _ = cancel_tx.send(());
                };
                let server_fut =
                    async { negotiate_socks5_stream(&mut tracked, deadline, cancel).await };

                let (_, res) = tokio::join!(client_fut, server_fut);
                match res {
                    Err(NegotiationError::Cancelled) => {}
                    other => panic!("expected Cancelled, got {other:?}"),
                }
                assert!(
                    tracked.poll_write_count >= 1,
                    "must have reached write phase"
                );
            }

            // C. Cancellation during pending method flush
            {
                let (mut client, server) = tokio::io::duplex(1024);
                let mut config = TestStreamConfig::default();
                config.block_flush = true;
                let mut tracked = TestStream::with_config(server, config);

                let deadline = Instant::now() + Duration::from_secs(10);
                let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
                let cancel = async move {
                    let _ = cancel_rx.await;
                };

                let client_fut = async {
                    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let _ = cancel_tx.send(());
                };
                let server_fut =
                    async { negotiate_socks5_stream(&mut tracked, deadline, cancel).await };

                let (_, res) = tokio::join!(client_fut, server_fut);
                match res {
                    Err(NegotiationError::Cancelled) => {}
                    other => panic!("expected Cancelled, got {other:?}"),
                }
                assert!(
                    tracked.poll_flush_count >= 1,
                    "must have reached flush phase"
                );
            }

            // D. Cancellation during pending request read
            {
                let (mut client, server) = tokio::io::duplex(1024);
                let mut tracked = TestStream::new(server);

                let deadline = Instant::now() + Duration::from_secs(10);
                let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
                let cancel = async move {
                    let _ = cancel_rx.await;
                };

                let client_fut = async {
                    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
                    let mut reply = [0u8; 2];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(reply, [0x05, 0x00]);

                    // Client waits while server waits for request, then cancels
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let _ = cancel_tx.send(());
                };
                let server_fut =
                    async { negotiate_socks5_stream(&mut tracked, deadline, cancel).await };

                let (_, res) = tokio::join!(client_fut, server_fut);
                match res {
                    Err(NegotiationError::Cancelled) => {}
                    other => panic!("expected Cancelled, got {other:?}"),
                }
            }
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_submillisecond_expired_deadline_preempts_ready_io() {
        bounded_test(async {
            tokio::time::advance(Duration::from_micros(500)).await;

            // 1. Expired deadline preempts ready IO with pending cancellation
            {
                let (mut client, server) = tokio::io::duplex(1024);
                let mut tracked = TestStream::new(server);
                let deadline = Instant::now();
                let cancel = future::pending::<()>();

                let greeting = [0x05, 0x01, 0x00];
                let connect_req = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
                client.write_all(&greeting).await.unwrap();
                client.write_all(&connect_req).await.unwrap();

                let res = negotiate_socks5_stream(&mut tracked, deadline, cancel).await;
                match res {
                    Err(NegotiationError::Timeout) => {}
                    other => panic!("expected Timeout, got {other:?}"),
                }
                assert_eq!(
                    tracked.poll_read_count, 0,
                    "must perform 0 read polls on expired deadline at submillisecond offset"
                );
                assert_eq!(
                    tracked.poll_write_count, 0,
                    "must perform 0 write polls on expired deadline at submillisecond offset"
                );
                assert_eq!(
                    tracked.poll_flush_count, 0,
                    "must perform 0 flush polls on expired deadline at submillisecond offset"
                );
                let _ = client;
            }

            // 2. Ready cancellation priority at submillisecond offset with ready IO
            {
                let (mut client, server) = tokio::io::duplex(1024);
                let mut tracked = TestStream::new(server);
                let deadline = Instant::now();
                let cancel = future::ready(());

                let greeting = [0x05, 0x01, 0x00];
                let connect_req = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50];
                client.write_all(&greeting).await.unwrap();
                client.write_all(&connect_req).await.unwrap();

                let res = negotiate_socks5_stream(&mut tracked, deadline, cancel).await;
                match res {
                    Err(NegotiationError::Cancelled) => {}
                    other => panic!("expected Cancelled, got {other:?}"),
                }
                assert_eq!(
                    tracked.poll_read_count, 0,
                    "must perform 0 read polls on ready cancel at submillisecond offset"
                );
                assert_eq!(
                    tracked.poll_write_count, 0,
                    "must perform 0 write polls on ready cancel at submillisecond offset"
                );
                assert_eq!(
                    tracked.poll_flush_count, 0,
                    "must perform 0 flush polls on ready cancel at submillisecond offset"
                );
                let _ = client;
            }
        })
        .await;
    }
}
