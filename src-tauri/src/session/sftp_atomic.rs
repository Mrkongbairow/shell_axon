// Staged for the production SFTP text-save path; not every internal helper has a
// live caller yet, and the unused-surface lint is tracked in docs/tech-debt.md.
#![allow(dead_code)]

//! SFTP OpenSSH atomic protocol adapter and frame guard.
//!
//! This module provides a private, internal protocol adapter over an already-owned generic
//! async stream (e.g. an SSH channel stream or tokio duplex test stream). It negotiates
//! SFTP version 3, enforces exact OpenSSH extension capability gates (`posix-rename@openssh.com` v1
//! and `fsync@openssh.com` v1), bounds received frames before library allocation, and exposes
//! strongly typed primitives for atomic POSIX rename and opaque handle fsync.
//!
//! # Safety & Boundaries
//! - Internal crate-private API (`pub(crate)` only within `crate::session`).
//! - No network connection or socket is opened here; the caller must provide an owned stream.
//! - The frame guard bounds inbound frame headers before russh-sftp can allocate an unchecked buffer.
//! - Single-flight operations are enforced via `&mut self` and local lifecycle state.
//! - Any interrupted in-flight operation (cancellation/drop), timeout, or indeterminate response
//!   permanently poisons the adapter and closes only its owned raw channel.
//! - Zero mutation packets are dispatched if the required extension is not advertised as version "1".
//! - Posix rename requires two canonical, absolute, non-root paths within the same parent directory.
//! - Opaque handles are bounded by size and never treated as filesystem paths.
//! - Dispatched mutations that do not receive a confirmed OK STATUS are classified as indeterminate.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use russh_sftp::client::{Config, RawSftpSession};
use russh_sftp::protocol::{Packet, StatusCode, Version};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::sftp::{canonicalize_remote_path, split_unix_parent_filename};

pub(crate) mod writer;

/// Default maximum allowed SFTP frame length (256 KiB) to prevent unbounded inbound allocations.
pub(crate) const DEFAULT_MAX_FRAME_LEN: u32 = 256 * 1024;

/// Default timeout for SFTP control operations (init, rename, fsync).
pub(crate) const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum path length in bytes (matches `canonicalize_remote_path` 4096-byte ceiling).
pub(crate) const MAX_PATH_BYTES: usize = 4096;

/// Maximum opaque handle length in bytes.
pub(crate) const MAX_HANDLE_BYTES: usize = 256;

/// OpenSSH POSIX rename extension request name.
pub(crate) const EXT_POSIX_RENAME: &str = "posix-rename@openssh.com";

/// OpenSSH fsync extension request name.
pub(crate) const EXT_FSYNC: &str = "fsync@openssh.com";

/// Required ASCII extension version advertised by OpenSSH.
pub(crate) const EXT_VERSION_1: &str = "1";

/// Expected SFTP protocol version.
pub(crate) const EXPECTED_SFTP_VERSION: u32 = 3;

// ============================================================================
// Errors
// ============================================================================

/// Framing errors detected by `FramedStream` before or during SFTP packet decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FramingError {
    /// Received a 4-byte frame header with length 0, which is invalid in SFTP.
    ZeroLengthFrame,
    /// Received a frame length exceeding the configured finite ceiling.
    FrameTooLarge { length: u32, max: u32 },
    /// Stream ended while reading the 4-byte frame length prefix.
    TruncatedHeader { expected: usize, received: usize },
    /// Stream ended while reading the frame body.
    TruncatedBody { expected: u32, remaining: u32 },
    /// Underlying I/O error during stream reading.
    Io(String),
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLengthFrame => write!(f, "zero-length SFTP frame prefix is invalid"),
            Self::FrameTooLarge { length, max } => {
                write!(
                    f,
                    "SFTP frame length {length} exceeds maximum allowed ceiling of {max} bytes"
                )
            }
            Self::TruncatedHeader { expected, received } => {
                write!(
                    f,
                    "truncated SFTP frame header: expected {expected} bytes, received {received}"
                )
            }
            Self::TruncatedBody {
                expected,
                remaining,
            } => {
                write!(
                    f,
                    "truncated SFTP frame body: expected {expected} bytes, remaining {remaining}"
                )
            }
            Self::Io(msg) => write!(f, "framing I/O error: {msg}"),
        }
    }
}

impl std::error::Error for FramingError {}

/// Comprehensive errors for atomic SFTP adapter operations.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SftpAtomicError {
    #[error("SFTP initialization failed: {0}")]
    InitFailed(String),

    #[error("Unsupported SFTP protocol version: {0} (expected version 3)")]
    UnsupportedProtocolVersion(u32),

    #[error("Unsupported extension or version: {0}")]
    UnsupportedExtension(String),

    #[error("Invalid path or argument: {0}")]
    InvalidInput(String),

    #[error("Non-canonical path: '{path}' differs from canonical form '{canonical}'")]
    NonCanonicalPath { path: String, canonical: String },

    #[error("Paths have different parent directories: '{old_parent}' vs '{new_parent}'")]
    DifferentParentDirectory {
        old_parent: String,
        new_parent: String,
    },

    #[error("Remote server refused operation: code {code:?}, message: {message}")]
    RemoteRefusal { code: StatusCode, message: String },

    #[error("Indeterminate mutation outcome after dispatch: {reason}")]
    Indeterminate {
        reason: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    #[error("Operation timed out: {0}")]
    Timeout(String),

    #[error("Framing guard error: {0}")]
    Framing(#[from] FramingError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SFTP session is poisoned or closed: {0}")]
    SessionClosed(String),
}

impl SftpAtomicError {
    /// Indicates whether the error was caught before any mutation request was dispatched to the peer.
    pub(crate) fn is_pre_dispatch(&self) -> bool {
        matches!(
            self,
            Self::InitFailed(_)
                | Self::UnsupportedProtocolVersion(_)
                | Self::UnsupportedExtension(_)
                | Self::InvalidInput(_)
                | Self::NonCanonicalPath { .. }
                | Self::DifferentParentDirectory { .. }
                | Self::SessionClosed(_)
                | Self::Timeout(_)
        )
    }

    /// Indicates whether a mutation request was dispatched across the wire without receiving
    /// a trustworthy OK acknowledgement, making its server-side execution status indeterminate.
    pub(crate) fn is_indeterminate(&self) -> bool {
        matches!(self, Self::Indeterminate { .. })
    }
}

// ============================================================================
// Framing Guard Stream
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameReadPhase {
    /// Reading the 4-byte big-endian frame length prefix from the underlying stream.
    ReadingHeader,
    /// Emitting the validated 4-byte header to the reader.
    EmittingHeader,
    /// Reading/forwarding the body bytes of the current frame up to `body_remaining`.
    ReadingBody,
    /// Terminal error occurred. First poll returns an error; subsequent polls return EOF (0 bytes)
    /// so the russh-sftp reader task sees `UnexpectedEof` and terminates cleanly instead of spinning.
    TerminalError,
    /// Clean EOF reached between frames.
    Eof,
}

/// A frame-aware wrapper around an `AsyncRead + AsyncWrite` stream that bounds SFTP frame lengths
/// before the underlying library allocates memory.
pub(crate) struct FramedStream<S> {
    inner: S,
    max_frame_len: u32,
    phase: FrameReadPhase,
    header_buf: [u8; 4],
    header_filled: usize,
    header_offset: usize,
    body_remaining: u32,
    terminal_error: Option<FramingError>,
    error_reported: bool,
}

impl<S> fmt::Debug for FramedStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedStream")
            .field("max_frame_len", &self.max_frame_len)
            .field("phase", &self.phase)
            .field("header_filled", &self.header_filled)
            .field("header_offset", &self.header_offset)
            .field("body_remaining", &self.body_remaining)
            .field("terminal_error", &self.terminal_error)
            .field("error_reported", &self.error_reported)
            .finish()
    }
}

impl<S> FramedStream<S> {
    /// Create a new framed stream wrapper with the default frame length ceiling (256 KiB).
    pub(crate) fn new(inner: S) -> Self {
        Self::with_max_frame_len(inner, DEFAULT_MAX_FRAME_LEN)
    }

    /// Create a new framed stream wrapper with an explicit frame length ceiling.
    pub(crate) fn with_max_frame_len(inner: S, max_frame_len: u32) -> Self {
        Self {
            inner,
            max_frame_len,
            phase: FrameReadPhase::ReadingHeader,
            header_buf: [0u8; 4],
            header_filled: 0,
            header_offset: 0,
            body_remaining: 0,
            terminal_error: None,
            error_reported: false,
        }
    }

    /// Retrieve any terminal framing error that occurred.
    pub(crate) fn terminal_error(&self) -> Option<&FramingError> {
        self.terminal_error.as_ref()
    }

    /// Access the inner stream reference.
    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Access the inner stream mutable reference.
    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Consume the wrapper and return the inner stream.
    pub(crate) fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FramedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.phase {
                FrameReadPhase::TerminalError => {
                    if !this.error_reported {
                        this.error_reported = true;
                        let msg = match &this.terminal_error {
                            Some(err) => err.to_string(),
                            None => "terminal SFTP framing error".to_string(),
                        };
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            msg,
                        )));
                    } else {
                        // After the first error is delivered, subsequent polls return clean EOF (0 bytes).
                        // In russh-sftp, read_packet calls read_u32() which sees 0 bytes and returns UnexpectedEof,
                        // breaking the process_handler loop cleanly without busy-loop warning.
                        return Poll::Ready(Ok(()));
                    }
                }
                FrameReadPhase::Eof => {
                    return Poll::Ready(Ok(()));
                }
                FrameReadPhase::ReadingHeader => {
                    while this.header_filled < 4 {
                        let mut temp = [0u8; 4];
                        let mut chunk = ReadBuf::new(&mut temp[..4 - this.header_filled]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut chunk) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => {
                                this.terminal_error = Some(FramingError::Io(e.to_string()));
                                this.phase = FrameReadPhase::TerminalError;
                                this.error_reported = true;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(())) => {
                                let n = chunk.filled().len();
                                if n == 0 {
                                    if this.header_filled == 0 {
                                        // Clean EOF at frame boundary
                                        this.phase = FrameReadPhase::Eof;
                                        return Poll::Ready(Ok(()));
                                    } else {
                                        // Truncated header prefix
                                        this.terminal_error = Some(FramingError::TruncatedHeader {
                                            expected: 4,
                                            received: this.header_filled,
                                        });
                                        this.phase = FrameReadPhase::TerminalError;
                                        break;
                                    }
                                }
                                this.header_buf[this.header_filled..this.header_filled + n]
                                    .copy_from_slice(chunk.filled());
                                this.header_filled += n;
                            }
                        }
                    }

                    if this.phase == FrameReadPhase::TerminalError {
                        continue;
                    }

                    // 4 bytes acquired; validate length prefix
                    let frame_len = u32::from_be_bytes(this.header_buf);
                    if frame_len == 0 {
                        this.terminal_error = Some(FramingError::ZeroLengthFrame);
                        this.phase = FrameReadPhase::TerminalError;
                        continue;
                    }
                    if frame_len > this.max_frame_len {
                        this.terminal_error = Some(FramingError::FrameTooLarge {
                            length: frame_len,
                            max: this.max_frame_len,
                        });
                        this.phase = FrameReadPhase::TerminalError;
                        continue;
                    }

                    // Header is valid; transition to emit it
                    this.phase = FrameReadPhase::EmittingHeader;
                    this.header_offset = 0;
                    this.body_remaining = frame_len;
                }
                FrameReadPhase::EmittingHeader => {
                    let to_emit = std::cmp::min(4 - this.header_offset, buf.remaining());
                    buf.put_slice(
                        &this.header_buf[this.header_offset..this.header_offset + to_emit],
                    );
                    this.header_offset += to_emit;
                    if this.header_offset == 4 {
                        this.phase = FrameReadPhase::ReadingBody;
                    }
                    return Poll::Ready(Ok(()));
                }
                FrameReadPhase::ReadingBody => {
                    if this.body_remaining == 0 {
                        // Body complete; expect next header
                        this.phase = FrameReadPhase::ReadingHeader;
                        this.header_filled = 0;
                        continue;
                    }

                    // Bound inner read so it never bleeds past this frame's body into next header
                    let max_to_read = std::cmp::min(buf.remaining(), this.body_remaining as usize);
                    let unfilled = buf.initialize_unfilled();
                    let slice = &mut unfilled[..max_to_read];
                    let mut bounded_buf = ReadBuf::new(slice);

                    match Pin::new(&mut this.inner).poll_read(cx, &mut bounded_buf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => {
                            this.terminal_error = Some(FramingError::Io(e.to_string()));
                            this.phase = FrameReadPhase::TerminalError;
                            this.error_reported = true;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = bounded_buf.filled().len();
                            if n == 0 {
                                // EOF while body was still expected
                                this.terminal_error = Some(FramingError::TruncatedBody {
                                    expected: this.body_remaining,
                                    remaining: this.body_remaining,
                                });
                                this.phase = FrameReadPhase::TerminalError;
                                continue;
                            }
                            buf.advance(n);
                            this.body_remaining -= n as u32;
                            if this.body_remaining == 0 {
                                this.phase = FrameReadPhase::ReadingHeader;
                                this.header_filled = 0;
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FramedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// Capabilities & State
// ============================================================================

/// Negotiated extension capabilities from SFTP version exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SftpAtomicCapabilities {
    /// True if server advertised `posix-rename@openssh.com` with exact version ASCII "1".
    pub(crate) posix_rename_v1: bool,
    /// True if server advertised `fsync@openssh.com` with exact version ASCII "1".
    pub(crate) fsync_v1: bool,
}

/// Lifecycle state for single-flight control operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdapterLifecycleState {
    /// Ready to accept a single-flight operation.
    Ready,
    /// An operation is currently dispatched across the wire.
    InFlight,
    /// Permanently poisoned by an interrupted operation, timeout, or indeterminate response.
    Poisoned,
    /// Locally closed.
    Closed,
}

// ============================================================================
// In-Flight Drop Guard
// ============================================================================

/// Guard that permanently poisons and closes the raw session if the operation future
/// is dropped (cancelled, timed out, or panicked) before clean protocol completion.
struct InFlightGuard<'a> {
    state: &'a mut AdapterLifecycleState,
    raw: &'a RawSftpSession,
    completed_cleanly: bool,
}

impl<'a> Drop for InFlightGuard<'a> {
    fn drop(&mut self) {
        if !self.completed_cleanly {
            *self.state = AdapterLifecycleState::Poisoned;
            let _ = self.raw.close_session();
        }
    }
}

// ============================================================================
// Atomic SFTP Adapter
// ============================================================================

/// Internal atomic SFTP protocol adapter over an already-owned generic async stream.
pub(crate) struct SftpAtomicAdapter {
    raw: RawSftpSession,
    capabilities: SftpAtomicCapabilities,
    timeout: Duration,
    state: AdapterLifecycleState,
}

impl fmt::Debug for SftpAtomicAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpAtomicAdapter")
            .field("capabilities", &self.capabilities)
            .field("timeout", &self.timeout)
            .field("state", &self.state)
            .finish()
    }
}

impl SftpAtomicAdapter {
    /// Initialize the adapter over an owned async stream with default frame limit and timeout.
    pub(crate) async fn connect<S>(stream: S) -> Result<Self, SftpAtomicError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_with_config(stream, DEFAULT_MAX_FRAME_LEN, DEFAULT_CONTROL_TIMEOUT).await
    }

    /// Initialize the adapter over an owned async stream with validated custom frame limit and timeout.
    ///
    /// # Parameter Limits
    /// - `max_frame_len`: Must be positive and at most `DEFAULT_MAX_FRAME_LEN` (256 KiB).
    /// - `timeout`: Must be positive and at most `DEFAULT_CONTROL_TIMEOUT` (15s).
    ///
    /// Invalid configuration is rejected immediately before reading/writing the stream
    /// or initializing the underlying SFTP session.
    pub(crate) async fn connect_with_config<S>(
        stream: S,
        max_frame_len: u32,
        timeout: Duration,
    ) -> Result<Self, SftpAtomicError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Parameter validation before touching stream or creating session
        if max_frame_len == 0 || max_frame_len > DEFAULT_MAX_FRAME_LEN {
            return Err(SftpAtomicError::InvalidInput(format!(
                "max_frame_len must be positive and at most {} bytes (got {})",
                DEFAULT_MAX_FRAME_LEN, max_frame_len
            )));
        }

        if timeout.is_zero() || timeout > DEFAULT_CONTROL_TIMEOUT {
            return Err(SftpAtomicError::InvalidInput(format!(
                "control timeout must be positive and at most {:?} (got {:?})",
                DEFAULT_CONTROL_TIMEOUT, timeout
            )));
        }

        let framed = FramedStream::with_max_frame_len(stream, max_frame_len);
        let cfg = Config {
            request_timeout_secs: timeout.as_secs().max(1),
            ..Config::default()
        };
        let raw = RawSftpSession::new_with_config(framed, cfg);

        // Perform init within timeout
        let init_result = tokio::time::timeout(timeout, raw.init()).await;
        let version: Version = match init_result {
            Err(_) => {
                let _ = raw.close_session();
                return Err(SftpAtomicError::Timeout(
                    "timeout waiting for SFTP init version exchange".to_string(),
                ));
            }
            Ok(Err(e)) => {
                let _ = raw.close_session();
                return Err(SftpAtomicError::InitFailed(format!("SFTP init error: {e}")));
            }
            Ok(Ok(v)) => v,
        };

        if version.version != EXPECTED_SFTP_VERSION {
            let _ = raw.close_session();
            return Err(SftpAtomicError::UnsupportedProtocolVersion(version.version));
        }

        // Gate: exact ASCII version "1" required for extensions
        let posix_rename_v1 = version
            .extensions
            .get(EXT_POSIX_RENAME)
            .map(|val| val.as_str() == EXT_VERSION_1)
            .unwrap_or(false);

        let fsync_v1 = version
            .extensions
            .get(EXT_FSYNC)
            .map(|val| val.as_str() == EXT_VERSION_1)
            .unwrap_or(false);

        let capabilities = SftpAtomicCapabilities {
            posix_rename_v1,
            fsync_v1,
        };

        Ok(Self {
            raw,
            capabilities,
            timeout,
            state: AdapterLifecycleState::Ready,
        })
    }

    /// Current lifecycle state of the adapter.
    pub(crate) fn state(&self) -> AdapterLifecycleState {
        self.state
    }

    /// Negotiated extension capabilities.
    pub(crate) fn capabilities(&self) -> &SftpAtomicCapabilities {
        &self.capabilities
    }

    /// Atomically rename `oldpath` to `newpath` using `posix-rename@openssh.com`.
    ///
    /// # Single-Flight & Lifecycle Guarantees
    /// - Requires `&mut self` ensuring single-flight dispatch statically.
    /// - Rejects calls pre-dispatch if the adapter has been poisoned or closed.
    /// - If the future is dropped/cancelled in-flight, or if an indeterminate error/timeout occurs,
    ///   the adapter is permanently poisoned and the underlying raw channel is closed immediately.
    ///
    /// # Validation Rules
    /// - `posix-rename@openssh.com` version 1 must be negotiated; otherwise refused pre-dispatch.
    /// - Both paths must be canonical, non-root, absolute Unix paths (`canonicalize_remote_path(p) == p`).
    /// - Both paths must reside in the exact same parent directory (`old_parent == new_parent`).
    /// - Path lengths must not exceed 4096 bytes and must contain no NUL or ASCII control characters.
    /// - If any verification fails, no packet is sent across the wire.
    pub(crate) async fn posix_rename(
        &mut self,
        oldpath: &str,
        newpath: &str,
    ) -> Result<(), SftpAtomicError> {
        // Lifecycle gate: refuse pre-dispatch if poisoned or closed
        if self.state != AdapterLifecycleState::Ready {
            return Err(SftpAtomicError::SessionClosed(format!(
                "adapter cannot dispatch posix_rename in {:?} state",
                self.state
            )));
        }

        // Gate: capability check
        if !self.capabilities.posix_rename_v1 {
            return Err(SftpAtomicError::UnsupportedExtension(
                "posix-rename@openssh.com version 1 is not supported by the remote peer"
                    .to_string(),
            ));
        }

        // Validate paths without silent modification
        Self::validate_path(oldpath)?;
        Self::validate_path(newpath)?;

        // Same-parent directory rule
        let (old_parent, _) = split_unix_parent_filename(oldpath)
            .map_err(|e| SftpAtomicError::InvalidInput(format!("invalid oldpath parent: {e}")))?;
        let (new_parent, _) = split_unix_parent_filename(newpath)
            .map_err(|e| SftpAtomicError::InvalidInput(format!("invalid newpath parent: {e}")))?;

        if old_parent != new_parent {
            return Err(SftpAtomicError::DifferentParentDirectory {
                old_parent,
                new_parent,
            });
        }

        // Encode SSH strings with checked byte-length u32 arithmetic
        let old_bytes = oldpath.as_bytes();
        let new_bytes = newpath.as_bytes();

        let old_len_u32 = u32::try_from(old_bytes.len())
            .map_err(|_| SftpAtomicError::InvalidInput("oldpath length overflow".to_string()))?;
        let new_len_u32 = u32::try_from(new_bytes.len())
            .map_err(|_| SftpAtomicError::InvalidInput("newpath length overflow".to_string()))?;

        let total_payload_len = old_len_u32
            .checked_add(new_len_u32)
            .and_then(|sum| sum.checked_add(8))
            .ok_or_else(|| {
                SftpAtomicError::InvalidInput("posix-rename payload length overflow".to_string())
            })?;

        let mut payload = Vec::with_capacity(total_payload_len as usize);
        payload.extend_from_slice(&old_len_u32.to_be_bytes());
        payload.extend_from_slice(old_bytes);
        payload.extend_from_slice(&new_len_u32.to_be_bytes());
        payload.extend_from_slice(new_bytes);

        // Transition to InFlight and arm drop guard
        self.state = AdapterLifecycleState::InFlight;
        let mut guard = InFlightGuard {
            state: &mut self.state,
            raw: &self.raw,
            completed_cleanly: false,
        };

        // Dispatch request with finite timeout
        let dispatch_result =
            tokio::time::timeout(self.timeout, guard.raw.extended(EXT_POSIX_RENAME, payload)).await;

        match dispatch_result {
            Err(_) => {
                // Timeout: guard will drop armed (setting Poisoned and closing raw channel)
                Err(SftpAtomicError::Indeterminate {
                    reason: format!(
                        "timed out after {:?} waiting for posix-rename confirmation",
                        self.timeout
                    ),
                    source: None,
                })
            }
            Ok(Err(raw_err)) => match raw_err {
                russh_sftp::client::error::Error::Status(status) => {
                    guard.completed_cleanly = true;
                    *guard.state = AdapterLifecycleState::Ready;
                    if status.status_code == StatusCode::Ok {
                        Ok(())
                    } else {
                        Err(SftpAtomicError::RemoteRefusal {
                            code: status.status_code,
                            message: status.error_message,
                        })
                    }
                }
                other => {
                    // Indeterminate raw error: guard drops armed
                    Err(SftpAtomicError::Indeterminate {
                        reason: format!("underlying error during posix-rename: {other}"),
                        source: Some(Box::new(other)),
                    })
                }
            },
            Ok(Ok(packet)) => match packet {
                Packet::Status(status) => {
                    guard.completed_cleanly = true;
                    *guard.state = AdapterLifecycleState::Ready;
                    if status.status_code == StatusCode::Ok {
                        Ok(())
                    } else {
                        Err(SftpAtomicError::RemoteRefusal {
                            code: status.status_code,
                            message: status.error_message,
                        })
                    }
                }
                other => {
                    // Unexpected packet: indeterminate, guard drops armed
                    Err(SftpAtomicError::Indeterminate {
                        reason: format!("unexpected packet response {:?} to posix-rename", other),
                        source: None,
                    })
                }
            },
        }
    }

    /// Fsync an open file handle using `fsync@openssh.com`.
    ///
    /// # Single-Flight & Lifecycle Guarantees
    /// - Requires `&mut self` ensuring single-flight dispatch statically.
    /// - Rejects calls pre-dispatch if the adapter has been poisoned or closed.
    /// - If the future is dropped/cancelled in-flight, or if an indeterminate error/timeout occurs,
    ///   the adapter is permanently poisoned and the underlying raw channel is closed immediately.
    ///
    /// # Validation Rules
    /// - `fsync@openssh.com` version 1 must be negotiated; otherwise refused pre-dispatch.
    /// - `handle` is an opaque binary/string token; it is NOT checked with path normalization.
    /// - `handle` must be non-empty and bounded by `MAX_HANDLE_BYTES` (256 bytes).
    pub(crate) async fn fsync(&mut self, handle: &str) -> Result<(), SftpAtomicError> {
        // Lifecycle gate: refuse pre-dispatch if poisoned or closed
        if self.state != AdapterLifecycleState::Ready {
            return Err(SftpAtomicError::SessionClosed(format!(
                "adapter cannot dispatch fsync in {:?} state",
                self.state
            )));
        }

        // Gate: capability check
        if !self.capabilities.fsync_v1 {
            return Err(SftpAtomicError::UnsupportedExtension(
                "fsync@openssh.com version 1 is not supported by the remote peer".to_string(),
            ));
        }

        // Bounded opaque handle validation (no path normalization)
        if handle.is_empty() {
            return Err(SftpAtomicError::InvalidInput(
                "opaque handle cannot be empty".to_string(),
            ));
        }
        if handle.len() > MAX_HANDLE_BYTES {
            return Err(SftpAtomicError::InvalidInput(format!(
                "opaque handle length {} exceeds maximum {}",
                handle.len(),
                MAX_HANDLE_BYTES
            )));
        }

        // Transition to InFlight and arm drop guard
        self.state = AdapterLifecycleState::InFlight;
        let mut guard = InFlightGuard {
            state: &mut self.state,
            raw: &self.raw,
            completed_cleanly: false,
        };

        let dispatch_result =
            tokio::time::timeout(self.timeout, guard.raw.fsync(handle.to_string())).await;

        match dispatch_result {
            Err(_) => {
                // Timeout: guard will drop armed
                Err(SftpAtomicError::Indeterminate {
                    reason: format!(
                        "timed out after {:?} waiting for fsync confirmation",
                        self.timeout
                    ),
                    source: None,
                })
            }
            Ok(Err(raw_err)) => match raw_err {
                russh_sftp::client::error::Error::Status(status) => {
                    guard.completed_cleanly = true;
                    *guard.state = AdapterLifecycleState::Ready;
                    if status.status_code == StatusCode::Ok {
                        Ok(())
                    } else {
                        Err(SftpAtomicError::RemoteRefusal {
                            code: status.status_code,
                            message: status.error_message,
                        })
                    }
                }
                other => {
                    // Indeterminate raw error: guard drops armed
                    Err(SftpAtomicError::Indeterminate {
                        reason: format!("underlying error during fsync: {other}"),
                        source: Some(Box::new(other)),
                    })
                }
            },
            Ok(Ok(status)) => {
                guard.completed_cleanly = true;
                *guard.state = AdapterLifecycleState::Ready;
                if status.status_code == StatusCode::Ok {
                    Ok(())
                } else {
                    Err(SftpAtomicError::RemoteRefusal {
                        code: status.status_code,
                        message: status.error_message,
                    })
                }
            }
        }
    }

    /// Initiates local shutdown of the underlying SFTP channel by closing the local transmit queue.
    ///
    /// This signals local EOF to the remote peer and triggers shutdown of the background reader/writer.
    /// Note that this performs local channel closure; it does not perform or wait for an explicit
    /// joined or acknowledged remote close confirmation from the peer across the network.
    pub(crate) async fn close(mut self) -> Result<(), SftpAtomicError> {
        self.state = AdapterLifecycleState::Closed;
        self.raw.close_session().map_err(|e| {
            SftpAtomicError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))
        })
    }

    /// Path validation helper that enforces canonical form without silent replacement.
    fn validate_path(path: &str) -> Result<(), SftpAtomicError> {
        let canonical = canonicalize_remote_path(path).map_err(|e| {
            SftpAtomicError::InvalidInput(format!("path canonicalization error: {e}"))
        })?;

        if path != canonical {
            return Err(SftpAtomicError::NonCanonicalPath {
                path: path.to_string(),
                canonical,
            });
        }

        if canonical == "/" {
            return Err(SftpAtomicError::InvalidInput(
                "root path '/' is not allowed as a rename source or target".to_string(),
            ));
        }

        if path.len() > MAX_PATH_BYTES {
            return Err(SftpAtomicError::InvalidInput(format!(
                "path length {} exceeds maximum {}",
                path.len(),
                MAX_PATH_BYTES
            )));
        }

        Ok(())
    }
}

impl Drop for SftpAtomicAdapter {
    fn drop(&mut self) {
        self.state = AdapterLifecycleState::Closed;
        let _ = self.raw.close_session();
    }
}

// ============================================================================
// Unit & Integration Tests (Offline tokio duplex peer only)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures_util::FutureExt;
    use russh_sftp::protocol::{Packet, Status, StatusCode, Version};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ------------------------------------------------------------------------
    // Deterministic Scoped Test Harness & Mock Instruments
    // ------------------------------------------------------------------------

    /// Owned scope handle for background tasks (peers or writers) ensuring
    /// guaranteed bounded cleanup and panic propagation.
    struct TaskScope {
        handle: Option<tokio::task::JoinHandle<()>>,
    }

    impl TaskScope {
        fn spawn<F>(fut: F) -> Self
        where
            F: std::future::Future<Output = ()> + Send + 'static,
        {
            Self {
                handle: Some(tokio::spawn(fut)),
            }
        }

        async fn wait_bounded(mut self, timeout: Duration) {
            if let Some(mut handle) = self.handle.take() {
                let res = tokio::time::timeout(timeout, &mut handle).await;
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(join_err)) => {
                        if join_err.is_panic() {
                            std::panic::resume_unwind(join_err.into_panic());
                        } else {
                            panic!("scoped background task error: {join_err}");
                        }
                    }
                    Err(_) => {
                        handle.abort();
                        let _ = handle.await;
                        panic!(
                            "scoped background task exceeded deadline {timeout:?} and was aborted"
                        );
                    }
                }
            }
        }
    }

    impl Drop for TaskScope {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.as_ref() {
                handle.abort();
            }
        }
    }

    /// Single in-module bounded test harness used by peer-based tests.
    /// Captures client errors/panics, closes/drops the client adapter/stream,
    /// enforces a bounded deadline on peer completion, and propagates client/peer failures.
    async fn run_scoped_peer_test<P, C, FutP, FutC, R>(peer_fn: P, client_fn: C) -> R
    where
        P: FnOnce(tokio::io::DuplexStream) -> FutP + Send + 'static,
        FutP: std::future::Future<Output = ()> + Send + 'static,
        C: FnOnce(tokio::io::DuplexStream) -> FutC,
        FutC: std::future::Future<Output = R>,
    {
        run_scoped_peer_test_with_timeout(
            peer_fn,
            client_fn,
            Duration::from_secs(20),
            Duration::from_secs(5),
        )
        .await
    }

    /// Bounded test harness with customizable client and peer scope budgets.
    async fn run_scoped_peer_test_with_timeout<P, C, FutP, FutC, R>(
        peer_fn: P,
        client_fn: C,
        client_timeout: Duration,
        peer_timeout: Duration,
    ) -> R
    where
        P: FnOnce(tokio::io::DuplexStream) -> FutP + Send + 'static,
        FutP: std::future::Future<Output = ()> + Send + 'static,
        C: FnOnce(tokio::io::DuplexStream) -> FutC,
        FutC: std::future::Future<Output = R>,
    {
        let (client_stream, server_stream) = tokio::io::duplex(65536);
        let mut peer_handle = tokio::spawn(async move {
            peer_fn(server_stream).await;
        });

        // 1. Run client with finite deadline and catch_unwind.
        // Dropping client_fut on timeout or panic ensures client_stream and client adapter are dropped.
        let client_res = {
            let client_fut = std::panic::AssertUnwindSafe(client_fn(client_stream)).catch_unwind();
            tokio::time::timeout(client_timeout, client_fut).await
        };

        // 2. Always close/abort-and-AWAIT the owned peer BEFORE propagating client/peer failure.
        let peer_res = tokio::time::timeout(peer_timeout, &mut peer_handle).await;
        let peer_err: Option<String> = match peer_res {
            Ok(Ok(())) => None,
            Ok(Err(join_err)) => {
                if join_err.is_panic() {
                    std::panic::resume_unwind(join_err.into_panic());
                } else {
                    Some(format!("peer task JoinError: {join_err}"))
                }
            }
            Err(_) => {
                peer_handle.abort();
                let _ = peer_handle.await;
                Some(format!(
                    "peer task did not finish within bounded {peer_timeout:?} deadline and was aborted"
                ))
            }
        };

        // 3. Propagate client/peer failure
        match client_res {
            Ok(Ok(val)) => {
                if let Some(err_msg) = peer_err {
                    panic!("{err_msg}");
                }
                val
            }
            Ok(Err(panic_payload)) => {
                std::panic::resume_unwind(panic_payload);
            }
            Err(_) => {
                panic!(
                    "client task did not finish within bounded {client_timeout:?} deadline (peer status: {:?})",
                    peer_err
                );
            }
        }
    }

    /// Instrumented stream that records polls across read, write, flush, and shutdown.
    #[derive(Clone, Default)]
    struct IoCounters {
        read_polls: Arc<AtomicUsize>,
        write_polls: Arc<AtomicUsize>,
        flush_polls: Arc<AtomicUsize>,
        shutdown_polls: Arc<AtomicUsize>,
    }

    impl IoCounters {
        fn total_calls(&self) -> usize {
            self.read_polls.load(Ordering::SeqCst)
                + self.write_polls.load(Ordering::SeqCst)
                + self.flush_polls.load(Ordering::SeqCst)
                + self.shutdown_polls.load(Ordering::SeqCst)
        }
    }

    struct InstrumentedStream {
        counters: IoCounters,
    }

    impl tokio::io::AsyncRead for InstrumentedStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.counters.read_polls.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncWrite for InstrumentedStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.counters.write_polls.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.counters.flush_polls.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.counters.shutdown_polls.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Counting stream that wraps an underlying AsyncRead/AsyncWrite stream
    /// and records actual bytes received and read polls.
    struct CountingClientStream<S> {
        inner: S,
        bytes_read: Arc<AtomicUsize>,
        read_polls: Arc<AtomicUsize>,
    }

    impl<S> CountingClientStream<S> {
        fn new(inner: S, bytes_read: Arc<AtomicUsize>, read_polls: Arc<AtomicUsize>) -> Self {
            Self {
                inner,
                bytes_read,
                read_polls,
            }
        }
    }

    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CountingClientStream<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let prev_len = buf.filled().len();
            self.read_polls.fetch_add(1, Ordering::SeqCst);
            let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            if let std::task::Poll::Ready(Ok(())) = &res {
                let newly_filled = buf.filled().len() - prev_len;
                self.bytes_read.fetch_add(newly_filled, Ordering::SeqCst);
            }
            res
        }
    }

    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CountingClientStream<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    // Helper: Build a wire-format SFTP packet: [u32 len, u8 type, payload...]
    fn build_wire_packet(packet_type: u8, payload: &[u8]) -> Vec<u8> {
        let len = (payload.len() + 1) as u32;
        let mut out = Vec::with_capacity(4 + 1 + payload.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.push(packet_type);
        out.extend_from_slice(payload);
        out
    }

    // Helper: Read a wire-format SFTP packet from stream
    async fn read_wire_packet<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
        Ok(body)
    }

    // Helper: Respond to SSH_FXP_INIT with SSH_FXP_VERSION
    async fn handle_init_handshake<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        version: u32,
        extensions: HashMap<String, String>,
    ) -> std::io::Result<()> {
        let init_packet = read_wire_packet(stream).await?;
        assert_eq!(init_packet[0], 1, "expected SSH_FXP_INIT");

        let ver = Version {
            version,
            extensions,
        };
        let packet_bytes: Bytes = Packet::Version(ver).try_into().expect("serialize version");
        stream.write_all(&packet_bytes).await?;
        stream.flush().await?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Configuration Boundary Tests
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_config_validation_rejects_invalid_limits_before_io() {
        // 1. max_frame_len == 0 rejected immediately with zero I/O calls
        let counters_zero = IoCounters::default();
        let stream_zero = InstrumentedStream {
            counters: counters_zero.clone(),
        };
        let res_zero =
            SftpAtomicAdapter::connect_with_config(stream_zero, 0, DEFAULT_CONTROL_TIMEOUT).await;
        assert!(matches!(res_zero, Err(SftpAtomicError::InvalidInput(_))));
        assert!(res_zero.unwrap_err().is_pre_dispatch());
        assert_eq!(
            counters_zero.total_calls(),
            0,
            "no I/O calls should be initiated when max_frame_len is 0"
        );

        // 2. max_frame_len > DEFAULT_MAX_FRAME_LEN rejected immediately with zero I/O calls
        let counters_over = IoCounters::default();
        let stream_over = InstrumentedStream {
            counters: counters_over.clone(),
        };
        let res_over = SftpAtomicAdapter::connect_with_config(
            stream_over,
            DEFAULT_MAX_FRAME_LEN + 1,
            DEFAULT_CONTROL_TIMEOUT,
        )
        .await;
        assert!(matches!(res_over, Err(SftpAtomicError::InvalidInput(_))));
        assert!(res_over.unwrap_err().is_pre_dispatch());
        assert_eq!(
            counters_over.total_calls(),
            0,
            "no I/O calls should be initiated when max_frame_len exceeds limit"
        );

        // 3. timeout == ZERO rejected immediately with zero I/O calls
        let counters_tz = IoCounters::default();
        let stream_tz = InstrumentedStream {
            counters: counters_tz.clone(),
        };
        let res_timeout_zero = SftpAtomicAdapter::connect_with_config(
            stream_tz,
            DEFAULT_MAX_FRAME_LEN,
            Duration::ZERO,
        )
        .await;
        assert!(matches!(
            res_timeout_zero,
            Err(SftpAtomicError::InvalidInput(_))
        ));
        assert!(res_timeout_zero.unwrap_err().is_pre_dispatch());
        assert_eq!(
            counters_tz.total_calls(),
            0,
            "no I/O calls should be initiated when timeout is ZERO"
        );

        // 4. timeout > DEFAULT_CONTROL_TIMEOUT rejected immediately with zero I/O calls
        let counters_to = IoCounters::default();
        let stream_to = InstrumentedStream {
            counters: counters_to.clone(),
        };
        let res_timeout_over = SftpAtomicAdapter::connect_with_config(
            stream_to,
            DEFAULT_MAX_FRAME_LEN,
            Duration::from_secs(16),
        )
        .await;
        assert!(matches!(
            res_timeout_over,
            Err(SftpAtomicError::InvalidInput(_))
        ));
        assert!(res_timeout_over.unwrap_err().is_pre_dispatch());
        assert_eq!(
            counters_to.total_calls(),
            0,
            "no I/O calls should be initiated when timeout exceeds limit"
        );
    }

    // ------------------------------------------------------------------------
    // Framing Guard Tests
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_framing_exact_ceiling_and_first_byte_above() {
        // Ceiling: 1024 bytes
        let max_frame = 1024u32;

        // Sub-case A: Exact ceiling (1024 bytes) accepted cleanly
        {
            let (mut client, server) = tokio::io::duplex(4096);
            let mut framed = FramedStream::with_max_frame_len(server, max_frame);

            client.write_all(&max_frame.to_be_bytes()).await.unwrap();
            let body = vec![42u8; max_frame as usize];
            client.write_all(&body).await.unwrap();
            client.flush().await.unwrap();

            let mut hdr = [0u8; 4];
            framed.read_exact(&mut hdr).await.unwrap();
            assert_eq!(u32::from_be_bytes(hdr), 1024);

            let mut body = vec![0u8; 1024];
            framed.read_exact(&mut body).await.unwrap();
            assert_eq!(body[0], 42);
            assert_eq!(body[1023], 42);
        }

        // Sub-case B: First byte above ceiling (1025 bytes) rejected before body read
        {
            let (mut client, server) = tokio::io::duplex(4096);
            let mut framed = FramedStream::with_max_frame_len(server, max_frame);

            let over = max_frame + 1;
            client.write_all(&over.to_be_bytes()).await.unwrap();
            // Send dummy body bytes that must NEVER be read
            client.write_all(&[99u8; 16]).await.unwrap();
            client.flush().await.unwrap();

            let mut read_buf = [0u8; 64];
            let res = framed.read(&mut read_buf).await;
            assert!(
                res.is_err(),
                "first byte above ceiling must return an error"
            );
            assert!(matches!(
                framed.terminal_error(),
                Some(FramingError::FrameTooLarge {
                    length: 1025,
                    max: 1024
                })
            ));

            // Truthful EOF on subsequent read
            let eof_res = framed.read(&mut read_buf).await.unwrap();
            assert_eq!(eof_res, 0, "subsequent read must return clean EOF");
        }
    }

    #[tokio::test]
    async fn test_framing_zero_length_frame_rejected_without_spinning() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut framed = FramedStream::with_max_frame_len(server, 256 * 1024);

        client.write_all(&[0, 0, 0, 0]).await.unwrap();

        let mut read_buf = [0u8; 64];
        let res = framed.read(&mut read_buf).await;
        assert!(res.is_err(), "zero-length frame must return an error");
        let err_str = res.unwrap_err().to_string();
        assert!(
            err_str.contains("zero-length"),
            "expected zero-length error: {err_str}"
        );

        let next_res = framed.read(&mut read_buf).await.unwrap();
        assert_eq!(next_res, 0, "subsequent read must return clean EOF");
        assert_eq!(
            framed.terminal_error(),
            Some(&FramingError::ZeroLengthFrame)
        );
    }

    #[tokio::test]
    async fn test_framing_truncated_header_fails_closed() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut framed = FramedStream::new(server);

        client.write_all(&[0, 1]).await.unwrap();
        drop(client);

        let mut read_buf = [0u8; 64];
        let res = framed.read(&mut read_buf).await;
        assert!(res.is_err(), "truncated header must return an error");
        assert!(matches!(
            framed.terminal_error(),
            Some(FramingError::TruncatedHeader {
                expected: 4,
                received: 2
            })
        ));

        let next_res = framed.read(&mut read_buf).await.unwrap();
        assert_eq!(next_res, 0);
    }

    #[tokio::test]
    async fn test_framing_truncated_body_fails_closed() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut framed = FramedStream::new(server);

        client.write_all(&(10u32).to_be_bytes()).await.unwrap();
        client.write_all(&[1, 2, 3]).await.unwrap();
        drop(client);

        let mut hdr_buf = [0u8; 4];
        framed.read_exact(&mut hdr_buf).await.unwrap();
        assert_eq!(u32::from_be_bytes(hdr_buf), 10);

        let mut body_buf = [0u8; 3];
        framed.read_exact(&mut body_buf).await.unwrap();
        assert_eq!(&body_buf, &[1, 2, 3]);

        let mut rem_buf = [0u8; 7];
        let res = framed.read(&mut rem_buf).await;
        assert!(res.is_err(), "truncated body must return an error");
        assert!(matches!(
            framed.terminal_error(),
            Some(FramingError::TruncatedBody {
                expected: 7,
                remaining: 7
            })
        ));

        let next_res = framed.read(&mut rem_buf).await.unwrap();
        assert_eq!(next_res, 0);
    }

    /// Instrumented stream that emits an I/O error on demand to verify truthful one-error-then-EOF.
    struct ErrorStream {
        fail_now: bool,
    }

    impl AsyncRead for ErrorStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.fail_now {
                self.fail_now = false;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "simulated reset",
                )))
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    impl AsyncWrite for ErrorStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn test_framing_io_error_one_terminal_error_then_eof() {
        let stream = ErrorStream { fail_now: true };
        let mut framed = FramedStream::new(stream);

        let mut buf = [0u8; 16];
        // Poll 1: must return the underlying I/O error
        let first_res = framed.read(&mut buf).await;
        assert!(first_res.is_err(), "first poll must return the I/O error");
        assert_eq!(
            first_res.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );

        // Poll 2: must immediately return clean EOF (0 bytes), fulfilling one-error-then-EOF
        let second_res = framed.read(&mut buf).await;
        assert!(second_res.is_ok(), "second poll must return clean EOF");
        assert_eq!(second_res.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_framing_multiple_frames_and_fragmented_delivery() {
        let (mut client, server) = tokio::io::duplex(1024);
        let mut framed = FramedStream::new(server);

        // Deliver frame 1 in fragmented pieces with tracked JoinHandle
        let writer = TaskScope::spawn(async move {
            // Frame 1: len = 3, payload = [10, 20, 30]
            client.write_all(&[0, 0]).await.unwrap();
            tokio::task::yield_now().await;
            client.write_all(&[0, 3, 10]).await.unwrap();
            tokio::task::yield_now().await;
            client.write_all(&[20, 30]).await.unwrap();

            // Frame 2: len = 2, payload = [40, 50]
            client.write_all(&(2u32).to_be_bytes()).await.unwrap();
            client.write_all(&[40, 50]).await.unwrap();
            client.flush().await.unwrap();
        });

        let client_res = tokio::time::timeout(
            Duration::from_secs(2),
            std::panic::AssertUnwindSafe(async {
                // Read Frame 1: 4 bytes header + 3 bytes body
                let mut f1_hdr = [0u8; 4];
                framed.read_exact(&mut f1_hdr).await.unwrap();
                assert_eq!(u32::from_be_bytes(f1_hdr), 3);
                let mut f1_body = [0u8; 3];
                framed.read_exact(&mut f1_body).await.unwrap();
                assert_eq!(&f1_body, &[10, 20, 30]);

                // Read Frame 2: 4 bytes header + 2 bytes body
                let mut f2_hdr = [0u8; 4];
                framed.read_exact(&mut f2_hdr).await.unwrap();
                assert_eq!(u32::from_be_bytes(f2_hdr), 2);
                let mut f2_body = [0u8; 2];
                framed.read_exact(&mut f2_body).await.unwrap();
                assert_eq!(&f2_body, &[40, 50]);
            })
            .catch_unwind(),
        )
        .await;

        // Guaranteed teardown of writer scope on success, assertion panic, or timeout
        let writer_res = std::panic::AssertUnwindSafe(writer.wait_bounded(Duration::from_secs(1)))
            .catch_unwind()
            .await;

        match client_res {
            Ok(Ok(())) => {
                if let Err(writer_panic) = writer_res {
                    std::panic::resume_unwind(writer_panic);
                }
            }
            Ok(Err(client_panic)) => {
                std::panic::resume_unwind(client_panic);
            }
            Err(_) => {
                panic!("client reading framed stream timed out");
            }
        }
    }

    // ------------------------------------------------------------------------
    // Integrated Adapter Init Mock Tests (Detecting Forbidden Body Reads)
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_adapter_init_zero_and_oversized_rejection_detects_no_body_reads() {
        // Sub-case 1: Zero-length frame rejected during init after reading exactly 4 header bytes
        {
            let bytes_read = Arc::new(AtomicUsize::new(0));
            let read_polls = Arc::new(AtomicUsize::new(0));
            let br_clone = Arc::clone(&bytes_read);
            let rp_clone = Arc::clone(&read_polls);

            run_scoped_peer_test_with_timeout(
                |mut server_stream| async move {
                    let _init = read_wire_packet(&mut server_stream).await.unwrap();
                    server_stream.write_all(&[0, 0, 0, 0]).await.unwrap();
                    server_stream.write_all(&[0xAA; 16]).await.unwrap();
                    server_stream.flush().await.unwrap();
                },
                move |client_stream| async move {
                    let counting_stream =
                        CountingClientStream::new(client_stream, br_clone, rp_clone);
                    let res = SftpAtomicAdapter::connect_with_config(
                        counting_stream,
                        DEFAULT_MAX_FRAME_LEN,
                        Duration::from_millis(200),
                    )
                    .await;
                    assert!(res.is_err(), "zero-length frame on init must fail");
                    let err = res.unwrap_err();
                    assert!(err.is_pre_dispatch());
                },
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .await;

            assert_eq!(
                bytes_read.load(Ordering::SeqCst),
                4,
                "zero-length prefix must be rejected after 4 header bytes with zero body read"
            );
            assert!(read_polls.load(Ordering::SeqCst) > 0);
        }

        // Sub-case 2: Oversized frame on init rejected after reading exactly 4 header bytes
        {
            let bytes_read = Arc::new(AtomicUsize::new(0));
            let read_polls = Arc::new(AtomicUsize::new(0));
            let br_clone = Arc::clone(&bytes_read);
            let rp_clone = Arc::clone(&read_polls);

            run_scoped_peer_test_with_timeout(
                |mut server_stream| async move {
                    let _init = read_wire_packet(&mut server_stream).await.unwrap();
                    let over = DEFAULT_MAX_FRAME_LEN + 1024;
                    server_stream.write_all(&over.to_be_bytes()).await.unwrap();
                    server_stream.write_all(&[0xEE; 32]).await.unwrap();
                    server_stream.flush().await.unwrap();
                },
                move |client_stream| async move {
                    let counting_stream =
                        CountingClientStream::new(client_stream, br_clone, rp_clone);
                    let res = SftpAtomicAdapter::connect_with_config(
                        counting_stream,
                        DEFAULT_MAX_FRAME_LEN,
                        Duration::from_millis(200),
                    )
                    .await;
                    assert!(res.is_err(), "oversized frame on init must fail");
                    let err = res.unwrap_err();
                    assert!(err.is_pre_dispatch());
                },
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .await;

            assert_eq!(
                bytes_read.load(Ordering::SeqCst),
                4,
                "oversized prefix must be rejected after 4 header bytes with zero body read"
            );
            assert!(read_polls.load(Ordering::SeqCst) > 0);
        }
    }

    // ------------------------------------------------------------------------
    // Capability Negotiation Tests
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_init_success_both_extensions_v1() {
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                ext.insert(EXT_FSYNC.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();
            },
            |client_stream| async move {
                let adapter = SftpAtomicAdapter::connect(client_stream)
                    .await
                    .expect("init must succeed");
                assert_eq!(
                    adapter.capabilities(),
                    &SftpAtomicCapabilities {
                        posix_rename_v1: true,
                        fsync_v1: true,
                    }
                );
                assert_eq!(adapter.state(), AdapterLifecycleState::Ready);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_init_extension_gates_independent_posix_only() {
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                // fsync is absent
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream)
                    .await
                    .expect("init must succeed");
                assert!(adapter.capabilities().posix_rename_v1);
                assert!(!adapter.capabilities().fsync_v1);

                // fsync must be refused pre-dispatch
                let fsync_res = adapter.fsync("h1").await;
                assert!(matches!(
                    fsync_res,
                    Err(SftpAtomicError::UnsupportedExtension(_))
                ));
                assert!(fsync_res.unwrap_err().is_pre_dispatch());
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_init_extension_gates_independent_fsync_only() {
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_FSYNC.to_string(), "1".to_string());
                // posix-rename is absent
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream)
                    .await
                    .expect("init must succeed");
                assert!(!adapter.capabilities().posix_rename_v1);
                assert!(adapter.capabilities().fsync_v1);

                // posix_rename must be refused pre-dispatch
                let rename_res = adapter.posix_rename("/var/old", "/var/new").await;
                assert!(matches!(
                    rename_res,
                    Err(SftpAtomicError::UnsupportedExtension(_))
                ));
                assert!(rename_res.unwrap_err().is_pre_dispatch());
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_init_extension_gates_unknown_versions() {
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "2".to_string());
                ext.insert(EXT_FSYNC.to_string(), "unsupported".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream)
                    .await
                    .expect("init must succeed");
                assert!(!adapter.capabilities().posix_rename_v1);
                assert!(!adapter.capabilities().fsync_v1);

                assert!(adapter
                    .posix_rename("/a/b", "/a/c")
                    .await
                    .unwrap_err()
                    .is_pre_dispatch());
                assert!(adapter.fsync("h").await.unwrap_err().is_pre_dispatch());
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_init_rejects_unsupported_protocol_version() {
        run_scoped_peer_test(
            |mut server_stream| async move {
                handle_init_handshake(&mut server_stream, 2, HashMap::new())
                    .await
                    .unwrap();
            },
            |client_stream| async move {
                let adapter_res = SftpAtomicAdapter::connect(client_stream).await;
                match adapter_res {
                    Err(SftpAtomicError::UnsupportedProtocolVersion(v)) => assert_eq!(v, 2),
                    Err(e) => panic!("expected UnsupportedProtocolVersion(2), got {e:?}"),
                    Ok(_) => {
                        panic!("expected UnsupportedProtocolVersion(2), but connect succeeded")
                    }
                }
            },
        )
        .await;
    }

    // ------------------------------------------------------------------------
    // Zero-Mutation Proof with Stage Coordination
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_unsupported_extensions_send_zero_mutation_packets_stage_coordinated() {
        let (stage_tx, stage_rx) = tokio::sync::oneshot::channel::<()>();

        run_scoped_peer_test(
            |mut server_stream| async move {
                handle_init_handshake(&mut server_stream, 3, HashMap::new())
                    .await
                    .unwrap();

                // Wait for client to complete all operations under test
                stage_rx.await.expect("client stage must complete cleanly");

                // Drain stream to EOF and collect all observed bytes
                let mut observed_bytes = Vec::new();
                let mut drain_buf = [0u8; 256];
                loop {
                    match tokio::time::timeout(
                        Duration::from_secs(1),
                        server_stream.read(&mut drain_buf),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break, // Clean EOF
                        Ok(Ok(n)) => observed_bytes.extend_from_slice(&drain_buf[..n]),
                        Ok(Err(e)) => panic!("unexpected IO error draining stream: {e}"),
                        Err(_) => panic!("timeout waiting for stream EOF after client completion"),
                    }
                }

                assert!(
                    observed_bytes.is_empty(),
                    "server observed unexpected bytes after handshake: {:?}",
                    observed_bytes
                );
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();

                let rename_res = adapter
                    .posix_rename("/var/data/old.txt", "/var/data/new.txt")
                    .await;
                assert!(rename_res.is_err());
                assert!(rename_res.unwrap_err().is_pre_dispatch());

                let fsync_res = adapter.fsync("h1").await;
                assert!(fsync_res.is_err());
                assert!(fsync_res.unwrap_err().is_pre_dispatch());

                // Signal completion to peer and drop adapter
                stage_tx.send(()).unwrap();
                drop(adapter);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_posix_rename_pre_dispatch_path_validation_zero_packets_stage_coordinated() {
        let (stage_tx, stage_rx) = tokio::sync::oneshot::channel::<()>();

        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();

                stage_rx.await.expect("client stage must complete cleanly");

                let mut observed_bytes = Vec::new();
                let mut drain_buf = [0u8; 256];
                loop {
                    match tokio::time::timeout(
                        Duration::from_secs(1),
                        server_stream.read(&mut drain_buf),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => observed_bytes.extend_from_slice(&drain_buf[..n]),
                        Ok(Err(e)) => panic!("unexpected IO error draining stream: {e}"),
                        Err(_) => panic!("timeout waiting for stream EOF after client completion"),
                    }
                }

                assert!(
                    observed_bytes.is_empty(),
                    "server observed unexpected bytes for pre-dispatch failures: {:?}",
                    observed_bytes
                );
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();

                // 1. Relative path
                assert!(adapter
                    .posix_rename("rel/path", "/var/new")
                    .await
                    .unwrap_err()
                    .is_pre_dispatch());
                // 2. Root path
                assert!(adapter
                    .posix_rename("/", "/new")
                    .await
                    .unwrap_err()
                    .is_pre_dispatch());
                // 3. Different parents
                match adapter
                    .posix_rename("/dirA/file.txt", "/dirB/file.txt")
                    .await
                {
                    Err(SftpAtomicError::DifferentParentDirectory {
                        old_parent,
                        new_parent,
                    }) => {
                        assert_eq!(old_parent, "/dirA");
                        assert_eq!(new_parent, "/dirB");
                    }
                    other => panic!("expected DifferentParentDirectory, got {other:?}"),
                }
                // 4. Non-canonical path with redundant slashes
                match adapter
                    .posix_rename("/var//data/file.txt", "/var/data/file2.txt")
                    .await
                {
                    Err(SftpAtomicError::NonCanonicalPath { path, canonical }) => {
                        assert_eq!(path, "/var//data/file.txt");
                        assert_eq!(canonical, "/var/data/file.txt");
                    }
                    other => panic!("expected NonCanonicalPath, got {other:?}"),
                }
                // 5. Path with dot component
                assert!(adapter
                    .posix_rename("/var/data/./file.txt", "/var/data/file2.txt")
                    .await
                    .unwrap_err()
                    .is_pre_dispatch());
                // 6. Path with traversal '..'
                assert!(adapter
                    .posix_rename("/var/../etc/file.txt", "/var/file.txt")
                    .await
                    .unwrap_err()
                    .is_pre_dispatch());
                // 7. Path containing NUL byte
                assert!(adapter
                    .posix_rename("/var/data/\0file.txt", "/var/data/file.txt")
                    .await
                    .unwrap_err()
                    .is_pre_dispatch());
                // 8. Oversized path (> 4096 bytes)
                let overlong = format!("/{}", "a".repeat(4096));
                assert!(adapter
                    .posix_rename(&overlong, "/a")
                    .await
                    .unwrap_err()
                    .is_pre_dispatch());

                stage_tx.send(()).unwrap();
                drop(adapter);
            },
        )
        .await;
    }

    // ------------------------------------------------------------------------
    // Wire Encoding & Result Classification Tests
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_posix_rename_wire_packet_encoding_normal_and_unicode() {
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();

                // Expect Request 1: Normal paths
                let pkt1 = read_wire_packet(&mut server_stream).await.unwrap();
                assert_eq!(pkt1[0], 200, "expected SSH_FXP_EXTENDED (200)");
                let req_id1 = u32::from_be_bytes(pkt1[1..5].try_into().unwrap());

                let req_len1 = u32::from_be_bytes(pkt1[5..9].try_into().unwrap()) as usize;
                let req_name1 = std::str::from_utf8(&pkt1[9..9 + req_len1]).unwrap();
                assert_eq!(req_name1, EXT_POSIX_RENAME);

                let mut cur = &pkt1[9 + req_len1..];
                let old_len1 = u32::from_be_bytes(cur[..4].try_into().unwrap()) as usize;
                let oldpath1 = std::str::from_utf8(&cur[4..4 + old_len1]).unwrap();
                cur = &cur[4 + old_len1..];
                let new_len1 = u32::from_be_bytes(cur[..4].try_into().unwrap()) as usize;
                let newpath1 = std::str::from_utf8(&cur[4..4 + new_len1]).unwrap();

                assert_eq!(oldpath1, "/var/log/app.log.tmp");
                assert_eq!(newpath1, "/var/log/app.log");

                // Reply Status OK for Request 1
                let st1 = Status {
                    id: req_id1,
                    status_code: StatusCode::Ok,
                    error_message: "OK".to_string(),
                    language_tag: "".to_string(),
                };
                let packet_bytes1: Bytes = Packet::Status(st1).try_into().unwrap();
                server_stream.write_all(&packet_bytes1).await.unwrap();
                server_stream.flush().await.unwrap();

                // Expect Request 2: Unicode paths
                let pkt2 = read_wire_packet(&mut server_stream).await.unwrap();
                assert_eq!(pkt2[0], 200);
                let req_id2 = u32::from_be_bytes(pkt2[1..5].try_into().unwrap());
                assert_ne!(
                    req_id1, req_id2,
                    "request IDs must be monotonically coherent"
                );

                let req_len2 = u32::from_be_bytes(pkt2[5..9].try_into().unwrap()) as usize;
                let mut cur2 = &pkt2[9 + req_len2..];
                let old_len2 = u32::from_be_bytes(cur2[..4].try_into().unwrap()) as usize;
                let oldpath2 = std::str::from_utf8(&cur2[4..4 + old_len2]).unwrap();
                cur2 = &cur2[4 + old_len2..];
                let new_len2 = u32::from_be_bytes(cur2[..4].try_into().unwrap()) as usize;
                let newpath2 = std::str::from_utf8(&cur2[4..4 + new_len2]).unwrap();

                assert_eq!(oldpath2, "/data/测试文件.tmp");
                assert_eq!(newpath2, "/data/测试文件.txt");
                assert_eq!(
                    old_len2,
                    "/data/测试文件.tmp".len(),
                    "must encode byte length"
                );

                let st2 = Status {
                    id: req_id2,
                    status_code: StatusCode::Ok,
                    error_message: "OK".to_string(),
                    language_tag: "".to_string(),
                };
                let packet_bytes2: Bytes = Packet::Status(st2).try_into().unwrap();
                server_stream.write_all(&packet_bytes2).await.unwrap();
                server_stream.flush().await.unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();

                let res1 = adapter
                    .posix_rename("/var/log/app.log.tmp", "/var/log/app.log")
                    .await;
                assert!(res1.is_ok(), "normal posix_rename failed: {res1:?}");
                assert_eq!(adapter.state(), AdapterLifecycleState::Ready);

                let res2 = adapter
                    .posix_rename("/data/测试文件.tmp", "/data/测试文件.txt")
                    .await;
                assert!(res2.is_ok(), "unicode posix_rename failed: {res2:?}");
                assert_eq!(adapter.state(), AdapterLifecycleState::Ready);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_posix_rename_remote_refusal_status() {
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();

                let pkt = read_wire_packet(&mut server_stream).await.unwrap();
                let req_id = u32::from_be_bytes(pkt[1..5].try_into().unwrap());

                let st = Status {
                    id: req_id,
                    status_code: StatusCode::PermissionDenied,
                    error_message: "remote permission denied".to_string(),
                    language_tag: "en".to_string(),
                };
                let packet_bytes: Bytes = Packet::Status(st).try_into().unwrap();
                server_stream.write_all(&packet_bytes).await.unwrap();
                server_stream.flush().await.unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();
                let res = adapter
                    .posix_rename("/var/log/app.log.tmp", "/var/log/app.log")
                    .await;

                match res {
                    Err(SftpAtomicError::RemoteRefusal { code, message }) => {
                        assert_eq!(code, StatusCode::PermissionDenied);
                        assert_eq!(message, "remote permission denied");
                    }
                    other => panic!("expected RemoteRefusal, got {other:?}"),
                }
                // Deterministic remote non-OK preserves Ready state
                assert_eq!(adapter.state(), AdapterLifecycleState::Ready);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_posix_rename_indeterminate_outcomes_poison_adapter() {
        // Sub-case A: Stream dropped right after dispatch (EOF)
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();
                let _pkt = read_wire_packet(&mut server_stream).await.unwrap();
                drop(server_stream);
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();
                let res = adapter
                    .posix_rename("/var/log/app.log.tmp", "/var/log/app.log")
                    .await;
                assert!(res.is_err());
                assert!(res.unwrap_err().is_indeterminate());
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);

                // Subsequent operation refused pre-dispatch
                let next_res = adapter.posix_rename("/var/a", "/var/b").await;
                assert!(matches!(next_res, Err(SftpAtomicError::SessionClosed(_))));
                assert!(next_res.unwrap_err().is_pre_dispatch());
            },
        )
        .await;

        // Sub-case B: Unexpected packet response (SSH_FXP_DATA instead of Status)
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();
                let pkt = read_wire_packet(&mut server_stream).await.unwrap();
                let req_id = u32::from_be_bytes(pkt[1..5].try_into().unwrap());

                let mut data_payload = Vec::new();
                data_payload.extend_from_slice(&req_id.to_be_bytes());
                data_payload.extend_from_slice(&(4u32).to_be_bytes());
                data_payload.extend_from_slice(b"junk");
                let pkt_bytes = build_wire_packet(103, &data_payload);
                server_stream.write_all(&pkt_bytes).await.unwrap();
                server_stream.flush().await.unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();
                let res = adapter
                    .posix_rename("/var/log/app.log.tmp", "/var/log/app.log")
                    .await;
                assert!(res.is_err());
                assert!(res.unwrap_err().is_indeterminate());
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;

        // Sub-case C: Timeout waiting for response
        let (stage_tx, stage_rx) = tokio::sync::oneshot::channel::<()>();
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();
                let _pkt = read_wire_packet(&mut server_stream).await.unwrap();
                // Signal client that request was received, then pause past timeout
                stage_tx.send(()).unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect_with_config(
                    client_stream,
                    DEFAULT_MAX_FRAME_LEN,
                    Duration::from_millis(50),
                )
                .await
                .unwrap();

                let res = adapter
                    .posix_rename("/var/log/app.log.tmp", "/var/log/app.log")
                    .await;
                assert!(res.is_err());
                assert!(res.unwrap_err().is_indeterminate());
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);

                stage_rx.await.unwrap();
            },
        )
        .await;
    }

    // ------------------------------------------------------------------------
    // Post-Dispatch Cancellation & Drop Guard Regressions
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_posix_rename_post_dispatch_cancellation_poisons_session_and_closes_channel() {
        let (request_received_tx, mut request_received_rx) = tokio::sync::oneshot::channel::<()>();

        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_POSIX_RENAME.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();

                // Receive the posix_rename request
                let pkt = read_wire_packet(&mut server_stream).await.unwrap();
                assert_eq!(pkt[0], 200);

                // Notify client caller that request was dispatched on wire
                request_received_tx.send(()).unwrap();

                // Peer now reads to EOF: client cancellation should drop the future and trigger
                // InFlightGuard which calls raw.close_session(), sending EOF to server.
                let mut drain_buf = [0u8; 64];
                let mut observed_after = Vec::new();
                loop {
                    match tokio::time::timeout(
                        Duration::from_secs(1),
                        server_stream.read(&mut drain_buf),
                    )
                    .await
                    {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => observed_after.extend_from_slice(&drain_buf[..n]),
                        Ok(Err(e)) => panic!("unexpected IO error: {e}"),
                        Err(_) => panic!("timeout waiting for EOF after caller cancellation"),
                    }
                }

                assert!(
                    observed_after.is_empty(),
                    "no second mutation packet should be received after cancellation"
                );
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();

                // Dispatch posix_rename within a future that is cancelled after request dispatch.
                // Poll the operation alongside the dispatched notification so the packet is sent,
                // then drop the actual pinned future.
                {
                    let mut rename_fut =
                        Box::pin(adapter.posix_rename("/var/log/app.log.tmp", "/var/log/app.log"));
                    tokio::select! {
                        biased;
                        res = &mut request_received_rx => {
                            res.expect("peer dispatch confirmation receiver failed");
                        }
                        res = &mut rename_fut => {
                            panic!("rename completed unexpectedly before cancellation: {res:?}");
                        }
                    }

                    // Drop the actual future after peer confirms dispatch
                    drop(rename_fut);
                }

                // Adapter must now be permanently poisoned
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);

                // Any subsequent operation must refuse pre-dispatch
                let second_attempt = adapter
                    .posix_rename("/var/log/other.tmp", "/var/log/other")
                    .await;
                assert!(matches!(
                    second_attempt,
                    Err(SftpAtomicError::SessionClosed(_))
                ));
                assert!(second_attempt.unwrap_err().is_pre_dispatch());

                let fsync_attempt = adapter.fsync("h").await;
                assert!(matches!(
                    fsync_attempt,
                    Err(SftpAtomicError::SessionClosed(_))
                ));
                assert!(fsync_attempt.unwrap_err().is_pre_dispatch());

                drop(adapter);
            },
        )
        .await;
    }

    // ------------------------------------------------------------------------
    // Fsync Tests (Opaque Handles, NUL byte, Boundaries)
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_fsync_opaque_handle_boundaries_and_non_path_data() {
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_FSYNC.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();

                // Request 1: Handle with non-path characters
                let pkt1 = read_wire_packet(&mut server_stream).await.unwrap();
                let req_id1 = u32::from_be_bytes(pkt1[1..5].try_into().unwrap());
                let cur1 = &pkt1[9 + EXT_FSYNC.len()..];
                let hlen1 = u32::from_be_bytes(cur1[..4].try_into().unwrap()) as usize;
                let handle1 = std::str::from_utf8(&cur1[4..4 + hlen1]).unwrap();
                assert_eq!(handle1, "opaque#?*//\\\\123");

                let st1 = Status {
                    id: req_id1,
                    status_code: StatusCode::Ok,
                    error_message: "OK".to_string(),
                    language_tag: "".to_string(),
                };
                let pbytes1: Bytes = Packet::Status(st1).try_into().unwrap();
                server_stream.write_all(&pbytes1).await.unwrap();
                server_stream.flush().await.unwrap();

                // Request 2: Handle containing NUL byte (representable in &str)
                let pkt2 = read_wire_packet(&mut server_stream).await.unwrap();
                let req_id2 = u32::from_be_bytes(pkt2[1..5].try_into().unwrap());
                let cur2 = &pkt2[9 + EXT_FSYNC.len()..];
                let hlen2 = u32::from_be_bytes(cur2[..4].try_into().unwrap()) as usize;
                assert_eq!(&cur2[4..4 + hlen2], b"token\0with\0nul");

                let st2 = Status {
                    id: req_id2,
                    status_code: StatusCode::Ok,
                    error_message: "OK".to_string(),
                    language_tag: "".to_string(),
                };
                let pbytes2: Bytes = Packet::Status(st2).try_into().unwrap();
                server_stream.write_all(&pbytes2).await.unwrap();
                server_stream.flush().await.unwrap();

                // Request 3: Exactly 256 bytes handle (MAX_HANDLE_BYTES boundary)
                let pkt3 = read_wire_packet(&mut server_stream).await.unwrap();
                let req_id3 = u32::from_be_bytes(pkt3[1..5].try_into().unwrap());
                let cur3 = &pkt3[9 + EXT_FSYNC.len()..];
                let hlen3 = u32::from_be_bytes(cur3[..4].try_into().unwrap()) as usize;
                assert_eq!(hlen3, 256);

                let st3 = Status {
                    id: req_id3,
                    status_code: StatusCode::Ok,
                    error_message: "OK".to_string(),
                    language_tag: "".to_string(),
                };
                let pbytes3: Bytes = Packet::Status(st3).try_into().unwrap();
                server_stream.write_all(&pbytes3).await.unwrap();
                server_stream.flush().await.unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();

                // 1. Non-path characters
                let res1 = adapter.fsync("opaque#?*//\\\\123").await;
                assert!(
                    res1.is_ok(),
                    "fsync with non-path characters failed: {res1:?}"
                );

                // 2. Handle with NUL byte
                let res2 = adapter.fsync("token\0with\0nul").await;
                assert!(res2.is_ok(), "fsync with NUL byte failed: {res2:?}");

                // 3. Exactly 256 bytes handle
                let exact_256 = "x".repeat(256);
                let res3 = adapter.fsync(&exact_256).await;
                assert!(res3.is_ok(), "fsync with 256 bytes failed: {res3:?}");

                // 4. Empty handle rejected pre-dispatch
                let empty_res = adapter.fsync("").await;
                assert!(empty_res.is_err());
                assert!(empty_res.unwrap_err().is_pre_dispatch());

                // 5. Oversized handle (257 bytes) rejected pre-dispatch
                let over_257 = "x".repeat(257);
                let over_res = adapter.fsync(&over_257).await;
                assert!(over_res.is_err());
                assert!(over_res.unwrap_err().is_pre_dispatch());
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_fsync_remote_refusal_and_indeterminate() {
        // Case 1: Explicit remote refusal preserves Ready state and does not poison adapter
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_FSYNC.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();

                let pkt = read_wire_packet(&mut server_stream).await.unwrap();
                let req_id = u32::from_be_bytes(pkt[1..5].try_into().unwrap());

                let st = Status {
                    id: req_id,
                    status_code: StatusCode::Failure,
                    error_message: "fsync failed".to_string(),
                    language_tag: "".to_string(),
                };
                let packet_bytes: Bytes = Packet::Status(st).try_into().unwrap();
                server_stream.write_all(&packet_bytes).await.unwrap();
                server_stream.flush().await.unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(client_stream).await.unwrap();
                let res = adapter.fsync("valid-handle").await;

                match res {
                    Err(SftpAtomicError::RemoteRefusal { code, message }) => {
                        assert_eq!(code, StatusCode::Failure);
                        assert_eq!(message, "fsync failed");
                    }
                    other => panic!("expected RemoteRefusal, got {other:?}"),
                }
                assert_eq!(adapter.state(), AdapterLifecycleState::Ready);
            },
        )
        .await;

        // Case 2: Post-dispatch peer disconnect (EOF) causes Indeterminate error,
        // permanently poisons adapter, and refuses subsequent requests pre-dispatch
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_FSYNC.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();

                // Wait for the fsync packet to arrive across the wire
                let pkt = read_wire_packet(&mut server_stream).await.unwrap();
                assert_eq!(pkt[0], 200, "fsync is SSH_FXP_EXTENDED");

                // Immediately drop peer stream to simulate remote EOF mid-operation
                drop(server_stream);
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect_with_config(
                    client_stream,
                    DEFAULT_MAX_FRAME_LEN,
                    Duration::from_millis(500),
                )
                .await
                .unwrap();
                let res = adapter.fsync("valid-handle").await;

                assert!(res.is_err(), "fsync on peer EOF must fail");
                let err = res.unwrap_err();
                assert!(
                    err.is_indeterminate(),
                    "peer EOF after dispatch must be classified as indeterminate, got: {err:?}"
                );
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);

                // Subsequent fsync must be refused pre-dispatch
                let second_fsync = adapter.fsync("valid-handle-2").await;
                assert!(matches!(
                    second_fsync,
                    Err(SftpAtomicError::SessionClosed(_))
                ));
                assert!(second_fsync.unwrap_err().is_pre_dispatch());

                // Subsequent posix_rename must also be refused pre-dispatch
                let second_rename = adapter.posix_rename("/path/file.tmp", "/path/file").await;
                assert!(matches!(
                    second_rename,
                    Err(SftpAtomicError::SessionClosed(_))
                ));
                assert!(second_rename.unwrap_err().is_pre_dispatch());
            },
        )
        .await;

        // Case 3: Unexpected packet response causes Indeterminate error,
        // permanently poisons adapter, and refuses subsequent requests pre-dispatch
        run_scoped_peer_test(
            |mut server_stream| async move {
                let mut ext = HashMap::new();
                ext.insert(EXT_FSYNC.to_string(), "1".to_string());
                handle_init_handshake(&mut server_stream, 3, ext)
                    .await
                    .unwrap();

                let pkt = read_wire_packet(&mut server_stream).await.unwrap();
                let req_id = u32::from_be_bytes(pkt[1..5].try_into().unwrap());

                // Respond with an unexpected packet (Handle packet instead of Status)
                let handle_pkt = russh_sftp::protocol::Handle {
                    id: req_id,
                    handle: "unexpected-handle".to_string(),
                };
                let packet_bytes: Bytes = Packet::Handle(handle_pkt).try_into().unwrap();
                server_stream.write_all(&packet_bytes).await.unwrap();
                server_stream.flush().await.unwrap();
            },
            |client_stream| async move {
                let mut adapter = SftpAtomicAdapter::connect_with_config(
                    client_stream,
                    DEFAULT_MAX_FRAME_LEN,
                    Duration::from_millis(500),
                )
                .await
                .unwrap();
                let res = adapter.fsync("valid-handle").await;

                assert!(res.is_err(), "fsync on unexpected packet must fail");
                let err = res.unwrap_err();
                assert!(
                    err.is_indeterminate(),
                    "unexpected packet after dispatch must be indeterminate, got: {err:?}"
                );
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);

                let second_fsync = adapter.fsync("valid-handle-2").await;
                assert!(matches!(
                    second_fsync,
                    Err(SftpAtomicError::SessionClosed(_))
                ));
                assert!(second_fsync.unwrap_err().is_pre_dispatch());
            },
        )
        .await;
    }

    // ------------------------------------------------------------------------
    // Teardown, Close Semantics & Two Independent Streams
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_adapter_close_semantics_and_two_independent_streams() {
        let (client_a, mut server_a) = tokio::io::duplex(65536);
        let (client_b, mut server_b) = tokio::io::duplex(65536);

        let peer_a = TaskScope::spawn(async move {
            handle_init_handshake(&mut server_a, 3, HashMap::new())
                .await
                .unwrap();

            // Await EOF from client A close
            let mut buf = [0u8; 16];
            let n = server_a.read(&mut buf).await.unwrap();
            assert_eq!(n, 0, "server A must observe EOF upon client A close");
        });

        let peer_b = TaskScope::spawn(async move {
            let mut ext = HashMap::new();
            ext.insert(EXT_FSYNC.to_string(), "1".to_string());
            handle_init_handshake(&mut server_b, 3, ext).await.unwrap();

            let pkt = read_wire_packet(&mut server_b).await.unwrap();
            let req_id = u32::from_be_bytes(pkt[1..5].try_into().unwrap());
            let st = Status {
                id: req_id,
                status_code: StatusCode::Ok,
                error_message: "OK".to_string(),
                language_tag: "".to_string(),
            };
            let pbytes: Bytes = Packet::Status(st).try_into().unwrap();
            server_b.write_all(&pbytes).await.unwrap();
            server_b.flush().await.unwrap();
        });

        let client_res = tokio::time::timeout(
            Duration::from_secs(3),
            std::panic::AssertUnwindSafe(async {
                let adapter_a = SftpAtomicAdapter::connect(client_a).await.unwrap();
                let mut adapter_b = SftpAtomicAdapter::connect(client_b).await.unwrap();

                // Close adapter A: must cleanly shut down channel A
                let close_res = adapter_a.close().await;
                assert!(close_res.is_ok(), "adapter A close failed: {close_res:?}");

                // Adapter B must remain fully operational on its own independent stream
                let fsync_res = adapter_b.fsync("handle-b").await;
                assert!(fsync_res.is_ok(), "adapter B fsync failed: {fsync_res:?}");
            })
            .catch_unwind(),
        )
        .await;

        // Guaranteed teardown of both peer tasks before propagating client failure
        let res_a = std::panic::AssertUnwindSafe(peer_a.wait_bounded(Duration::from_secs(1)))
            .catch_unwind()
            .await;
        let res_b = std::panic::AssertUnwindSafe(peer_b.wait_bounded(Duration::from_secs(1)))
            .catch_unwind()
            .await;

        match client_res {
            Ok(Ok(())) => {
                if let Err(panic_a) = res_a {
                    std::panic::resume_unwind(panic_a);
                }
                if let Err(panic_b) = res_b {
                    std::panic::resume_unwind(panic_b);
                }
            }
            Ok(Err(client_panic)) => {
                std::panic::resume_unwind(client_panic);
            }
            Err(_) => {
                panic!("client execution timed out");
            }
        }
    }

    #[tokio::test]
    async fn test_guaranteed_teardown_on_client_error_regression() {
        // Case 1: Injected client panic. Peer task must still be reaped cleanly,
        // and client panic must be faithfully propagated to caller.
        {
            let peer_reaped = Arc::new(AtomicBool::new(false));
            let peer_reaped_clone = Arc::clone(&peer_reaped);
            let (stage_tx, stage_rx) = tokio::sync::oneshot::channel::<()>();

            let panic_res = std::panic::AssertUnwindSafe(run_scoped_peer_test(
                move |mut server_stream| async move {
                    let mut buf = [0u8; 16];
                    let n = server_stream.read(&mut buf).await.unwrap();
                    assert_eq!(n, 1);
                    assert_eq!(&buf[..1], b"A");
                    stage_tx.send(()).unwrap();

                    let eof = server_stream.read(&mut buf).await.unwrap();
                    assert_eq!(
                        eof, 0,
                        "server must observe EOF only after client panic drops stream"
                    );
                    peer_reaped_clone.store(true, Ordering::SeqCst);
                },
                |mut client_stream| async move {
                    client_stream.write_all(b"A").await.unwrap();
                    client_stream.flush().await.unwrap();
                    stage_rx.await.unwrap();

                    let _held_stream = client_stream;
                    panic!("injected client panic for teardown regression");
                },
            ))
            .catch_unwind()
            .await;

            assert!(panic_res.is_err(), "client panic must be propagated");
            let err_payload = panic_res.unwrap_err();
            let msg = err_payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| err_payload.downcast_ref::<String>().map(|s| s.as_str()))
                .unwrap_or("");
            assert_eq!(msg, "injected client panic for teardown regression");
            assert!(
                peer_reaped.load(Ordering::SeqCst),
                "peer task must be reaped and completed when client panics"
            );
        }

        // Case 2: Injected hung client (pending). Finite harness timeout drops client future,
        // peer completes upon client drop EOF, and harness propagates client timeout failure.
        {
            let peer_reaped = Arc::new(AtomicBool::new(false));
            let peer_reaped_clone = Arc::clone(&peer_reaped);
            let (stage_tx, stage_rx) = tokio::sync::oneshot::channel::<()>();

            let timeout_res = std::panic::AssertUnwindSafe(run_scoped_peer_test_with_timeout(
                move |mut server_stream| async move {
                    let mut buf = [0u8; 16];
                    let n = server_stream.read(&mut buf).await.unwrap();
                    assert_eq!(n, 1);
                    assert_eq!(&buf[..1], b"B");
                    stage_tx.send(()).unwrap();

                    let eof = server_stream.read(&mut buf).await.unwrap();
                    assert_eq!(
                        eof, 0,
                        "server must observe EOF only when client is dropped on timeout"
                    );
                    peer_reaped_clone.store(true, Ordering::SeqCst);
                },
                |mut client_stream| async move {
                    client_stream.write_all(b"B").await.unwrap();
                    client_stream.flush().await.unwrap();
                    stage_rx.await.unwrap();

                    let _held_stream = client_stream;
                    futures_util::future::pending::<()>().await;
                },
                Duration::from_millis(100),
                Duration::from_millis(500),
            ))
            .catch_unwind()
            .await;

            assert!(
                timeout_res.is_err(),
                "hung client must trigger timeout failure"
            );
            assert!(
                peer_reaped.load(Ordering::SeqCst),
                "peer task must be reaped and completed when client times out"
            );
        }

        // Case 3: Injected peer panic. Harness must propagate the peer panic to caller.
        {
            let peer_panic_res = std::panic::AssertUnwindSafe(run_scoped_peer_test(
                |_server_stream| async move {
                    panic!("injected peer panic for teardown regression");
                },
                |mut client_stream| async move {
                    let mut buf = [0u8; 16];
                    let _ = client_stream.read(&mut buf).await;
                },
            ))
            .catch_unwind()
            .await;

            assert!(peer_panic_res.is_err(), "peer panic must be propagated");
            let err_payload = peer_panic_res.unwrap_err();
            let msg = err_payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| err_payload.downcast_ref::<String>().map(|s| s.as_str()))
                .unwrap_or("");
            assert_eq!(msg, "injected peer panic for teardown regression");
        }
    }

    // ------------------------------------------------------------------------
    // Init Outer Timeout Regression Test
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_init_outer_timeout_is_pre_dispatch_and_not_indeterminate() {
        run_scoped_peer_test_with_timeout(
            |mut server_stream| async move {
                // Read SSH_FXP_INIT packet sent by client during connect
                let init_pkt = read_wire_packet(&mut server_stream).await.unwrap();
                assert_eq!(init_pkt[0], 1, "expected SSH_FXP_INIT");

                // Peer deliberately delays responding so client init outer timeout fires
                let mut drain_buf = [0u8; 64];
                let _ = server_stream.read(&mut drain_buf).await;
            },
            |client_stream| async move {
                let res = SftpAtomicAdapter::connect_with_config(
                    client_stream,
                    DEFAULT_MAX_FRAME_LEN,
                    Duration::from_millis(100),
                )
                .await;

                assert!(res.is_err(), "init timeout must return Err");
                let err = res.unwrap_err();
                assert!(
                    matches!(err, SftpAtomicError::Timeout(_)),
                    "expected SftpAtomicError::Timeout, got {err:?}"
                );
                assert!(
                    err.is_pre_dispatch(),
                    "init timeout must be classified as pre-dispatch"
                );
                assert!(
                    !err.is_indeterminate(),
                    "init timeout must NOT be classified as indeterminate"
                );
            },
            Duration::from_millis(500),
            Duration::from_secs(1),
        )
        .await;
    }
}
