// Staged for the production SFTP text-save path; not every internal helper has a
// live caller yet, and the unused-surface lint is tracked in docs/tech-debt.md.
#![allow(dead_code)]

//! Bounded internal atomic SFTP text file writer state machine.
//!
//! This module provides a strictly internal, crate-private writer that performs
//! verified text file replacement over an owned, already-connected SFTP protocol adapter
//! (`SftpAtomicAdapter`).
//!
//! # Protocol Contract & Boundaries
//! - Internal crate-private API (`pub(crate)` only within `crate::session`).
//! - Replacement of existing regular files only; missing files, directories, symlinks,
//!   sockets, FIFOs, and special files are refused pre-flight before any remote mutation.
//! - Bounds input text to `<= MAX_PREVIEW_BYTES` (512 KiB) and validates UTF-8 without NUL bytes.
//! - Enforces positive bounded budget `<= DEFAULT_PROGRAM_WRITE_BUDGET` (120s) with checked deadline
//!   construction before any I/O dispatch.
//! - Enforces canonical, absolute, non-root paths within the same parent directory.
//! - Requires both `posix-rename@openssh.com` v1 and `fsync@openssh.com` v1.
//! - Creates an unguessable same-parent temporary file with exclusive `0600` permissions.
//! - Writes bounded chunks `<= 64 KiB`, verifies file size via `fstat`, and verifies readback SHA256.
//! - Rejects readback chunks exceeding requested size or remaining bounds.
//! - Validates exact POSIX regular file type and absence of special mode bits (`0o7000`) on temp verification.
//! - Preserves original basic POSIX `uid`, `gid`, and permission bits via handle `fsetstat`/`fstat`.
//! - Calls `fsync` on the handle, closes it, re-checks the target fingerprint via `lstat`, and
//!   finally executes atomic POSIX rename.
//! - Every remote SFTP operation obeys single-flight lifecycle guards; in-flight cancellation,
//!   timeout, or malformed reply permanently poisons the channel.
//! - Every actual dispatch is guarded by a fresh context and remaining-deadline gate.
//! - Truthful typed outcomes report confirmed commits, preflight refusals, pre-commit failures with
//!   explicit temp cleanup status (cleanly removed, retained, unknown ownership, removal uncertain),
//!   or dispatched commit uncertain.
//! - Does NOT connect to real networks or servers; operates purely over owned adapters.
//! - Does NOT enable production saves: `sftp.rs::execute_write_text` remains 100% hard-refused.

use std::fmt;
use std::time::Duration;

use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use sha2::{Digest, Sha256};

use super::{
    AdapterLifecycleState, SftpAtomicAdapter, SftpAtomicError, MAX_HANDLE_BYTES, MAX_PATH_BYTES,
};
use crate::session::sftp::{split_unix_parent_filename, MAX_PREVIEW_BYTES};
use crate::session::sftp_text_revision::{SftpFileAttributes, SftpTextReadSnapshot};

/// Maximum chunk size for individual SFTP write and read requests (64 KiB).
pub(crate) const MAX_WRITE_CHUNK_SIZE: usize = 64 * 1024;

/// Default overall program budget for the complete write operation state machine.
pub(crate) const DEFAULT_PROGRAM_WRITE_BUDGET: Duration = Duration::from_secs(120);

/// Exact POSIX file type mask: `S_IFMT = 0o170000`.
pub(crate) const POSIX_TYPE_MASK: u32 = 0o170000;

/// Exact POSIX regular file bitflag: `S_IFREG = 0o100000`.
pub(crate) const POSIX_TYPE_REGULAR: u32 = 0o100000;

/// Unsupported special permission bits mask: setuid (`0o4000`), setgid (`0o2000`), sticky (`0o1000`).
pub(crate) const POSIX_SPECIAL_BITS_MASK: u32 = 0o7000;

/// Basic POSIX permission bits mask (`0o777`).
pub(crate) const POSIX_BASIC_PERMISSIONS_MASK: u32 = 0o777;

// ============================================================================
// Types & Outcome Models
// ============================================================================

/// Captured observable metadata fingerprint of the existing target file before mutation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TargetFingerprint {
    pub(crate) size: u64,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) permissions: u32,
    pub(crate) mtime: Option<u32>,
}

/// Specific reason why the preflight validation phase refused the write request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PreflightRefusalReason {
    InvalidBudget(String),
    InputTooLarge { size: usize, limit: u64 },
    InvalidUtf8,
    ContainsNulByte,
    InvalidPath(String),
    MissingCapabilities { posix_rename: bool, fsync: bool },
    TargetNotFound,
    TargetNotRegularFile { mode: u32 },
    TargetHasSpecialPermissions { mode: u32 },
    TargetMissingAttributes(String),
    TargetOriginalTooLarge { size: u64, limit: u64 },
    ContextInvalidated(String),
    AdapterNotReady(AdapterLifecycleState),
    TargetStatFailed(String),
    OriginalRevisionConflict(String),
    Timeout(String),
}

impl fmt::Display for PreflightRefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget(msg) => write!(f, "invalid program write budget: {msg}"),
            Self::InputTooLarge { size, limit } => {
                write!(f, "input size {size} exceeds maximum allowed {limit} bytes")
            }
            Self::InvalidUtf8 => write!(f, "content is not valid UTF-8"),
            Self::ContainsNulByte => write!(f, "content contains forbidden NUL byte"),
            Self::InvalidPath(msg) => write!(f, "invalid target path: {msg}"),
            Self::MissingCapabilities {
                posix_rename,
                fsync,
            } => write!(
                f,
                "missing required protocol extensions (posix_rename={posix_rename}, fsync={fsync})"
            ),
            Self::TargetNotFound => write!(
                f,
                "target file does not exist; only existing regular file replacement is supported"
            ),
            Self::TargetNotRegularFile { mode } => write!(
                f,
                "target file is not an ordinary regular file (mode 0o{mode:o})"
            ),
            Self::TargetHasSpecialPermissions { mode } => write!(
                f,
                "target file has unsupported special permission bits (mode 0o{mode:o})"
            ),
            Self::TargetMissingAttributes(attr) => {
                write!(f, "target file is missing required metadata field: {attr}")
            }
            Self::TargetOriginalTooLarge { size, limit } => {
                write!(
                    f,
                    "target file size {size} exceeds maximum supported {limit} bytes"
                )
            }
            Self::ContextInvalidated(msg) => write!(f, "liveness context invalidated: {msg}"),
            Self::AdapterNotReady(st) => {
                write!(
                    f,
                    "SFTP adapter is not ready to dispatch operations ({st:?})"
                )
            }
            Self::TargetStatFailed(msg) => write!(f, "target classification failed: {msg}"),
            Self::OriginalRevisionConflict(msg) => {
                write!(f, "original file revision could not be verified: {msg}")
            }
            Self::Timeout(msg) => write!(f, "timeout during preflight: {msg}"),
        }
    }
}

/// Operational error encountered during the atomic write lifecycle.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum AtomicWriteError {
    InvalidBudget(String),
    TempPathGenerationFailed(String),
    OpenFailed {
        status_code: Option<StatusCode>,
        message: String,
    },
    WriteFailed {
        offset: u64,
        message: String,
    },
    ReadbackFailed(String),
    ReadbackDigestMismatch {
        expected_sha256: String,
        actual_sha256: String,
    },
    FstatSizeMismatch {
        expected_size: u64,
        actual_size: Option<u64>,
    },
    MetadataApplicationFailed(String),
    MetadataVerificationMismatch {
        field: String,
        expected: String,
        actual: String,
    },
    FsyncFailed(String),
    CloseFailed(String),
    TargetFingerprintChanged {
        reason: String,
    },
    CommitRefused {
        code: StatusCode,
        message: String,
    },
    ContextInvalidated(String),
    Timeout(String),
    Indeterminate(String),
}

impl fmt::Display for AtomicWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget(msg) => write!(f, "invalid budget: {msg}"),
            Self::TempPathGenerationFailed(msg) => write!(f, "temp path generation failed: {msg}"),
            Self::OpenFailed {
                status_code,
                message,
            } => write!(f, "exclusive temp open failed ({status_code:?}): {message}"),
            Self::WriteFailed { offset, message } => {
                write!(f, "write at offset {offset} failed: {message}")
            }
            Self::ReadbackFailed(msg) => write!(f, "readback verification failed: {msg}"),
            Self::ReadbackDigestMismatch {
                expected_sha256,
                actual_sha256,
            } => write!(
                f,
                "readback SHA256 mismatch (expected {expected_sha256}, got {actual_sha256})"
            ),
            Self::FstatSizeMismatch {
                expected_size,
                actual_size,
            } => write!(
                f,
                "temp size mismatch (expected {expected_size}, got {actual_size:?})"
            ),
            Self::MetadataApplicationFailed(msg) => {
                write!(f, "fsetstat metadata application failed: {msg}")
            }
            Self::MetadataVerificationMismatch {
                field,
                expected,
                actual,
            } => write!(
                f,
                "metadata verification mismatch for {field}: expected {expected}, got {actual}"
            ),
            Self::FsyncFailed(msg) => write!(f, "fsync failed: {msg}"),
            Self::CloseFailed(msg) => write!(f, "close handle failed: {msg}"),
            Self::TargetFingerprintChanged { reason } => {
                write!(f, "target fingerprint changed before commit: {reason}")
            }
            Self::CommitRefused { code, message } => {
                write!(f, "commit rename refused ({code:?}): {message}")
            }
            Self::ContextInvalidated(msg) => write!(f, "context invalidated: {msg}"),
            Self::Timeout(msg) => write!(f, "timeout: {msg}"),
            Self::Indeterminate(msg) => write!(f, "indeterminate error: {msg}"),
        }
    }
}

/// Explicit status of temporary file cleanup following a pre-commit failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TempCleanupOutcome {
    /// Failure occurred before the temporary file was successfully opened and owned.
    NotCreated,
    /// Confirmed owned temporary file was cleanly closed and removed from remote peer (or was already absent).
    CleanlyRemoved { temp_path: String },
    /// Temporary file was retained remotely (e.g. context invalid, deadline exhausted, channel poisoned, or remove refused).
    Retained { temp_path: String, reason: String },
    /// Ownership of the temporary path could not be confirmed (e.g. open timed out, malformed open reply, or lost open ack).
    UnknownOwnership { temp_path: String, reason: String },
    /// Remove request was dispatched across the wire, but acknowledgement was lost, timed out, or indeterminate.
    RemovalUncertain { temp_path: String, reason: String },
}

/// Receipt confirming successful and verified atomic text commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfirmedCommitReceipt {
    pub(crate) destination: String,
    pub(crate) bytes_written: u64,
    pub(crate) sha256_hex: String,
}

/// Truthful typed outcome of the atomic write workflow.
#[derive(Debug)]
pub(crate) enum AtomicWriteOutcome {
    /// Confirmed commit: temp file written, verified, synced, closed, and atomically renamed.
    ConfirmedCommit(ConfirmedCommitReceipt),
    /// Dispatched commit uncertain: posix-rename was sent across the wire, but acknowledgement
    /// was indeterminate, lost, or timed out. Target is NOT deleted, no auto-retry.
    CommitDispatchedUncertain {
        destination: String,
        #[allow(dead_code)]
        temp_path: String,
        #[allow(dead_code)]
        reason: String,
    },
    /// Pre-commit failure: an error occurred prior to atomic rename, accompanied by an explicit
    /// temporary file cleanup outcome.
    PreCommitFailure {
        destination: String,
        error: AtomicWriteError,
        cleanup_outcome: TempCleanupOutcome,
    },
    /// Preflight refusal: the request was rejected prior to any remote mutation.
    PreflightRefusal {
        destination: String,
        reason: PreflightRefusalReason,
    },
}

impl AtomicWriteOutcome {
    pub(crate) fn is_confirmed(&self) -> bool {
        matches!(self, Self::ConfirmedCommit(_))
    }

    pub(crate) fn is_uncertain(&self) -> bool {
        matches!(self, Self::CommitDispatchedUncertain { .. })
    }

    pub(crate) fn is_preflight_refusal(&self) -> bool {
        matches!(self, Self::PreflightRefusal { .. })
    }

    pub(crate) fn cleanup_outcome(&self) -> Option<&TempCleanupOutcome> {
        match self {
            Self::PreCommitFailure {
                cleanup_outcome, ..
            } => Some(cleanup_outcome),
            _ => None,
        }
    }

    pub(crate) fn destination(&self) -> &str {
        match self {
            Self::ConfirmedCommit(r) => &r.destination,
            Self::CommitDispatchedUncertain { destination, .. } => destination,
            Self::PreCommitFailure { destination, .. } => destination,
            Self::PreflightRefusal { destination, .. } => destination,
        }
    }
}

// ============================================================================
// Context & Options
// ============================================================================

/// Context / liveness verification seam for atomic text writes.
///
/// This seam allows native offline tests and callers to enforce session or lease liveness
/// before remote mutations, between chunks, and immediately before commit rename.
pub(crate) trait WriteLivenessContext: Send + Sync {
    /// Verify that the context/session is still active and valid.
    ///
    /// If this returns an Err, the write state machine immediately halts and refuses
    /// to initiate remote mutations, proceed with chunk writes, or commit an unverified write.
    fn check_liveness(&self) -> Result<(), String>;

    /// Native editor evidence. Unbound internal/test writes retain their existing
    /// behavior; approved editor writes supply an immutable native snapshot.
    fn expected_original(&self) -> Option<&SftpTextReadSnapshot> {
        None
    }
}

/// Explicit native shared liveness gate for writer operations.
///
/// Can be revoked concurrently across tasks without global locks or framework dependencies.
#[derive(Debug, Clone)]
pub(crate) struct NativeWriteLivenessGate {
    active: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl NativeWriteLivenessGate {
    pub(crate) fn new() -> Self {
        Self {
            active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    pub(crate) fn revoke(&self) {
        self.active
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Default for NativeWriteLivenessGate {
    fn default() -> Self {
        Self::new()
    }
}

impl WriteLivenessContext for NativeWriteLivenessGate {
    fn check_liveness(&self) -> Result<(), String> {
        if self.active.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(())
        } else {
            Err("native write context revoked".to_string())
        }
    }
}

/// Default no-op liveness checker reserved strictly for test harnesses.
#[cfg(test)]
pub(crate) struct AlwaysLiveContext;

#[cfg(test)]
impl WriteLivenessContext for AlwaysLiveContext {
    fn check_liveness(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Configuration options for atomic write execution.
#[derive(Debug, Clone)]
pub(crate) struct AtomicWriteOptions {
    pub(crate) program_write_budget: Duration,
}

impl Default for AtomicWriteOptions {
    fn default() -> Self {
        Self {
            program_write_budget: DEFAULT_PROGRAM_WRITE_BUDGET,
        }
    }
}

// ============================================================================
// Dispatch Gates & Bounded Timeouts
// ============================================================================

#[derive(Debug)]
enum DispatchGateError {
    ContextInvalidated(String),
    Timeout(String),
}

/// Verify fresh liveness and remaining deadline before any SFTP wire dispatch.
/// Computes the effective control timeout bounded by `min(adapter_timeout, remaining_budget)`.
fn check_dispatch_gates(
    liveness: &dyn WriteLivenessContext,
    deadline: tokio::time::Instant,
    adapter_timeout: Duration,
    op_name: &str,
) -> Result<Duration, DispatchGateError> {
    if let Err(live_err) = liveness.check_liveness() {
        return Err(DispatchGateError::ContextInvalidated(live_err));
    }
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return Err(DispatchGateError::Timeout(format!(
            "overall budget expired before dispatching {op_name}"
        )));
    }
    let remaining = deadline.saturating_duration_since(now);
    let effective_timeout = adapter_timeout.min(remaining);
    if effective_timeout.is_zero() {
        return Err(DispatchGateError::Timeout(format!(
            "overall budget exhausted before dispatching {op_name}"
        )));
    }
    Ok(effective_timeout)
}

// ============================================================================
// Internal In-Flight Guard & Raw Operations
// ============================================================================

/// Guard that permanently poisons the adapter and closes the raw SFTP session
/// if a raw operation future is dropped (cancelled/timed out) before completion
/// or encounters an indeterminate response.
struct WriterInFlightGuard<'a> {
    state: &'a mut AdapterLifecycleState,
    raw: &'a RawSftpSession,
    completed_cleanly: bool,
}

impl<'a> Drop for WriterInFlightGuard<'a> {
    fn drop(&mut self) {
        if !self.completed_cleanly {
            *self.state = AdapterLifecycleState::Poisoned;
            let _ = self.raw.close_session();
        }
    }
}

#[derive(Debug)]
pub(crate) enum RawOpError {
    Refusal { code: StatusCode, message: String },
    Timeout(String),
    Indeterminate(String),
    SessionClosed(String),
}

impl fmt::Display for RawOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refusal { code, message } => write!(f, "remote refusal ({code:?}): {message}"),
            Self::Timeout(msg) => write!(f, "timeout: {msg}"),
            Self::Indeterminate(msg) => write!(f, "indeterminate error: {msg}"),
            Self::SessionClosed(msg) => write!(f, "session closed: {msg}"),
        }
    }
}

async fn raw_lstat(
    adapter: &mut SftpAtomicAdapter,
    path: &str,
    timeout: Duration,
) -> Result<FileAttributes, RawOpError> {
    if adapter.state != AdapterLifecycleState::Ready {
        return Err(RawOpError::SessionClosed(format!(
            "cannot dispatch lstat in {:?} state",
            adapter.state
        )));
    }

    adapter.state = AdapterLifecycleState::InFlight;
    let mut guard = WriterInFlightGuard {
        state: &mut adapter.state,
        raw: &adapter.raw,
        completed_cleanly: false,
    };

    let dispatch_res = tokio::time::timeout(timeout, guard.raw.lstat(path.to_string())).await;
    match dispatch_res {
        Err(_) => Err(RawOpError::Timeout(format!(
            "timed out after {timeout:?} waiting for lstat"
        ))),
        Ok(Err(russh_sftp::client::error::Error::Status(status))) => {
            if status.status_code == StatusCode::Ok {
                // STATUS OK where ATTRS is required is a malformed positive status
                Err(RawOpError::Indeterminate(
                    "peer returned malformed STATUS OK instead of ATTRS for lstat".to_string(),
                ))
            } else {
                guard.completed_cleanly = true;
                *guard.state = AdapterLifecycleState::Ready;
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
        Ok(Err(other)) => Err(RawOpError::Indeterminate(format!(
            "underlying error during lstat: {other}"
        ))),
        Ok(Ok(attrs)) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            Ok(attrs.attrs)
        }
    }
}

async fn raw_open(
    adapter: &mut SftpAtomicAdapter,
    path: &str,
    flags: OpenFlags,
    attrs: FileAttributes,
    timeout: Duration,
) -> Result<String, RawOpError> {
    if adapter.state != AdapterLifecycleState::Ready {
        return Err(RawOpError::SessionClosed(format!(
            "cannot dispatch open in {:?} state",
            adapter.state
        )));
    }

    adapter.state = AdapterLifecycleState::InFlight;
    let mut guard = WriterInFlightGuard {
        state: &mut adapter.state,
        raw: &adapter.raw,
        completed_cleanly: false,
    };

    let dispatch_res =
        tokio::time::timeout(timeout, guard.raw.open(path.to_string(), flags, attrs)).await;

    match dispatch_res {
        Err(_) => Err(RawOpError::Timeout(format!(
            "timed out after {timeout:?} waiting for open"
        ))),
        Ok(Err(russh_sftp::client::error::Error::Status(status))) => {
            if status.status_code == StatusCode::Ok {
                // STATUS OK where HANDLE is required is NOT a refusal;
                // it is a malformed positive status reply. Guard drops armed to poison/close channel.
                Err(RawOpError::Indeterminate(
                    "peer returned malformed STATUS OK instead of HANDLE for open".to_string(),
                ))
            } else {
                guard.completed_cleanly = true;
                *guard.state = AdapterLifecycleState::Ready;
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
        Ok(Err(other)) => Err(RawOpError::Indeterminate(format!(
            "underlying error during open: {other}"
        ))),
        Ok(Ok(handle)) => {
            if handle.handle.is_empty() || handle.handle.len() > MAX_HANDLE_BYTES {
                // Malformed/unsupported handle length. Violates valid-handle ownership criterion.
                // Guard drops armed to poison/close owned channel.
                Err(RawOpError::Indeterminate(format!(
                    "peer returned empty or oversized handle (len {})",
                    handle.handle.len()
                )))
            } else {
                guard.completed_cleanly = true;
                *guard.state = AdapterLifecycleState::Ready;
                Ok(handle.handle)
            }
        }
    }
}

async fn raw_write(
    adapter: &mut SftpAtomicAdapter,
    handle: &str,
    offset: u64,
    data: Vec<u8>,
    timeout: Duration,
) -> Result<(), RawOpError> {
    if adapter.state != AdapterLifecycleState::Ready {
        return Err(RawOpError::SessionClosed(format!(
            "cannot dispatch write in {:?} state",
            adapter.state
        )));
    }

    adapter.state = AdapterLifecycleState::InFlight;
    let mut guard = WriterInFlightGuard {
        state: &mut adapter.state,
        raw: &adapter.raw,
        completed_cleanly: false,
    };

    let dispatch_res =
        tokio::time::timeout(timeout, guard.raw.write(handle.to_string(), offset, data)).await;

    match dispatch_res {
        Err(_) => Err(RawOpError::Timeout(format!(
            "timed out after {timeout:?} waiting for write"
        ))),
        Ok(Err(russh_sftp::client::error::Error::Status(status))) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            if status.status_code == StatusCode::Ok {
                Ok(())
            } else {
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
        Ok(Err(other)) => Err(RawOpError::Indeterminate(format!(
            "underlying error during write: {other}"
        ))),
        Ok(Ok(status)) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            if status.status_code == StatusCode::Ok {
                Ok(())
            } else {
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
    }
}

async fn raw_read(
    adapter: &mut SftpAtomicAdapter,
    handle: &str,
    offset: u64,
    len: u32,
    timeout: Duration,
) -> Result<Vec<u8>, RawOpError> {
    raw_read_with_eof(adapter, handle, offset, len, timeout)
        .await
        .map(Option::unwrap_or_default)
}

async fn raw_read_with_eof(
    adapter: &mut SftpAtomicAdapter,
    handle: &str,
    offset: u64,
    len: u32,
    timeout: Duration,
) -> Result<Option<Vec<u8>>, RawOpError> {
    if adapter.state != AdapterLifecycleState::Ready {
        return Err(RawOpError::SessionClosed(format!(
            "cannot dispatch read in {:?} state",
            adapter.state
        )));
    }

    adapter.state = AdapterLifecycleState::InFlight;
    let mut guard = WriterInFlightGuard {
        state: &mut adapter.state,
        raw: &adapter.raw,
        completed_cleanly: false,
    };

    let dispatch_res =
        tokio::time::timeout(timeout, guard.raw.read(handle.to_string(), offset, len)).await;

    match dispatch_res {
        Err(_) => Err(RawOpError::Timeout(format!(
            "timed out after {timeout:?} waiting for read"
        ))),
        Ok(Err(russh_sftp::client::error::Error::Status(status))) => {
            if status.status_code == StatusCode::Eof {
                guard.completed_cleanly = true;
                *guard.state = AdapterLifecycleState::Ready;
                Ok(None)
            } else if status.status_code == StatusCode::Ok {
                // STATUS OK where DATA is required is a malformed positive status
                Err(RawOpError::Indeterminate(
                    "peer returned malformed STATUS OK instead of DATA for read".to_string(),
                ))
            } else {
                guard.completed_cleanly = true;
                *guard.state = AdapterLifecycleState::Ready;
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
        Ok(Err(other)) => Err(RawOpError::Indeterminate(format!(
            "underlying error during read: {other}"
        ))),
        Ok(Ok(data)) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            Ok(Some(data.data))
        }
    }
}

async fn raw_fstat(
    adapter: &mut SftpAtomicAdapter,
    handle: &str,
    timeout: Duration,
) -> Result<FileAttributes, RawOpError> {
    if adapter.state != AdapterLifecycleState::Ready {
        return Err(RawOpError::SessionClosed(format!(
            "cannot dispatch fstat in {:?} state",
            adapter.state
        )));
    }

    adapter.state = AdapterLifecycleState::InFlight;
    let mut guard = WriterInFlightGuard {
        state: &mut adapter.state,
        raw: &adapter.raw,
        completed_cleanly: false,
    };

    let dispatch_res = tokio::time::timeout(timeout, guard.raw.fstat(handle.to_string())).await;
    match dispatch_res {
        Err(_) => Err(RawOpError::Timeout(format!(
            "timed out after {timeout:?} waiting for fstat"
        ))),
        Ok(Err(russh_sftp::client::error::Error::Status(status))) => {
            if status.status_code == StatusCode::Ok {
                Err(RawOpError::Indeterminate(
                    "peer returned malformed STATUS OK instead of ATTRS for fstat".to_string(),
                ))
            } else {
                guard.completed_cleanly = true;
                *guard.state = AdapterLifecycleState::Ready;
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
        Ok(Err(other)) => Err(RawOpError::Indeterminate(format!(
            "underlying error during fstat: {other}"
        ))),
        Ok(Ok(attrs)) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            Ok(attrs.attrs)
        }
    }
}

async fn raw_fsetstat(
    adapter: &mut SftpAtomicAdapter,
    handle: &str,
    attrs: FileAttributes,
    timeout: Duration,
) -> Result<(), RawOpError> {
    if adapter.state != AdapterLifecycleState::Ready {
        return Err(RawOpError::SessionClosed(format!(
            "cannot dispatch fsetstat in {:?} state",
            adapter.state
        )));
    }

    adapter.state = AdapterLifecycleState::InFlight;
    let mut guard = WriterInFlightGuard {
        state: &mut adapter.state,
        raw: &adapter.raw,
        completed_cleanly: false,
    };

    let dispatch_res =
        tokio::time::timeout(timeout, guard.raw.fsetstat(handle.to_string(), attrs)).await;

    match dispatch_res {
        Err(_) => Err(RawOpError::Timeout(format!(
            "timed out after {timeout:?} waiting for fsetstat"
        ))),
        Ok(Err(russh_sftp::client::error::Error::Status(status))) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            if status.status_code == StatusCode::Ok {
                Ok(())
            } else {
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
        Ok(Err(other)) => Err(RawOpError::Indeterminate(format!(
            "underlying error during fsetstat: {other}"
        ))),
        Ok(Ok(status)) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            if status.status_code == StatusCode::Ok {
                Ok(())
            } else {
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
    }
}

async fn raw_close_handle(
    adapter: &mut SftpAtomicAdapter,
    handle: &str,
    timeout: Duration,
) -> Result<(), RawOpError> {
    if adapter.state != AdapterLifecycleState::Ready {
        return Err(RawOpError::SessionClosed(format!(
            "cannot dispatch close handle in {:?} state",
            adapter.state
        )));
    }

    adapter.state = AdapterLifecycleState::InFlight;
    let mut guard = WriterInFlightGuard {
        state: &mut adapter.state,
        raw: &adapter.raw,
        completed_cleanly: false,
    };

    let dispatch_res = tokio::time::timeout(timeout, guard.raw.close(handle.to_string())).await;
    match dispatch_res {
        Err(_) => Err(RawOpError::Timeout(format!(
            "timed out after {timeout:?} waiting for close handle"
        ))),
        Ok(Err(russh_sftp::client::error::Error::Status(status))) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            if status.status_code == StatusCode::Ok {
                Ok(())
            } else {
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
        Ok(Err(other)) => Err(RawOpError::Indeterminate(format!(
            "underlying error during close handle: {other}"
        ))),
        Ok(Ok(status)) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            if status.status_code == StatusCode::Ok {
                Ok(())
            } else {
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
    }
}

async fn raw_remove(
    adapter: &mut SftpAtomicAdapter,
    path: &str,
    timeout: Duration,
) -> Result<(), RawOpError> {
    if adapter.state != AdapterLifecycleState::Ready {
        return Err(RawOpError::SessionClosed(format!(
            "cannot dispatch remove in {:?} state",
            adapter.state
        )));
    }

    adapter.state = AdapterLifecycleState::InFlight;
    let mut guard = WriterInFlightGuard {
        state: &mut adapter.state,
        raw: &adapter.raw,
        completed_cleanly: false,
    };

    let dispatch_res = tokio::time::timeout(timeout, guard.raw.remove(path.to_string())).await;
    match dispatch_res {
        Err(_) => Err(RawOpError::Timeout(format!(
            "timed out after {timeout:?} waiting for remove"
        ))),
        Ok(Err(russh_sftp::client::error::Error::Status(status))) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            if status.status_code == StatusCode::Ok {
                Ok(())
            } else {
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
        Ok(Err(other)) => Err(RawOpError::Indeterminate(format!(
            "underlying error during remove: {other}"
        ))),
        Ok(Ok(status)) => {
            guard.completed_cleanly = true;
            *guard.state = AdapterLifecycleState::Ready;
            if status.status_code == StatusCode::Ok {
                Ok(())
            } else {
                Err(RawOpError::Refusal {
                    code: status.status_code,
                    message: status.error_message,
                })
            }
        }
    }
}

// ============================================================================
// Cleanup Helper
// ============================================================================

/// Clean up an owned temporary file if the adapter and context remain valid.
///
/// Bounded by the remaining operation budget. Never masks original operation errors
/// and never touches the destination path or an unconfirmed/unknown temp file.
async fn perform_cleanup(
    adapter: &mut SftpAtomicAdapter,
    temp_path: &str,
    handle: Option<&str>,
    liveness: &dyn WriteLivenessContext,
    deadline: tokio::time::Instant,
    original_err: AtomicWriteError,
    destination: &str,
) -> AtomicWriteOutcome {
    // 1. If handle is present, attempt bounded close only if channel and context are valid
    if let Some(h) = handle {
        let can_close = liveness.check_liveness().is_ok()
            && tokio::time::Instant::now() < deadline
            && adapter.state == AdapterLifecycleState::Ready;

        if can_close {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let timeout = adapter.timeout.min(remaining);
            if !timeout.is_zero() {
                let _ = raw_close_handle(adapter, h, timeout).await;
            }
        } else {
            // Context loss, deadline expiration, or unready channel:
            // Close/invalidate ONLY this owned channel locally (local teardown, not unauthorized file op)
            if adapter.state == AdapterLifecycleState::Ready {
                let _ = adapter.raw.close_session();
                adapter.state = AdapterLifecycleState::Closed;
            }
        }
    }

    // 2. Fresh liveness context check IMMEDIATELY before remove
    if let Err(live_err) = liveness.check_liveness() {
        return AtomicWriteOutcome::PreCommitFailure {
            destination: destination.to_string(),
            error: original_err,
            cleanup_outcome: TempCleanupOutcome::Retained {
                temp_path: temp_path.to_string(),
                reason: format!(
                    "liveness context invalidated ({live_err}); cross-session removal prohibited"
                ),
            },
        };
    }

    // 3. Fresh deadline check IMMEDIATELY before remove
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return AtomicWriteOutcome::PreCommitFailure {
            destination: destination.to_string(),
            error: original_err,
            cleanup_outcome: TempCleanupOutcome::Retained {
                temp_path: temp_path.to_string(),
                reason: "overall program write budget expired before temp cleanup removal"
                    .to_string(),
            },
        };
    }

    // 4. Check adapter state IMMEDIATELY before remove
    if adapter.state != AdapterLifecycleState::Ready {
        return AtomicWriteOutcome::PreCommitFailure {
            destination: destination.to_string(),
            error: original_err,
            cleanup_outcome: TempCleanupOutcome::Retained {
                temp_path: temp_path.to_string(),
                reason: format!(
                    "adapter in state {:?}; removal over unready/poisoned channel prohibited",
                    adapter.state
                ),
            },
        };
    }

    let remaining = deadline.saturating_duration_since(now);
    let remove_timeout = adapter.timeout.min(remaining);
    if remove_timeout.is_zero() {
        return AtomicWriteOutcome::PreCommitFailure {
            destination: destination.to_string(),
            error: original_err,
            cleanup_outcome: TempCleanupOutcome::Retained {
                temp_path: temp_path.to_string(),
                reason: "insufficient budget remaining for temp cleanup removal".to_string(),
            },
        };
    }

    // 5. Dispatch remove of confirmed owned temp path only (never destination, never unknown)
    match raw_remove(adapter, temp_path, remove_timeout).await {
        Ok(()) => AtomicWriteOutcome::PreCommitFailure {
            destination: destination.to_string(),
            error: original_err,
            cleanup_outcome: TempCleanupOutcome::CleanlyRemoved {
                temp_path: temp_path.to_string(),
            },
        },
        Err(RawOpError::Refusal {
            code: StatusCode::NoSuchFile,
            ..
        }) => {
            // Confirmed already absent
            AtomicWriteOutcome::PreCommitFailure {
                destination: destination.to_string(),
                error: original_err,
                cleanup_outcome: TempCleanupOutcome::CleanlyRemoved {
                    temp_path: temp_path.to_string(),
                },
            }
        }
        Err(RawOpError::Refusal { code, message }) => {
            // Explicit refusal
            AtomicWriteOutcome::PreCommitFailure {
                destination: destination.to_string(),
                error: original_err,
                cleanup_outcome: TempCleanupOutcome::Retained {
                    temp_path: temp_path.to_string(),
                    reason: format!("remote refusal ({code:?}): {message}"),
                },
            }
        }
        Err(RawOpError::Timeout(msg)) | Err(RawOpError::Indeterminate(msg)) => {
            // Removal uncertain (remove was dispatched across wire, but ACK was lost or timed out)
            AtomicWriteOutcome::PreCommitFailure {
                destination: destination.to_string(),
                error: original_err,
                cleanup_outcome: TempCleanupOutcome::RemovalUncertain {
                    temp_path: temp_path.to_string(),
                    reason: msg,
                },
            }
        }
        Err(RawOpError::SessionClosed(msg)) => AtomicWriteOutcome::PreCommitFailure {
            destination: destination.to_string(),
            error: original_err,
            cleanup_outcome: TempCleanupOutcome::Retained {
                temp_path: temp_path.to_string(),
                reason: msg,
            },
        },
    }
}

// ============================================================================
// Atomic Write State Machine
// ============================================================================

/// Execute the bounded internal atomic text write state machine.
/// Optimistic original-file validation on this same owned SFTP channel. The
/// server has no compare-and-swap rename primitive: this detects observed drift,
/// but does not claim stable inode identity or exclude concurrent remote writers.
async fn verify_original_revision(
    adapter: &mut SftpAtomicAdapter,
    destination: &str,
    expected: &SftpTextReadSnapshot,
    liveness: &dyn WriteLivenessContext,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    fn attrs(a: &FileAttributes) -> SftpFileAttributes {
        SftpFileAttributes::new(a.size, a.permissions, a.uid, a.gid, a.mtime)
    }
    fn timeout(
        adapter: &SftpAtomicAdapter,
        liveness: &dyn WriteLivenessContext,
        deadline: tokio::time::Instant,
    ) -> Result<Duration, String> {
        check_dispatch_gates(
            liveness,
            deadline,
            adapter.timeout,
            "original revision read",
        )
        .map_err(|e| format!("{e:?}"))
    }
    let t = timeout(adapter, liveness, deadline)?;
    let before = raw_lstat(adapter, destination, t)
        .await
        .map_err(|e| e.to_string())?;
    if before.size != Some(expected.size_bytes())
        || before.permissions != Some(expected.permissions())
        || before.uid != Some(expected.uid())
        || before.gid != Some(expected.gid())
        || before.mtime != Some(expected.mtime())
    {
        return Err("original file metadata changed or is incomplete".into());
    }
    let t = timeout(adapter, liveness, deadline)?;
    let handle = raw_open(
        adapter,
        destination,
        OpenFlags::READ,
        FileAttributes::empty(),
        t,
    )
    .await
    .map_err(|e| e.to_string())?;
    let result = async {
        let t = timeout(adapter, liveness, deadline)?;
        let pre = raw_fstat(adapter, &handle, t)
            .await
            .map_err(|e| e.to_string())?;
        if attrs(&pre) != attrs(&before) {
            return Err("opened original no longer matches the target".into());
        }
        let mut bytes = Vec::with_capacity(expected.size_bytes() as usize);
        loop {
            let remaining = MAX_PREVIEW_BYTES + 1 - bytes.len() as u64;
            let len = remaining.min(MAX_WRITE_CHUNK_SIZE as u64) as u32;
            let t = timeout(adapter, liveness, deadline)?;
            match raw_read_with_eof(adapter, &handle, bytes.len() as u64, len, t)
                .await
                .map_err(|e| e.to_string())?
            {
                None => break,
                Some(chunk) => {
                    if chunk.is_empty() || chunk.len() > len as usize {
                        return Err(
                            "original read returned empty DATA or exceeded requested length".into(),
                        );
                    }
                    bytes.extend_from_slice(&chunk);
                    if bytes.len() as u64 > MAX_PREVIEW_BYTES {
                        return Err("original grew beyond the text limit".into());
                    }
                }
            }
        }
        let t = timeout(adapter, liveness, deadline)?;
        let post = raw_fstat(adapter, &handle, t)
            .await
            .map_err(|e| e.to_string())?;
        let t = timeout(adapter, liveness, deadline)?;
        let path_after = raw_lstat(adapter, destination, t)
            .await
            .map_err(|e| e.to_string())?;
        if attrs(&post) != attrs(&path_after) {
            return Err("original target changed during verification".into());
        }
        let fresh = SftpTextReadSnapshot::from_verified_read(&bytes, &attrs(&pre), &attrs(&post))
            .map_err(|e| e.to_string())?;
        expected.check_conflict(&fresh).map_err(|e| e.to_string())
    }
    .await;
    // Close the known read handle on all clean protocol paths. If cancellation
    // or a poisoned protocol prevents this, the bundle owns channel teardown.
    let close = match timeout(adapter, liveness, deadline) {
        Ok(t) => raw_close_handle(adapter, &handle, t)
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    result.and(close)
}

pub(crate) async fn execute_atomic_text_write(
    adapter: &mut SftpAtomicAdapter,
    destination: &str,
    content: &[u8],
    liveness: &dyn WriteLivenessContext,
    options: Option<AtomicWriteOptions>,
) -> AtomicWriteOutcome {
    let options = options.unwrap_or_default();
    let start_time = tokio::time::Instant::now();

    // --- STEP 0: Enforce positive bounded options and checked deadline BEFORE any I/O ---
    if options.program_write_budget.is_zero() {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::InvalidBudget(
                "program_write_budget must be positive and non-zero".to_string(),
            ),
        };
    }

    if options.program_write_budget > DEFAULT_PROGRAM_WRITE_BUDGET {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::InvalidBudget(format!(
                "program_write_budget {:?} exceeds maximum allowed {:?}",
                options.program_write_budget, DEFAULT_PROGRAM_WRITE_BUDGET
            )),
        };
    }

    let deadline = match start_time.checked_add(options.program_write_budget) {
        Some(d) => d,
        None => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::InvalidBudget(
                    "program_write_budget calculation overflowed Instant".to_string(),
                ),
            };
        }
    };

    // --- STEP 1: Preflight input and capability validation ---
    if content.len() as u64 > MAX_PREVIEW_BYTES {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::InputTooLarge {
                size: content.len(),
                limit: MAX_PREVIEW_BYTES,
            },
        };
    }

    if std::str::from_utf8(content).is_err() {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::InvalidUtf8,
        };
    }

    if content.contains(&0) {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::ContainsNulByte,
        };
    }

    if let Err(e) = SftpAtomicAdapter::validate_path(destination) {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::InvalidPath(e.to_string()),
        };
    }

    let caps = adapter.capabilities();
    if !caps.posix_rename_v1 || !caps.fsync_v1 {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::MissingCapabilities {
                posix_rename: caps.posix_rename_v1,
                fsync: caps.fsync_v1,
            },
        };
    }

    if adapter.state != AdapterLifecycleState::Ready {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::AdapterNotReady(adapter.state),
        };
    }

    // --- STEP 2: Target Classification via lstat with dispatch gate ---
    let lstat_timeout =
        match check_dispatch_gates(liveness, deadline, adapter.timeout, "preflight lstat") {
            Ok(t) => t,
            Err(DispatchGateError::ContextInvalidated(r)) => {
                return AtomicWriteOutcome::PreflightRefusal {
                    destination: destination.to_string(),
                    reason: PreflightRefusalReason::ContextInvalidated(r),
                };
            }
            Err(DispatchGateError::Timeout(r)) => {
                return AtomicWriteOutcome::PreflightRefusal {
                    destination: destination.to_string(),
                    reason: PreflightRefusalReason::Timeout(r),
                };
            }
        };

    let target_attrs = match raw_lstat(adapter, destination, lstat_timeout).await {
        Ok(attrs) => attrs,
        Err(RawOpError::Refusal {
            code: StatusCode::NoSuchFile,
            ..
        }) => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::TargetNotFound,
            };
        }
        Err(RawOpError::Timeout(msg)) => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::Timeout(msg),
            };
        }
        Err(e) => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::TargetStatFailed(e.to_string()),
            };
        }
    };

    let target_mode = match target_attrs.permissions {
        Some(m) => m,
        None => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::TargetMissingAttributes(
                    "permissions/mode".to_string(),
                ),
            };
        }
    };

    // POSIX regular file check: (mode & 0o170000) == 0o100000
    if (target_mode & POSIX_TYPE_MASK) != POSIX_TYPE_REGULAR {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::TargetNotRegularFile { mode: target_mode },
        };
    }

    // Special bits check: (mode & 0o7000) == 0
    if (target_mode & POSIX_SPECIAL_BITS_MASK) != 0 {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::TargetHasSpecialPermissions { mode: target_mode },
        };
    }

    let target_size = match target_attrs.size {
        Some(sz) => sz,
        None => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::TargetMissingAttributes("size".to_string()),
            };
        }
    };

    if target_size > MAX_PREVIEW_BYTES {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::TargetOriginalTooLarge {
                size: target_size,
                limit: MAX_PREVIEW_BYTES,
            },
        };
    }

    let target_uid = match target_attrs.uid {
        Some(u) => u,
        None => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::TargetMissingAttributes("uid".to_string()),
            };
        }
    };

    let target_gid = match target_attrs.gid {
        Some(g) => g,
        None => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::TargetMissingAttributes("gid".to_string()),
            };
        }
    };

    let target_fingerprint = TargetFingerprint {
        size: target_size,
        uid: target_uid,
        gid: target_gid,
        permissions: target_mode,
        mtime: target_attrs.mtime,
    };

    if let Some(original) = liveness.expected_original() {
        if let Err(reason) =
            verify_original_revision(adapter, destination, original, liveness, deadline).await
        {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.into(),
                reason: PreflightRefusalReason::OriginalRevisionConflict(reason),
            };
        }
    }

    // --- STEP 3: Liveness check before remote mutations ---
    if let Err(reason) = liveness.check_liveness() {
        return AtomicWriteOutcome::PreflightRefusal {
            destination: destination.to_string(),
            reason: PreflightRefusalReason::ContextInvalidated(reason),
        };
    }

    // --- STEP 4: Generate Unguessable Same-Parent Temp Path ---
    let (parent, _name) = match split_unix_parent_filename(destination) {
        Ok(p) => p,
        Err(e) => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::InvalidPath(format!("cannot split parent: {e}")),
            };
        }
    };

    let mut rand_bytes = [0u8; 16];
    if let Err(e) = getrandom::getrandom(&mut rand_bytes) {
        return AtomicWriteOutcome::PreCommitFailure {
            destination: destination.to_string(),
            error: AtomicWriteError::TempPathGenerationFailed(format!("RNG failure: {e}")),
            cleanup_outcome: TempCleanupOutcome::NotCreated,
        };
    }
    let rand_hex = hex::encode(rand_bytes);
    let temp_name = format!(".shellaxon-text-{rand_hex}.tmp");
    let temp_path = if parent == "/" {
        format!("/{temp_name}")
    } else {
        format!("{parent}/{temp_name}")
    };

    if temp_path.len() > MAX_PATH_BYTES || temp_path == destination {
        return AtomicWriteOutcome::PreCommitFailure {
            destination: destination.to_string(),
            error: AtomicWriteError::TempPathGenerationFailed(
                "temp path collision or length overflow".to_string(),
            ),
            cleanup_outcome: TempCleanupOutcome::NotCreated,
        };
    }

    // --- STEP 5: Exclusive Open with Restrictive 0600 ---
    let open_timeout = match check_dispatch_gates(liveness, deadline, adapter.timeout, "open") {
        Ok(t) => t,
        Err(DispatchGateError::ContextInvalidated(r)) => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::ContextInvalidated(r),
            };
        }
        Err(DispatchGateError::Timeout(r)) => {
            return AtomicWriteOutcome::PreflightRefusal {
                destination: destination.to_string(),
                reason: PreflightRefusalReason::Timeout(r),
            };
        }
    };

    let open_flags = OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE;
    let mut initial_attrs = FileAttributes::empty();
    initial_attrs.permissions = Some(0o600);

    let handle = match raw_open(adapter, &temp_path, open_flags, initial_attrs, open_timeout).await
    {
        Ok(h) => h,
        Err(RawOpError::Refusal { code, message }) => {
            return AtomicWriteOutcome::PreCommitFailure {
                destination: destination.to_string(),
                error: AtomicWriteError::OpenFailed {
                    status_code: Some(code),
                    message,
                },
                cleanup_outcome: TempCleanupOutcome::NotCreated,
            };
        }
        Err(RawOpError::Timeout(msg)) => {
            return AtomicWriteOutcome::PreCommitFailure {
                destination: destination.to_string(),
                error: AtomicWriteError::Timeout(msg.clone()),
                cleanup_outcome: TempCleanupOutcome::UnknownOwnership {
                    temp_path,
                    reason: msg,
                },
            };
        }
        Err(RawOpError::Indeterminate(msg)) | Err(RawOpError::SessionClosed(msg)) => {
            return AtomicWriteOutcome::PreCommitFailure {
                destination: destination.to_string(),
                error: AtomicWriteError::Indeterminate(msg.clone()),
                cleanup_outcome: TempCleanupOutcome::UnknownOwnership {
                    temp_path,
                    reason: msg,
                },
            };
        }
    };

    // --- STEP 6: Bounded Chunked Writes with Per-Dispatch Gates (including empty writes) ---
    if content.is_empty() {
        // Enforce gate check even on empty write
        if let Err(gate_err) =
            check_dispatch_gates(liveness, deadline, adapter.timeout, "empty write check")
        {
            let err = match gate_err {
                DispatchGateError::ContextInvalidated(r) => AtomicWriteError::ContextInvalidated(r),
                DispatchGateError::Timeout(r) => AtomicWriteError::Timeout(r),
            };
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                err,
                destination,
            )
            .await;
        }
    }

    let mut offset = 0u64;
    for chunk in content.chunks(MAX_WRITE_CHUNK_SIZE) {
        let write_timeout =
            match check_dispatch_gates(liveness, deadline, adapter.timeout, "write chunk") {
                Ok(t) => t,
                Err(DispatchGateError::ContextInvalidated(r)) => {
                    return perform_cleanup(
                        adapter,
                        &temp_path,
                        Some(&handle),
                        liveness,
                        deadline,
                        AtomicWriteError::ContextInvalidated(r),
                        destination,
                    )
                    .await;
                }
                Err(DispatchGateError::Timeout(r)) => {
                    return perform_cleanup(
                        adapter,
                        &temp_path,
                        Some(&handle),
                        liveness,
                        deadline,
                        AtomicWriteError::Timeout(r),
                        destination,
                    )
                    .await;
                }
            };

        let chunk_len = chunk.len() as u64;
        if let Err(e) = raw_write(adapter, &handle, offset, chunk.to_vec(), write_timeout).await {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::WriteFailed {
                    offset,
                    message: e.to_string(),
                },
                destination,
            )
            .await;
        }
        offset += chunk_len;
    }

    if offset != content.len() as u64 {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::WriteFailed {
                offset,
                message: format!(
                    "written byte count mismatch: expected {}, got {}",
                    content.len(),
                    offset
                ),
            },
            destination,
        )
        .await;
    }

    // --- STEP 7: Verify Temp Size & Regular Attributes via fstat & Bounded Readback SHA256 ---
    let fstat_timeout =
        match check_dispatch_gates(liveness, deadline, adapter.timeout, "temp size fstat") {
            Ok(t) => t,
            Err(DispatchGateError::ContextInvalidated(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::ContextInvalidated(r),
                    destination,
                )
                .await;
            }
            Err(DispatchGateError::Timeout(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::Timeout(r),
                    destination,
                )
                .await;
            }
        };

    let fstat_attrs = match raw_fstat(adapter, &handle, fstat_timeout).await {
        Ok(attrs) => attrs,
        Err(e) => {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::ReadbackFailed(format!("temp fstat failed: {e}")),
                destination,
            )
            .await;
        }
    };

    if fstat_attrs.size != Some(content.len() as u64) {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::FstatSizeMismatch {
                expected_size: content.len() as u64,
                actual_size: fstat_attrs.size,
            },
            destination,
        )
        .await;
    }

    let fstat_mode = match fstat_attrs.permissions {
        Some(m) => m,
        None => {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::MetadataVerificationMismatch {
                    field: "permissions".to_string(),
                    expected: "POSIX regular mode".to_string(),
                    actual: "missing permissions".to_string(),
                },
                destination,
            )
            .await;
        }
    };

    if (fstat_mode & POSIX_TYPE_MASK) != POSIX_TYPE_REGULAR
        || (fstat_mode & POSIX_SPECIAL_BITS_MASK) != 0
    {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::MetadataVerificationMismatch {
                field: "permissions".to_string(),
                expected: "POSIX regular file without special bits".to_string(),
                actual: format!("0o{fstat_mode:o}"),
            },
            destination,
        )
        .await;
    }

    // Bounded readback loop
    let mut read_offset = 0u64;
    let mut readback_hasher = Sha256::new();
    let max_read_requests = (content.len() / MAX_WRITE_CHUNK_SIZE) + 2;
    let mut read_requests = 0;

    while read_offset < content.len() as u64 {
        read_requests += 1;
        if read_requests > max_read_requests {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::ReadbackFailed(
                    "readback request count limit exceeded".to_string(),
                ),
                destination,
            )
            .await;
        }

        let read_timeout =
            match check_dispatch_gates(liveness, deadline, adapter.timeout, "readback chunk") {
                Ok(t) => t,
                Err(DispatchGateError::ContextInvalidated(r)) => {
                    return perform_cleanup(
                        adapter,
                        &temp_path,
                        Some(&handle),
                        liveness,
                        deadline,
                        AtomicWriteError::ContextInvalidated(r),
                        destination,
                    )
                    .await;
                }
                Err(DispatchGateError::Timeout(r)) => {
                    return perform_cleanup(
                        adapter,
                        &temp_path,
                        Some(&handle),
                        liveness,
                        deadline,
                        AtomicWriteError::Timeout(r),
                        destination,
                    )
                    .await;
                }
            };

        let remaining = (content.len() as u64 - read_offset) as u32;
        let to_read = remaining.min(MAX_WRITE_CHUNK_SIZE as u32);
        let chunk_data = match raw_read(adapter, &handle, read_offset, to_read, read_timeout).await
        {
            Ok(d) => d,
            Err(e) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::ReadbackFailed(format!("readback chunk read failed: {e}")),
                    destination,
                )
                .await;
            }
        };

        if chunk_data.is_empty() {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::ReadbackFailed(
                    "unexpected EOF during readback verification".to_string(),
                ),
                destination,
            )
            .await;
        }

        // Strict bound: reject data.len() > to_read AND data.len() > remaining
        if chunk_data.len() > to_read as usize || chunk_data.len() as u64 > remaining as u64 {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::ReadbackFailed(format!(
                    "peer returned oversized readback chunk: got {} bytes, requested at most {to_read} (remaining {remaining})",
                    chunk_data.len()
                )),
                destination,
            )
            .await;
        }

        readback_hasher.update(&chunk_data);
        read_offset += chunk_data.len() as u64;
    }

    let actual_sha256 = hex::encode(readback_hasher.finalize());
    let expected_sha256 = hex::encode(Sha256::digest(content));

    if actual_sha256 != expected_sha256 {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::ReadbackDigestMismatch {
                expected_sha256,
                actual_sha256,
            },
            destination,
        )
        .await;
    }

    // --- STEP 8: Apply and Verify Original Basic Metadata via Handle ---
    let fsetstat_timeout =
        match check_dispatch_gates(liveness, deadline, adapter.timeout, "fsetstat metadata") {
            Ok(t) => t,
            Err(DispatchGateError::ContextInvalidated(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::ContextInvalidated(r),
                    destination,
                )
                .await;
            }
            Err(DispatchGateError::Timeout(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::Timeout(r),
                    destination,
                )
                .await;
            }
        };

    let mut fsetstat_attrs = FileAttributes::empty();
    fsetstat_attrs.uid = Some(target_fingerprint.uid);
    fsetstat_attrs.gid = Some(target_fingerprint.gid);
    let original_basic_mode = target_fingerprint.permissions & POSIX_BASIC_PERMISSIONS_MASK;
    fsetstat_attrs.permissions = Some(original_basic_mode | POSIX_TYPE_REGULAR);

    if let Err(e) = raw_fsetstat(adapter, &handle, fsetstat_attrs, fsetstat_timeout).await {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::MetadataApplicationFailed(e.to_string()),
            destination,
        )
        .await;
    }

    let verify_fstat_timeout =
        match check_dispatch_gates(liveness, deadline, adapter.timeout, "verify fstat") {
            Ok(t) => t,
            Err(DispatchGateError::ContextInvalidated(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::ContextInvalidated(r),
                    destination,
                )
                .await;
            }
            Err(DispatchGateError::Timeout(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::Timeout(r),
                    destination,
                )
                .await;
            }
        };

    let verified_attrs = match raw_fstat(adapter, &handle, verify_fstat_timeout).await {
        Ok(attrs) => attrs,
        Err(e) => {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::MetadataVerificationMismatch {
                    field: "fstat".to_string(),
                    expected: "FileAttributes".to_string(),
                    actual: e.to_string(),
                },
                destination,
            )
            .await;
        }
    };

    if verified_attrs.size != Some(content.len() as u64) {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::MetadataVerificationMismatch {
                field: "size".to_string(),
                expected: content.len().to_string(),
                actual: format!("{:?}", verified_attrs.size),
            },
            destination,
        )
        .await;
    }

    if verified_attrs.uid != Some(target_fingerprint.uid) {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::MetadataVerificationMismatch {
                field: "uid".to_string(),
                expected: target_fingerprint.uid.to_string(),
                actual: format!("{:?}", verified_attrs.uid),
            },
            destination,
        )
        .await;
    }

    if verified_attrs.gid != Some(target_fingerprint.gid) {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::MetadataVerificationMismatch {
                field: "gid".to_string(),
                expected: target_fingerprint.gid.to_string(),
                actual: format!("{:?}", verified_attrs.gid),
            },
            destination,
        )
        .await;
    }

    let verified_full_mode = match verified_attrs.permissions {
        Some(m) => m,
        None => {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::MetadataVerificationMismatch {
                    field: "permissions".to_string(),
                    expected: "Some(mode)".to_string(),
                    actual: "None".to_string(),
                },
                destination,
            )
            .await;
        }
    };

    // Strict validation: must be exact POSIX regular file, no special bits (0o7000), basic bits match
    if (verified_full_mode & POSIX_TYPE_MASK) != POSIX_TYPE_REGULAR
        || (verified_full_mode & POSIX_SPECIAL_BITS_MASK) != 0
        || (verified_full_mode & POSIX_BASIC_PERMISSIONS_MASK) != original_basic_mode
    {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::MetadataVerificationMismatch {
                field: "permissions".to_string(),
                expected: format!(
                    "0o{:o} (regular file)",
                    POSIX_TYPE_REGULAR | original_basic_mode
                ),
                actual: format!("0o{verified_full_mode:o}"),
            },
            destination,
        )
        .await;
    }

    // --- STEP 9: Fsync Temp File ---
    let fsync_timeout = match check_dispatch_gates(liveness, deadline, adapter.timeout, "fsync") {
        Ok(t) => t,
        Err(DispatchGateError::ContextInvalidated(r)) => {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::ContextInvalidated(r),
                destination,
            )
            .await;
        }
        Err(DispatchGateError::Timeout(r)) => {
            return perform_cleanup(
                adapter,
                &temp_path,
                Some(&handle),
                liveness,
                deadline,
                AtomicWriteError::Timeout(r),
                destination,
            )
            .await;
        }
    };

    let orig_adapter_timeout = adapter.timeout;
    adapter.timeout = fsync_timeout;
    let fsync_res = adapter.fsync(&handle).await;
    adapter.timeout = orig_adapter_timeout;

    if let Err(e) = fsync_res {
        return perform_cleanup(
            adapter,
            &temp_path,
            Some(&handle),
            liveness,
            deadline,
            AtomicWriteError::FsyncFailed(e.to_string()),
            destination,
        )
        .await;
    }

    // --- STEP 10: Close Temp File Handle ---
    let close_timeout =
        match check_dispatch_gates(liveness, deadline, adapter.timeout, "close handle") {
            Ok(t) => t,
            Err(DispatchGateError::ContextInvalidated(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::ContextInvalidated(r),
                    destination,
                )
                .await;
            }
            Err(DispatchGateError::Timeout(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    Some(&handle),
                    liveness,
                    deadline,
                    AtomicWriteError::Timeout(r),
                    destination,
                )
                .await;
            }
        };

    if let Err(e) = raw_close_handle(adapter, &handle, close_timeout).await {
        return perform_cleanup(
            adapter,
            &temp_path,
            None,
            liveness,
            deadline,
            AtomicWriteError::CloseFailed(e.to_string()),
            destination,
        )
        .await;
    }

    // --- STEP 11: Re-check Target Fingerprint before Rename ---
    let precommit_lstat_timeout =
        match check_dispatch_gates(liveness, deadline, adapter.timeout, "precommit lstat") {
            Ok(t) => t,
            Err(DispatchGateError::ContextInvalidated(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    None,
                    liveness,
                    deadline,
                    AtomicWriteError::ContextInvalidated(r),
                    destination,
                )
                .await;
            }
            Err(DispatchGateError::Timeout(r)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    None,
                    liveness,
                    deadline,
                    AtomicWriteError::Timeout(r),
                    destination,
                )
                .await;
            }
        };

    let pre_commit_target_attrs =
        match raw_lstat(adapter, destination, precommit_lstat_timeout).await {
            Ok(attrs) => attrs,
            Err(e) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    None,
                    liveness,
                    deadline,
                    AtomicWriteError::TargetFingerprintChanged {
                        reason: format!("destination lstat failed: {e}"),
                    },
                    destination,
                )
                .await;
            }
        };

    let pre_commit_mode = pre_commit_target_attrs.permissions.unwrap_or(0);
    if (pre_commit_mode & POSIX_TYPE_MASK) != POSIX_TYPE_REGULAR
        || pre_commit_target_attrs.size != Some(target_fingerprint.size)
        || pre_commit_target_attrs.uid != Some(target_fingerprint.uid)
        || pre_commit_target_attrs.gid != Some(target_fingerprint.gid)
        || pre_commit_target_attrs.permissions != Some(target_fingerprint.permissions)
        || pre_commit_target_attrs.mtime != target_fingerprint.mtime
    {
        return perform_cleanup(
            adapter,
            &temp_path,
            None,
            liveness,
            deadline,
            AtomicWriteError::TargetFingerprintChanged {
                reason: "observable destination size, uid, gid, mode, or mtime changed".to_string(),
            },
            destination,
        )
        .await;
    }

    if let Some(original) = liveness.expected_original() {
        if let Err(reason) =
            verify_original_revision(adapter, destination, original, liveness, deadline).await
        {
            return perform_cleanup(
                adapter,
                &temp_path,
                None,
                liveness,
                deadline,
                AtomicWriteError::TargetFingerprintChanged { reason },
                destination,
            )
            .await;
        }
    }

    // --- STEP 12: Fresh Liveness & Deadline Gate IMMEDIATELY before Rename ---
    let rename_timeout =
        match check_dispatch_gates(liveness, deadline, adapter.timeout, "posix_rename") {
            Ok(t) => t,
            Err(DispatchGateError::ContextInvalidated(reason)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    None,
                    liveness,
                    deadline,
                    AtomicWriteError::ContextInvalidated(reason),
                    destination,
                )
                .await;
            }
            Err(DispatchGateError::Timeout(reason)) => {
                return perform_cleanup(
                    adapter,
                    &temp_path,
                    None,
                    liveness,
                    deadline,
                    AtomicWriteError::Timeout(reason),
                    destination,
                )
                .await;
            }
        };

    // --- STEP 13: Extension POSIX Rename Commit ---
    let orig_adapter_timeout = adapter.timeout;
    adapter.timeout = rename_timeout;
    let rename_res = adapter.posix_rename(&temp_path, destination).await;
    adapter.timeout = orig_adapter_timeout;

    match rename_res {
        Ok(()) => AtomicWriteOutcome::ConfirmedCommit(ConfirmedCommitReceipt {
            destination: destination.to_string(),
            bytes_written: content.len() as u64,
            sha256_hex: expected_sha256,
        }),
        Err(SftpAtomicError::Indeterminate { reason, .. })
        | Err(SftpAtomicError::Timeout(reason)) => {
            // Commit dispatched but acknowledgement lost/timed out/indeterminate.
            // Do NOT remove target, do NOT remove temp file, do NOT retry.
            AtomicWriteOutcome::CommitDispatchedUncertain {
                destination: destination.to_string(),
                temp_path,
                reason,
            }
        }
        Err(SftpAtomicError::RemoteRefusal { code, message }) => {
            // Remote refusal leaves adapter Ready; clean up temp file
            perform_cleanup(
                adapter,
                &temp_path,
                None,
                liveness,
                deadline,
                AtomicWriteError::CommitRefused { code, message },
                destination,
            )
            .await
        }
        Err(other) => {
            // Channel closed or poisoned
            perform_cleanup(
                adapter,
                &temp_path,
                None,
                liveness,
                deadline,
                AtomicWriteError::Indeterminate(other.to_string()),
                destination,
            )
            .await
        }
    }
}

// ============================================================================
// Unit & Integration Tests (Offline tokio duplex peer only)
// ============================================================================

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bytes::Bytes;
    use futures_util::FutureExt;
    use russh_sftp::protocol::{Attrs, Data, Handle, Packet, StatusCode, Version};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};

    // ------------------------------------------------------------------------
    // Deterministic Scoped Test Harness with Transcript and Bounded Cleanup
    // ------------------------------------------------------------------------

    #[derive(Debug, Clone)]
    pub(crate) enum MockWireOp {
        Lstat {
            path: String,
        },
        Open {
            filename: String,
            pflags: OpenFlags,
            mode: Option<u32>,
        },
        Write {
            handle: String,
            offset: u64,
            len: usize,
        },
        Read {
            handle: String,
            offset: u64,
            len: u32,
        },
        Fstat {
            handle: String,
        },
        FSetStat {
            handle: String,
            uid: Option<u32>,
            gid: Option<u32>,
            permissions: Option<u32>,
        },
        Fsync {
            handle: String,
        },
        Close {
            handle: String,
        },
        Remove {
            filename: String,
        },
        PosixRename {
            oldpath: String,
            newpath: String,
        },
    }

    async fn run_scoped_peer_test<P, C, FutP, FutC, R>(peer_fn: P, client_fn: C) -> R
    where
        P: FnOnce(DuplexStream) -> FutP + Send + 'static,
        FutP: std::future::Future<Output = ()> + Send + 'static,
        C: FnOnce(DuplexStream) -> FutC,
        FutC: std::future::Future<Output = R>,
    {
        run_scoped_peer_test_with_timeout(
            peer_fn,
            client_fn,
            Duration::from_secs(25),
            Duration::from_secs(5),
        )
        .await
    }

    async fn run_scoped_peer_test_with_timeout<P, C, FutP, FutC, R>(
        peer_fn: P,
        client_fn: C,
        client_timeout: Duration,
        peer_timeout: Duration,
    ) -> R
    where
        P: FnOnce(DuplexStream) -> FutP + Send + 'static,
        FutP: std::future::Future<Output = ()> + Send + 'static,
        C: FnOnce(DuplexStream) -> FutC,
        FutC: std::future::Future<Output = R>,
    {
        let (client_stream, server_stream) = tokio::io::duplex(128 * 1024);
        let mut peer_handle = tokio::spawn(async move {
            peer_fn(server_stream).await;
        });

        // 1. Await client with catch_unwind and bounded client timeout.
        let client_res = {
            let client_fut = std::panic::AssertUnwindSafe(client_fn(client_stream)).catch_unwind();
            tokio::time::timeout(client_timeout, client_fut).await
        };

        // 2. Guaranteed single reap of peer task: bounded await if client succeeded,
        // or prompt abort + bounded await if client failed (panic or timeout).
        let peer_join_res = match &client_res {
            Ok(Ok(_)) => {
                // Client succeeded; allow peer task bounded time to complete naturally
                match tokio::time::timeout(peer_timeout, &mut peer_handle).await {
                    Ok(join_res) => join_res,
                    Err(_) => {
                        peer_handle.abort();
                        peer_handle.await
                    }
                }
            }
            Ok(Err(_)) | Err(_) => {
                // Client panicked or timed out: abort peer task immediately and await boundedly
                peer_handle.abort();
                match tokio::time::timeout(peer_timeout, &mut peer_handle).await {
                    Ok(join_res) => join_res,
                    Err(_) => peer_handle.await,
                }
            }
        };

        let peer_err: Option<String> = match &peer_join_res {
            Ok(()) => None,
            Err(err) if err.is_cancelled() => Some("peer task was aborted".to_string()),
            Err(err) if err.is_panic() => Some("peer task panicked".to_string()),
            Err(err) => Some(format!("peer task JoinError: {err}")),
        };

        // 3. Propagate results preserving original cause:
        // - On client success: propagate peer panic or failure if peer did not complete cleanly.
        // - On client panic: resume the original client panic payload without secondary polling panic.
        // - On client timeout: panic with client timeout cause and peer status.
        match client_res {
            Ok(Ok(val)) => match peer_join_res {
                Ok(()) => val,
                Err(join_err) => {
                    if join_err.is_panic() {
                        std::panic::resume_unwind(join_err.into_panic());
                    } else {
                        panic!("peer task failed: {join_err}");
                    }
                }
            },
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

    // ------------------------------------------------------------------------
    // Wire Packet Helpers
    // ------------------------------------------------------------------------

    async fn read_wire_packet<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Packet> {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
        let mut bytes = Bytes::from(body);
        Packet::try_from(&mut bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    }

    async fn write_wire_packet<S: AsyncWrite + Unpin>(
        stream: &mut S,
        packet: Packet,
    ) -> std::io::Result<()> {
        let bytes: Bytes = packet
            .try_into()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e}")))?;
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        Ok(())
    }

    async fn handle_init<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut S,
        posix_rename: bool,
        fsync: bool,
    ) -> std::io::Result<()> {
        let init_packet = read_wire_packet(stream).await?;
        assert!(
            matches!(init_packet, Packet::Init(_)),
            "expected SSH_FXP_INIT"
        );

        let mut extensions = HashMap::new();
        if posix_rename {
            extensions.insert("posix-rename@openssh.com".to_string(), "1".to_string());
        }
        if fsync {
            extensions.insert("fsync@openssh.com".to_string(), "1".to_string());
        }

        let ver = Version {
            version: 3,
            extensions,
        };
        write_wire_packet(stream, Packet::Version(ver)).await?;
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Virtual SFTP Peer
    // ------------------------------------------------------------------------

    #[derive(Clone)]
    struct MockVirtualFile {
        attrs: FileAttributes,
        data: Vec<u8>,
    }

    #[derive(Default)]
    struct PeerFaults {
        fault_on_lstat: Option<StatusCode>,
        fault_on_lstat_status_ok: bool,
        fault_on_open: Option<StatusCode>,
        fault_on_open_status_ok: bool,
        fault_on_open_drop: bool,
        fault_on_open_empty_handle: bool,
        fault_on_open_oversized_handle: bool,
        fault_on_write: Option<StatusCode>,
        fault_on_read_corrupt: bool,
        fault_on_read_short: bool,
        fault_on_read_oversized: bool,
        fault_on_read_oversized_multichunk: bool,
        fault_on_read_status_ok: bool,
        fault_on_fstat_status_ok: bool,
        fault_on_fstat_special_mode: bool,
        fault_on_fstat_changed_size: bool,
        fault_on_fsetstat_mismatch: bool,
        fault_on_fsync_refusal: bool,
        fault_on_fsync_drop: bool,
        fault_on_rename_refusal: bool,
        fault_on_rename_drop: bool,
        fault_on_remove_drop: bool,
        fault_on_remove_refusal: Option<StatusCode>,
        change_target_before_rename: bool,
        notify_on_open_dispatched: Option<Arc<tokio::sync::Notify>>,
        on_first_write_ack: Option<Arc<dyn Fn() + Send + Sync>>,
        on_precommit_lstat_reply: Option<Arc<dyn Fn() + Send + Sync>>,
        on_cleanup_close_ack: Option<Arc<dyn Fn() + Send + Sync>>,
        withhold_preflight_lstat_ack: bool,
        withhold_read_ack: bool,
        withhold_fstat_ack: bool,
        withhold_fsync_ack: bool,
        withhold_precommit_lstat_ack: bool,
        withhold_rename_ack: bool,
        withhold_remove_ack: bool,
        notify_on_io_reached: Option<Arc<tokio::sync::Notify>>,
    }

    async fn run_mock_sftp_peer(
        mut stream: DuplexStream,
        posix_rename: bool,
        fsync: bool,
        initial_files: HashMap<String, MockVirtualFile>,
        faults: PeerFaults,
        transcript: Option<Arc<Mutex<Vec<MockWireOp>>>>,
        final_files: Option<Arc<Mutex<HashMap<String, MockVirtualFile>>>>,
    ) {
        if handle_init(&mut stream, posix_rename, fsync).await.is_err() {
            return;
        }

        let mut files = initial_files;
        let mut open_handles: HashMap<String, String> = HashMap::new();
        let mut next_handle_id = 1u32;
        let mut lstat_count = 0usize;
        let mut write_count = 0usize;

        loop {
            let packet = match read_wire_packet(&mut stream).await {
                Ok(p) => p,
                Err(_) => break, // EOF or closed
            };

            match packet {
                Packet::Lstat(lstat) => {
                    if let Some(t) = &transcript {
                        t.lock().unwrap().push(MockWireOp::Lstat {
                            path: lstat.path.clone(),
                        });
                    }

                    lstat_count += 1;
                    if lstat_count == 1 && faults.withhold_preflight_lstat_ack {
                        if let Some(notifier) = &faults.notify_on_io_reached {
                            notifier.notify_one();
                        }
                        continue;
                    }
                    if lstat_count >= 2 && faults.withhold_precommit_lstat_ack {
                        if let Some(notifier) = &faults.notify_on_io_reached {
                            notifier.notify_one();
                        }
                        continue;
                    }

                    if lstat_count >= 2 && faults.change_target_before_rename {
                        if let Some(f) = files.get_mut(&lstat.path) {
                            f.attrs.size = Some(999_999);
                        }
                    }

                    if faults.fault_on_lstat_status_ok {
                        // Return STATUS OK instead of ATTRS
                        let _ =
                            write_wire_packet(&mut stream, Packet::error(lstat.id, StatusCode::Ok))
                                .await;
                        continue;
                    }

                    if let Some(sc) = faults.fault_on_lstat {
                        let _ = write_wire_packet(&mut stream, Packet::error(lstat.id, sc)).await;
                    } else if let Some(f) = files.get(&lstat.path) {
                        let reply = Packet::Attrs(Attrs {
                            id: lstat.id,
                            attrs: f.attrs.clone(),
                        });
                        let _ = write_wire_packet(&mut stream, reply).await;
                        if lstat_count >= 2 {
                            if let Some(cb) = &faults.on_precommit_lstat_reply {
                                cb();
                            }
                        }
                    } else {
                        let _ = write_wire_packet(
                            &mut stream,
                            Packet::error(lstat.id, StatusCode::NoSuchFile),
                        )
                        .await;
                    }
                }
                Packet::Open(open) => {
                    if let Some(t) = &transcript {
                        t.lock().unwrap().push(MockWireOp::Open {
                            filename: open.filename.clone(),
                            pflags: open.pflags,
                            mode: open.attrs.permissions,
                        });
                    }

                    if let Some(notifier) = &faults.notify_on_open_dispatched {
                        notifier.notify_one();
                    }

                    if faults.fault_on_open_drop {
                        let _ = stream.shutdown().await;
                        break;
                    }

                    if faults.fault_on_open_status_ok {
                        // Return STATUS OK instead of HANDLE
                        let _ =
                            write_wire_packet(&mut stream, Packet::error(open.id, StatusCode::Ok))
                                .await;
                        continue;
                    }

                    if let Some(sc) = faults.fault_on_open {
                        let _ = write_wire_packet(&mut stream, Packet::error(open.id, sc)).await;
                        continue;
                    }

                    let has_excl = open.pflags.contains(OpenFlags::CREATE)
                        && open.pflags.contains(OpenFlags::EXCLUDE);
                    if has_excl && files.contains_key(&open.filename) {
                        let _ = write_wire_packet(
                            &mut stream,
                            Packet::error(open.id, StatusCode::Failure),
                        )
                        .await;
                        continue;
                    }

                    let h_str = if faults.fault_on_open_empty_handle {
                        "".to_string()
                    } else if faults.fault_on_open_oversized_handle {
                        "X".repeat(300)
                    } else {
                        let s = format!("handle-{}", next_handle_id);
                        next_handle_id += 1;
                        s
                    };

                    open_handles.insert(h_str.clone(), open.filename.clone());

                    // Model ordinary newly created POSIX file attributes honestly
                    let mut new_attrs = FileAttributes::empty();
                    let base_mode =
                        open.attrs.permissions.unwrap_or(0o600) & POSIX_BASIC_PERMISSIONS_MASK;
                    new_attrs.permissions = Some(POSIX_TYPE_REGULAR | base_mode);
                    new_attrs.size = Some(0);
                    new_attrs.uid = Some(1001);
                    new_attrs.gid = Some(1001);
                    new_attrs.mtime = Some(1700000000);
                    new_attrs.atime = Some(1700000000);

                    files.insert(
                        open.filename,
                        MockVirtualFile {
                            attrs: new_attrs,
                            data: Vec::new(),
                        },
                    );

                    let reply = Packet::Handle(Handle {
                        id: open.id,
                        handle: h_str,
                    });
                    let _ = write_wire_packet(&mut stream, reply).await;
                }
                Packet::Write(write) => {
                    write_count += 1;
                    if let Some(t) = &transcript {
                        t.lock().unwrap().push(MockWireOp::Write {
                            handle: write.handle.clone(),
                            offset: write.offset,
                            len: write.data.len(),
                        });
                    }

                    if let Some(sc) = faults.fault_on_write {
                        let _ = write_wire_packet(&mut stream, Packet::error(write.id, sc)).await;
                        continue;
                    }

                    if let Some(fpath) = open_handles.get(&write.handle) {
                        if let Some(f) = files.get_mut(fpath) {
                            let end = write.offset as usize + write.data.len();
                            if f.data.len() < end {
                                f.data.resize(end, 0);
                            }
                            f.data[write.offset as usize..end].copy_from_slice(&write.data);
                            f.attrs.size = Some(f.data.len() as u64);
                            let _ = write_wire_packet(
                                &mut stream,
                                Packet::error(write.id, StatusCode::Ok),
                            )
                            .await;

                            if write_count == 1 {
                                if let Some(cb) = &faults.on_first_write_ack {
                                    cb();
                                }
                            }
                            continue;
                        }
                    }
                    let _ = write_wire_packet(
                        &mut stream,
                        Packet::error(write.id, StatusCode::Failure),
                    )
                    .await;
                }
                Packet::Read(read) => {
                    if let Some(t) = &transcript {
                        t.lock().unwrap().push(MockWireOp::Read {
                            handle: read.handle.clone(),
                            offset: read.offset,
                            len: read.len,
                        });
                    }

                    if faults.withhold_read_ack {
                        if let Some(notifier) = &faults.notify_on_io_reached {
                            notifier.notify_one();
                        }
                        continue;
                    }

                    if faults.fault_on_read_status_ok {
                        let _ =
                            write_wire_packet(&mut stream, Packet::error(read.id, StatusCode::Ok))
                                .await;
                        continue;
                    }

                    if faults.fault_on_read_corrupt {
                        let corrupted = vec![0xFF; read.len.min(64) as usize];
                        let _ = write_wire_packet(
                            &mut stream,
                            Packet::Data(Data {
                                id: read.id,
                                data: corrupted,
                            }),
                        )
                        .await;
                        continue;
                    }

                    if faults.fault_on_read_short {
                        let slice = vec![0x41]; // exactly 1 byte
                        let _ = write_wire_packet(
                            &mut stream,
                            Packet::Data(Data {
                                id: read.id,
                                data: slice,
                            }),
                        )
                        .await;
                        continue;
                    }

                    if faults.fault_on_read_oversized {
                        let oversized = vec![0x42; read.len as usize + 1024];
                        let _ = write_wire_packet(
                            &mut stream,
                            Packet::Data(Data {
                                id: read.id,
                                data: oversized,
                            }),
                        )
                        .await;
                        continue;
                    }

                    if faults.fault_on_read_oversized_multichunk {
                        // Return 70 KiB of data when requested len is 64 KiB
                        let oversized = vec![0x58; (read.len as usize).saturating_add(6 * 1024)];
                        let _ = write_wire_packet(
                            &mut stream,
                            Packet::Data(Data {
                                id: read.id,
                                data: oversized,
                            }),
                        )
                        .await;
                        continue;
                    }

                    if let Some(fpath) = open_handles.get(&read.handle) {
                        if let Some(f) = files.get(fpath) {
                            let off = read.offset as usize;
                            if off >= f.data.len() {
                                let _ = write_wire_packet(
                                    &mut stream,
                                    Packet::error(read.id, StatusCode::Eof),
                                )
                                .await;
                            } else {
                                let end = (off + read.len as usize).min(f.data.len());
                                let chunk = f.data[off..end].to_vec();
                                let _ = write_wire_packet(
                                    &mut stream,
                                    Packet::Data(Data {
                                        id: read.id,
                                        data: chunk,
                                    }),
                                )
                                .await;
                            }
                            continue;
                        }
                    }
                    let _ =
                        write_wire_packet(&mut stream, Packet::error(read.id, StatusCode::Failure))
                            .await;
                }
                Packet::Fstat(fstat) => {
                    if let Some(t) = &transcript {
                        t.lock().unwrap().push(MockWireOp::Fstat {
                            handle: fstat.handle.clone(),
                        });
                    }

                    if faults.withhold_fstat_ack {
                        if let Some(notifier) = &faults.notify_on_io_reached {
                            notifier.notify_one();
                        }
                        continue;
                    }

                    if faults.fault_on_fstat_status_ok {
                        let _ =
                            write_wire_packet(&mut stream, Packet::error(fstat.id, StatusCode::Ok))
                                .await;
                        continue;
                    }

                    if let Some(fpath) = open_handles.get(&fstat.handle) {
                        if let Some(f) = files.get(fpath) {
                            let mut attrs = f.attrs.clone();
                            if faults.fault_on_fstat_special_mode {
                                attrs.permissions = Some(0o140644); // socket mode
                            }
                            if faults.fault_on_fstat_changed_size {
                                attrs.size = Some(999_999);
                            }
                            let reply = Packet::Attrs(Attrs {
                                id: fstat.id,
                                attrs,
                            });
                            let _ = write_wire_packet(&mut stream, reply).await;
                            continue;
                        }
                    }
                    let _ = write_wire_packet(
                        &mut stream,
                        Packet::error(fstat.id, StatusCode::Failure),
                    )
                    .await;
                }
                Packet::FSetStat(fsetstat) => {
                    if let Some(t) = &transcript {
                        t.lock().unwrap().push(MockWireOp::FSetStat {
                            handle: fsetstat.handle.clone(),
                            uid: fsetstat.attrs.uid,
                            gid: fsetstat.attrs.gid,
                            permissions: fsetstat.attrs.permissions,
                        });
                    }

                    if let Some(fpath) = open_handles.get(&fsetstat.handle) {
                        if let Some(f) = files.get_mut(fpath) {
                            if !faults.fault_on_fsetstat_mismatch {
                                if let Some(u) = fsetstat.attrs.uid {
                                    f.attrs.uid = Some(u);
                                }
                                if let Some(g) = fsetstat.attrs.gid {
                                    f.attrs.gid = Some(g);
                                }
                                if let Some(p) = fsetstat.attrs.permissions {
                                    f.attrs.permissions = Some(p);
                                }
                            }
                            let _ = write_wire_packet(
                                &mut stream,
                                Packet::error(fsetstat.id, StatusCode::Ok),
                            )
                            .await;
                            continue;
                        }
                    }
                    let _ = write_wire_packet(
                        &mut stream,
                        Packet::error(fsetstat.id, StatusCode::Failure),
                    )
                    .await;
                }
                Packet::Close(close) => {
                    if let Some(t) = &transcript {
                        t.lock().unwrap().push(MockWireOp::Close {
                            handle: close.handle.clone(),
                        });
                    }

                    open_handles.remove(&close.handle);
                    let _ = write_wire_packet(&mut stream, Packet::error(close.id, StatusCode::Ok))
                        .await;

                    if let Some(cb) = &faults.on_cleanup_close_ack {
                        cb();
                    }
                }
                Packet::Remove(remove) => {
                    if let Some(t) = &transcript {
                        t.lock().unwrap().push(MockWireOp::Remove {
                            filename: remove.filename.clone(),
                        });
                    }

                    if faults.withhold_remove_ack {
                        if let Some(notifier) = &faults.notify_on_io_reached {
                            notifier.notify_one();
                        }
                        continue;
                    }

                    if faults.fault_on_remove_drop {
                        let _ = stream.shutdown().await;
                        break;
                    }

                    if let Some(sc) = faults.fault_on_remove_refusal {
                        let _ = write_wire_packet(&mut stream, Packet::error(remove.id, sc)).await;
                        continue;
                    }

                    files.remove(&remove.filename);
                    let _ =
                        write_wire_packet(&mut stream, Packet::error(remove.id, StatusCode::Ok))
                            .await;
                }
                Packet::Extended(ext) => {
                    if ext.request == "fsync@openssh.com" {
                        let handle_str = String::from_utf8_lossy(&ext.data).to_string();
                        if let Some(t) = &transcript {
                            t.lock()
                                .unwrap()
                                .push(MockWireOp::Fsync { handle: handle_str });
                        }

                        if faults.withhold_fsync_ack {
                            if let Some(notifier) = &faults.notify_on_io_reached {
                                notifier.notify_one();
                            }
                            continue;
                        }

                        if faults.fault_on_fsync_drop {
                            let _ = stream.shutdown().await;
                            break;
                        }
                        if faults.fault_on_fsync_refusal {
                            let _ = write_wire_packet(
                                &mut stream,
                                Packet::error(ext.id, StatusCode::PermissionDenied),
                            )
                            .await;
                        } else {
                            let _ = write_wire_packet(
                                &mut stream,
                                Packet::error(ext.id, StatusCode::Ok),
                            )
                            .await;
                        }
                    } else if ext.request == "posix-rename@openssh.com" {
                        let mut oldpath_str = String::new();
                        let mut newpath_str = String::new();

                        let mut cur = &ext.data[..];
                        if cur.len() >= 4 {
                            let mut lbuf = [0u8; 4];
                            lbuf.copy_from_slice(&cur[..4]);
                            let old_len = u32::from_be_bytes(lbuf) as usize;
                            cur = &cur[4..];
                            if cur.len() >= old_len {
                                oldpath_str = String::from_utf8_lossy(&cur[..old_len]).to_string();
                                cur = &cur[old_len..];
                                if cur.len() >= 4 {
                                    lbuf.copy_from_slice(&cur[..4]);
                                    let new_len = u32::from_be_bytes(lbuf) as usize;
                                    cur = &cur[4..];
                                    if cur.len() >= new_len {
                                        newpath_str =
                                            String::from_utf8_lossy(&cur[..new_len]).to_string();
                                    }
                                }
                            }
                        }

                        if let Some(t) = &transcript {
                            t.lock().unwrap().push(MockWireOp::PosixRename {
                                oldpath: oldpath_str.clone(),
                                newpath: newpath_str.clone(),
                            });
                        }

                        if faults.withhold_rename_ack {
                            if let Some(notifier) = &faults.notify_on_io_reached {
                                notifier.notify_one();
                            }
                            continue;
                        }

                        if faults.change_target_before_rename {
                            for f in files.values_mut() {
                                f.attrs.size = Some(999_999);
                            }
                        }

                        if faults.fault_on_rename_drop {
                            let _ = stream.shutdown().await;
                            break;
                        }

                        if faults.fault_on_rename_refusal {
                            let _ = write_wire_packet(
                                &mut stream,
                                Packet::error(ext.id, StatusCode::PermissionDenied),
                            )
                            .await;
                        } else {
                            if let Some(src_f) = files.remove(&oldpath_str) {
                                files.insert(newpath_str, src_f);
                            }
                            let _ = write_wire_packet(
                                &mut stream,
                                Packet::error(ext.id, StatusCode::Ok),
                            )
                            .await;
                        }
                    } else {
                        let _ = write_wire_packet(
                            &mut stream,
                            Packet::error(ext.id, StatusCode::OpUnsupported),
                        )
                        .await;
                    }
                }
                _ => {
                    let _ =
                        write_wire_packet(&mut stream, Packet::error(0, StatusCode::BadMessage))
                            .await;
                }
            }
        }

        if let Some(out_files) = final_files {
            *out_files.lock().unwrap() = files;
        }
    }

    fn make_valid_target_file(size: u64, content: &[u8]) -> MockVirtualFile {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(size);
        attrs.uid = Some(1001);
        attrs.gid = Some(1001);
        attrs.permissions = Some(POSIX_TYPE_REGULAR | 0o644);
        attrs.mtime = Some(1700000000);
        attrs.atime = Some(1700000000);
        MockVirtualFile {
            attrs,
            data: content.to_vec(),
        }
    }

    struct TestLiveness {
        live: AtomicBool,
    }

    impl TestLiveness {
        fn new(live: bool) -> Self {
            Self {
                live: AtomicBool::new(live),
            }
        }

        fn set_live(&self, live: bool) {
            self.live.store(live, Ordering::SeqCst);
        }
    }

    impl WriteLivenessContext for TestLiveness {
        fn check_liveness(&self) -> Result<(), String> {
            if self.live.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err("test context marked inactive".to_string())
            }
        }
    }

    // ------------------------------------------------------------------------
    // Tests (All 12 Original Tests Preserved + Wire Assertions + Regressions)
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_success_empty_multi_chunk_exact_512kib() {
        // 1. Empty file (0 bytes) success
        let transcript1 = Arc::new(Mutex::new(Vec::new()));
        let final_files1 = Arc::new(Mutex::new(HashMap::new()));
        let t1 = transcript1.clone();
        let ff1 = final_files1.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/log/app.log".to_string(),
                    make_valid_target_file(10, b"0123456789"),
                );
                run_mock_sftp_peer(
                    stream,
                    true,
                    true,
                    files,
                    PeerFaults::default(),
                    Some(t1),
                    Some(ff1),
                )
                .await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res =
                    execute_atomic_text_write(&mut adapter, "/var/log/app.log", b"", &live, None)
                        .await;
                assert!(res.is_confirmed());
                if let AtomicWriteOutcome::ConfirmedCommit(receipt) = res {
                    assert_eq!(receipt.bytes_written, 0);
                    assert_eq!(
                        receipt.sha256_hex,
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    );
                }
            },
        )
        .await;

        // Verify wire assertions for empty file
        {
            let ops = transcript1.lock().unwrap();
            let has_open = ops.iter().any(|op| matches!(op, MockWireOp::Open { pflags, mode, .. }
                if pflags.contains(OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE)
                && !pflags.contains(OpenFlags::TRUNCATE)
                && !pflags.contains(OpenFlags::APPEND)
                && *mode == Some(0o600)));
            assert!(
                has_open,
                "expected exclusive 0600 Open without truncate/append"
            );
            let has_rename = ops.iter().any(|op| matches!(op, MockWireOp::PosixRename { newpath, .. } if newpath == "/var/log/app.log"));
            assert!(has_rename, "expected PosixRename commit");
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(!has_remove, "expected zero Remove on successful commit");
        }
        {
            let files = final_files1.lock().unwrap();
            let committed = files
                .get("/var/log/app.log")
                .expect("destination file must exist");
            assert_eq!(committed.data.len(), 0);
            assert_eq!(
                committed.attrs.permissions.unwrap() & POSIX_BASIC_PERMISSIONS_MASK,
                0o644
            );
        }

        // 2. Multi-chunk file (150 KiB across 3 chunks)
        let multi_chunk_data = vec![b'X'; 150 * 1024];
        let multi_chunk_expected_sha = hex::encode(Sha256::digest(&multi_chunk_data));
        let data_clone = multi_chunk_data.clone();
        let transcript2 = Arc::new(Mutex::new(Vec::new()));
        let t2 = transcript2.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/log/app.log".to_string(),
                    make_valid_target_file(100, &[b'A'; 100]),
                );
                run_mock_sftp_peer(
                    stream,
                    true,
                    true,
                    files,
                    PeerFaults::default(),
                    Some(t2),
                    None,
                )
                .await;
            },
            move |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/log/app.log",
                    &data_clone,
                    &live,
                    None,
                )
                .await;
                assert!(res.is_confirmed());
                if let AtomicWriteOutcome::ConfirmedCommit(receipt) = res {
                    assert_eq!(receipt.bytes_written, 150 * 1024);
                    assert_eq!(receipt.sha256_hex, multi_chunk_expected_sha);
                }
            },
        )
        .await;

        // Verify wire assertions for multi-chunk: writes <= 64 KiB, readbacks <= 64 KiB
        {
            let ops = transcript2.lock().unwrap();
            let write_ops: Vec<_> = ops
                .iter()
                .filter_map(|op| match op {
                    MockWireOp::Write { len, offset, .. } => Some((*len, *offset)),
                    _ => None,
                })
                .collect();
            assert_eq!(write_ops.len(), 3);
            assert_eq!(write_ops[0], (64 * 1024, 0));
            assert_eq!(write_ops[1], (64 * 1024, 64 * 1024));
            assert_eq!(write_ops[2], (22 * 1024, 128 * 1024));

            let read_ops: Vec<_> = ops
                .iter()
                .filter_map(|op| match op {
                    MockWireOp::Read { len, offset, .. } => Some((*len, *offset)),
                    _ => None,
                })
                .collect();
            assert!(read_ops
                .iter()
                .all(|(len, _)| *len <= MAX_WRITE_CHUNK_SIZE as u32));
        }

        // 3. Exact 512 KiB (MAX_PREVIEW_BYTES = 524,288 bytes)
        let max_data = vec![b'Z'; MAX_PREVIEW_BYTES as usize];
        let max_expected_sha = hex::encode(Sha256::digest(&max_data));
        let max_clone = max_data.clone();

        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/log/app.log".to_string(),
                    make_valid_target_file(50, &[b'B'; 50]),
                );
                run_mock_sftp_peer(stream, true, true, files, PeerFaults::default(), None, None)
                    .await;
            },
            move |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/log/app.log",
                    &max_clone,
                    &live,
                    None,
                )
                .await;
                assert!(res.is_confirmed());
                if let AtomicWriteOutcome::ConfirmedCommit(receipt) = res {
                    assert_eq!(receipt.bytes_written, MAX_PREVIEW_BYTES);
                    assert_eq!(receipt.sha256_hex, max_expected_sha);
                }
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_preflight_refusal_oversized_nul_invalid_path_extensions() {
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let t = transcript.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/valid/target.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                run_mock_sftp_peer(
                    stream,
                    true,
                    true,
                    files,
                    PeerFaults::default(),
                    Some(t),
                    None,
                )
                .await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);

                // 1. Oversized content (> 512 KiB)
                let oversized = vec![b'a'; (MAX_PREVIEW_BYTES + 1) as usize];
                let res1 = execute_atomic_text_write(
                    &mut adapter,
                    "/valid/target.txt",
                    &oversized,
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res1,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::InputTooLarge { .. },
                        ..
                    }
                ));

                // 2. Content with NUL byte
                let nul_content = b"hello\0world";
                let res2 = execute_atomic_text_write(
                    &mut adapter,
                    "/valid/target.txt",
                    nul_content,
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res2,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::ContainsNulByte,
                        ..
                    }
                ));

                // 3. Invalid UTF-8
                let invalid_utf8 = [0xFF, 0xFE, 0xFD];
                let res3 = execute_atomic_text_write(
                    &mut adapter,
                    "/valid/target.txt",
                    &invalid_utf8,
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res3,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::InvalidUtf8,
                        ..
                    }
                ));

                // 4. Invalid paths (relative, trailing slash, backslash, root)
                let res4 = execute_atomic_text_write(
                    &mut adapter,
                    "relative/path.txt",
                    b"valid",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res4,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::InvalidPath(_),
                        ..
                    }
                ));

                let res5 =
                    execute_atomic_text_write(&mut adapter, "/", b"valid", &live, None).await;
                assert!(matches!(
                    res5,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::InvalidPath(_),
                        ..
                    }
                ));

                let res6 = execute_atomic_text_write(
                    &mut adapter,
                    "/path/../forbidden",
                    b"valid",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res6,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::InvalidPath(_),
                        ..
                    }
                ));
            },
        )
        .await;

        // Verify wire assertions: zero remote mutations / zero Open dispatched on preflight refusal
        {
            let ops = transcript.lock().unwrap();
            let has_open = ops.iter().any(|op| matches!(op, MockWireOp::Open { .. }));
            assert!(
                !has_open,
                "preflight refusal must dispatch zero Open packets"
            );
        }

        // Missing posix-rename or fsync extension capability
        run_scoped_peer_test(
            |stream| async move {
                let files = HashMap::new();
                run_mock_sftp_peer(
                    stream,
                    false,
                    true,
                    files,
                    PeerFaults::default(),
                    None,
                    None,
                )
                .await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/valid/target.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::MissingCapabilities { .. },
                        ..
                    }
                ));
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_target_classification_exact_type_mask_symlink_socket_missing_attrs_oversized() {
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let t = transcript.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();

                // 1. Symlink (0o120000 | 0o777)
                let mut symlink = make_valid_target_file(10, b"target.txt");
                symlink.attrs.permissions = Some(0o120777);
                files.insert("/test/symlink.txt".to_string(), symlink);

                // 2. Directory (0o040000 | 0o755)
                let mut dir = make_valid_target_file(4096, b"");
                dir.attrs.permissions = Some(0o040755);
                files.insert("/test/directory".to_string(), dir);

                // 3. Socket (0o140000 | 0o777)
                let mut sock = make_valid_target_file(0, b"");
                sock.attrs.permissions = Some(0o140777);
                files.insert("/test/socket.sock".to_string(), sock);

                // 4. FIFO (0o010000 | 0o666)
                let mut fifo = make_valid_target_file(0, b"");
                fifo.attrs.permissions = Some(0o010666);
                files.insert("/test/fifo.pipe".to_string(), fifo);

                // 5. Special permission bit (SetUID 0o104755)
                let mut suid = make_valid_target_file(10, b"suid");
                suid.attrs.permissions = Some(POSIX_TYPE_REGULAR | 0o4755);
                files.insert("/test/suid.bin".to_string(), suid);

                // 6. Missing uid & gid (SFTPv3 UIDGID bit cleared)
                let mut missing_uidgid = make_valid_target_file(10, b"nouid");
                missing_uidgid.attrs.uid = None;
                missing_uidgid.attrs.gid = None;
                files.insert("/test/nouid.txt".to_string(), missing_uidgid);

                // 7. Missing permissions
                let mut missing_perms = make_valid_target_file(10, b"noperms");
                missing_perms.attrs.permissions = None;
                files.insert("/test/noperms.txt".to_string(), missing_perms);

                // 8. Missing size
                let mut missing_sz = make_valid_target_file(10, b"nosz");
                missing_sz.attrs.size = None;
                files.insert("/test/nosz.txt".to_string(), missing_sz);

                // 9. Oversized original (> 512 KiB)
                let oversized_orig = make_valid_target_file(MAX_PREVIEW_BYTES + 10, b"");
                files.insert("/test/oversized.orig".to_string(), oversized_orig);

                run_mock_sftp_peer(
                    stream,
                    true,
                    true,
                    files,
                    PeerFaults::default(),
                    Some(t),
                    None,
                )
                .await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);

                // Symlink -> rejected
                let res1 = execute_atomic_text_write(
                    &mut adapter,
                    "/test/symlink.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res1,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetNotRegularFile { .. },
                        ..
                    }
                ));

                // Directory -> rejected
                let res2 = execute_atomic_text_write(
                    &mut adapter,
                    "/test/directory",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res2,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetNotRegularFile { .. },
                        ..
                    }
                ));

                // Socket -> rejected
                let res3 = execute_atomic_text_write(
                    &mut adapter,
                    "/test/socket.sock",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res3,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetNotRegularFile { .. },
                        ..
                    }
                ));

                // FIFO -> rejected
                let res4 = execute_atomic_text_write(
                    &mut adapter,
                    "/test/fifo.pipe",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res4,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetNotRegularFile { .. },
                        ..
                    }
                ));

                // SUID -> rejected
                let res5 =
                    execute_atomic_text_write(&mut adapter, "/test/suid.bin", b"data", &live, None)
                        .await;
                assert!(matches!(
                    res5,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetHasSpecialPermissions { .. },
                        ..
                    }
                ));

                // Missing uid/gid -> rejected
                let res6 = execute_atomic_text_write(
                    &mut adapter,
                    "/test/nouid.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res6,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetMissingAttributes(_),
                        ..
                    }
                ));

                // Missing permissions -> rejected
                let res7 = execute_atomic_text_write(
                    &mut adapter,
                    "/test/noperms.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res7,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetMissingAttributes(_),
                        ..
                    }
                ));

                // Missing size -> rejected
                let res8 =
                    execute_atomic_text_write(&mut adapter, "/test/nosz.txt", b"data", &live, None)
                        .await;
                assert!(matches!(
                    res8,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetMissingAttributes(_),
                        ..
                    }
                ));

                // Oversized original -> rejected
                let res9 = execute_atomic_text_write(
                    &mut adapter,
                    "/test/oversized.orig",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res9,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetOriginalTooLarge { .. },
                        ..
                    }
                ));

                // Non-existent target -> rejected
                let res10 = execute_atomic_text_write(
                    &mut adapter,
                    "/test/nonexistent.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;
                assert!(matches!(
                    res10,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetNotFound,
                        ..
                    }
                ));
            },
        )
        .await;

        // Verify wire assertions: across all 10 preflight refusals, zero Open packets sent
        {
            let ops = transcript.lock().unwrap();
            let has_open = ops.iter().any(|op| matches!(op, MockWireOp::Open { .. }));
            assert!(
                !has_open,
                "target classification refusals must never dispatch Open"
            );
        }
    }

    #[tokio::test]
    async fn test_exclusive_open_flags_and_collision_zero_remove() {
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let final_files = Arc::new(Mutex::new(HashMap::new()));
        let t = transcript.clone();
        let ff = final_files.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/config.json".to_string(),
                    make_valid_target_file(10, b"{\"a\":1}"),
                );
                let faults = PeerFaults {
                    fault_on_open: Some(StatusCode::Failure), // simulate collision on open
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t), Some(ff)).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/config.json",
                    b"{\"a\":2}",
                    &live,
                    None,
                )
                .await;

                // When open fails/collides, ownership is unconfirmed: Outcome MUST be NotCreated, ZERO remove!
                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::NotCreated,
                        ..
                    }
                ));
                // Adapter remains Ready because remote refusal is deterministic
                assert_eq!(adapter.state(), AdapterLifecycleState::Ready);
            },
        )
        .await;

        // Wire assertions: Open was sent with EXCL flag, but ZERO Remove was sent
        {
            let ops = transcript.lock().unwrap();
            let open_op = ops
                .iter()
                .find(|op| matches!(op, MockWireOp::Open { .. }))
                .expect("Open must be dispatched");
            if let MockWireOp::Open {
                filename,
                pflags,
                mode,
            } = open_op
            {
                assert!(pflags.contains(
                    OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::READ | OpenFlags::WRITE
                ));
                assert!(!pflags.contains(OpenFlags::TRUNCATE));
                assert!(!pflags.contains(OpenFlags::APPEND));
                assert_eq!(*mode, Some(0o600));
                assert!(filename.starts_with("/var/.shellaxon-text-"));
            }
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(
                !has_remove,
                "collision/failed open must result in ZERO Remove packets"
            );
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(!has_rename, "collision must dispatch zero PosixRename");
        }
        {
            let files = final_files.lock().unwrap();
            let orig = files
                .get("/var/config.json")
                .expect("original target must remain untouched");
            assert_eq!(orig.data, b"{\"a\":1}");
        }
    }

    #[tokio::test]
    async fn test_owned_write_refusal_cleanup_confined_to_temp_no_rename() {
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let final_files = Arc::new(Mutex::new(HashMap::new()));
        let t = transcript.clone();
        let ff = final_files.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/config.json".to_string(),
                    make_valid_target_file(10, b"old-content"),
                );
                let faults = PeerFaults {
                    fault_on_write: Some(StatusCode::Failure),
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t), Some(ff)).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/config.json",
                    b"new-content",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        error: AtomicWriteError::WriteFailed { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        // Wire assertions: Remove is dispatched ONLY on temp path, never destination, and zero PosixRename
        {
            let ops = transcript.lock().unwrap();
            let remove_ops: Vec<_> = ops
                .iter()
                .filter_map(|op| match op {
                    MockWireOp::Remove { filename } => Some(filename.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(remove_ops.len(), 1, "exactly one Remove must be dispatched");
            assert!(
                remove_ops[0].starts_with("/var/.shellaxon-text-"),
                "Remove must target owned temp path"
            );
            assert_ne!(
                remove_ops[0], "/var/config.json",
                "Remove must NEVER target destination"
            );

            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(!has_rename, "write failure must dispatch zero PosixRename");
        }
        {
            let files = final_files.lock().unwrap();
            let target = files
                .get("/var/config.json")
                .expect("destination file must remain untouched");
            assert_eq!(target.data, b"old-content");
        }
    }

    #[tokio::test]
    async fn test_fsync_explicit_refusal_vs_io_timeout_poisoned_retention() {
        // 1. Explicit refusal on fsync: adapter stays Ready, temp file is cleanly removed
        let transcript1 = Arc::new(Mutex::new(Vec::new()));
        let t1 = transcript1.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/data.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_fsync_refusal: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t1), None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/data.txt",
                    b"updated",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        error: AtomicWriteError::FsyncFailed(_),
                        ..
                    }
                ));
            },
        )
        .await;

        {
            let ops = transcript1.lock().unwrap();
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { filename } if filename.starts_with("/var/.shellaxon-text-")));
            assert!(
                has_remove,
                "explicit fsync refusal must cleanly remove temp file"
            );
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(!has_rename, "zero rename on fsync refusal");
        }

        // 2. IO drop on fsync: adapter is poisoned, temp file is retained (NOT removed over dead channel)
        let transcript2 = Arc::new(Mutex::new(Vec::new()));
        let t2 = transcript2.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/data.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_fsync_drop: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t2), None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/data.txt",
                    b"updated",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::Retained { .. },
                        error: AtomicWriteError::FsyncFailed(_),
                        ..
                    }
                ));
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;

        {
            let ops = transcript2.lock().unwrap();
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(
                !has_remove,
                "poisoned adapter must NEVER attempt remove over dead channel"
            );
        }
    }

    #[tokio::test]
    async fn test_lost_open_acknowledgement_no_claimed_ownership_no_remove() {
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let t = transcript.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/etc/hosts".to_string(),
                    make_valid_target_file(12, b"127.0.0.1 lo"),
                );
                let faults = PeerFaults {
                    fault_on_open_drop: true, // peer closes connection when Open arrives
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t), None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/etc/hosts",
                    b"new-hosts",
                    &live,
                    None,
                )
                .await;

                // Lost open acknowledgement must result in UnknownOwnership without attempting remove
                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::UnknownOwnership { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        {
            let ops = transcript.lock().unwrap();
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(
                !has_remove,
                "lost open ack must result in zero Remove packets"
            );
        }
    }

    #[tokio::test]
    async fn test_readback_short_corrupt_oversized_and_basic_metadata_mismatch_no_commit() {
        // 1. Corrupt readback
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/app/data.bin".to_string(),
                    make_valid_target_file(5, b"hello"),
                );
                let faults = PeerFaults {
                    fault_on_read_corrupt: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res =
                    execute_atomic_text_write(&mut adapter, "/app/data.bin", b"world", &live, None)
                        .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::ReadbackDigestMismatch { .. },
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        // 2. Short readback
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/app/data.bin".to_string(),
                    make_valid_target_file(5, b"hello"),
                );
                let faults = PeerFaults {
                    fault_on_read_short: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/app/data.bin",
                    b"long-payload-string",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        // 3. Metadata mismatch: after fsetstat, fstat does not match original target attrs
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/app/data.bin".to_string(),
                    make_valid_target_file(5, b"hello"),
                );
                let faults = PeerFaults {
                    fault_on_fsetstat_mismatch: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/app/data.bin",
                    b"valid-data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::MetadataVerificationMismatch { .. },
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        // 4. Oversized readback chunk (> to_read)
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/app/data.bin".to_string(),
                    make_valid_target_file(5, b"hello"),
                );
                let faults = PeerFaults {
                    fault_on_read_oversized: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/app/data.bin",
                    b"valid-data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::ReadbackFailed(_),
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_liveness_invalidation_before_creation_after_write_before_commit() {
        // 1. Invalidation before temp file creation -> PreflightRefusal, zero mutations
        let transcript1 = Arc::new(Mutex::new(Vec::new()));
        let t1 = transcript1.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/app/test.txt".to_string(),
                    make_valid_target_file(5, b"hello"),
                );
                run_mock_sftp_peer(
                    stream,
                    true,
                    true,
                    files,
                    PeerFaults::default(),
                    Some(t1),
                    None,
                )
                .await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                live.set_live(false); // dynamically invalidate before start
                let res =
                    execute_atomic_text_write(&mut adapter, "/app/test.txt", b"new", &live, None)
                        .await;
                assert!(res.is_preflight_refusal());
                assert_eq!(res.destination(), "/app/test.txt");
                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::ContextInvalidated(_),
                        ..
                    }
                ));
            },
        )
        .await;

        {
            let ops = transcript1.lock().unwrap();
            let has_open = ops.iter().any(|op| matches!(op, MockWireOp::Open { .. }));
            assert!(
                !has_open,
                "invalidated liveness before creation must dispatch ZERO Open"
            );
        }

        // 2. Invalidation after first write / before commit -> PreCommitFailure with Retained temp
        // Multi-chunk payload (>64 KiB) verifies first WRITE acknowledged, and exactly 1 WRITE / NO second chunk dispatched
        let gate = NativeWriteLivenessGate::new();
        let gate_clone = gate.clone();
        let transcript2 = Arc::new(Mutex::new(Vec::new()));
        let t2 = transcript2.clone();
        let final_files2 = Arc::new(Mutex::new(HashMap::new()));
        let ff2 = final_files2.clone();
        let multi_chunk_payload = vec![b'U'; 100 * 1024];

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/app/test2.txt".to_string(),
                    make_valid_target_file(5, b"hello"),
                );
                let faults = PeerFaults {
                    on_first_write_ack: Some(Arc::new(move || {
                        gate_clone.revoke();
                    })),
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t2), Some(ff2)).await;
            },
            move |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/app/test2.txt",
                    &multi_chunk_payload,
                    &gate,
                    None,
                )
                .await;
                assert!(!res.is_preflight_refusal());
                assert_eq!(res.destination(), "/app/test2.txt");
                assert!(matches!(
                    res.cleanup_outcome(),
                    Some(TempCleanupOutcome::Retained { .. })
                ));
            },
        )
        .await;

        {
            let ops = transcript2.lock().unwrap();
            let write_ops = ops
                .iter()
                .filter(|op| matches!(op, MockWireOp::Write { .. }))
                .count();
            assert_eq!(
                write_ops, 1,
                "first acknowledged WRITE must happen and exactly 1 WRITE must be dispatched (no second or later mutations)"
            );
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(
                !has_rename,
                "revoked liveness must NEVER dispatch PosixRename"
            );
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(
                !has_remove,
                "revoked liveness must NEVER dispatch cross-session Remove"
            );
        }
        {
            let files = final_files2.lock().unwrap();
            let tgt = files.get("/app/test2.txt").expect("target must exist");
            assert_eq!(tgt.data, b"hello", "destination must remain unchanged");
        }
    }

    #[tokio::test]
    async fn test_cancellation_after_dispatch_bounded_channel_teardown() {
        let open_dispatched = Arc::new(tokio::sync::Notify::new());
        let open_dispatched_peer = open_dispatched.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/app/data.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    notify_on_open_dispatched: Some(open_dispatched_peer),
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            move |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);

                // Start atomic write in a scoped block and cancel in-flight
                {
                    let mut write_fut = Box::pin(execute_atomic_text_write(
                        &mut adapter,
                        "/app/data.txt",
                        b"new-data",
                        &live,
                        None,
                    ));

                    // Wait until Open packet is actually dispatched to peer
                    tokio::select! {
                        biased;
                        _ = open_dispatched.notified() => {
                            // Drop future while in-flight
                            drop(write_fut);
                        }
                        _ = &mut write_fut => {
                            panic!("write unexpectedly completed before cancellation");
                        }
                    }
                }

                // Adapter must be poisoned by in-flight cancellation
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_posix_rename_refusal_vs_uncertain_lost_ack() {
        // 1. Explicit refusal on posix-rename: temp cleaned up, target NOT deleted, no retry
        let transcript1 = Arc::new(Mutex::new(Vec::new()));
        let final_files1 = Arc::new(Mutex::new(HashMap::new()));
        let t1 = transcript1.clone();
        let ff1 = final_files1.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/config.json".to_string(),
                    make_valid_target_file(10, b"old-config"),
                );
                let faults = PeerFaults {
                    fault_on_rename_refusal: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t1), Some(ff1)).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/config.json",
                    b"new-config",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::CommitRefused { .. },
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        {
            let files = final_files1.lock().unwrap();
            let target = files
                .get("/var/config.json")
                .expect("destination file must remain untouched on rename refusal");
            assert_eq!(target.data, b"old-config");
        }

        // 2. Lost acknowledgement / connection drop on posix-rename: Uncertain outcome, temp NOT deleted
        let transcript2 = Arc::new(Mutex::new(Vec::new()));
        let final_files2 = Arc::new(Mutex::new(HashMap::new()));
        let t2 = transcript2.clone();
        let ff2 = final_files2.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/config.json".to_string(),
                    make_valid_target_file(10, b"old-config"),
                );
                let faults = PeerFaults {
                    fault_on_rename_drop: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t2), Some(ff2)).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/config.json",
                    b"new-config",
                    &live,
                    None,
                )
                .await;

                assert!(res.is_uncertain());
                assert_eq!(res.destination(), "/var/config.json");
            },
        )
        .await;

        {
            let ops = transcript2.lock().unwrap();
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(
                !has_remove,
                "uncertain rename must NEVER delete destination or temp file"
            );
        }
    }

    #[tokio::test]
    async fn test_target_fingerprint_changed_before_commit_aborts_and_removes_temp() {
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let final_files = Arc::new(Mutex::new(HashMap::new()));
        let t = transcript.clone();
        let ff = final_files.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/config.json".to_string(),
                    make_valid_target_file(10, b"old-config"),
                );
                let faults = PeerFaults {
                    change_target_before_rename: true, // modifies target size
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t), Some(ff)).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = TestLiveness::new(true);
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/config.json",
                    b"new-config",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::TargetFingerprintChanged { .. },
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        {
            let ops = transcript.lock().unwrap();
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(
                !has_rename,
                "fingerprint mismatch must dispatch ZERO PosixRename"
            );
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { filename } if filename.starts_with("/var/.shellaxon-text-")));
            assert!(
                has_remove,
                "temp file must be cleanly removed on fingerprint mismatch"
            );
        }
    }

    // ------------------------------------------------------------------------
    // New Comprehensive Regressions & Wire Effect Tests
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_invalid_and_exhausted_program_budget_no_io_and_bounded_expiration() {
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let t = transcript.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/budget.txt".to_string(),
                    make_valid_target_file(10, b"0123456789"),
                );
                run_mock_sftp_peer(
                    stream,
                    true,
                    true,
                    files,
                    PeerFaults::default(),
                    Some(t),
                    None,
                )
                .await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;

                // 1. Zero budget -> PreflightRefusal, ZERO I/O
                let opt_zero = AtomicWriteOptions {
                    program_write_budget: Duration::ZERO,
                };
                let res1 = execute_atomic_text_write(
                    &mut adapter,
                    "/var/budget.txt",
                    b"data",
                    &live,
                    Some(opt_zero),
                )
                .await;
                assert!(matches!(
                    res1,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::InvalidBudget(_),
                        ..
                    }
                ));

                // 2. Excess budget (> 120s) -> PreflightRefusal, ZERO I/O
                let opt_excess = AtomicWriteOptions {
                    program_write_budget: Duration::from_secs(121),
                };
                let res2 = execute_atomic_text_write(
                    &mut adapter,
                    "/var/budget.txt",
                    b"data",
                    &live,
                    Some(opt_excess),
                )
                .await;
                assert!(matches!(
                    res2,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::InvalidBudget(_),
                        ..
                    }
                ));

                // 3. Overflow budget (Duration::MAX) -> PreflightRefusal, NO panic, ZERO I/O
                let opt_max = AtomicWriteOptions {
                    program_write_budget: Duration::MAX,
                };
                let res3 = execute_atomic_text_write(
                    &mut adapter,
                    "/var/budget.txt",
                    b"data",
                    &live,
                    Some(opt_max),
                )
                .await;
                assert!(matches!(
                    res3,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::InvalidBudget(_),
                        ..
                    }
                ));
            },
        )
        .await;

        // Verify that zero wire operations were dispatched for invalid budgets
        {
            let ops = transcript.lock().unwrap();
            assert_eq!(
                ops.len(),
                0,
                "invalid budgets must dispatch ZERO wire packets"
            );
        }

        // 4. Positive finite budget expiry during awaited preflight LSTAT:
        // Chosen IO reached, withhold ACK forces budget expiry; bounded relative to 5s adapter timeout.
        {
            let transcript_p = Arc::new(Mutex::new(Vec::new()));
            let t_p = transcript_p.clone();
            let final_files_p = Arc::new(Mutex::new(HashMap::new()));
            let ff_p = final_files_p.clone();
            let io_reached = Arc::new(tokio::sync::Notify::new());
            let io_reached_clone = io_reached.clone();

            run_scoped_peer_test(
                move |stream| async move {
                    let mut files = HashMap::new();
                    files.insert(
                        "/var/preflight_exp.txt".to_string(),
                        make_valid_target_file(10, b"orig_pre10"),
                    );
                    let faults = PeerFaults {
                        withhold_preflight_lstat_ack: true,
                        notify_on_io_reached: Some(io_reached_clone),
                        ..Default::default()
                    };
                    run_mock_sftp_peer(stream, true, true, files, faults, Some(t_p), Some(ff_p)).await;
                },
                move |stream| async move {
                    let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                    let live = AlwaysLiveContext;
                    let opt = AtomicWriteOptions {
                        program_write_budget: Duration::from_millis(150),
                    };

                    let start = tokio::time::Instant::now();
                    let res = execute_atomic_text_write(
                        &mut adapter,
                        "/var/preflight_exp.txt",
                        b"new_data",
                        &live,
                        Some(opt),
                    )
                    .await;
                    let elapsed = start.elapsed();

                    assert!(
                        elapsed < Duration::from_secs(2),
                        "preflight lstat must expire boundedly by budget ({elapsed:?}), well before 5s adapter timeout"
                    );
                    assert!(
                        matches!(
                            res,
                            AtomicWriteOutcome::PreflightRefusal {
                                reason: PreflightRefusalReason::Timeout(_),
                                ..
                            }
                        ),
                        "expected PreflightRefusal Timeout, got {res:?}"
                    );
                    assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
                },
            )
            .await;

            {
                let ops = transcript_p.lock().unwrap();
                let lstat_count = ops
                    .iter()
                    .filter(|op| matches!(op, MockWireOp::Lstat { .. }))
                    .count();
                assert_eq!(lstat_count, 1, "exactly 1 preflight Lstat dispatched");
                assert!(
                    !ops.iter().any(|op| matches!(op, MockWireOp::Open { .. })),
                    "ZERO Open"
                );
                assert!(
                    !ops.iter().any(|op| matches!(op, MockWireOp::Write { .. })),
                    "ZERO Write"
                );
                assert!(
                    !ops.iter()
                        .any(|op| matches!(op, MockWireOp::PosixRename { .. })),
                    "ZERO PosixRename"
                );
                assert!(
                    !ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. })),
                    "ZERO Remove"
                );
            }
            {
                let files = final_files_p.lock().unwrap();
                let tgt = files
                    .get("/var/preflight_exp.txt")
                    .expect("target must exist");
                assert_eq!(
                    tgt.data, b"orig_pre10",
                    "target content must remain unchanged"
                );
            }
        }

        // 5. Positive finite budget expiry during awaited readback:
        // Chosen IO reached, withhold ACK forces budget expiry; bounded relative to 5s adapter timeout.
        {
            let transcript_r = Arc::new(Mutex::new(Vec::new()));
            let t_r = transcript_r.clone();
            let final_files_r = Arc::new(Mutex::new(HashMap::new()));
            let ff_r = final_files_r.clone();
            let io_reached = Arc::new(tokio::sync::Notify::new());
            let io_reached_clone = io_reached.clone();

            run_scoped_peer_test(
                move |stream| async move {
                    let mut files = HashMap::new();
                    files.insert(
                        "/var/readback_exp.txt".to_string(),
                        make_valid_target_file(10, b"orig_read0"),
                    );
                    let faults = PeerFaults {
                        withhold_read_ack: true,
                        notify_on_io_reached: Some(io_reached_clone),
                        ..Default::default()
                    };
                    run_mock_sftp_peer(stream, true, true, files, faults, Some(t_r), Some(ff_r)).await;
                },
                move |stream| async move {
                    let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                    let live = AlwaysLiveContext;
                    let opt = AtomicWriteOptions {
                        program_write_budget: Duration::from_millis(200),
                    };

                    let start = tokio::time::Instant::now();
                    let res = execute_atomic_text_write(
                        &mut adapter,
                        "/var/readback_exp.txt",
                        b"new_read_data",
                        &live,
                        Some(opt),
                    )
                    .await;
                    let elapsed = start.elapsed();

                    assert!(
                        elapsed < Duration::from_secs(2),
                        "readback must expire boundedly by budget ({elapsed:?}), well before 5s adapter timeout"
                    );
                    assert!(
                        matches!(
                            res,
                            AtomicWriteOutcome::PreCommitFailure {
                                cleanup_outcome: TempCleanupOutcome::Retained { .. },
                                ..
                            }
                        ),
                        "expected PreCommitFailure with Retained temp, got {res:?}"
                    );
                    assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
                },
            )
            .await;

            {
                let ops = transcript_r.lock().unwrap();
                assert!(
                    ops.iter().any(|op| matches!(op, MockWireOp::Open { .. })),
                    "Open dispatched"
                );
                assert!(
                    ops.iter().any(|op| matches!(op, MockWireOp::Write { .. })),
                    "Write dispatched"
                );
                assert!(
                    ops.iter().any(|op| matches!(op, MockWireOp::Read { .. })),
                    "Read dispatched"
                );
                assert!(
                    !ops.iter()
                        .any(|op| matches!(op, MockWireOp::PosixRename { .. })),
                    "ZERO PosixRename"
                );
            }
            {
                let files = final_files_r.lock().unwrap();
                let tgt = files
                    .get("/var/readback_exp.txt")
                    .expect("target must exist");
                assert_eq!(
                    tgt.data, b"orig_read0",
                    "target content must remain unchanged"
                );
            }
        }

        // 6. Positive finite budget expiry on empty-content path:
        // Withhold fstat ACK on empty temp file verification; bounded relative to 5s adapter timeout.
        {
            let transcript_e = Arc::new(Mutex::new(Vec::new()));
            let t_e = transcript_e.clone();
            let final_files_e = Arc::new(Mutex::new(HashMap::new()));
            let ff_e = final_files_e.clone();
            let io_reached = Arc::new(tokio::sync::Notify::new());
            let io_reached_clone = io_reached.clone();

            run_scoped_peer_test(
                move |stream| async move {
                    let mut files = HashMap::new();
                    files.insert(
                        "/var/empty_exp.txt".to_string(),
                        make_valid_target_file(10, b"orig_empty"),
                    );
                    let faults = PeerFaults {
                        withhold_fstat_ack: true,
                        notify_on_io_reached: Some(io_reached_clone),
                        ..Default::default()
                    };
                    run_mock_sftp_peer(stream, true, true, files, faults, Some(t_e), Some(ff_e)).await;
                },
                move |stream| async move {
                    let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                    let live = AlwaysLiveContext;
                    let opt = AtomicWriteOptions {
                        program_write_budget: Duration::from_millis(200),
                    };

                    let start = tokio::time::Instant::now();
                    let res = execute_atomic_text_write(
                        &mut adapter,
                        "/var/empty_exp.txt",
                        b"",
                        &live,
                        Some(opt),
                    )
                    .await;
                    let elapsed = start.elapsed();

                    assert!(
                        elapsed < Duration::from_secs(2),
                        "empty content fstat must expire boundedly by budget ({elapsed:?}), well before 5s adapter timeout"
                    );
                    assert!(
                        matches!(
                            res,
                            AtomicWriteOutcome::PreCommitFailure {
                                cleanup_outcome: TempCleanupOutcome::Retained { .. },
                                ..
                            }
                        ),
                        "expected PreCommitFailure with Retained temp, got {res:?}"
                    );
                    assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
                },
            )
            .await;

            {
                let ops = transcript_e.lock().unwrap();
                assert!(
                    ops.iter().any(|op| matches!(op, MockWireOp::Open { .. })),
                    "Open dispatched"
                );
                assert!(
                    ops.iter().any(|op| matches!(op, MockWireOp::Fstat { .. })),
                    "Fstat dispatched"
                );
                assert!(
                    !ops.iter()
                        .any(|op| matches!(op, MockWireOp::PosixRename { .. })),
                    "ZERO PosixRename"
                );
            }
            {
                let files = final_files_e.lock().unwrap();
                let tgt = files.get("/var/empty_exp.txt").expect("target must exist");
                assert_eq!(
                    tgt.data, b"orig_empty",
                    "target content must remain unchanged"
                );
            }
        }

        // 7. Positive finite budget expiry during awaited metadata (fsync):
        // Chosen IO reached, withhold fsync ACK; bounded relative to 5s adapter timeout.
        {
            let transcript_f = Arc::new(Mutex::new(Vec::new()));
            let t_f = transcript_f.clone();
            let final_files_f = Arc::new(Mutex::new(HashMap::new()));
            let ff_f = final_files_f.clone();
            let io_reached = Arc::new(tokio::sync::Notify::new());
            let io_reached_clone = io_reached.clone();

            run_scoped_peer_test(
                move |stream| async move {
                    let mut files = HashMap::new();
                    files.insert(
                        "/var/fsync_exp.txt".to_string(),
                        make_valid_target_file(10, b"orig_fsync"),
                    );
                    let faults = PeerFaults {
                        withhold_fsync_ack: true,
                        notify_on_io_reached: Some(io_reached_clone),
                        ..Default::default()
                    };
                    run_mock_sftp_peer(stream, true, true, files, faults, Some(t_f), Some(ff_f)).await;
                },
                move |stream| async move {
                    let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                    let live = AlwaysLiveContext;
                    let opt = AtomicWriteOptions {
                        program_write_budget: Duration::from_millis(200),
                    };

                    let start = tokio::time::Instant::now();
                    let res = execute_atomic_text_write(
                        &mut adapter,
                        "/var/fsync_exp.txt",
                        b"fsync_data",
                        &live,
                        Some(opt),
                    )
                    .await;
                    let elapsed = start.elapsed();

                    assert!(
                        elapsed < Duration::from_secs(2),
                        "fsync must expire boundedly by budget ({elapsed:?}), well before 5s adapter timeout"
                    );
                    assert!(
                        matches!(
                            res,
                            AtomicWriteOutcome::PreCommitFailure {
                                cleanup_outcome: TempCleanupOutcome::Retained { .. },
                                ..
                            }
                        ),
                        "expected PreCommitFailure with Retained temp, got {res:?}"
                    );
                    assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
                },
            )
            .await;

            {
                let ops = transcript_f.lock().unwrap();
                assert!(
                    ops.iter().any(|op| matches!(op, MockWireOp::Fsync { .. })),
                    "Fsync dispatched"
                );
                assert!(
                    !ops.iter()
                        .any(|op| matches!(op, MockWireOp::PosixRename { .. })),
                    "ZERO PosixRename"
                );
            }
            {
                let files = final_files_f.lock().unwrap();
                let tgt = files.get("/var/fsync_exp.txt").expect("target must exist");
                assert_eq!(
                    tgt.data, b"orig_fsync",
                    "target content must remain unchanged"
                );
            }
        }

        // 8. Positive finite budget expiry during awaited precommit LSTAT:
        // Chosen IO reached, withhold precommit Lstat ACK; bounded relative to 5s adapter timeout.
        {
            let transcript_c = Arc::new(Mutex::new(Vec::new()));
            let t_c = transcript_c.clone();
            let final_files_c = Arc::new(Mutex::new(HashMap::new()));
            let ff_c = final_files_c.clone();
            let io_reached = Arc::new(tokio::sync::Notify::new());
            let io_reached_clone = io_reached.clone();

            run_scoped_peer_test(
                move |stream| async move {
                    let mut files = HashMap::new();
                    files.insert(
                        "/var/precommit_exp.txt".to_string(),
                        make_valid_target_file(10, b"orig_precm"),
                    );
                    let faults = PeerFaults {
                        withhold_precommit_lstat_ack: true,
                        notify_on_io_reached: Some(io_reached_clone),
                        ..Default::default()
                    };
                    run_mock_sftp_peer(stream, true, true, files, faults, Some(t_c), Some(ff_c)).await;
                },
                move |stream| async move {
                    let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                    let live = AlwaysLiveContext;
                    let opt = AtomicWriteOptions {
                        program_write_budget: Duration::from_millis(250),
                    };

                    let start = tokio::time::Instant::now();
                    let res = execute_atomic_text_write(
                        &mut adapter,
                        "/var/precommit_exp.txt",
                        b"precommit_data",
                        &live,
                        Some(opt),
                    )
                    .await;
                    let elapsed = start.elapsed();

                    assert!(
                        elapsed < Duration::from_secs(2),
                        "precommit lstat must expire boundedly by budget ({elapsed:?}), well before 5s adapter timeout"
                    );
                    assert!(
                        matches!(
                            res,
                            AtomicWriteOutcome::PreCommitFailure { .. }
                        ),
                        "expected PreCommitFailure, got {res:?}"
                    );
                    assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
                },
            )
            .await;

            {
                let ops = transcript_c.lock().unwrap();
                let lstat_count = ops
                    .iter()
                    .filter(|op| matches!(op, MockWireOp::Lstat { .. }))
                    .count();
                assert_eq!(lstat_count, 2, "preflight + precommit Lstat dispatched");
                assert!(
                    !ops.iter()
                        .any(|op| matches!(op, MockWireOp::PosixRename { .. })),
                    "ZERO PosixRename"
                );
            }
            {
                let files = final_files_c.lock().unwrap();
                let tgt = files
                    .get("/var/precommit_exp.txt")
                    .expect("target must exist");
                assert_eq!(
                    tgt.data, b"orig_precm",
                    "target content must remain unchanged"
                );
            }
        }

        // 9. Positive finite budget expiry during commit POSIX rename (dispatched then lost ACK):
        // Uncertain commit, NO auto-retry, NO rollback claim.
        {
            let transcript_u = Arc::new(Mutex::new(Vec::new()));
            let t_u = transcript_u.clone();
            let final_files_u = Arc::new(Mutex::new(HashMap::new()));
            let ff_u = final_files_u.clone();
            let io_reached = Arc::new(tokio::sync::Notify::new());
            let io_reached_clone = io_reached.clone();

            run_scoped_peer_test(
                move |stream| async move {
                    let mut files = HashMap::new();
                    files.insert(
                        "/var/rename_exp.txt".to_string(),
                        make_valid_target_file(10, b"orig_renam"),
                    );
                    let faults = PeerFaults {
                        withhold_rename_ack: true,
                        notify_on_io_reached: Some(io_reached_clone),
                        ..Default::default()
                    };
                    run_mock_sftp_peer(stream, true, true, files, faults, Some(t_u), Some(ff_u)).await;
                },
                move |stream| async move {
                    let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                    let live = AlwaysLiveContext;
                    let opt = AtomicWriteOptions {
                        program_write_budget: Duration::from_millis(250),
                    };

                    let start = tokio::time::Instant::now();
                    let res = execute_atomic_text_write(
                        &mut adapter,
                        "/var/rename_exp.txt",
                        b"commit_data",
                        &live,
                        Some(opt),
                    )
                    .await;
                    let elapsed = start.elapsed();

                    assert!(
                        elapsed < Duration::from_secs(2),
                        "rename must expire boundedly by budget ({elapsed:?}), well before 5s adapter timeout"
                    );
                    assert!(
                        matches!(
                            res,
                            AtomicWriteOutcome::CommitDispatchedUncertain { .. }
                        ),
                        "expected CommitDispatchedUncertain, got {res:?}"
                    );
                },
            )
            .await;

            {
                let ops = transcript_u.lock().unwrap();
                let rename_count = ops
                    .iter()
                    .filter(|op| matches!(op, MockWireOp::PosixRename { .. }))
                    .count();
                assert_eq!(
                    rename_count, 1,
                    "exactly 1 PosixRename dispatched across wire"
                );
                assert!(
                    !ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. })),
                    "uncertain commit must NEVER delete target or temp"
                );
            }
            {
                let files = final_files_u.lock().unwrap();
                let tgt = files.get("/var/rename_exp.txt").expect("target must exist");
                assert_eq!(
                    tgt.data, b"orig_renam",
                    "destination must remain intact with NO rollback delete"
                );
            }
        }

        // 10. Positive finite budget expiry during cleanup removal path:
        // Pre-commit failure with healthy adapter dispatches Remove; withhold Remove ACK yields RemovalUncertain.
        {
            let transcript_rm = Arc::new(Mutex::new(Vec::new()));
            let t_rm = transcript_rm.clone();
            let final_files_rm = Arc::new(Mutex::new(HashMap::new()));
            let ff_rm = final_files_rm.clone();
            let io_reached = Arc::new(tokio::sync::Notify::new());
            let io_reached_clone = io_reached.clone();

            run_scoped_peer_test(
                move |stream| async move {
                    let mut files = HashMap::new();
                    files.insert(
                        "/var/remove_exp.txt".to_string(),
                        make_valid_target_file(10, b"orig_remov"),
                    );
                    let faults = PeerFaults {
                        fault_on_write: Some(StatusCode::Failure),
                        withhold_remove_ack: true,
                        notify_on_io_reached: Some(io_reached_clone),
                        ..Default::default()
                    };
                    run_mock_sftp_peer(stream, true, true, files, faults, Some(t_rm), Some(ff_rm)).await;
                },
                move |stream| async move {
                    let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                    let live = AlwaysLiveContext;
                    let opt = AtomicWriteOptions {
                        program_write_budget: Duration::from_millis(250),
                    };

                    let start = tokio::time::Instant::now();
                    let res = execute_atomic_text_write(
                        &mut adapter,
                        "/var/remove_exp.txt",
                        b"remove_path_data",
                        &live,
                        Some(opt),
                    )
                    .await;
                    let elapsed = start.elapsed();

                    assert!(
                        elapsed < Duration::from_secs(2),
                        "cleanup remove must expire boundedly by budget ({elapsed:?}), well before 5s adapter timeout"
                    );
                    assert!(
                        matches!(
                            res,
                            AtomicWriteOutcome::PreCommitFailure {
                                cleanup_outcome: TempCleanupOutcome::RemovalUncertain { .. },
                                ..
                            }
                        ),
                        "expected PreCommitFailure with RemovalUncertain, got {res:?}"
                    );
                },
            )
            .await;

            {
                let ops = transcript_rm.lock().unwrap();
                assert!(
                    ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. })),
                    "Remove packet dispatched"
                );
                assert!(
                    !ops.iter()
                        .any(|op| matches!(op, MockWireOp::PosixRename { .. })),
                    "ZERO PosixRename"
                );
            }
            {
                let files = final_files_rm.lock().unwrap();
                let tgt = files.get("/var/remove_exp.txt").expect("target must exist");
                assert_eq!(
                    tgt.data, b"orig_remov",
                    "target content must remain unchanged"
                );
            }
        }
    }

    #[tokio::test]
    async fn test_malformed_open_and_status_replies_poison_and_unknown_ownership() {
        // 1. Empty Open handle -> poisoned, UnknownOwnership, ZERO Remove
        let transcript1 = Arc::new(Mutex::new(Vec::new()));
        let t1 = transcript1.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/target.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_open_empty_handle: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t1), None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/target.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::UnknownOwnership { .. },
                        ..
                    }
                ));
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;

        {
            let ops = transcript1.lock().unwrap();
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(!has_remove, "empty handle must NEVER dispatch Remove");
        }

        // 2. STATUS OK returned to Open instead of Handle -> poisoned, UnknownOwnership, ZERO Remove
        let transcript2 = Arc::new(Mutex::new(Vec::new()));
        let t2 = transcript2.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/target.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_open_status_ok: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t2), None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/target.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::UnknownOwnership { .. },
                        ..
                    }
                ));
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;

        {
            let ops = transcript2.lock().unwrap();
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(!has_remove, "STATUS OK to open must NEVER dispatch Remove");
        }

        // 3. STATUS OK returned to Lstat instead of Attrs -> poisoned, PreflightRefusal, ZERO Open
        let transcript3 = Arc::new(Mutex::new(Vec::new()));
        let t3 = transcript3.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/target.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_lstat_status_ok: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t3), None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/target.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;

                assert!(res.is_preflight_refusal());
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;

        {
            let ops = transcript3.lock().unwrap();
            let has_open = ops.iter().any(|op| matches!(op, MockWireOp::Open { .. }));
            assert!(!has_open, "STATUS OK to lstat must NEVER dispatch Open");
        }

        // 4. Oversized Open handle (>256 B) -> poisoned, UnknownOwnership, ZERO Remove, target unchanged
        let transcript4 = Arc::new(Mutex::new(Vec::new()));
        let t4 = transcript4.clone();
        let final_files4 = Arc::new(Mutex::new(HashMap::new()));
        let ff4 = final_files4.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/target.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_open_oversized_handle: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t4), Some(ff4)).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/target.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        cleanup_outcome: TempCleanupOutcome::UnknownOwnership { .. },
                        ..
                    }
                ));
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;

        {
            let ops = transcript4.lock().unwrap();
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(!has_remove, "oversized handle must NEVER dispatch Remove");
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(
                !has_rename,
                "oversized handle must NEVER dispatch PosixRename"
            );
        }
        {
            let files = final_files4.lock().unwrap();
            let tgt = files.get("/var/target.txt").expect("target must exist");
            assert_eq!(
                tgt.data, b"1234567890",
                "target content must remain unchanged"
            );
        }

        // 5. STATUS OK returned to Fstat instead of Attrs -> poisoned, PreCommitFailure, ZERO Rename, target unchanged
        let transcript5 = Arc::new(Mutex::new(Vec::new()));
        let t5 = transcript5.clone();
        let final_files5 = Arc::new(Mutex::new(HashMap::new()));
        let ff5 = final_files5.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/target.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_fstat_status_ok: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t5), Some(ff5)).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/target.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(res, AtomicWriteOutcome::PreCommitFailure { .. }));
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;

        {
            let ops = transcript5.lock().unwrap();
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(
                !has_rename,
                "STATUS OK to fstat must NEVER dispatch PosixRename"
            );
        }
        {
            let files = final_files5.lock().unwrap();
            let tgt = files.get("/var/target.txt").expect("target must exist");
            assert_eq!(
                tgt.data, b"1234567890",
                "target content must remain unchanged"
            );
        }

        // 6. STATUS OK returned to Read instead of Data -> poisoned, PreCommitFailure, ZERO Rename, target unchanged
        let transcript6 = Arc::new(Mutex::new(Vec::new()));
        let t6 = transcript6.clone();
        let final_files6 = Arc::new(Mutex::new(HashMap::new()));
        let ff6 = final_files6.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/target.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_read_status_ok: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t6), Some(ff6)).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/target.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(res, AtomicWriteOutcome::PreCommitFailure { .. }));
                assert_eq!(adapter.state(), AdapterLifecycleState::Poisoned);
            },
        )
        .await;

        {
            let ops = transcript6.lock().unwrap();
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(
                !has_rename,
                "STATUS OK to read must NEVER dispatch PosixRename"
            );
        }
        {
            let files = final_files6.lock().unwrap();
            let tgt = files.get("/var/target.txt").expect("target must exist");
            assert_eq!(
                tgt.data, b"1234567890",
                "target content must remain unchanged"
            );
        }

        // 7. Preserve valid nonOK/EOF semantics: NoSuchFile on preflight lstat yields TargetNotFound without poisoning adapter
        run_scoped_peer_test(
            move |stream| async move {
                let files = HashMap::new();
                run_mock_sftp_peer(stream, true, true, files, PeerFaults::default(), None, None)
                    .await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/nonexistent.txt",
                    b"data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreflightRefusal {
                        reason: PreflightRefusalReason::TargetNotFound,
                        ..
                    }
                ));
                assert_eq!(adapter.state(), AdapterLifecycleState::Ready);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_readback_multichunk_oversized_chunk_and_temp_attribute_validation() {
        // 1. Multi-chunk readback returns > to_read but <= remaining (e.g. 70 KiB when 64 KiB requested)
        let multi_chunk_data = vec![b'M'; 150 * 1024];
        let transcript1 = Arc::new(Mutex::new(Vec::new()));
        let t1 = transcript1.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/multi.txt".to_string(),
                    make_valid_target_file(100, &[b'A'; 100]),
                );
                let faults = PeerFaults {
                    fault_on_read_oversized_multichunk: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t1), None).await;
            },
            move |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/multi.txt",
                    &multi_chunk_data,
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::ReadbackFailed(_),
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        {
            let ops = transcript1.lock().unwrap();
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(
                !has_rename,
                "oversized readback chunk must NEVER dispatch PosixRename"
            );
        }

        // 2. Temp fstat reports socket mode (0o140644) instead of regular file
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/mode.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_fstat_special_mode: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/mode.txt",
                    b"valid-data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::MetadataVerificationMismatch { .. },
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        // 3. Temp fstat reports unexpected size change
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/size.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_fstat_changed_size: true,
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/size.txt",
                    b"valid-data",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::FstatSizeMismatch { .. },
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_stage_sync_liveness_revocation_at_write_precommit_and_cleanup() {
        // 1. Stage-sync revocation after precommit LSTAT reply -> assert rename is absent
        let gate = NativeWriteLivenessGate::new();
        let gate_clone = gate.clone();
        let transcript = Arc::new(Mutex::new(Vec::new()));
        let t = transcript.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/precommit.txt".to_string(),
                    make_valid_target_file(10, b"old-content"),
                );
                let faults = PeerFaults {
                    on_precommit_lstat_reply: Some(Arc::new(move || {
                        gate_clone.revoke();
                    })),
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t), None).await;
            },
            move |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/precommit.txt",
                    b"new-content",
                    &gate,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::ContextInvalidated(_),
                        cleanup_outcome: TempCleanupOutcome::Retained { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        {
            let ops = transcript.lock().unwrap();
            let has_rename = ops
                .iter()
                .any(|op| matches!(op, MockWireOp::PosixRename { .. }));
            assert!(!has_rename, "precommit revocation must prevent PosixRename");
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(
                !has_remove,
                "revocation during precommit must retain temp without Remove"
            );
        }

        // 2. Stage-sync revocation during cleanup CLOSE -> assert Remove is absent
        let gate2 = NativeWriteLivenessGate::new();
        let gate2_clone = gate2.clone();
        let transcript2 = Arc::new(Mutex::new(Vec::new()));
        let t2 = transcript2.clone();

        run_scoped_peer_test(
            move |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/cleanup.txt".to_string(),
                    make_valid_target_file(10, b"old-content"),
                );
                let faults = PeerFaults {
                    fault_on_write: Some(StatusCode::Failure), // trigger failure and cleanup
                    on_cleanup_close_ack: Some(Arc::new(move || {
                        gate2_clone.revoke(); // revoke during cleanup close
                    })),
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, Some(t2), None).await;
            },
            move |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/cleanup.txt",
                    b"new-content",
                    &gate2,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::WriteFailed { .. },
                        cleanup_outcome: TempCleanupOutcome::Retained { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        {
            let ops = transcript2.lock().unwrap();
            let has_close = ops.iter().any(|op| matches!(op, MockWireOp::Close { .. }));
            assert!(has_close, "Close was dispatched");
            let has_remove = ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. }));
            assert!(
                !has_remove,
                "revocation during cleanup Close must prevent subsequent Remove"
            );
        }
    }

    #[tokio::test]
    async fn test_cleanup_lost_remove_ack_distinguished_from_clean_and_retained() {
        // 1. Connection dropped during Remove -> RemovalUncertain, preserving original error
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/lost.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_write: Some(StatusCode::Failure),
                    fault_on_remove_drop: true, // drops connection when Remove arrives
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/lost.txt",
                    b"updated",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::WriteFailed { .. },
                        cleanup_outcome: TempCleanupOutcome::RemovalUncertain { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        // 2. Remove returns NoSuchFile -> CleanlyRemoved (already absent)
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/absent.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_write: Some(StatusCode::Failure),
                    fault_on_remove_refusal: Some(StatusCode::NoSuchFile),
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/absent.txt",
                    b"updated",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::WriteFailed { .. },
                        cleanup_outcome: TempCleanupOutcome::CleanlyRemoved { .. },
                        ..
                    }
                ));
            },
        )
        .await;

        // 3. Remove returns PermissionDenied -> Retained
        run_scoped_peer_test(
            |stream| async move {
                let mut files = HashMap::new();
                files.insert(
                    "/var/denied.txt".to_string(),
                    make_valid_target_file(10, b"1234567890"),
                );
                let faults = PeerFaults {
                    fault_on_write: Some(StatusCode::Failure),
                    fault_on_remove_refusal: Some(StatusCode::PermissionDenied),
                    ..Default::default()
                };
                run_mock_sftp_peer(stream, true, true, files, faults, None, None).await;
            },
            |stream| async move {
                let mut adapter = SftpAtomicAdapter::connect(stream).await.unwrap();
                let live = AlwaysLiveContext;
                let res = execute_atomic_text_write(
                    &mut adapter,
                    "/var/denied.txt",
                    b"updated",
                    &live,
                    None,
                )
                .await;

                assert!(matches!(
                    res,
                    AtomicWriteOutcome::PreCommitFailure {
                        error: AtomicWriteError::WriteFailed { .. },
                        cleanup_outcome: TempCleanupOutcome::Retained { .. },
                        ..
                    }
                ));
            },
        )
        .await;
    }

    // ------------------------------------------------------------------------
    // Scoped Peer Test Harness Lifecycle & Single-Reap Teardown Regressions
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_run_scoped_peer_test_with_timeout_harness_regressions() {
        struct DropWitness(Arc<AtomicBool>);
        impl Drop for DropWitness {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        // Case 1: Injected client panic.
        // Peer task must be reaped boundedly (drop witness triggers), and original
        // client panic payload must be preserved without completed-JoinHandle secondary panic.
        {
            let peer_dropped = Arc::new(AtomicBool::new(false));
            let peer_dropped_clone = Arc::clone(&peer_dropped);
            let (stage_tx, stage_rx) = tokio::sync::oneshot::channel::<()>();

            let panic_res = std::panic::AssertUnwindSafe(run_scoped_peer_test_with_timeout(
                move |mut server_stream| async move {
                    let _witness = DropWitness(peer_dropped_clone);
                    let mut buf = [0u8; 16];
                    let _ = server_stream.read(&mut buf).await;
                    let _ = stage_tx.send(());

                    // Await client stream drop (EOF) or peer abort
                    let _ = server_stream.read(&mut buf).await;
                },
                |mut client_stream| async move {
                    client_stream.write_all(b"ping").await.unwrap();
                    client_stream.flush().await.unwrap();
                    stage_rx.await.unwrap();
                    panic!("injected client panic payload for harness regression");
                },
                Duration::from_secs(5),
                Duration::from_secs(5),
            ))
            .catch_unwind()
            .await;

            assert!(
                panic_res.is_err(),
                "client panic must be propagated to caller"
            );
            let err_payload = panic_res.unwrap_err();
            let msg = err_payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| err_payload.downcast_ref::<String>().map(|s| s.as_str()))
                .unwrap_or("");
            assert_eq!(
                msg, "injected client panic payload for harness regression",
                "original client panic payload must be preserved"
            );
            assert!(
                peer_dropped.load(Ordering::SeqCst),
                "peer task must be aborted/reaped and dropped on client panic"
            );
        }

        // Case 2: Injected hung client (timeout) with pending peer.
        // Finite client timeout fires, peer task is aborted and reaped boundedly,
        // and client timeout cause is preserved.
        {
            let peer_dropped = Arc::new(AtomicBool::new(false));
            let peer_dropped_clone = Arc::clone(&peer_dropped);
            let (stage_tx, stage_rx) = tokio::sync::oneshot::channel::<()>();

            let timeout_res = std::panic::AssertUnwindSafe(run_scoped_peer_test_with_timeout(
                move |_server_stream| async move {
                    let _witness = DropWitness(peer_dropped_clone);
                    let _ = stage_tx.send(());
                    futures_util::future::pending::<()>().await;
                },
                |_client_stream| async move {
                    stage_rx.await.unwrap();
                    futures_util::future::pending::<()>().await;
                },
                Duration::from_millis(50),
                Duration::from_millis(500),
            ))
            .catch_unwind()
            .await;

            assert!(timeout_res.is_err(), "client timeout must panic");
            let err_payload = timeout_res.unwrap_err();
            let msg = err_payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| err_payload.downcast_ref::<String>().map(|s| s.as_str()))
                .unwrap_or("");
            assert!(
                msg.contains("client task did not finish within bounded"),
                "panic message must preserve client timeout cause, got: {msg}"
            );
            assert!(
                peer_dropped.load(Ordering::SeqCst),
                "pending peer task must be aborted and reaped boundedly on client timeout"
            );
        }

        // Case 3: Injected peer panic when client succeeds.
        // Harness must propagate the peer panic payload directly.
        {
            let peer_panic_res = std::panic::AssertUnwindSafe(run_scoped_peer_test_with_timeout(
                |_server_stream| async move {
                    panic!("injected peer panic payload for harness regression");
                },
                |mut client_stream| async move {
                    let mut buf = [0u8; 16];
                    let _ = client_stream.read(&mut buf).await;
                    "success_val"
                },
                Duration::from_secs(5),
                Duration::from_secs(5),
            ))
            .catch_unwind()
            .await;

            assert!(
                peer_panic_res.is_err(),
                "peer panic must be propagated to caller"
            );
            let err_payload = peer_panic_res.unwrap_err();
            let msg = err_payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| err_payload.downcast_ref::<String>().map(|s| s.as_str()))
                .unwrap_or("");
            assert_eq!(
                msg, "injected peer panic payload for harness regression",
                "original peer panic payload must be preserved"
            );
        }
    }
}
