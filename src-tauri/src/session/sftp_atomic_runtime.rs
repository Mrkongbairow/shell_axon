// Staged for the production SFTP text-save path; not every internal helper has a
// live caller yet, and the unused-surface lint is tracked in docs/tech-debt.md.
#![allow(dead_code)]

//! Private native atomic SFTP channel and session binding runtime.
//!
//! This module binds the accepted internal SFTP protocol adapter (`SftpAtomicAdapter`)
//! to an active, authenticated native SSH transport handle (`SshSessionHandle`) and verified
//! session context (`SessionManager`).
//!
//! # Safety & Lifecycle Contract
//! - Shared per-handle gate (`AtomicSftpGate`): atomic CAS (`Idle -> Opening`), sticky `Indeterminate`.
//! - Single-ownership: concurrent callers fail immediately with `Busy` before I/O.
//! - Ambiguous channel open timeout or drop latches `Indeterminate`, requiring a reconnect to clear.
//! - Known server refusal releases the gate cleanly back to `Idle`.
//! - Bounded whole acquisition budget positive non-zero <= 15s.
//! - Channel received establishes owned teardown; failures tear down only this owned channel,
//!   leaving other channels on the same SSH connection intact.
//! - Subsystem request must explicitly wait for `ChannelMsg::Success` before SFTP INIT.
//! - Mandatory extension gate: requires both `posix-rename@openssh.com` v1 and `fsync@openssh.com` v1.
//! - Non-cloneable runtime bundle (`SftpAtomicRuntimeBundle`) binds genuine native context implementing
//!   `writer::WriteLivenessContext`.
//! - Safe teardown: local owned adapter is dropped before the gate permit is released.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelMsg;
use tokio::time::Instant;

use super::manager::SessionManager;
use super::sftp_atomic::{SftpAtomicAdapter, DEFAULT_MAX_FRAME_LEN};
use super::transport::{AtomicGateError, AtomicSftpGate, AtomicSftpGateState, SshSessionHandle};

/// Maximum allowable whole acquisition budget (15 seconds).
pub(crate) const MAX_ACQUISITION_BUDGET: Duration = Duration::from_secs(15);

// ============================================================================
// Errors
// ============================================================================

/// Typed errors produced during atomic SFTP channel and runtime binding.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SftpAtomicRuntimeError {
    #[error("Pre-dispatch invalid input or context: {0}")]
    PreDispatchInvalidContext(String),

    #[error("Pending-open uncertainty (remote channel presence unknown, reconnect required): {0}")]
    PendingOpenUncertainty(String),

    #[error("Explicit subsystem refusal: {0}")]
    ExplicitSubsystemRefusal(String),

    #[error("Known-channel local teardown: {0}")]
    KnownChannelLocalTeardown(String),

    #[error("Atomic SFTP acquisition busy: an atomic channel is currently opening or active")]
    Busy,

    #[allow(dead_code)]
    #[error("Framing or protocol error: {0}")]
    Protocol(String),
}

// ============================================================================
// Coordinator Outcome
// ============================================================================

/// Typed outcome returned by the atomic SFTP write coordinator and facade.
#[derive(Debug)]
pub(crate) enum SftpAtomicCoordinatorOutcome {
    /// Confirmed commit: temp file written, verified, synced, closed, and atomically renamed.
    ConfirmedCommit(crate::session::sftp_atomic::writer::ConfirmedCommitReceipt),

    /// Preflight refusal: the request was rejected prior to any remote mutation.
    PreflightRefusal {
        destination: String,
        reason: crate::session::sftp_atomic::writer::PreflightRefusalReason,
    },

    /// Pre-commit failure: an error occurred prior to atomic rename, accompanied by an explicit
    /// temporary file cleanup outcome.
    PreCommitFailure {
        destination: String,
        error: crate::session::sftp_atomic::writer::AtomicWriteError,
        cleanup_outcome: crate::session::sftp_atomic::writer::TempCleanupOutcome,
    },

    /// Dispatched commit uncertain: posix-rename was sent across the wire, but acknowledgement
    /// was indeterminate, lost, or timed out. Target is NOT deleted, no auto-retry.
    CommitDispatchedUncertain {
        destination: String,
        temp_path: String,
        reason: String,
    },

    /// Acquisition failed before invoking the writer (writer was never called).
    AcquisitionFailure(SftpAtomicRuntimeError),

    /// Write execution was in-flight (polled), but interrupted by outer deadline, task abort,
    /// or cancellation before a definitive writer outcome could be determined.
    /// Reconnect is required; target and temp state may be indeterminate.
    InFlightInterruption { destination: String, reason: String },
}

impl SftpAtomicCoordinatorOutcome {
    pub(crate) fn is_confirmed(&self) -> bool {
        matches!(self, Self::ConfirmedCommit(_))
    }

    pub(crate) fn is_uncertain(&self) -> bool {
        matches!(
            self,
            Self::CommitDispatchedUncertain { .. } | Self::InFlightInterruption { .. }
        )
    }

    pub(crate) fn is_preflight_refusal(&self) -> bool {
        matches!(self, Self::PreflightRefusal { .. })
    }

    pub(crate) fn reconnect_required(&self) -> bool {
        match self {
            Self::ConfirmedCommit(_) => false,
            Self::PreflightRefusal { .. } => false,
            Self::PreCommitFailure {
                cleanup_outcome, ..
            } => match cleanup_outcome {
                crate::session::sftp_atomic::writer::TempCleanupOutcome::NotCreated
                | crate::session::sftp_atomic::writer::TempCleanupOutcome::CleanlyRemoved {
                    ..
                } => false,
                crate::session::sftp_atomic::writer::TempCleanupOutcome::Retained { .. }
                | crate::session::sftp_atomic::writer::TempCleanupOutcome::UnknownOwnership {
                    ..
                }
                | crate::session::sftp_atomic::writer::TempCleanupOutcome::RemovalUncertain {
                    ..
                } => true,
            },
            Self::CommitDispatchedUncertain { .. } => true,
            Self::InFlightInterruption { .. } => true,
            Self::AcquisitionFailure(e) => {
                matches!(e, SftpAtomicRuntimeError::PendingOpenUncertainty(_))
            }
        }
    }

    pub(crate) fn destination(&self) -> Option<&str> {
        match self {
            Self::ConfirmedCommit(r) => Some(&r.destination),
            Self::PreflightRefusal { destination, .. } => Some(destination),
            Self::PreCommitFailure { destination, .. } => Some(destination),
            Self::CommitDispatchedUncertain { destination, .. } => Some(destination),
            Self::InFlightInterruption { destination, .. } => Some(destination),
            Self::AcquisitionFailure(_) => None,
        }
    }
}

impl From<crate::session::sftp_atomic::writer::AtomicWriteOutcome>
    for SftpAtomicCoordinatorOutcome
{
    fn from(outcome: crate::session::sftp_atomic::writer::AtomicWriteOutcome) -> Self {
        match outcome {
            crate::session::sftp_atomic::writer::AtomicWriteOutcome::ConfirmedCommit(r) => {
                Self::ConfirmedCommit(r)
            }
            crate::session::sftp_atomic::writer::AtomicWriteOutcome::PreflightRefusal {
                destination,
                reason,
            } => Self::PreflightRefusal {
                destination,
                reason,
            },
            crate::session::sftp_atomic::writer::AtomicWriteOutcome::PreCommitFailure {
                destination,
                error,
                cleanup_outcome,
            } => Self::PreCommitFailure {
                destination,
                error,
                cleanup_outcome,
            },
            crate::session::sftp_atomic::writer::AtomicWriteOutcome::CommitDispatchedUncertain {
                destination,
                temp_path,
                reason,
            } => Self::CommitDispatchedUncertain {
                destination,
                temp_path,
                reason,
            },
        }
    }
}

// ============================================================================
// Runtime Context & Bundle
// ============================================================================

/// Verified native session context bound to an atomic SFTP runtime bundle.
///
/// Implements `WriteLivenessContext` to provide genuine native verification
/// of session connectivity, handle generation, and cancellation state.
pub(crate) struct SftpAtomicRuntimeContext {
    manager: SessionManager,
    handle: Arc<SshSessionHandle>,
    session_id: String,
    host_id: String,
    endpoint: String,
    generation: u64,
    connected_at_utc: i64,
    original: Option<super::sftp_text_revision::SftpTextRevisionRecord>,
}

impl SftpAtomicRuntimeContext {
    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(crate) fn host_id(&self) -> &str {
        &self.host_id
    }

    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    #[allow(dead_code)]
    pub(crate) fn connected_at_utc(&self) -> i64 {
        self.connected_at_utc
    }

    /// Verifies live status against native manager locks and handle state without blocking.
    pub(crate) fn validate_live(&self) -> Result<(), String> {
        if let Some(original) = &self.original {
            let c = original.context();
            if original.is_expired(std::time::Instant::now())
                || c.host_id() != self.host_id
                || c.session_id() != self.session_id
                || c.endpoint() != self.endpoint
                || c.session_generation() != self.generation
            {
                return Err(
                    "native original revision expired or belongs to another session".into(),
                );
            }
        }
        if self.generation == 0 {
            return Err("generation is zero (invalid)".to_string());
        }

        if self.handle.cancel_token.load(Ordering::SeqCst) {
            return Err("handle cancel token asserted".to_string());
        }
        if self.handle.disconnected.load(Ordering::SeqCst) {
            return Err("handle is marked disconnected".to_string());
        }
        if self.handle.generation != self.generation {
            return Err(format!(
                "handle generation mismatch: expected {}, got {}",
                self.generation, self.handle.generation
            ));
        }
        if self.handle.session_id != self.session_id {
            return Err(format!(
                "handle session_id mismatch: expected '{}', got '{}'",
                self.session_id, self.handle.session_id
            ));
        }
        if self.handle.host_id != self.host_id {
            return Err(format!(
                "handle host_id mismatch: expected '{}', got '{}'",
                self.host_id, self.handle.host_id
            ));
        }
        if self.handle.endpoint() != self.endpoint {
            return Err(format!(
                "handle endpoint mismatch: expected '{}', got '{}'",
                self.endpoint,
                self.handle.endpoint()
            ));
        }

        if self.handle.atomic_sftp_gate().state() != AtomicSftpGateState::Acquired {
            return Err(format!(
                "atomic sftp gate is not in Acquired state (currently {:?})",
                self.handle.atomic_sftp_gate().state()
            ));
        }

        self.manager.try_validate_active_session_liveness(
            &self.session_id,
            &self.host_id,
            self.generation,
            &self.handle.cancel_token,
        )
    }
}

impl std::fmt::Debug for SftpAtomicRuntimeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpAtomicRuntimeContext")
            .field("session_id", &self.session_id)
            .field("host_id", &self.host_id)
            .field("endpoint", &self.endpoint)
            .field("generation", &self.generation)
            .field("connected_at_utc", &self.connected_at_utc)
            .finish()
    }
}

impl crate::session::sftp_atomic::writer::WriteLivenessContext for SftpAtomicRuntimeContext {
    fn check_liveness(&self) -> Result<(), String> {
        self.validate_live()
    }
    fn expected_original(&self) -> Option<&super::sftp_text_revision::SftpTextReadSnapshot> {
        self.original.as_ref().map(|r| r.snapshot())
    }
}

/// Strongly bound runtime bundle containing an owned SftpAtomicAdapter and verified native context.
///
/// NON-cloneable: Ensures single-ownership of the underlying atomic channel.
pub(crate) struct SftpAtomicRuntimeBundle {
    adapter: Option<SftpAtomicAdapter>,
    context: SftpAtomicRuntimeContext,
    gate: Arc<AtomicSftpGate>,
}

impl SftpAtomicRuntimeBundle {
    pub(crate) async fn execute_write_with_revision(
        mut self,
        destination: &str,
        content: &[u8],
        remaining_budget: Duration,
        original: Option<super::sftp_text_revision::SftpTextRevisionRecord>,
    ) -> SftpAtomicCoordinatorOutcome {
        if let Some(record) = &original {
            let ctx = record.context();
            if ctx.remote_path() != destination
                || ctx.host_id() != self.context.host_id
                || ctx.session_id() != self.context.session_id
                || ctx.endpoint() != self.context.endpoint
                || ctx.session_generation() != self.context.generation
                || record.is_expired(std::time::Instant::now())
            {
                return SftpAtomicCoordinatorOutcome::PreflightRefusal {
                    destination: destination.into(),
                    reason: crate::session::sftp_atomic::writer::PreflightRefusalReason::ContextInvalidated(
                        "native original revision is expired or mismatched".into()),
                };
            }
        }
        self.context.original = original;
        self.execute_write(destination, content, remaining_budget)
            .await
    }
    /// Access the underlying atomic protocol adapter.
    #[allow(dead_code)]
    pub(crate) fn adapter(&self) -> &SftpAtomicAdapter {
        self.adapter
            .as_ref()
            .expect("adapter present while bundle alive")
    }

    /// Access the bound native session context.
    pub(crate) fn context(&self) -> &SftpAtomicRuntimeContext {
        &self.context
    }

    /// Consumes the bundle to execute an atomic text write within the remaining budget.
    ///
    /// Borrows the internal mutable adapter and genuine native context only; neither
    /// escapes this method. Protects in-flight execution and interruption with phase-aware RAII:
    /// an unpolled future safely releases the gate without write dispatch, while an in-flight
    /// interruption conservatively latches sticky Indeterminate uncertainty.
    pub(crate) async fn execute_write(
        mut self,
        destination: &str,
        content: &[u8],
        remaining_budget: Duration,
    ) -> SftpAtomicCoordinatorOutcome {
        let mut guard = InFlightWriteGuard {
            gate: Arc::clone(&self.gate),
            disarmed: false,
        };

        let outcome = {
            let adapter = self.adapter.as_mut().expect("adapter present");
            let context = &self.context;
            let options = crate::session::sftp_atomic::writer::AtomicWriteOptions {
                program_write_budget: remaining_budget,
            };
            crate::session::sftp_atomic::writer::execute_atomic_text_write(
                adapter,
                destination,
                content,
                context,
                Some(options),
            )
            .await
        };

        // Writer completed and returned an outcome.
        match &outcome {
            crate::session::sftp_atomic::writer::AtomicWriteOutcome::ConfirmedCommit(_) => {
                guard.disarmed = true;
            }
            crate::session::sftp_atomic::writer::AtomicWriteOutcome::PreflightRefusal { .. } => {
                guard.disarmed = true;
            }
            crate::session::sftp_atomic::writer::AtomicWriteOutcome::PreCommitFailure {
                cleanup_outcome,
                ..
            } => match cleanup_outcome {
                crate::session::sftp_atomic::writer::TempCleanupOutcome::NotCreated
                | crate::session::sftp_atomic::writer::TempCleanupOutcome::CleanlyRemoved { .. } => {
                    guard.disarmed = true;
                }
                crate::session::sftp_atomic::writer::TempCleanupOutcome::Retained { .. }
                | crate::session::sftp_atomic::writer::TempCleanupOutcome::UnknownOwnership { .. }
                | crate::session::sftp_atomic::writer::TempCleanupOutcome::RemovalUncertain { .. } => {
                    guard.gate.mark_indeterminate();
                    guard.disarmed = true;
                }
            },
            crate::session::sftp_atomic::writer::AtomicWriteOutcome::CommitDispatchedUncertain {
                ..
            } => {
                guard.gate.mark_indeterminate();
                guard.disarmed = true;
            }
        }

        SftpAtomicCoordinatorOutcome::from(outcome)
    }
}

/// RAII guard protecting in-flight writer execution.
///
/// If dropped before completion (e.g. task aborted or hard deadline elapsed while awaiting),
/// conservatively latches the gate into `Indeterminate` state to prevent subsequent
/// file operations on an ambiguous handle. If the write completes cleanly, this guard is disarmed.
struct InFlightWriteGuard {
    gate: Arc<AtomicSftpGate>,
    disarmed: bool,
}

impl Drop for InFlightWriteGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.gate.mark_indeterminate();
        }
    }
}

impl std::fmt::Debug for SftpAtomicRuntimeBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpAtomicRuntimeBundle")
            .field("context", &self.context)
            .field("adapter", &self.adapter)
            .finish()
    }
}

impl Drop for SftpAtomicRuntimeBundle {
    fn drop(&mut self) {
        // Explicitly drop owned adapter BEFORE releasing permit!
        // Local close initiation != remote acknowledged close.
        drop(self.adapter.take());
        let _ = self.gate.release_acquired();
    }
}

// ============================================================================
// Acquisition Guards
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardPhase {
    PreDispatch,
    DispatchedPendingChannel,
    ChannelReceived,
    HandedOff,
    Released,
}

struct AcquisitionGuard {
    gate: Arc<AtomicSftpGate>,
    phase: GuardPhase,
}

impl AcquisitionGuard {
    fn new(gate: Arc<AtomicSftpGate>) -> Self {
        Self {
            gate,
            phase: GuardPhase::PreDispatch,
        }
    }

    fn enter_dispatched_open(&mut self) {
        self.phase = GuardPhase::DispatchedPendingChannel;
    }

    fn mark_explicit_refusal(&mut self) -> Result<(), SftpAtomicRuntimeError> {
        if self.phase == GuardPhase::DispatchedPendingChannel
            || self.phase == GuardPhase::PreDispatch
        {
            self.gate.release_opening_to_idle().map_err(|e| {
                SftpAtomicRuntimeError::PreDispatchInvalidContext(format!(
                    "gate transition failure: {e:?}"
                ))
            })?;
            self.phase = GuardPhase::Released;
            Ok(())
        } else {
            Err(SftpAtomicRuntimeError::PreDispatchInvalidContext(
                "invalid guard transition to refusal".to_string(),
            ))
        }
    }

    fn enter_channel_received(&mut self) {
        self.phase = GuardPhase::ChannelReceived;
    }

    fn mark_handed_off(&mut self) {
        self.phase = GuardPhase::HandedOff;
    }
}

impl Drop for AcquisitionGuard {
    fn drop(&mut self) {
        match self.phase {
            GuardPhase::PreDispatch => {
                let _ = self.gate.release_opening_to_idle();
                self.phase = GuardPhase::Released;
            }
            GuardPhase::DispatchedPendingChannel => {
                // Open request was dispatched but no channel confirmation received before drop/timeout;
                // remote channel existence is indeterminate! Latch sticky Indeterminate.
                self.gate.mark_indeterminate();
                self.phase = GuardPhase::Released;
            }
            GuardPhase::ChannelReceived => {
                // Channel was received; teardown was handled by PreStreamChannelTeardownGuard, release to Idle
                let _ = self.gate.release_opening_to_idle();
                self.phase = GuardPhase::Released;
            }
            GuardPhase::HandedOff | GuardPhase::Released => {
                // Successfully handed off or already released; do not double-release
            }
        }
    }
}

/// Guard wrapping an owned russh Channel before into_stream() conversion,
/// ensuring that cancellation, drop, or error explicitly closes only this channel.
struct PreStreamChannelTeardownGuard {
    channel: Option<russh::Channel<russh::client::Msg>>,
    close_queued: bool,
}

impl PreStreamChannelTeardownGuard {
    fn new(ch: russh::Channel<russh::client::Msg>) -> Self {
        Self {
            channel: Some(ch),
            close_queued: false,
        }
    }

    fn get_mut(&mut self) -> &mut russh::Channel<russh::client::Msg> {
        self.channel.as_mut().expect("channel present")
    }

    fn into_channel(mut self) -> russh::Channel<russh::client::Msg> {
        self.channel.take().expect("channel present")
    }

    async fn close_and_discard(&mut self, deadline: Instant) {
        if self.close_queued {
            return;
        }
        let now = Instant::now();
        if now < deadline {
            let rem = deadline - now;
            if let Some(ch) = self.channel.as_mut() {
                if let Ok(Ok(())) = tokio::time::timeout(rem, ch.close()).await {
                    self.close_queued = true;
                }
            }
        }
        // If bounded close was unattempted or failed/timed out, discard using the pinned into_stream fallback
        if let Some(ch) = self.channel.take() {
            if self.close_queued {
                drop(ch);
            } else {
                // Real pinned LOCAL fallback: into_stream installs ChannelCloseOnDrop
                drop(ch.into_stream());
                self.close_queued = true;
            }
        }
    }
}

impl Drop for PreStreamChannelTeardownGuard {
    fn drop(&mut self) {
        if let Some(ch) = self.channel.take() {
            if self.close_queued {
                drop(ch);
            } else {
                // Real pinned LOCAL close/drop fallback for unattempted/failed close and cancellation
                drop(ch.into_stream());
            }
        }
    }
}

// ============================================================================
// Helpers
// ============================================================================

pub(crate) fn remaining_budget(
    deadline: Instant,
    stage_name: &str,
) -> Result<Duration, SftpAtomicRuntimeError> {
    let now = Instant::now();
    if now >= deadline {
        Err(SftpAtomicRuntimeError::PreDispatchInvalidContext(format!(
            "acquisition deadline expired before {stage_name}"
        )))
    } else {
        Ok(deadline - now)
    }
}

fn validate_native_session(
    manager: &SessionManager,
    handle: &SshSessionHandle,
    expected_endpoint: &str,
) -> Result<(), SftpAtomicRuntimeError> {
    if handle.cancel_token.load(Ordering::SeqCst) {
        return Err(SftpAtomicRuntimeError::PreDispatchInvalidContext(
            "handle cancel_token is set".to_string(),
        ));
    }
    if handle.disconnected.load(Ordering::SeqCst) {
        return Err(SftpAtomicRuntimeError::PreDispatchInvalidContext(
            "handle is marked disconnected".to_string(),
        ));
    }
    if handle.generation == 0 {
        return Err(SftpAtomicRuntimeError::PreDispatchInvalidContext(
            "handle generation is zero".to_string(),
        ));
    }
    if handle.endpoint() != expected_endpoint {
        return Err(SftpAtomicRuntimeError::PreDispatchInvalidContext(format!(
            "handle endpoint '{}' does not match expected '{}'",
            handle.endpoint(),
            expected_endpoint
        )));
    }

    manager
        .try_validate_active_session_liveness(
            &handle.session_id,
            &handle.host_id,
            handle.generation,
            &handle.cancel_token,
        )
        .map_err(SftpAtomicRuntimeError::PreDispatchInvalidContext)
}

// ============================================================================
// Main Acquisition Implementation
// ============================================================================

/// Helper to safely report the variant category of an untrusted russh::ChannelMsg
/// without debug-dumping raw payloads, banners, or channel metadata.
fn atomic_channel_msg_category(msg: &ChannelMsg) -> &'static str {
    match msg {
        ChannelMsg::Open { .. } => "Open",
        ChannelMsg::Data { .. } => "Data",
        ChannelMsg::ExtendedData { .. } => "ExtendedData",
        ChannelMsg::Eof => "Eof",
        ChannelMsg::Close => "Close",
        ChannelMsg::RequestPty { .. } => "RequestPty",
        ChannelMsg::RequestShell { .. } => "RequestShell",
        ChannelMsg::Exec { .. } => "Exec",
        ChannelMsg::Signal { .. } => "Signal",
        ChannelMsg::RequestSubsystem { .. } => "RequestSubsystem",
        ChannelMsg::RequestX11 { .. } => "RequestX11",
        ChannelMsg::SetEnv { .. } => "SetEnv",
        ChannelMsg::WindowChange { .. } => "WindowChange",
        ChannelMsg::AgentForward { .. } => "AgentForward",
        ChannelMsg::XonXoff { .. } => "XonXoff",
        ChannelMsg::ExitStatus { .. } => "ExitStatus",
        ChannelMsg::ExitSignal { .. } => "ExitSignal",
        ChannelMsg::WindowAdjusted { .. } => "WindowAdjusted",
        ChannelMsg::Success => "Success",
        ChannelMsg::Failure => "Failure",
        ChannelMsg::OpenFailure(_) => "OpenFailure",
        _ => "Unknown",
    }
}

/// Private receive seam for atomic acquisition Stage 4 subsystem confirmation waiting.
/// Real production loop calls this on `russh::Channel<russh::client::Msg>`.
trait AtomicSubsystemReceiver {
    fn recv_msg(&mut self) -> impl std::future::Future<Output = Option<ChannelMsg>> + Send;
}

impl AtomicSubsystemReceiver for russh::Channel<russh::client::Msg> {
    fn recv_msg(&mut self) -> impl std::future::Future<Output = Option<ChannelMsg>> + Send {
        self.wait()
    }
}

async fn wait_atomic_subsystem_confirmation<R>(
    receiver: &mut R,
    deadline: Instant,
    validate_live: impl Fn() -> Result<(), SftpAtomicRuntimeError>,
) -> Result<(), SftpAtomicRuntimeError>
where
    R: AtomicSubsystemReceiver,
{
    loop {
        validate_live()?;

        let rem = match remaining_budget(deadline, "waiting for subsystem confirmation") {
            Ok(r) => r,
            Err(e) => {
                return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                    e.to_string(),
                ));
            }
        };

        let wait_res = tokio::time::timeout(rem, receiver.recv_msg()).await;
        let msg = match wait_res {
            Err(_) => {
                return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                    "timed out waiting for subsystem confirmation reply".to_string(),
                ));
            }
            Ok(None) => {
                return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                    "channel closed by remote peer before subsystem reply".to_string(),
                ));
            }
            Ok(Some(m)) => m,
        };

        match msg {
            ChannelMsg::WindowAdjusted { .. } => {
                // RFC 4254 sec 5.2 flow control message sent by OpenSSH (e.g. channel_set_fds)
                // before subsystem confirmation reply. Ignore and continue waiting under original deadline.
                continue;
            }
            ChannelMsg::Success => {
                // Subsystem confirmed!
                return Ok(());
            }
            ChannelMsg::Failure => {
                return Err(SftpAtomicRuntimeError::ExplicitSubsystemRefusal(
                    "remote server explicitly rejected sftp subsystem request".to_string(),
                ));
            }
            ChannelMsg::Close | ChannelMsg::Eof => {
                return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                    "channel received Close/EOF before subsystem success".to_string(),
                ));
            }
            ChannelMsg::Data { .. } | ChannelMsg::ExtendedData { .. } => {
                return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                    "received unexpected early data before subsystem success".to_string(),
                ));
            }
            other => {
                let category = atomic_channel_msg_category(&other);
                return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
                    "unexpected channel message before subsystem success: {category}"
                )));
            }
        }
    }
}

/// Private runtime acquisition bridge: opens an owned session channel, requests "sftp",
/// validates explicit Success, connects SftpAtomicAdapter, checks extensions, and returns
/// a strongly bound SftpAtomicRuntimeBundle.
pub(crate) async fn acquire_atomic_sftp_channel(
    manager: SessionManager,
    handle: Arc<SshSessionHandle>,
    expected_endpoint: String,
    connected_at_utc: i64,
    deadline: Instant,
) -> Result<SftpAtomicRuntimeBundle, SftpAtomicRuntimeError> {
    // 1. Initial check of remaining budget
    remaining_budget(deadline, "acquisition start")?;

    // 2. Pre-dispatch session validation
    validate_native_session(&manager, &handle, &expected_endpoint)?;

    // 3. Attempt CAS on handle gate: Idle -> Opening
    handle
        .atomic_sftp_gate()
        .try_start_opening()
        .map_err(|e| match e {
            AtomicGateError::Busy => SftpAtomicRuntimeError::Busy,
            AtomicGateError::Indeterminate => SftpAtomicRuntimeError::PendingOpenUncertainty(
                "atomic SFTP channel open outcome is indeterminate from a prior attempt; reconnect required"
                    .to_string(),
            ),
        })?;

    // 4. RAII acquisition guard phase-aware
    let mut acq_guard = AcquisitionGuard::new(handle.atomic_sftp_gate().clone());

    // 5. Stage 1: Lock client handle with remaining budget
    let rem = remaining_budget(deadline, "waiting for client handle lock")?;
    let client_guard = match tokio::time::timeout(rem, handle.client_handle.lock()).await {
        Ok(guard) => guard,
        Err(_) => {
            return Err(SftpAtomicRuntimeError::PreDispatchInvalidContext(
                "timeout waiting for client handle lock".to_string(),
            ));
        }
    };

    // Revalidate before channel open
    validate_native_session(&manager, &handle, &expected_endpoint)?;

    // 6. Stage 2: Channel Open
    let rem = remaining_budget(deadline, "awaiting channel open confirmation")?;
    acq_guard.enter_dispatched_open();

    let open_result = tokio::time::timeout(rem, client_guard.channel_open_session()).await;
    // Release client lock immediately after channel_open_session returns
    drop(client_guard);

    let channel = match open_result {
        Err(_) => {
            // Timed out awaiting channel open confirmation!
            // Guard will drop in DispatchedPendingChannel phase -> latches Indeterminate!
            return Err(SftpAtomicRuntimeError::PendingOpenUncertainty(
                "timed out awaiting channel open confirmation; remote channel presence is indeterminate, reconnect required".to_string(),
            ));
        }
        Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
            // Explicit negative confirmation from server!
            // Known refusal: release gate back to Idle exactly once
            acq_guard.mark_explicit_refusal()?;
            return Err(SftpAtomicRuntimeError::ExplicitSubsystemRefusal(format!(
                "remote server refused channel open: {reason:?}"
            )));
        }
        Ok(Err(other_err)) => {
            // Ambiguous failure during open await! Latches Indeterminate
            return Err(SftpAtomicRuntimeError::PendingOpenUncertainty(format!(
                "channel open failed with ambiguous error ({other_err}); reconnect required"
            )));
        }
        Ok(Ok(ch)) => ch,
    };

    // Channel received! Advance guard phase
    acq_guard.enter_channel_received();
    let mut channel_guard = PreStreamChannelTeardownGuard::new(channel);

    // Stage 3: Native Revalidation after channel open
    if let Err(e) = validate_native_session(&manager, &handle, &expected_endpoint) {
        channel_guard.close_and_discard(deadline).await;
        return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
            "native session invalidated after channel open: {e}"
        )));
    }

    // Stage 4: Subsystem Request & Explicit Success wait
    let rem = match remaining_budget(deadline, "sending subsystem request") {
        Ok(r) => r,
        Err(e) => {
            channel_guard.close_and_discard(deadline).await;
            return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                e.to_string(),
            ));
        }
    };

    let send_res =
        tokio::time::timeout(rem, channel_guard.get_mut().request_subsystem(true, "sftp")).await;

    match send_res {
        Err(_) => {
            channel_guard.close_and_discard(deadline).await;
            return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                "timed out sending sftp subsystem request".to_string(),
            ));
        }
        Ok(Err(e)) => {
            channel_guard.close_and_discard(deadline).await;
            return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
                "failed to send sftp subsystem request: {e}"
            )));
        }
        Ok(Ok(())) => {}
    }

    // Explicitly wait for ChannelMsg::Success
    if let Err(err) = wait_atomic_subsystem_confirmation(channel_guard.get_mut(), deadline, || {
        validate_native_session(&manager, &handle, &expected_endpoint).map_err(|e| {
            SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
                "native session invalidated waiting for subsystem confirmation: {e}"
            ))
        })
    })
    .await
    {
        channel_guard.close_and_discard(deadline).await;
        return Err(err);
    }

    // Stage 5: Native Revalidation after subsystem confirmation
    if let Err(e) = validate_native_session(&manager, &handle, &expected_endpoint) {
        channel_guard.close_and_discard(deadline).await;
        return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
            "native session invalidated after subsystem confirmation: {e}"
        )));
    }

    // Stage 6: SFTP INIT & Capability Verification
    let rem = match remaining_budget(deadline, "performing SFTP init") {
        Ok(r) => r,
        Err(e) => {
            channel_guard.close_and_discard(deadline).await;
            return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                e.to_string(),
            ));
        }
    };

    let ch = channel_guard.into_channel();
    let stream = ch.into_stream();

    let adapter =
        match SftpAtomicAdapter::connect_with_config(stream, DEFAULT_MAX_FRAME_LEN, rem).await {
            Ok(ad) => ad,
            Err(e) => {
                return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
                    "SFTP protocol initialization failed: {e}"
                )));
            }
        };

    // Enforce mandatory extension gates: posix_rename_v1 and fsync_v1
    if !adapter.capabilities().posix_rename_v1 || !adapter.capabilities().fsync_v1 {
        return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
            "remote SFTP peer lacks required extensions: posix_rename_v1={}, fsync_v1={}",
            adapter.capabilities().posix_rename_v1,
            adapter.capabilities().fsync_v1
        )));
    }

    // Stage 7: Check remaining deadline before handoff
    match remaining_budget(deadline, "pre-handoff final deadline check") {
        Ok(_) => {}
        Err(e) => {
            return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
                "acquisition deadline expired before handoff: {e}"
            )));
        }
    }

    // Stage 8: Final Native Revalidation before handoff
    if let Err(e) = validate_native_session(&manager, &handle, &expected_endpoint) {
        return Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(format!(
            "native session invalidated before handoff: {e}"
        )));
    }

    // Transition gate: Opening -> Acquired (checked CAS)
    handle.atomic_sftp_gate().mark_acquired().map_err(|e| {
        SftpAtomicRuntimeError::PreDispatchInvalidContext(format!("gate transition failure: {e:?}"))
    })?;
    acq_guard.mark_handed_off();

    let context = SftpAtomicRuntimeContext {
        manager,
        handle: handle.clone(),
        session_id: handle.session_id.clone(),
        host_id: handle.host_id.clone(),
        endpoint: expected_endpoint,
        generation: handle.generation,
        connected_at_utc,
        original: None,
    };

    Ok(SftpAtomicRuntimeBundle {
        adapter: Some(adapter),
        context,
        gate: handle.atomic_sftp_gate().clone(),
    })
}

// ============================================================================
// Offline Tests
// ============================================================================

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::await_holding_lock, clippy::type_complexity)]

    use super::*;
    use crate::session::known_hosts::KnownHostsStore;
    use crate::session::model::{SessionInfo, SessionStatus};
    use crate::session::sftp_atomic::writer::WriteLivenessContext;
    use crate::session::sftp_atomic::{EXT_FSYNC, EXT_POSIX_RENAME, EXT_VERSION_1};
    use crate::session::transport::SshClientHandler;
    use russh::keys::PublicKey;
    use russh_sftp::protocol::{
        Attrs, Data, FileAttributes, Handle, OpenFlags, Packet, StatusCode, Version,
    };
    use std::collections::HashMap;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use tokio::sync::mpsc::UnboundedSender;

    // ------------------------------------------------------------------------
    // In-Memory Test Server Infrastructure
    // ------------------------------------------------------------------------

    #[derive(Clone, Debug)]
    struct MockVirtualFile {
        pub attrs: FileAttributes,
        pub data: Vec<u8>,
    }

    #[derive(Clone, Debug)]
    enum MockWireOp {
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
        Close {
            handle: String,
        },
        Remove {
            filename: String,
        },
        Fsync {
            handle: String,
        },
        Rename {
            oldpath: String,
            newpath: String,
        },
    }

    #[derive(Clone, Default)]
    struct PeerFaults {
        pub fault_on_write: Option<StatusCode>,
        pub fault_on_remove: Option<StatusCode>,
        pub withhold_write_ack: bool,
        pub withhold_rename_ack: bool,
        pub process_rename_before_withhold: bool,
        pub write_received_notify: Option<Arc<tokio::sync::Notify>>,
        pub rename_received_notify: Option<Arc<tokio::sync::Notify>>,
        pub on_write_received: Option<Arc<dyn Fn() + Send + Sync>>,
        pub fault_on_open: Option<StatusCode>,
        pub withhold_open_ack: bool,
        pub open_received_notify: Option<Arc<tokio::sync::Notify>>,
        pub withhold_remove_ack: bool,
        pub remove_received_notify: Option<Arc<tokio::sync::Notify>>,
        pub replace_target_on_write: Option<(String, Vec<u8>)>,
        pub override_read_data: Option<(String, Vec<u8>)>,
    }

    #[derive(Clone, Default)]
    struct TestServerBehavior {
        pub open_count: Option<Arc<std::sync::atomic::AtomicUsize>>,
        pub open_received_tx: Option<Arc<UnboundedSender<()>>>,
        pub open_completed_tx: Option<Arc<UnboundedSender<()>>>,
        pub open_release_rx: Option<Arc<tokio::sync::Notify>>,
        pub open_refusal: bool,
        pub subsystem_refusal: bool,
        pub no_subsystem_reply: bool,
        pub subsystem_received_tx: Option<Arc<UnboundedSender<()>>>,
        pub subsystem_release_rx: Option<Arc<tokio::sync::Notify>>,
        pub early_data_before_success: bool,
        pub close_before_success: bool,
        pub sftp_extensions: Option<HashMap<String, String>>,
        pub init_received_tx: Option<Arc<UnboundedSender<()>>>,
        pub held_init_no_version: bool,
        pub init_delay: Option<Duration>,
        pub custom_cancel_token: Option<Arc<AtomicBool>>,
        pub channel_close_tx: Option<Arc<UnboundedSender<()>>>,
        pub channel_close_count: Option<Arc<std::sync::atomic::AtomicUsize>>,
        pub server_started_tx: Option<Arc<UnboundedSender<()>>>,
        pub server_completed_tx: Option<Arc<UnboundedSender<()>>>,
        pub initial_files: Option<HashMap<String, MockVirtualFile>>,
        pub final_files: Option<Arc<Mutex<HashMap<String, MockVirtualFile>>>>,
        pub wire_transcript: Option<Arc<Mutex<Vec<MockWireOp>>>>,
        pub peer_faults: Option<PeerFaults>,
        pub pending_target_replacement: Option<Arc<Mutex<Option<(String, Vec<u8>)>>>>,
    }

    struct TestServerHandler {
        behavior: TestServerBehavior,
        sftp_channel: Option<russh::ChannelId>,
        sftp_buffer: Vec<u8>,
        files: HashMap<String, MockVirtualFile>,
        open_handles: HashMap<String, String>,
        next_handle_id: u32,
    }

    impl TestServerHandler {
        async fn process_sftp_packet(
            &mut self,
            channel: russh::ChannelId,
            body: Vec<u8>,
            session: &mut russh::server::Session,
        ) -> Result<(), russh::Error> {
            if let Some(control) = &self.behavior.pending_target_replacement {
                if let Some((path, content)) = control.lock().unwrap().take() {
                    if let Some(file) = self.files.get_mut(&path) {
                        file.attrs.size = Some(content.len() as u64);
                        file.data = content;
                    }
                    if let Some(files) = &self.behavior.final_files {
                        *files.lock().unwrap() = self.files.clone();
                    }
                }
            }
            if !body.is_empty() && body[0] == 1 {
                // SFTP SSH_FXP_INIT
                if let Some(ref tx) = self.behavior.init_received_tx {
                    let _ = tx.send(());
                }

                if let Some(delay) = self.behavior.init_delay {
                    tokio::time::sleep(delay).await;
                }

                if self.behavior.held_init_no_version {
                    // Do not send Version; hold it until client budget expires
                    return Ok(());
                }

                if let Some(ref extensions) = self.behavior.sftp_extensions {
                    let ver = Version {
                        version: 3,
                        extensions: extensions.clone(),
                    };
                    let packet_bytes: bytes::Bytes =
                        Packet::Version(ver).try_into().expect("serialize version");
                    session.data(channel, packet_bytes.to_vec())?;
                }
                return Ok(());
            }

            let mut bytes = bytes::Bytes::from(body);
            let packet = match Packet::try_from(&mut bytes) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("TestServerHandler: failed to parse SFTP packet: {e}");
                    return Ok(());
                }
            };

            match packet {
                Packet::Lstat(lstat) => {
                    if let Some(ref t) = self.behavior.wire_transcript {
                        t.lock().unwrap().push(MockWireOp::Lstat {
                            path: lstat.path.clone(),
                        });
                    }
                    if let Some(f) = self.files.get(&lstat.path) {
                        let reply = Packet::Attrs(Attrs {
                            id: lstat.id,
                            attrs: f.attrs.clone(),
                        });
                        let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize attrs");
                        session.data(channel, packet_bytes.to_vec())?;
                    } else {
                        let reply = Packet::error(lstat.id, StatusCode::NoSuchFile);
                        let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize error");
                        session.data(channel, packet_bytes.to_vec())?;
                    }
                }
                Packet::Open(open) => {
                    if let Some(ref t) = self.behavior.wire_transcript {
                        t.lock().unwrap().push(MockWireOp::Open {
                            filename: open.filename.clone(),
                            pflags: open.pflags,
                            mode: open.attrs.permissions,
                        });
                    }

                    if let Some(ref faults) = self.behavior.peer_faults {
                        if let Some(ref notify) = faults.open_received_notify {
                            notify.notify_one();
                        }
                        if let Some(sc) = faults.fault_on_open {
                            let reply = Packet::error(open.id, sc);
                            let packet_bytes: bytes::Bytes =
                                reply.try_into().expect("serialize error");
                            session.data(channel, packet_bytes.to_vec())?;
                            return Ok(());
                        }
                    }

                    let has_excl = open.pflags.contains(OpenFlags::CREATE)
                        && open.pflags.contains(OpenFlags::EXCLUDE);
                    if has_excl && self.files.contains_key(&open.filename) {
                        let reply = Packet::error(open.id, StatusCode::Failure);
                        let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize error");
                        session.data(channel, packet_bytes.to_vec())?;
                        return Ok(());
                    }

                    let h_str = format!("h-{}", self.next_handle_id);
                    // A real read-only OPEN must never create/truncate the
                    // original. Existing writer cases still use CREATE|EXCL.
                    if open.pflags.bits() == OpenFlags::READ.bits() {
                        if !self.files.contains_key(&open.filename) {
                            let reply = Packet::error(open.id, StatusCode::NoSuchFile);
                            let bytes: bytes::Bytes = reply.try_into().expect("serialize refusal");
                            session.data(channel, bytes.to_vec())?;
                            return Ok(());
                        }
                        self.next_handle_id += 1;
                        self.open_handles.insert(h_str.clone(), open.filename);
                        let reply = Packet::Handle(Handle {
                            id: open.id,
                            handle: h_str,
                        });
                        let bytes: bytes::Bytes = reply.try_into().expect("serialize read handle");
                        session.data(channel, bytes.to_vec())?;
                        return Ok(());
                    }
                    self.next_handle_id += 1;
                    self.open_handles
                        .insert(h_str.clone(), open.filename.clone());

                    let mut new_attrs = FileAttributes::empty();
                    let base_mode = open.attrs.permissions.unwrap_or(0o600) & 0o777;
                    new_attrs.permissions = Some(0o100000 | base_mode);
                    new_attrs.size = Some(0);
                    new_attrs.uid = Some(1000);
                    new_attrs.gid = Some(1000);
                    new_attrs.mtime = Some(1700000000);
                    new_attrs.atime = Some(1700000000);

                    self.files.insert(
                        open.filename,
                        MockVirtualFile {
                            attrs: new_attrs,
                            data: Vec::new(),
                        },
                    );

                    if let Some(ref final_f) = self.behavior.final_files {
                        *final_f.lock().unwrap() = self.files.clone();
                    }

                    if let Some(ref faults) = self.behavior.peer_faults {
                        if faults.withhold_open_ack {
                            return Ok(());
                        }
                    }

                    let reply = Packet::Handle(Handle {
                        id: open.id,
                        handle: h_str,
                    });
                    let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize handle");
                    session.data(channel, packet_bytes.to_vec())?;
                }
                Packet::Write(write) => {
                    if let Some(ref t) = self.behavior.wire_transcript {
                        t.lock().unwrap().push(MockWireOp::Write {
                            handle: write.handle.clone(),
                            offset: write.offset,
                            len: write.data.len(),
                        });
                    }

                    if let Some(fpath) = self.open_handles.get(&write.handle) {
                        if let Some(f) = self.files.get_mut(fpath) {
                            let end = write.offset as usize + write.data.len();
                            if f.data.len() < end {
                                f.data.resize(end, 0);
                            }
                            f.data[write.offset as usize..end].copy_from_slice(&write.data);
                            f.attrs.size = Some(f.data.len() as u64);
                        }
                    }

                    if let Some((path, content)) = self
                        .behavior
                        .peer_faults
                        .as_ref()
                        .and_then(|f| f.replace_target_on_write.as_ref())
                    {
                        if let Some(target) = self.files.get_mut(path) {
                            target.attrs.size = Some(content.len() as u64);
                            target.data = content.clone();
                        }
                    }

                    if let Some(ref final_f) = self.behavior.final_files {
                        *final_f.lock().unwrap() = self.files.clone();
                    }

                    if let Some(ref faults) = self.behavior.peer_faults {
                        if let Some(ref notify) = faults.write_received_notify {
                            notify.notify_one();
                        }
                        if let Some(ref cb) = faults.on_write_received {
                            cb();
                        }
                        if faults.withhold_write_ack {
                            return Ok(());
                        }
                        if let Some(sc) = faults.fault_on_write {
                            let reply = Packet::error(write.id, sc);
                            let packet_bytes: bytes::Bytes =
                                reply.try_into().expect("serialize error");
                            session.data(channel, packet_bytes.to_vec())?;
                            return Ok(());
                        }
                    }

                    if self.open_handles.contains_key(&write.handle) {
                        let reply = Packet::error(write.id, StatusCode::Ok);
                        let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize error");
                        session.data(channel, packet_bytes.to_vec())?;
                        return Ok(());
                    }

                    let reply = Packet::error(write.id, StatusCode::Failure);
                    let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize error");
                    session.data(channel, packet_bytes.to_vec())?;
                }
                Packet::Read(read) => {
                    if let Some(ref t) = self.behavior.wire_transcript {
                        t.lock().unwrap().push(MockWireOp::Read {
                            handle: read.handle.clone(),
                            offset: read.offset,
                            len: read.len,
                        });
                    }

                    if let Some(fpath) = self.open_handles.get(&read.handle) {
                        if let Some((path, data)) = self
                            .behavior
                            .peer_faults
                            .as_ref()
                            .and_then(|f| f.override_read_data.as_ref())
                        {
                            if fpath == path {
                                let bytes: bytes::Bytes = Packet::Data(Data {
                                    id: read.id,
                                    data: data.clone(),
                                })
                                .try_into()
                                .unwrap();
                                session.data(channel, bytes.to_vec())?;
                                return Ok(());
                            }
                        }
                        if let Some(f) = self.files.get(fpath) {
                            let off = read.offset as usize;
                            if off >= f.data.len() {
                                let reply = Packet::error(read.id, StatusCode::Eof);
                                let packet_bytes: bytes::Bytes =
                                    reply.try_into().expect("serialize eof");
                                session.data(channel, packet_bytes.to_vec())?;
                            } else {
                                let end = (off + read.len as usize).min(f.data.len());
                                let chunk = f.data[off..end].to_vec();
                                let reply = Packet::Data(Data {
                                    id: read.id,
                                    data: chunk,
                                });
                                let packet_bytes: bytes::Bytes =
                                    reply.try_into().expect("serialize data");
                                session.data(channel, packet_bytes.to_vec())?;
                            }
                            return Ok(());
                        }
                    }

                    let reply = Packet::error(read.id, StatusCode::Failure);
                    let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize error");
                    session.data(channel, packet_bytes.to_vec())?;
                }
                Packet::Fstat(fstat) => {
                    if let Some(ref t) = self.behavior.wire_transcript {
                        t.lock().unwrap().push(MockWireOp::Fstat {
                            handle: fstat.handle.clone(),
                        });
                    }

                    if let Some(fpath) = self.open_handles.get(&fstat.handle) {
                        if let Some(f) = self.files.get(fpath) {
                            let reply = Packet::Attrs(Attrs {
                                id: fstat.id,
                                attrs: f.attrs.clone(),
                            });
                            let packet_bytes: bytes::Bytes =
                                reply.try_into().expect("serialize attrs");
                            session.data(channel, packet_bytes.to_vec())?;
                            return Ok(());
                        }
                    }

                    let reply = Packet::error(fstat.id, StatusCode::Failure);
                    let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize error");
                    session.data(channel, packet_bytes.to_vec())?;
                }
                Packet::FSetStat(fsetstat) => {
                    if let Some(ref t) = self.behavior.wire_transcript {
                        t.lock().unwrap().push(MockWireOp::FSetStat {
                            handle: fsetstat.handle.clone(),
                            uid: fsetstat.attrs.uid,
                            gid: fsetstat.attrs.gid,
                            permissions: fsetstat.attrs.permissions,
                        });
                    }

                    if let Some(fpath) = self.open_handles.get(&fsetstat.handle) {
                        if let Some(f) = self.files.get_mut(fpath) {
                            if let Some(u) = fsetstat.attrs.uid {
                                f.attrs.uid = Some(u);
                            }
                            if let Some(g) = fsetstat.attrs.gid {
                                f.attrs.gid = Some(g);
                            }
                            if let Some(p) = fsetstat.attrs.permissions {
                                f.attrs.permissions = Some(p);
                            }
                            let reply = Packet::error(fsetstat.id, StatusCode::Ok);
                            let packet_bytes: bytes::Bytes =
                                reply.try_into().expect("serialize ok");
                            session.data(channel, packet_bytes.to_vec())?;
                            return Ok(());
                        }
                    }

                    let reply = Packet::error(fsetstat.id, StatusCode::Failure);
                    let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize error");
                    session.data(channel, packet_bytes.to_vec())?;
                }
                Packet::Close(close) => {
                    if let Some(ref t) = self.behavior.wire_transcript {
                        t.lock().unwrap().push(MockWireOp::Close {
                            handle: close.handle.clone(),
                        });
                    }

                    self.open_handles.remove(&close.handle);
                    let reply = Packet::error(close.id, StatusCode::Ok);
                    let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize ok");
                    session.data(channel, packet_bytes.to_vec())?;
                }
                Packet::Remove(remove) => {
                    if let Some(ref t) = self.behavior.wire_transcript {
                        t.lock().unwrap().push(MockWireOp::Remove {
                            filename: remove.filename.clone(),
                        });
                    }

                    if let Some(ref faults) = self.behavior.peer_faults {
                        if let Some(sc) = faults.fault_on_remove {
                            let reply = Packet::error(remove.id, sc);
                            let packet_bytes: bytes::Bytes =
                                reply.try_into().expect("serialize error");
                            session.data(channel, packet_bytes.to_vec())?;
                            return Ok(());
                        }
                    }

                    self.files.remove(&remove.filename);
                    if let Some(ref final_f) = self.behavior.final_files {
                        *final_f.lock().unwrap() = self.files.clone();
                    }

                    if let Some(ref faults) = self.behavior.peer_faults {
                        if let Some(ref notify) = faults.remove_received_notify {
                            notify.notify_one();
                        }
                        if faults.withhold_remove_ack {
                            return Ok(());
                        }
                    }

                    let reply = Packet::error(remove.id, StatusCode::Ok);
                    let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize ok");
                    session.data(channel, packet_bytes.to_vec())?;
                }
                Packet::Extended(ext) => {
                    if ext.request == "fsync@openssh.com" {
                        let handle_str = String::from_utf8_lossy(&ext.data).to_string();
                        if let Some(ref t) = self.behavior.wire_transcript {
                            t.lock()
                                .unwrap()
                                .push(MockWireOp::Fsync { handle: handle_str });
                        }

                        let reply = Packet::error(ext.id, StatusCode::Ok);
                        let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize ok");
                        session.data(channel, packet_bytes.to_vec())?;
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

                        if let Some(ref t) = self.behavior.wire_transcript {
                            t.lock().unwrap().push(MockWireOp::Rename {
                                oldpath: oldpath_str.clone(),
                                newpath: newpath_str.clone(),
                            });
                        }

                        if let Some(ref faults) = self.behavior.peer_faults {
                            if faults.process_rename_before_withhold {
                                if let Some(f) = self.files.remove(&oldpath_str) {
                                    self.files.insert(newpath_str.clone(), f);
                                }
                                if let Some(ref final_f) = self.behavior.final_files {
                                    *final_f.lock().unwrap() = self.files.clone();
                                }
                                if let Some(ref notify) = faults.rename_received_notify {
                                    notify.notify_one();
                                }
                                return Ok(());
                            }
                            if let Some(ref notify) = faults.rename_received_notify {
                                notify.notify_one();
                            }
                            if faults.withhold_rename_ack {
                                return Ok(());
                            }
                        }

                        if let Some(f) = self.files.remove(&oldpath_str) {
                            self.files.insert(newpath_str, f);
                        }
                        if let Some(ref final_f) = self.behavior.final_files {
                            *final_f.lock().unwrap() = self.files.clone();
                        }
                        let reply = Packet::error(ext.id, StatusCode::Ok);
                        let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize ok");
                        session.data(channel, packet_bytes.to_vec())?;
                    } else {
                        let reply = Packet::error(ext.id, StatusCode::OpUnsupported);
                        let packet_bytes: bytes::Bytes = reply.try_into().expect("serialize error");
                        session.data(channel, packet_bytes.to_vec())?;
                    }
                }
                _ => {}
            }

            if let Some(ref final_f) = self.behavior.final_files {
                *final_f.lock().unwrap() = self.files.clone();
            }

            Ok(())
        }
    }

    impl russh::server::Handler for TestServerHandler {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> Result<russh::server::Auth, Self::Error> {
            if user == "testuser" && password == "testpass" {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            _session: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            if let Some(ref count) = self.behavior.open_count {
                count.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(ref tx) = self.behavior.open_received_tx {
                let _ = tx.send(());
            }
            if let Some(notify) = self.behavior.open_release_rx.take() {
                notify.notified().await;
            }
            if let Some(ref tx) = self.behavior.open_completed_tx {
                let _ = tx.send(());
            }
            if self.behavior.open_refusal {
                return Ok(false);
            }
            Ok(true)
        }

        async fn subsystem_request(
            &mut self,
            channel: russh::ChannelId,
            name: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            if let Some(ref tx) = self.behavior.subsystem_received_tx {
                let _ = tx.send(());
            }
            if let Some(ref notify) = self.behavior.subsystem_release_rx {
                notify.notified().await;
            }
            if name == "sftp" {
                self.sftp_channel = Some(channel);
                if self.behavior.no_subsystem_reply {
                    return Ok(());
                }
                if self.behavior.subsystem_refusal {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
                if self.behavior.close_before_success {
                    session.close(channel)?;
                    return Ok(());
                }
                if self.behavior.early_data_before_success {
                    session.data(channel, b"early-raw-data".to_vec())?;
                }
                session.channel_success(channel)?;
            } else {
                session.channel_failure(channel)?;
            }
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            if Some(channel) == self.sftp_channel {
                // Check buffer length bound before extending to prevent unbounded buffering
                match self.sftp_buffer.len().checked_add(data.len()) {
                    Some(len) if len <= (DEFAULT_MAX_FRAME_LEN as usize * 2) => {}
                    _ => {
                        let _ = session.close(channel);
                        return Err(russh::Error::PacketSize(
                            self.sftp_buffer.len().saturating_add(data.len()),
                        ));
                    }
                }
                self.sftp_buffer.extend_from_slice(data);
                while self.sftp_buffer.len() >= 4 {
                    let packet_len = u32::from_be_bytes([
                        self.sftp_buffer[0],
                        self.sftp_buffer[1],
                        self.sftp_buffer[2],
                        self.sftp_buffer[3],
                    ]) as usize;
                    if packet_len > DEFAULT_MAX_FRAME_LEN as usize {
                        let _ = session.close(channel);
                        return Err(russh::Error::PacketSize(packet_len));
                    }
                    let total_len = match 4usize.checked_add(packet_len) {
                        Some(len) => len,
                        None => {
                            let _ = session.close(channel);
                            return Err(russh::Error::PacketSize(usize::MAX));
                        }
                    };
                    if self.sftp_buffer.len() < total_len {
                        break;
                    }
                    let body = self.sftp_buffer[4..total_len].to_vec();
                    self.sftp_buffer.drain(0..total_len);

                    self.process_sftp_packet(channel, body, session).await?;
                }
            } else {
                // Echo other data (used for independent channel concurrency testing)
                session.data(channel, data.to_vec())?;
            }
            Ok(())
        }

        async fn channel_close(
            &mut self,
            channel: russh::ChannelId,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            if let Some(ref count) = self.behavior.channel_close_count {
                count.fetch_add(1, Ordering::SeqCst);
            }
            if let Some(ref tx) = self.behavior.channel_close_tx {
                let _ = tx.send(());
            }
            if Some(channel) == self.sftp_channel {
                self.sftp_channel = None;
                self.open_handles.clear();
            }
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            _channel: russh::ChannelId,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct DuplexShutdown {
        closed: Arc<std::sync::atomic::AtomicBool>,
        wakers: Arc<Mutex<Vec<std::task::Waker>>>,
    }

    impl DuplexShutdown {
        fn new() -> Self {
            Self {
                closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                wakers: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn shutdown(&self) {
            self.closed.store(true, Ordering::SeqCst);
            let wakers = {
                let mut guard = self.wakers.lock().unwrap();
                std::mem::take(&mut *guard)
            };
            for w in wakers {
                w.wake();
            }
        }

        fn is_shutdown(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        fn register_waker(&self, waker: &std::task::Waker) {
            let mut guard = self.wakers.lock().unwrap();
            if !guard.iter().any(|w| w.will_wake(waker)) {
                guard.push(waker.clone());
            }
        }
    }

    struct ControllableDuplexStream {
        inner: tokio::io::DuplexStream,
        shutdown: DuplexShutdown,
    }

    impl tokio::io::AsyncRead for ControllableDuplexStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.shutdown.is_shutdown() {
                return Poll::Ready(Ok(()));
            }
            self.shutdown.register_waker(cx.waker());
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for ControllableDuplexStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.shutdown.is_shutdown() {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "controllable duplex shut down",
                )));
            }
            self.shutdown.register_waker(cx.waker());
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.shutdown.is_shutdown() {
                return Poll::Ready(Ok(()));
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

    struct TestTaskHandle<T> {
        shared: Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<T>>>>,
    }

    impl<T> TestTaskHandle<T> {
        pub async fn join(&mut self) -> Result<T, tokio::task::JoinError> {
            let handle = {
                let mut guard = self.shared.lock().await;
                guard.take().expect("task already joined or reaped")
            };
            handle.await
        }

        pub async fn timeout_join(
            &mut self,
            duration: Duration,
        ) -> Result<Result<T, tokio::task::JoinError>, tokio::time::error::Elapsed> {
            let mut guard = self.shared.lock().await;
            let handle = guard.as_mut().expect("task already joined or reaped");
            match tokio::time::timeout(duration, handle).await {
                Ok(res) => {
                    let _ = guard.take();
                    Ok(res)
                }
                Err(elapsed) => Err(elapsed),
            }
        }

        pub async fn abort_and_await(&mut self) {
            let mut guard = self.shared.lock().await;
            if let Some(h) = guard.take() {
                h.abort();
                let _ = h.await;
            }
        }
    }

    type TaskReaperFn =
        Box<dyn FnOnce() -> Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>;

    #[derive(Clone)]
    #[allow(dead_code)]
    struct TestSshHandle {
        pub mgr: SessionManager,
        pub handle: Arc<SshSessionHandle>,
        pub session_id: String,
        pub host_id: String,
        pub endpoint: String,
        pub generation: u64,
        pub behavior: TestServerBehavior,
        task_reapers: Arc<Mutex<Vec<TaskReaperFn>>>,
    }

    impl TestSshHandle {
        pub fn spawn_task<F, T>(&self, fut: F) -> TestTaskHandle<T>
        where
            F: std::future::Future<Output = T> + Send + 'static,
            T: Send + 'static,
        {
            let handle = tokio::spawn(fut);
            let shared = Arc::new(tokio::sync::Mutex::new(Some(handle)));
            let shared_cleanup = Arc::clone(&shared);

            let cleanup: TaskReaperFn = Box::new(move || {
                Box::pin(async move {
                    let mut guard = shared_cleanup.lock().await;
                    if let Some(h) = guard.take() {
                        h.abort();
                        let _ = h.await;
                    }
                })
            });

            self.task_reapers.lock().unwrap().push(cleanup);
            TestTaskHandle { shared }
        }

        pub fn to_handle(&self) -> Self {
            self.clone()
        }
    }

    struct TestSshFixture {
        pub mgr: SessionManager,
        pub handle: Arc<SshSessionHandle>,
        pub session_id: String,
        pub host_id: String,
        pub endpoint: String,
        pub generation: u64,
        pub behavior: TestServerBehavior,
        duplex_shutdown: DuplexShutdown,
        shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
        server_task: Option<tokio::task::JoinHandle<Result<(), russh::Error>>>,
        task_reapers: Arc<Mutex<Vec<TaskReaperFn>>>,
    }

    impl TestSshFixture {
        fn to_handle(&self) -> TestSshHandle {
            TestSshHandle {
                mgr: self.mgr.clone(),
                handle: self.handle.clone(),
                session_id: self.session_id.clone(),
                host_id: self.host_id.clone(),
                endpoint: self.endpoint.clone(),
                generation: self.generation,
                behavior: self.behavior.clone(),
                task_reapers: Arc::clone(&self.task_reapers),
            }
        }

        async fn reap_owned_tasks(&self) {
            let reapers = {
                let mut guard = self.task_reapers.lock().unwrap();
                std::mem::take(&mut *guard)
            };
            for reaper in reapers {
                reaper().await;
            }
        }

        fn is_clean_server_exit(res: &Result<(), russh::Error>) -> bool {
            match res {
                Ok(()) => true,
                Err(e) => {
                    let s = e.to_string().to_lowercase();
                    s.contains("eof")
                        || s.contains("disconnect")
                        || s.contains("broken pipe")
                        || s.contains("closed")
                        || s.contains("shut down")
                        || s.contains("shutdown")
                }
            }
        }

        async fn perform_startup_cleanup(
            mut task: tokio::task::JoinHandle<Result<(), russh::Error>>,
            shutdown_tx: tokio::sync::oneshot::Sender<()>,
            duplex_shutdown: DuplexShutdown,
            open_release: Option<Arc<tokio::sync::Notify>>,
            subsystem_release: Option<Arc<tokio::sync::Notify>>,
        ) -> Result<(), String> {
            if let Some(notify) = open_release {
                notify.notify_waiters();
            }
            if let Some(notify) = subsystem_release {
                notify.notify_waiters();
            }
            duplex_shutdown.shutdown();
            let _ = shutdown_tx.send(());
            match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
                Ok(join_res) => match join_res {
                    Ok(ref res) if Self::is_clean_server_exit(res) => Ok(()),
                    Ok(Err(e)) => Err(format!("server run error during startup cleanup: {e}")),
                    Ok(Ok(())) => Ok(()),
                    Err(e) => Err(format!(
                        "server task join error during startup cleanup: {e}"
                    )),
                },
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    Err("server shutdown timed out during startup cleanup".to_string())
                }
            }
        }

        async fn try_start_custom(
            behavior: TestServerBehavior,
            user: &str,
            pass: &str,
        ) -> Result<Self, String> {
            let session_id = "test-sess-1".to_string();
            let host_id = "test-host-1".to_string();
            let endpoint = "127.0.0.1:2222".to_string();
            let generation = 1u64;

            let mut rng = ssh_key::rand_core::OsRng;
            let sk_priv = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
                .map_err(|e| e.to_string())?;
            let openssh_str = sk_priv
                .to_openssh(ssh_key::LineEnding::LF)
                .map_err(|e| e.to_string())?;
            let keypair = russh::keys::decode_secret_key(openssh_str.as_str(), None)
                .map_err(|e| e.to_string())?;
            let server_pubkey: PublicKey = keypair.public_key().clone();

            let server_config = Arc::new(russh::server::Config {
                auth_rejection_time: Duration::from_millis(5),
                keys: vec![keypair],
                ..Default::default()
            });

            let client_config = Arc::new(russh::client::Config {
                inactivity_timeout: Some(Duration::from_secs(300)),
                ..Default::default()
            });

            let duplex_shutdown = DuplexShutdown::new();
            let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
            let client_stream = client_raw;
            let server_stream = ControllableDuplexStream {
                inner: server_raw,
                shutdown: duplex_shutdown.clone(),
            };

            let known_hosts = KnownHostsStore::new(None);
            let fingerprint =
                crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
            known_hosts
                .trust_host_key("127.0.0.1", 2222, &fingerprint, "ssh-ed25519", 1700000000)
                .map_err(|e| e.to_string())?;

            let client_handler = SshClientHandler::new_test_handler(
                "127.0.0.1".to_string(),
                2222,
                known_hosts,
                1700000000,
                Arc::new(Mutex::new(None)),
            );

            let server_started_tx = behavior.server_started_tx.clone();
            let server_completed_tx = behavior.server_completed_tx.clone();
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
            let server_handler = TestServerHandler {
                behavior: behavior.clone(),
                sftp_channel: None,
                sftp_buffer: Vec::new(),
                files: behavior.initial_files.clone().unwrap_or_default(),
                open_handles: HashMap::new(),
                next_handle_id: 1,
            };

            let server_task = tokio::spawn(async move {
                let session =
                    russh::server::run_stream(server_config, server_stream, server_handler).await?;
                if let Some(ref tx) = server_started_tx {
                    let _ = tx.send(());
                }
                tokio::pin!(session);
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        let res = match tokio::time::timeout(Duration::from_secs(3), &mut session).await {
                            Ok(session_res) => {
                                if let Some(ref tx) = server_completed_tx {
                                    let _ = tx.send(());
                                }
                                session_res
                            }
                            Err(_) => {
                                Err(russh::Error::SendError)
                            }
                        };
                        res
                    }
                    res = &mut session => {
                        if let Some(ref tx) = server_completed_tx {
                            let _ = tx.send(());
                        }
                        res
                    }
                }
            });

            let mut client_handle =
                match russh::client::connect_stream(client_config, client_stream, client_handler)
                    .await
                {
                    Ok(h) => h,
                    Err(e) => {
                        let cleanup_res = Self::perform_startup_cleanup(
                            server_task,
                            shutdown_tx,
                            duplex_shutdown.clone(),
                            behavior.open_release_rx.clone(),
                            behavior.subsystem_release_rx.clone(),
                        )
                        .await;
                        return match cleanup_res {
                            Ok(()) => Err(format!("connect_stream failed: {e}")),
                            Err(c_err) => Err(format!(
                                "connect_stream failed: {e}; cleanup error: {c_err}"
                            )),
                        };
                    }
                };

            let auth_res = match client_handle.authenticate_password(user, pass).await {
                Ok(a) => a,
                Err(e) => {
                    let cleanup_res = Self::perform_startup_cleanup(
                        server_task,
                        shutdown_tx,
                        duplex_shutdown.clone(),
                        behavior.open_release_rx.clone(),
                        behavior.subsystem_release_rx.clone(),
                    )
                    .await;
                    return match cleanup_res {
                        Ok(()) => Err(format!("authenticate_password transport error: {e}")),
                        Err(c_err) => Err(format!(
                            "authenticate_password transport error: {e}; cleanup error: {c_err}"
                        )),
                    };
                }
            };

            if !matches!(auth_res, russh::client::AuthResult::Success) {
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    client_handle.disconnect(russh::Disconnect::ByApplication, "auth failed", "en"),
                )
                .await;
                let cleanup_res = Self::perform_startup_cleanup(
                    server_task,
                    shutdown_tx,
                    duplex_shutdown.clone(),
                    behavior.open_release_rx.clone(),
                    behavior.subsystem_release_rx.clone(),
                )
                .await;
                return match cleanup_res {
                    Ok(()) => Err(format!("authentication rejected: {auth_res:?}")),
                    Err(c_err) => Err(format!(
                        "authentication rejected: {auth_res:?}; cleanup error: {c_err}"
                    )),
                };
            }

            let shared_client = Arc::new(tokio::sync::Mutex::new(client_handle));
            let cancel_token = behavior
                .custom_cancel_token
                .clone()
                .unwrap_or_else(|| Arc::new(std::sync::atomic::AtomicBool::new(false)));
            let disconnected = Arc::new(std::sync::atomic::AtomicBool::new(false));

            let handle = SshSessionHandle::new_test_handle(
                session_id.clone(),
                host_id.clone(),
                "127.0.0.1".to_string(),
                2222,
                shared_client,
                cancel_token,
                generation,
                1700000000,
                disconnected,
            );

            let mgr = SessionManager::default();
            mgr.seed_test_connected_session(
                SessionInfo {
                    session_id: session_id.clone(),
                    host_id: host_id.clone(),
                    host_name: "Test Server".to_string(),
                    status: SessionStatus::Connected,
                    connected_at_utc: Some(1700000000),
                    last_activity_utc: 1700000000,
                    error_message: None,
                    is_demo: false,
                    pending_host_key_challenge: None,
                    generation,
                },
                handle.clone(),
            )
            .await;

            let task_reapers = Arc::new(Mutex::new(Vec::new()));

            Ok(Self {
                mgr,
                handle,
                session_id,
                host_id,
                endpoint,
                generation,
                behavior,
                duplex_shutdown,
                shutdown_tx: Some(shutdown_tx),
                server_task: Some(server_task),
                task_reapers,
            })
        }

        async fn start(behavior: TestServerBehavior) -> Self {
            Self::try_start_custom(behavior, "testuser", "testpass")
                .await
                .expect("TestSshFixture start failed")
        }

        async fn close(mut self) -> Result<(), String> {
            if let Some(ref notify) = self.behavior.open_release_rx {
                notify.notify_waiters();
            }
            if let Some(ref notify) = self.behavior.subsystem_release_rx {
                notify.notify_waiters();
            }

            self.reap_owned_tasks().await;

            if let Ok(client) = self.handle.client_handle.try_lock() {
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    client.disconnect(russh::Disconnect::ByApplication, "fixture close", "en"),
                )
                .await;
            }

            self.duplex_shutdown.shutdown();

            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }

            if let Some(mut task) = self.server_task.take() {
                match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
                    Ok(join_res) => match join_res {
                        Ok(ref res) if Self::is_clean_server_exit(res) => {}
                        Ok(Err(e)) => return Err(format!("server run error: {e}")),
                        Ok(Ok(())) => {}
                        Err(e) => return Err(format!("server task join error: {e}")),
                    },
                    Err(_) => {
                        task.abort();
                        let _ = task.await;
                        return Err("server shutdown timed out; task aborted".to_string());
                    }
                }
            }
            Ok(())
        }

        async fn run_scoped<F, Fut, R>(behavior: TestServerBehavior, test_fn: F) -> R
        where
            F: FnOnce(TestSshHandle) -> Fut,
            Fut: std::future::Future<Output = R>,
        {
            let fixture = TestSshFixture::start(behavior).await;
            let handle = fixture.to_handle();
            let res = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(test_fn(
                handle,
            )))
            .await;
            let close_res = fixture.close().await;
            match res {
                Ok(val) => {
                    close_res.expect("fixture close failed");
                    val
                }
                Err(panic_payload) => {
                    let panic_msg = if let Some(s) = panic_payload.downcast_ref::<String>() {
                        s.clone()
                    } else if let Some(s) = panic_payload.downcast_ref::<&str>() {
                        s.to_string()
                    } else {
                        "non-string panic payload".to_string()
                    };
                    if let Err(cleanup_err) = close_res {
                        let composite = format!("{panic_msg} (and cleanup failed: {cleanup_err})");
                        std::panic::resume_unwind(Box::new(composite));
                    } else {
                        std::panic::resume_unwind(panic_payload);
                    }
                }
            }
        }
    }

    impl Drop for TestSshFixture {
        fn drop(&mut self) {
            self.duplex_shutdown.shutdown();
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(task) = self.server_task.take() {
                task.abort();
            }
        }
    }

    fn default_extensions() -> HashMap<String, String> {
        let mut ext = HashMap::new();
        ext.insert(EXT_POSIX_RENAME.to_string(), EXT_VERSION_1.to_string());
        ext.insert(EXT_FSYNC.to_string(), EXT_VERSION_1.to_string());
        ext
    }

    fn make_test_target_file(content: &[u8]) -> MockVirtualFile {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(content.len() as u64);
        attrs.uid = Some(1001);
        attrs.gid = Some(1001);
        attrs.permissions = Some(0o100644);
        attrs.mtime = Some(1700000000);
        attrs.atime = Some(1700000000);
        MockVirtualFile {
            attrs,
            data: content.to_vec(),
        }
    }

    const EDITOR_TARGET: &str = "/var/editor.txt";
    const EDITOR_ORIGINAL: &[u8] = b"old original\r\n";
    fn editor_behavior() -> TestServerBehavior {
        TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(HashMap::from([(
                EDITOR_TARGET.into(),
                make_test_target_file(EDITOR_ORIGINAL),
            )])),
            final_files: Some(Arc::new(Mutex::new(HashMap::new()))),
            wire_transcript: Some(Arc::new(Mutex::new(Vec::new()))),
            ..Default::default()
        }
    }
    fn editor_state(f: &TestSshHandle) -> crate::api::AppState {
        let base = std::path::PathBuf::from(
            std::env::var_os("SHELLAXON_TEST_FIXTURES_DIR")
                .expect("owned fixture directory required"),
        )
        .join(format!("approved-editor-{}", uuid::Uuid::new_v4()));
        let mut state = crate::api::AppState::try_new(
            Arc::new(crate::settings::secrets::InMemorySecretStore::new()),
            Some(crate::storage::StorageManager::new(&base)),
        )
        .unwrap();
        state.sessions = Arc::new(f.mgr.clone());
        state.set_confirmator(Arc::new(
            crate::security::confirmation::FakeConfirmator::allow_all(),
        ));
        state
    }
    async fn editor_proposal(
        state: &crate::api::AppState,
        f: &TestSshHandle,
        content: &str,
    ) -> (
        crate::api::SftpEditorReadResponse,
        crate::api::DemoEvaluationResponse,
    ) {
        let doc = crate::api::read_sftp_editor_text_impl(
            state,
            crate::api::SftpPathRequest {
                session_id: f.session_id.clone(),
                path: EDITOR_TARGET.into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(doc.content.as_bytes(), EDITOR_ORIGINAL);
        let proposal = crate::api::prepare_sftp_write_text_impl(
            state,
            crate::api::SftpWriteTextRequest {
                session_id: f.session_id.clone(),
                path: EDITOR_TARGET.into(),
                content: content.into(),
                revision_token: doc.revision_token.clone(),
            },
        )
        .await
        .unwrap();
        assert!(proposal.permitted, "{}", proposal.reason);
        (doc, proposal)
    }
    fn approve_req(
        p: &crate::api::DemoEvaluationResponse,
    ) -> crate::api::ProductionApprovalRequest {
        crate::api::ProductionApprovalRequest {
            proposal_id: p.proposal_id.clone(),
            digest: p.digest.clone(),
        }
    }
    fn writer_ops(f: &TestSshHandle) -> Vec<MockWireOp> {
        f.behavior.wire_transcript.as_ref().unwrap().lock().unwrap().iter().filter(|op|
            matches!(op, MockWireOp::Write { .. } | MockWireOp::Rename { .. })
                || matches!(op, MockWireOp::Open { pflags, .. } if pflags.contains(OpenFlags::WRITE))
        ).cloned().collect()
    }
    fn take_editor_ticket(
        state: &crate::api::AppState,
        p: &crate::api::DemoEvaluationResponse,
    ) -> crate::session::sftp::TextTicket {
        let Some(crate::session::sftp::BackendTicket::Text(ticket)) =
            state.sessions.sftp().tickets().take(&p.proposal_id)
        else {
            panic!("native text ticket missing")
        };
        ticket
    }

    #[tokio::test]
    async fn test_revision_bound_approved_editor_roundtrip_and_one_shot() {
        TestSshFixture::run_scoped(editor_behavior(), |fixture| async move {
            let state = editor_state(&fixture);
            let confirm = Arc::new(crate::security::confirmation::FakeConfirmator::allow_all());
            state.set_confirmator(confirm.clone());
            let (doc, proposal) = editor_proposal(&state, &fixture, "new UTF-8 内容\r\n").await;
            // Closing an editor must release its lease, not its pending ticket's
            // immutable original evidence.
            assert!(crate::api::release_sftp_editor_revision_impl(&state, crate::api::SftpEditorReleaseRequest {
                host_id: doc.host_id, session_id: doc.session_id, generation: doc.generation,
                path: doc.path, revision_token: doc.revision_token.unwrap(),
            }).await.unwrap());
            let result = crate::api::approve_operation_proposal_impl(&state, approve_req(&proposal)).await.unwrap();
            assert!(result.success, "{}", result.message);
            assert!(result.message.contains("原子替换已确认"));
            assert!(!result.demo_only && result.native_broker_verified && result.audit_recorded);
            let files = fixture.behavior.final_files.as_ref().unwrap().lock().unwrap();
            assert_eq!(files.len(), 1, "no temporary file left after confirmed commit");
            assert_eq!(files[EDITOR_TARGET].data, "new UTF-8 内容\r\n".as_bytes());
            assert_eq!(files[EDITOR_TARGET].attrs.permissions, Some(0o100644));
            assert_eq!(files[EDITOR_TARGET].attrs.uid, Some(1001));
            drop(files);
            let ops = fixture.behavior.wire_transcript.as_ref().unwrap().lock().unwrap();
            assert_eq!(ops.iter().filter(|op| matches!(op, MockWireOp::Rename { .. })).count(), 1);
            assert_eq!(ops.iter().filter(|op| matches!(op, MockWireOp::Open { filename, pflags, .. }
                if filename == EDITOR_TARGET && pflags.bits() == OpenFlags::READ.bits())).count(), 4,
                "read, proposal check, writer preflight and writer precommit each verify the original");
            drop(ops);
            assert!(crate::api::approve_operation_proposal_impl(&state, approve_req(&proposal)).await.is_err());
            assert_eq!(confirm.recorded_operations.lock().unwrap().len(), 1);
            assert!(state.sessions.sftp().tickets().take(&proposal.proposal_id).is_none());
        }).await;
    }

    struct ReplaceAtConfirmation {
        control: Arc<Mutex<Option<(String, Vec<u8>)>>>,
        replacement: Vec<u8>,
    }
    #[async_trait::async_trait]
    impl crate::security::confirmation::NativeConfirmator for ReplaceAtConfirmation {
        async fn confirm_operation(
            &self,
            _: &crate::security::confirmation::OperationConfirmationRequest,
        ) -> Result<bool, String> {
            *self.control.lock().unwrap() = Some((EDITOR_TARGET.into(), self.replacement.clone()));
            Ok(true)
        }
        async fn confirm_host_key(
            &self,
            _: &crate::security::confirmation::HostKeyConfirmationRequest,
        ) -> Result<bool, String> {
            Ok(false)
        }
    }

    #[tokio::test]
    async fn test_revision_bound_changes_during_native_confirmation_refused_before_mutation() {
        let replacement = b"new external\r\n".to_vec();
        assert_eq!(replacement.len(), EDITOR_ORIGINAL.len());
        let control = Arc::new(Mutex::new(None));
        let mut behavior = editor_behavior();
        behavior.pending_target_replacement = Some(control.clone());
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let state = editor_state(&fixture);
            let (_, proposal) = editor_proposal(&state, &fixture, "my edited draft").await;
            state.set_confirmator(Arc::new(ReplaceAtConfirmation {
                control,
                replacement: replacement.clone(),
            }));
            let result =
                crate::api::approve_operation_proposal_impl(&state, approve_req(&proposal))
                    .await
                    .unwrap();
            assert!(
                !result.success && result.message.contains("版本"),
                "{}",
                result.message
            );
            assert!(
                writer_ops(&fixture).is_empty(),
                "conflict refusal must precede temp creation"
            );
            assert_eq!(
                fixture
                    .behavior
                    .final_files
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()[EDITOR_TARGET]
                    .data,
                replacement
            );
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_revision_bound_same_size_change_during_temp_write_prevents_commit() {
        let changed = b"new external\r\n".to_vec();
        assert_eq!(changed.len(), EDITOR_ORIGINAL.len());
        let mut behavior = editor_behavior();
        behavior.peer_faults = Some(PeerFaults {
            replace_target_on_write: Some((EDITOR_TARGET.into(), changed.clone())),
            ..Default::default()
        });
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let state = editor_state(&fixture);
            let (_, proposal) = editor_proposal(&state, &fixture, "my draft").await;
            let result =
                crate::api::approve_operation_proposal_impl(&state, approve_req(&proposal))
                    .await
                    .unwrap();
            assert!(
                !result.success && result.message.contains("未提交"),
                "{}",
                result.message
            );
            let files = fixture
                .behavior
                .final_files
                .as_ref()
                .unwrap()
                .lock()
                .unwrap();
            assert_eq!(files.len(), 1);
            assert_eq!(files[EDITOR_TARGET].data, changed);
            drop(files);
            let ops = fixture
                .behavior
                .wire_transcript
                .as_ref()
                .unwrap()
                .lock()
                .unwrap();
            assert!(
                ops.iter().any(|op| matches!(op, MockWireOp::Remove { .. })),
                "owned temporary file must be removed"
            );
            assert!(!ops.iter().any(|op| matches!(op, MockWireOp::Rename { .. })));
        })
        .await;
    }

    #[tokio::test]
    async fn test_revision_bound_native_denial_does_not_start_writer() {
        TestSshFixture::run_scoped(editor_behavior(), |fixture| async move {
            let state = editor_state(&fixture);
            let (_, proposal) = editor_proposal(&state, &fixture, "new draft").await;
            state.set_confirmator(Arc::new(
                crate::security::confirmation::FakeConfirmator::deny_all(),
            ));
            let before = fixture
                .behavior
                .wire_transcript
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .len();
            let error = crate::api::approve_operation_proposal_impl(&state, approve_req(&proposal))
                .await
                .unwrap_err();
            assert!(error.contains("拒绝") || error.contains("取消"));
            assert_eq!(
                fixture
                    .behavior
                    .wire_transcript
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .len(),
                before
            );
            assert!(state
                .sessions
                .sftp()
                .tickets()
                .take(&proposal.proposal_id)
                .is_none());
        })
        .await;
    }

    #[tokio::test]
    async fn test_revision_bound_tampered_payload_and_expired_ticket_never_write() {
        for tamper in [true, false] {
            TestSshFixture::run_scoped(editor_behavior(), |fixture| async move {
                let state = editor_state(&fixture);
                let (_, proposal) = editor_proposal(&state, &fixture, "draft").await;
                let mut ticket = take_editor_ticket(&state, &proposal);
                if tamper {
                    ticket.content[0] ^= 1;
                } else {
                    ticket.created_at_utc =
                        chrono::Utc::now().timestamp() - crate::session::sftp::TICKET_TTL_SECS - 1;
                }
                let old_time = ticket.created_at_utc;
                state
                    .sessions
                    .sftp()
                    .tickets()
                    .insert(crate::session::sftp::BackendTicket::Text(ticket), old_time)
                    .unwrap();
                let result =
                    crate::api::approve_operation_proposal_impl(&state, approve_req(&proposal))
                        .await
                        .unwrap();
                assert!(!result.success);
                assert!(writer_ops(&fixture).is_empty());
                assert!(state
                    .sessions
                    .sftp()
                    .tickets()
                    .take(&proposal.proposal_id)
                    .is_none());
            })
            .await;
        }
    }

    #[tokio::test]
    async fn test_revision_bound_lost_commit_ack_is_uncertain_without_retry() {
        let mut behavior = editor_behavior();
        behavior.peer_faults = Some(PeerFaults {
            withhold_rename_ack: true,
            process_rename_before_withhold: true,
            ..Default::default()
        });
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let state = editor_state(&fixture);
            let (_, proposal) = editor_proposal(&state, &fixture, "committed but ack lost").await;
            let ticket = take_editor_ticket(&state, &proposal);
            let original = ticket.original_revision.as_ref().unwrap();
            let result = fixture
                .mgr
                .execute_revision_bound_sftp_text_write(
                    original,
                    EDITOR_TARGET,
                    &ticket.content,
                    Duration::from_millis(500),
                )
                .await;
            assert!(
                result.is_uncertain() && result.reconnect_required(),
                "{result:?}"
            );
            let (success, message) = crate::api::describe_sftp_text_save_outcome(&result);
            assert!(!success && message.contains("结果不确定") && message.contains("不要直接重试"));
            assert_eq!(
                fixture
                    .behavior
                    .final_files
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()[EDITOR_TARGET]
                    .data,
                ticket.content
            );
            let before = fixture
                .behavior
                .wire_transcript
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .len();
            let retry = fixture
                .mgr
                .execute_revision_bound_sftp_text_write(
                    original,
                    EDITOR_TARGET,
                    b"retry",
                    Duration::from_secs(1),
                )
                .await;
            assert!(retry.reconnect_required() && !retry.is_confirmed());
            assert_eq!(
                fixture
                    .behavior
                    .wire_transcript
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .len(),
                before,
                "no retry packet may be sent on an uncertain channel"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_revision_bound_partial_temp_failure_cleans_without_target_replacement() {
        let mut behavior = editor_behavior();
        behavior.peer_faults = Some(PeerFaults {
            fault_on_write: Some(StatusCode::PermissionDenied),
            ..Default::default()
        });
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let state = editor_state(&fixture);
            let (_, proposal) = editor_proposal(&state, &fixture, "new draft").await;
            let result =
                crate::api::approve_operation_proposal_impl(&state, approve_req(&proposal))
                    .await
                    .unwrap();
            assert!(
                !result.success && result.message.contains("临时文件已移除"),
                "{}",
                result.message
            );
            let files = fixture
                .behavior
                .final_files
                .as_ref()
                .unwrap()
                .lock()
                .unwrap();
            assert_eq!(files.len(), 1);
            assert_eq!(files[EDITOR_TARGET].data, EDITOR_ORIGINAL);
            drop(files);
            assert!(!writer_ops(&fixture)
                .iter()
                .any(|op| matches!(op, MockWireOp::Rename { .. })));
        })
        .await;
    }

    #[tokio::test]
    async fn test_revision_bound_cancelled_native_session_never_commits() {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_on_write = cancel.clone();
        let mut behavior = editor_behavior();
        behavior.custom_cancel_token = Some(cancel);
        behavior.peer_faults = Some(PeerFaults {
            on_write_received: Some(Arc::new(move || {
                cancel_on_write.store(true, Ordering::SeqCst)
            })),
            ..Default::default()
        });
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let state = editor_state(&fixture);
            let (_, proposal) = editor_proposal(&state, &fixture, "cancelled draft").await;
            let result =
                crate::api::approve_operation_proposal_impl(&state, approve_req(&proposal))
                    .await
                    .unwrap();
            assert!(
                !result.success && result.message.contains("重新连接"),
                "{}",
                result.message
            );
            assert!(!writer_ops(&fixture)
                .iter()
                .any(|op| matches!(op, MockWireOp::Rename { .. })));
            assert_eq!(
                fixture
                    .behavior
                    .final_files
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()[EDITOR_TARGET]
                    .data,
                EDITOR_ORIGINAL
            );
        })
        .await;
    }

    fn native_test_original(
        f: &TestSshHandle,
        expired: bool,
    ) -> crate::session::sftp::TextOriginalRevision {
        native_test_original_bytes(f, EDITOR_ORIGINAL, expired)
    }

    fn native_test_original_bytes(
        f: &TestSshHandle,
        content: &[u8],
        expired: bool,
    ) -> crate::session::sftp::TextOriginalRevision {
        use crate::session::sftp_text_revision::*;
        let ctx = SftpRevisionContext::new(
            &f.host_id,
            &f.session_id,
            &f.endpoint,
            f.generation,
            EDITOR_TARGET,
        )
        .unwrap();
        let attrs =
            SftpFileAttributes::regular(content.len() as u64, 0o100644, 1001, 1001, 1700000000);
        let snapshot = SftpTextReadSnapshot::from_verified_read(content, &attrs, &attrs).unwrap();
        let now = std::time::Instant::now();
        let start = if expired {
            now - REVISION_TTL - Duration::from_secs(1)
        } else {
            now
        };
        let mut registry = SftpTextRevisionRegistry::with_clock_and_entropy(
            FakeRevisionClock::new(start),
            DeterministicEntropySource::new([73; 32]),
        );
        let token = registry.issue(ctx.clone(), snapshot).unwrap();
        crate::session::sftp::TextOriginalRevision::new(
            registry.lookup_validated_cloned(&token, &ctx).unwrap(),
        )
    }

    #[tokio::test]
    async fn test_revision_bound_empty_or_oversized_data_is_not_eof() {
        for data in [Vec::new(), vec![b'x'; 64 * 1024 + 1]] {
            let mut behavior = editor_behavior();
            behavior.peer_faults = Some(PeerFaults {
                override_read_data: Some((EDITOR_TARGET.into(), data)),
                ..Default::default()
            });
            TestSshFixture::run_scoped(behavior, |fixture| async move {
                let original = native_test_original(&fixture, false);
                let result = fixture.mgr.execute_revision_bound_sftp_text_write(&original, EDITOR_TARGET, b"new", Duration::from_secs(3)).await;
                assert!(matches!(result, SftpAtomicCoordinatorOutcome::PreflightRefusal {
                    reason: crate::session::sftp_atomic::writer::PreflightRefusalReason::OriginalRevisionConflict(_), ..
                }), "{result:?}");
                assert!(writer_ops(&fixture).is_empty());
            }).await;
        }
    }

    #[tokio::test]
    async fn test_revision_bound_expired_or_wrong_path_evidence_never_opens_channel() {
        for expired in [true, false] {
            TestSshFixture::run_scoped(editor_behavior(), |fixture| async move {
                let original = native_test_original(&fixture, expired);
                let path = if expired {
                    EDITOR_TARGET
                } else {
                    "/var/other.txt"
                };
                let result = fixture
                    .mgr
                    .execute_revision_bound_sftp_text_write(
                        &original,
                        path,
                        b"new",
                        Duration::from_secs(1),
                    )
                    .await;
                assert!(matches!(
                    result,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(_)
                ));
                assert!(fixture
                    .behavior
                    .wire_transcript
                    .as_ref()
                    .unwrap()
                    .lock()
                    .unwrap()
                    .is_empty());
                assert_eq!(
                    fixture.handle.atomic_sftp_gate().state(),
                    AtomicSftpGateState::Idle
                );
            })
            .await;
        }
    }

    #[tokio::test]
    async fn test_revision_bound_multichunk_original_and_empty_replacement() {
        let content = "旧内容\r\n".repeat(16000).into_bytes();
        let mut behavior = editor_behavior();
        behavior.initial_files = Some(HashMap::from([(
            EDITOR_TARGET.into(),
            make_test_target_file(&content),
        )]));
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let original = native_test_original_bytes(&fixture, &content, false);
            let result = fixture
                .mgr
                .execute_revision_bound_sftp_text_write(
                    &original,
                    EDITOR_TARGET,
                    b"",
                    Duration::from_secs(5),
                )
                .await;
            assert!(result.is_confirmed(), "{result:?}");
            let files = fixture
                .behavior
                .final_files
                .as_ref()
                .unwrap()
                .lock()
                .unwrap();
            assert_eq!(files.len(), 1);
            assert!(files[EDITOR_TARGET].data.is_empty());
            drop(files);
            let ops = fixture
                .behavior
                .wire_transcript
                .as_ref()
                .unwrap()
                .lock()
                .unwrap();
            assert!(
                ops.iter()
                    .filter(|op| matches!(op, MockWireOp::Read { .. }))
                    .count()
                    >= 7,
                "both original checks must read all chunks and require EOF"
            );
        })
        .await;
    }

    async fn editor_doc(
        state: &crate::api::AppState,
        f: &TestSshHandle,
    ) -> crate::api::SftpEditorReadResponse {
        crate::api::read_sftp_editor_text_impl(
            state,
            crate::api::SftpPathRequest {
                session_id: f.session_id.clone(),
                path: EDITOR_TARGET.into(),
            },
        )
        .await
        .unwrap()
    }
    fn draft_req(
        f: &TestSshHandle,
        doc: &crate::api::SftpEditorReadResponse,
    ) -> crate::api::SftpWriteTextRequest {
        crate::api::SftpWriteTextRequest {
            session_id: f.session_id.clone(),
            path: EDITOR_TARGET.into(),
            content: "draft".into(),
            revision_token: doc.revision_token.clone(),
        }
    }
    fn expired_upload(
        state: &crate::api::AppState,
        f: &TestSshHandle,
        index: usize,
        path: std::path::PathBuf,
    ) {
        let old = chrono::Utc::now().timestamp() - crate::session::sftp::TICKET_TTL_SECS - 1;
        state
            .sessions
            .sftp()
            .tickets()
            .insert(
                crate::session::sftp::BackendTicket::Upload(crate::session::sftp::UploadTicket {
                    ticket_id: format!("old-upload-{index}"),
                    proposal_id: crate::security::ids::ProposalId::new(format!(
                        "old-upload-{index}"
                    )),
                    session_id: f.session_id.clone(),
                    session_generation: f.generation,
                    remote_path: format!("/var/upload-{index}"),
                    staging_path: path,
                    size_bytes: 1,
                    file_hash: "a".repeat(64),
                    display_filename: format!("sample-{index}"),
                    created_at_utc: old,
                }),
                old,
            )
            .unwrap();
    }

    #[tokio::test]
    async fn test_revision_bound_expired_upload_capacity_is_reclaimed_before_preparation() {
        TestSshFixture::run_scoped(editor_behavior(), |fixture| async move {
            let state = editor_state(&fixture);
            let doc = editor_doc(&state, &fixture).await;
            let tickets = state.sessions.sftp().tickets();
            let paths: Vec<_> = (0..crate::session::sftp::MAX_PENDING_TICKETS)
                .map(|i| {
                    let path = tickets.staging_dir().join(format!("expired-{i}.txt"));
                    std::fs::write(&path, b"x").unwrap();
                    expired_upload(&state, &fixture, i, path.clone());
                    path
                })
                .collect();
            let proposal =
                crate::api::prepare_sftp_write_text_impl(&state, draft_req(&fixture, &doc))
                    .await
                    .unwrap();
            assert!(proposal.permitted);
            assert!(paths.iter().all(|p| !p.exists()));
            for i in 0..crate::session::sftp::MAX_PENDING_TICKETS {
                assert!(tickets.take(&format!("old-upload-{i}")).is_none());
            }
            assert!(matches!(
                tickets.take(&proposal.proposal_id),
                Some(crate::session::sftp::BackendTicket::Text(_))
            ));
        })
        .await;
    }

    #[tokio::test]
    async fn test_revision_bound_failed_staging_cleanup_retains_record_for_retry() {
        TestSshFixture::run_scoped(editor_behavior(), |fixture| async move {
            let state = editor_state(&fixture);
            let doc = editor_doc(&state, &fixture).await;
            let tickets = state.sessions.sftp().tickets();
            let invalid = tickets.staging_dir().join("expired-was-directory");
            std::fs::create_dir(&invalid).unwrap();
            expired_upload(&state, &fixture, 0, invalid.clone());
            let error = crate::api::prepare_sftp_write_text_impl(&state, draft_req(&fixture, &doc))
                .await
                .unwrap_err();
            assert!(error.contains("类型不安全"), "{error}");
            assert!(
                invalid.is_dir(),
                "refused cleanup must preserve the directory"
            );
            assert_eq!(state.broker.lock().unwrap().pending_proposals_count(), 0);
            let Some(crate::session::sftp::BackendTicket::Upload(mut retained)) =
                tickets.take("old-upload-0")
            else {
                panic!("cleanup failure discarded its record")
            };
            let valid = tickets.staging_dir().join("retry-owned.txt");
            std::fs::write(&valid, b"x").unwrap();
            retained.staging_path = valid.clone();
            let old = retained.created_at_utc;
            tickets
                .insert(crate::session::sftp::BackendTicket::Upload(retained), old)
                .unwrap();
            assert!(
                crate::api::prepare_sftp_write_text_impl(&state, draft_req(&fixture, &doc))
                    .await
                    .is_ok()
            );
            assert!(!valid.exists());
            assert!(invalid.is_dir());
        })
        .await;
    }

    #[tokio::test]
    async fn test_revision_bound_active_ticket_capacity_refusal_leaves_no_orphan_proposal() {
        TestSshFixture::run_scoped(editor_behavior(), |fixture| async move {
            let state = editor_state(&fixture);
            let doc = editor_doc(&state, &fixture).await;
            let tickets = state.sessions.sftp().tickets();
            let now = chrono::Utc::now().timestamp();
            for i in 0..crate::session::sftp::MAX_PENDING_TICKETS {
                tickets
                    .insert(
                        crate::session::sftp::BackendTicket::Text(
                            crate::session::sftp::TextTicket {
                                ticket_id: format!("active-{i}"),
                                proposal_id: crate::security::ids::ProposalId::new(format!(
                                    "active-{i}"
                                )),
                                session_id: fixture.session_id.clone(),
                                session_generation: fixture.generation,
                                remote_path: format!("/var/active-{i}"),
                                content: b"x".to_vec(),
                                size_bytes: 1,
                                content_hash: "a".repeat(64),
                                created_at_utc: now,
                                original_revision: None,
                            },
                        ),
                        now,
                    )
                    .unwrap();
            }
            let error = crate::api::prepare_sftp_write_text_impl(&state, draft_req(&fixture, &doc))
                .await
                .unwrap_err();
            assert!(error.contains("达到上限"), "{error}");
            assert_eq!(state.broker.lock().unwrap().pending_proposals_count(), 0);
            assert!(writer_ops(&fixture).is_empty());
        })
        .await;
    }

    // ------------------------------------------------------------------------
    // Tests
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_acquisition_budget_validation_pre_dispatch() {
        let behavior = TestServerBehavior::default();
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // 1. Zero budget
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::ZERO,
                )
                .await
                .expect_err("zero budget must fail");
            assert!(matches!(
                err,
                SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
            ));
            assert!(err.to_string().contains("<= 15s"));

            // 2. Excess budget (>15s)
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(16),
                )
                .await
                .expect_err("budget > 15s must fail");
            assert!(matches!(
                err,
                SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
            ));

            // 3. Overflow budget
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::MAX,
                )
                .await
                .expect_err("overflow budget must fail");
            assert!(matches!(
                err,
                SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
            ));

            // Gate must remain Idle throughout pre-dispatch failures
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_acquisition_endpoint_mismatch_rejected() {
        let behavior = TestServerBehavior::default();
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // Independent expected endpoint that does not match handle endpoint
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    "127.0.0.1:9999",
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("mismatched expected endpoint must fail");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
            ));
            assert!(err.to_string().contains("does not match expected"));
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_held_client_mutex_deadline_releases_gate_to_idle() {
        let open_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let behavior = TestServerBehavior {
            open_count: Some(Arc::clone(&open_count)),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // Hold the client mutex externally
            let client_lock = fixture.handle.client_handle.lock().await;

            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_millis(50),
                )
                .await
                .expect_err("held client mutex must cause acquisition to time out");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
            ));
            assert!(err.to_string().contains("client handle lock"));

            // Release the mutex
            drop(client_lock);

            // Gate MUST have reverted to Idle
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );

            // Zero channel open requests sent
            assert_eq!(open_count.load(Ordering::SeqCst), 0);
        })
        .await;
    }

    #[test]
    fn test_acquisition_guard_interleaving_refusal_does_not_clear_subsequent_owner() {
        // Direct regression test for Section A / Finding RC-1:
        // Guard 1 starts Opening -> marks explicit refusal (state Idle, phase Released).
        // Guard 2 starts Opening concurrently.
        // Guard 1 drops: MUST NOT touch or clear Guard 2's Opening state back to Idle!
        let gate = Arc::new(AtomicSftpGate::new());
        assert_eq!(gate.state(), AtomicSftpGateState::Idle);

        // Guard 1 obtains Opening
        assert!(gate.try_start_opening().is_ok());
        assert_eq!(gate.state(), AtomicSftpGateState::Opening);
        let mut guard1 = AcquisitionGuard::new(Arc::clone(&gate));

        // Guard 1 receives explicit refusal -> gate becomes Idle, guard1 becomes Released
        assert!(guard1.mark_explicit_refusal().is_ok());
        assert_eq!(gate.state(), AtomicSftpGateState::Idle);

        // Concurrent caller Guard 2 obtains Opening between refusal and guard1 drop
        assert!(gate.try_start_opening().is_ok());
        assert_eq!(gate.state(), AtomicSftpGateState::Opening);
        let guard2 = AcquisitionGuard::new(Arc::clone(&gate));

        // Guard 1 drops now!
        drop(guard1);

        // Guard 2 MUST still own Opening! Gate MUST NOT have been reset to Idle!
        assert_eq!(gate.state(), AtomicSftpGateState::Opening);
        assert_eq!(gate.try_start_opening(), Err(AtomicGateError::Busy));

        // Clean drop of Guard 2
        drop(guard2);
        assert_eq!(gate.state(), AtomicSftpGateState::Idle);
    }

    #[tokio::test]
    async fn test_bundle_drop_releases_adapter_before_gate() {
        let (close_tx, mut close_rx) = tokio::sync::mpsc::unbounded_channel();
        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            channel_close_tx: Some(Arc::new(close_tx)),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let bundle = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect("acquire bundle");

            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Acquired
            );

            // Bundle drop explicitly drops adapter before releasing gate permit
            drop(bundle);

            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );

            // Real peer channel_close witness received upon bundle drop
            let close_witness = tokio::time::timeout(Duration::from_secs(2), close_rx.recv()).await;
            assert!(
                close_witness.is_ok() && close_witness.unwrap().is_some(),
                "peer channel_close witness received upon bundle drop"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_single_ownership_concurrent_acquisition_busy() {
        let open_notify = Arc::new(tokio::sync::Notify::new());
        let (open_tx, mut open_rx) = tokio::sync::mpsc::unbounded_channel();
        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            open_received_tx: Some(Arc::new(open_tx)),
            open_release_rx: Some(Arc::clone(&open_notify)),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let mgr1 = fixture.mgr.clone();
            let sid1 = fixture.session_id.clone();
            let hid1 = fixture.host_id.clone();
            let ep1 = fixture.endpoint.clone();
            let gen1 = fixture.generation;

            let mut task1 = fixture.spawn_task(async move {
                mgr1.acquire_atomic_sftp_bundle(&sid1, &hid1, &ep1, gen1, Duration::from_secs(5))
                    .await
            });

            // Wait until task 1 is inside open
            let open_witness = tokio::time::timeout(Duration::from_secs(2), open_rx.recv()).await;
            assert!(open_witness.is_ok() && open_witness.unwrap().is_some());
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Opening
            );

            // Concurrent attempt on same handle MUST fail immediately with Busy
            let err2 = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("concurrent acquisition must fail with Busy");

            assert!(matches!(err2, SftpAtomicRuntimeError::Busy));

            // Release task 1
            open_notify.notify_one();
            let bundle1 = task1.join().await.unwrap().expect("task1 must succeed");
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Acquired
            );

            drop(bundle1);
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_explicit_channel_open_failure_releases_gate_to_idle() {
        let behavior = TestServerBehavior {
            open_refusal: true,
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("open refusal must fail");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::ExplicitSubsystemRefusal(_)
            ));
            assert!(err.to_string().contains("refused channel open"));
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_subsystem_refusal_explicit() {
        let (close_tx, mut close_rx) = tokio::sync::mpsc::unbounded_channel();
        let (init_tx, mut init_rx) = tokio::sync::mpsc::unbounded_channel();
        let behavior = TestServerBehavior {
            subsystem_refusal: true,
            channel_close_tx: Some(Arc::new(close_tx)),
            init_received_tx: Some(Arc::new(init_tx)),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("subsystem refusal must fail");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::ExplicitSubsystemRefusal(_)
            ));
            assert!(err.to_string().contains("rejected sftp subsystem request"));
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );

            // Real peer channel_close witness
            let close_witness = tokio::time::timeout(Duration::from_secs(2), close_rx.recv()).await;
            assert!(
                close_witness.is_ok() && close_witness.unwrap().is_some(),
                "peer channel_close witness received upon subsystem refusal"
            );

            // Verify zero INIT before explicit Success
            assert!(
                init_rx.try_recv().is_err(),
                "zero INIT sent to server before Success"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_subsystem_no_ack_times_out() {
        let (close_tx, mut close_rx) = tokio::sync::mpsc::unbounded_channel();
        let (init_tx, mut init_rx) = tokio::sync::mpsc::unbounded_channel();
        let behavior = TestServerBehavior {
            no_subsystem_reply: true,
            channel_close_tx: Some(Arc::new(close_tx)),
            init_received_tx: Some(Arc::new(init_tx)),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_millis(100),
                )
                .await
                .expect_err("subsystem timeout must fail");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
            ));
            assert!(err
                .to_string()
                .contains("timed out waiting for subsystem confirmation"));
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );

            // Real peer channel_close witness
            let close_witness = tokio::time::timeout(Duration::from_secs(2), close_rx.recv()).await;
            assert!(
                close_witness.is_ok() && close_witness.unwrap().is_some(),
                "peer channel_close witness received upon expired acquisition budget"
            );

            // Verify zero INIT before explicit Success
            assert!(
                init_rx.try_recv().is_err(),
                "zero INIT sent to server before Success"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_subsystem_early_data_fails_closed() {
        let behavior = TestServerBehavior {
            early_data_before_success: true,
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("early data must fail closed");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
            ));
            assert!(err.to_string().contains("unexpected early data"));
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_subsystem_close_before_success_fails_closed() {
        let behavior = TestServerBehavior {
            close_before_success: true,
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("close before success must fail closed");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
            ));
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[derive(Default)]
    struct MockAtomicSubsystemReceiver {
        messages: std::collections::VecDeque<Option<ChannelMsg>>,
    }

    impl MockAtomicSubsystemReceiver {
        fn new(msgs: Vec<Option<ChannelMsg>>) -> Self {
            Self {
                messages: msgs.into(),
            }
        }
    }

    impl AtomicSubsystemReceiver for MockAtomicSubsystemReceiver {
        async fn recv_msg(&mut self) -> Option<ChannelMsg> {
            self.messages.pop_front().unwrap_or(None)
        }
    }

    #[tokio::test]
    async fn test_subsystem_window_adjusted_then_success() {
        let mut rx = MockAtomicSubsystemReceiver::new(vec![
            Some(ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(ChannelMsg::Success),
        ]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let res = wait_atomic_subsystem_confirmation(&mut rx, deadline, || Ok(())).await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_subsystem_window_adjusted_multiple_then_success() {
        let mut rx = MockAtomicSubsystemReceiver::new(vec![
            Some(ChannelMsg::WindowAdjusted { new_size: 1024 }),
            Some(ChannelMsg::WindowAdjusted { new_size: 2048 }),
            Some(ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(ChannelMsg::Success),
        ]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let res = wait_atomic_subsystem_confirmation(&mut rx, deadline, || Ok(())).await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_subsystem_window_adjusted_then_failure_refused() {
        let mut rx = MockAtomicSubsystemReceiver::new(vec![
            Some(ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(ChannelMsg::Failure),
        ]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let err = wait_atomic_subsystem_confirmation(&mut rx, deadline, || Ok(()))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SftpAtomicRuntimeError::ExplicitSubsystemRefusal(_)
        ));
        assert!(err.to_string().contains("rejected sftp subsystem request"));
    }

    #[tokio::test]
    async fn test_subsystem_window_adjusted_then_close_refused() {
        let mut rx = MockAtomicSubsystemReceiver::new(vec![
            Some(ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(ChannelMsg::Close),
        ]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let err = wait_atomic_subsystem_confirmation(&mut rx, deadline, || Ok(()))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
        ));
        assert!(err
            .to_string()
            .contains("Close/EOF before subsystem success"));
    }

    #[tokio::test]
    async fn test_subsystem_window_adjusted_then_early_data_refused() {
        let mut rx = MockAtomicSubsystemReceiver::new(vec![
            Some(ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(ChannelMsg::Data {
                data: bytes::Bytes::from_static(b"early"),
            }),
        ]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let err = wait_atomic_subsystem_confirmation(&mut rx, deadline, || Ok(()))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
        ));
        assert!(err.to_string().contains("unexpected early data"));
    }

    #[tokio::test]
    async fn test_subsystem_window_adjusted_timeout_retains_deadline() {
        struct PendingReceiver;
        impl AtomicSubsystemReceiver for PendingReceiver {
            async fn recv_msg(&mut self) -> Option<ChannelMsg> {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Some(ChannelMsg::Success)
            }
        }
        let mut rx = PendingReceiver;
        let deadline = Instant::now() + Duration::from_millis(50);
        let err = wait_atomic_subsystem_confirmation(&mut rx, deadline, || Ok(()))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
        ));
        assert!(err
            .to_string()
            .contains("timed out waiting for subsystem confirmation"));
    }

    #[tokio::test]
    async fn test_subsystem_window_adjusted_cancel_invalidation() {
        let mut rx = MockAtomicSubsystemReceiver::new(vec![
            Some(ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(ChannelMsg::Success),
        ]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let checks = std::sync::atomic::AtomicUsize::new(0);
        let err = wait_atomic_subsystem_confirmation(&mut rx, deadline, || {
            if checks.fetch_add(1, Ordering::SeqCst) >= 1 {
                Err(SftpAtomicRuntimeError::KnownChannelLocalTeardown(
                    "session cancelled during wait".to_string(),
                ))
            } else {
                Ok(())
            }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("session cancelled during wait"));
    }

    #[tokio::test]
    async fn test_subsystem_unexpected_message_diagnostics_safe() {
        let mut rx = MockAtomicSubsystemReceiver::new(vec![
            Some(ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(ChannelMsg::ExitStatus { exit_status: 1 }),
        ]);
        let deadline = Instant::now() + Duration::from_secs(2);
        let err = wait_atomic_subsystem_confirmation(&mut rx, deadline, || Ok(()))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
        ));
        assert!(err
            .to_string()
            .contains("unexpected channel message before subsystem success: ExitStatus"));
    }

    #[tokio::test]
    async fn test_absent_or_invalid_extensions_refused() {
        let mut ext = HashMap::new();
        // Missing fsync extension!
        ext.insert(EXT_POSIX_RENAME.to_string(), EXT_VERSION_1.to_string());
        let behavior = TestServerBehavior {
            sftp_extensions: Some(ext),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("missing fsync extension must fail");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
            ));
            assert!(err.to_string().contains("lacks required extensions"));
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_held_sftp_init_no_version_timeout_local_teardown() {
        // Peer confirms subsystem request but never sends SFTP Version packet
        let behavior = TestServerBehavior {
            held_init_no_version: true,
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_millis(150),
                )
                .await
                .expect_err("held init must time out");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
            ));
            assert!(err.to_string().contains("initialization failed"));
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_actual_late_open_after_future_drop_sticky_uncertainty_no_extra_opens() {
        let open_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (open_tx, mut open_rx) = tokio::sync::mpsc::unbounded_channel();
        let (open_done_tx, mut open_done_rx) = tokio::sync::mpsc::unbounded_channel();
        let open_release = Arc::new(tokio::sync::Notify::new());
        let behavior = TestServerBehavior {
            open_count: Some(Arc::clone(&open_count)),
            open_received_tx: Some(Arc::new(open_tx)),
            open_completed_tx: Some(Arc::new(open_done_tx)),
            open_release_rx: Some(Arc::clone(&open_release)),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // Initiate acquisition in an owned task
            let mgr1 = fixture.mgr.clone();
            let sid1 = fixture.session_id.clone();
            let hid1 = fixture.host_id.clone();
            let ep1 = fixture.endpoint.clone();
            let gen1 = fixture.generation;

            let mut task = fixture.spawn_task(async move {
                mgr1.acquire_atomic_sftp_bundle(&sid1, &hid1, &ep1, gen1, Duration::from_secs(5))
                    .await
            });

            // Await witness that open request was received at server
            let open_witness = tokio::time::timeout(Duration::from_secs(2), open_rx.recv()).await;
            assert!(open_witness.is_ok() && open_witness.unwrap().is_some());
            assert_eq!(open_count.load(Ordering::SeqCst), 1);

            // Now abort / DROP the acquisition future while open is pending!
            task.abort_and_await().await;

            // Gate MUST have latched sticky Indeterminate
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate
            );

            // Release the server so it finishes the late channel open (witnessed deterministically)
            open_release.notify_one();
            let done_witness = tokio::time::timeout(Duration::from_secs(2), open_done_rx.recv()).await;
            assert!(done_witness.is_ok() && done_witness.unwrap().is_some());

            // Gate MUST remain sticky Indeterminate
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate
            );

            // Second attempt on the SAME handle fails immediately before I/O
            let err2 = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("second attempt on indeterminate gate must fail immediately");

            assert!(matches!(
                err2,
                SftpAtomicRuntimeError::PendingOpenUncertainty(_)
            ));

            // Zero additional open requests sent to peer!
            assert_eq!(
                open_count.load(Ordering::SeqCst),
                1,
                "zero additional atomic open requests sent to peer"
            );

            // Shared SSH connection is NOT disconnected; handle.disconnected is false
            assert!(!fixture.handle.disconnected.load(Ordering::SeqCst));

            // Can still open independent channel on the same connection
            let mut independent_ch = {
                let client = fixture.handle.client_handle.lock().await;
                client
                    .channel_open_session()
                    .await
                    .expect("independent open succeeds")
            };
            assert_eq!(open_count.load(Ordering::SeqCst), 2);
            independent_ch
                .data(b"ping-after-indeterminate".as_ref())
                .await
                .expect("send");
            let rep = tokio::time::timeout(Duration::from_secs(2), independent_ch.wait())
                .await
                .expect("bounded wait")
                .expect("reply present");
            assert!(
                matches!(rep, ChannelMsg::Data { ref data } if data.as_ref() == b"ping-after-indeterminate")
            );
            let _ = independent_ch.close().await;
        })
        .await;
    }

    #[tokio::test]
    async fn test_pending_open_timeout_sticky_uncertainty_no_extra_opens() {
        let open_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (open_tx, mut open_rx) = tokio::sync::mpsc::unbounded_channel();
        let (open_done_tx, mut open_done_rx) = tokio::sync::mpsc::unbounded_channel();
        let open_release = Arc::new(tokio::sync::Notify::new());
        let behavior = TestServerBehavior {
            open_count: Some(Arc::clone(&open_count)),
            open_received_tx: Some(Arc::new(open_tx)),
            open_completed_tx: Some(Arc::new(open_done_tx)),
            open_release_rx: Some(Arc::clone(&open_release)),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let mgr = fixture.mgr.clone();
            let sid = fixture.session_id.clone();
            let hid = fixture.host_id.clone();
            let ep = fixture.endpoint.clone();
            let gen = fixture.generation;

            let mut task = fixture.spawn_task(async move {
                mgr.acquire_atomic_sftp_bundle(&sid, &hid, &ep, gen, Duration::from_millis(60))
                    .await
            });

            // Await witness that open request was received at server
            let recv_res = tokio::time::timeout(Duration::from_secs(2), open_rx.recv()).await;
            assert!(recv_res.is_ok() && recv_res.unwrap().is_some());
            assert_eq!(open_count.load(Ordering::SeqCst), 1);

            // Client acquisition times out while awaiting server open confirmation.
            // Keep JoinHandle outside timeout via mutable borrow:
            let res = task.timeout_join(Duration::from_secs(2))
                .await
                .expect("task join");
            let err = res
                .unwrap()
                .expect_err("open timeout must fail with uncertainty");
            assert!(matches!(
                err,
                SftpAtomicRuntimeError::PendingOpenUncertainty(_)
            ));

            // Gate MUST have latched sticky Indeterminate
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate
            );

            // Release the server so it finishes the late channel open
            open_release.notify_one();
            let done_res = tokio::time::timeout(Duration::from_secs(2), open_done_rx.recv()).await;
            assert!(done_res.is_ok() && done_res.unwrap().is_some());

            // Gate MUST remain sticky Indeterminate
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate
            );

            // Second attempt on the SAME handle fails immediately before I/O
            let err2 = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("second attempt on indeterminate gate must fail immediately");

            assert!(matches!(
                err2,
                SftpAtomicRuntimeError::PendingOpenUncertainty(_)
            ));

            // Zero additional open requests sent to peer!
            assert_eq!(
                open_count.load(Ordering::SeqCst),
                1,
                "zero additional atomic open requests sent to peer"
            );

            // Shared SSH connection is NOT disconnected; handle.disconnected is false
            assert!(!fixture.handle.disconnected.load(Ordering::SeqCst));

            // Can still open independent channel on the same connection and echo
            let mut independent_ch = {
                let client = fixture.handle.client_handle.lock().await;
                client
                    .channel_open_session()
                    .await
                    .expect("independent open succeeds")
            };
            assert_eq!(open_count.load(Ordering::SeqCst), 2);
            independent_ch
                .data(b"ping-after-timeout".as_ref())
                .await
                .expect("send");
            let rep = tokio::time::timeout(Duration::from_secs(2), independent_ch.wait())
                .await
                .expect("bounded wait")
                .expect("reply present");
            assert!(
                matches!(rep, ChannelMsg::Data { ref data } if data.as_ref() == b"ping-after-timeout")
            );
            let _ = independent_ch.close().await;
        })
        .await;
    }

    #[tokio::test]
    async fn test_native_session_drift_before_and_during_waits_fails_closed() {
        let (sub_tx, mut sub_rx) = tokio::sync::mpsc::unbounded_channel();
        let sub_release = Arc::new(tokio::sync::Notify::new());
        let behavior = TestServerBehavior {
            subsystem_received_tx: Some(Arc::new(sub_tx)),
            subsystem_release_rx: Some(Arc::clone(&sub_release)),
            sftp_extensions: Some(default_extensions()),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let mgr1 = fixture.mgr.clone();
            let sid1 = fixture.session_id.clone();
            let hid1 = fixture.host_id.clone();
            let ep1 = fixture.endpoint.clone();
            let gen1 = fixture.generation;

            let mut task = fixture.spawn_task(async move {
                mgr1.acquire_atomic_sftp_bundle(&sid1, &hid1, &ep1, gen1, Duration::from_secs(5))
                    .await
            });

            // Await witness that subsystem request was dispatched
            let sub_witness = tokio::time::timeout(Duration::from_secs(2), sub_rx.recv()).await;
            assert!(sub_witness.is_ok() && sub_witness.unwrap().is_some());

            // Invalidate native session by asserting handle cancel_token during wait
            fixture.handle.cancel_token.store(true, Ordering::SeqCst);

            // Allow subsystem to respond
            sub_release.notify_one();

            let res = task.join().await.unwrap();
            let err = res.expect_err("context drift must fail closed");
            assert!(matches!(
                err,
                SftpAtomicRuntimeError::KnownChannelLocalTeardown(_)
            ));
            assert!(err.to_string().contains("invalidated after subsystem"));
        })
        .await;
    }

    #[tokio::test]
    async fn test_post_return_live_context_invalidation() {
        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let bundle = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect("bundle acquire must succeed");

            let ctx = bundle.context();
            assert_eq!(ctx.session_id(), fixture.session_id);
            assert_eq!(ctx.host_id(), fixture.host_id);
            assert_eq!(ctx.endpoint(), fixture.endpoint);
            assert_eq!(ctx.generation(), fixture.generation);

            // Verify dynamic trait object &dyn WriteLivenessContext
            let dyn_ctx: &dyn WriteLivenessContext = ctx;
            assert!(dyn_ctx.check_liveness().is_ok());

            // 1. Mutate manager status to Disconnected -> check_liveness MUST fail
            fixture
                .mgr
                .set_test_session_status(&fixture.session_id, SessionStatus::Disconnected);
            let err = dyn_ctx
                .check_liveness()
                .expect_err("liveness must fail when disconnected");
            assert!(err.contains("not Connected"));

            // Restore status
            fixture
                .mgr
                .set_test_session_status(&fixture.session_id, SessionStatus::Connected);
            assert!(dyn_ctx.check_liveness().is_ok());

            // 2. Invalidate manager cancel token -> check_liveness MUST fail
            fixture
                .mgr
                .set_test_manager_cancel_token(&fixture.session_id, true);
            let err = dyn_ctx
                .check_liveness()
                .expect_err("liveness must fail when cancel token asserted");
            assert!(err.contains("cancel token") || err.contains("cancellation token"));

            // Restore token
            fixture
                .mgr
                .set_test_manager_cancel_token(&fixture.session_id, false);
            assert!(dyn_ctx.check_liveness().is_ok());

            // 3. Bump manager generation -> check_liveness MUST fail
            fixture
                .mgr
                .set_test_manager_generation(&fixture.session_id, fixture.generation + 1);
            let err = dyn_ctx
                .check_liveness()
                .expect_err("liveness must fail when generation bumped");
            assert!(err.contains("generation"));

            // Clean drop
            drop(bundle);
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_acquired_channel_failure_preserves_other_channels_on_same_handle() {
        let behavior = TestServerBehavior {
            subsystem_refusal: true,
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // Open an independent session channel on the same client handle
            let mut independent_ch = {
                let client = fixture.handle.client_handle.lock().await;
                client
                    .channel_open_session()
                    .await
                    .expect("independent channel open")
            };

            // Send initial ping and drain its echo
            independent_ch
                .data(b"ping-drain-1".as_ref())
                .await
                .expect("send initial ping");
            let initial_reply = tokio::time::timeout(Duration::from_secs(2), independent_ch.wait())
                .await
                .expect("bounded echo wait");
            assert!(
                matches!(initial_reply, Some(ChannelMsg::Data { ref data }) if data.as_ref() == b"ping-drain-1"),
                "drained initial echo"
            );

            // Initiate atomic SFTP acquisition which fails with subsystem refusal
            let err = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect_err("atomic acquisition must fail");

            assert!(matches!(
                err,
                SftpAtomicRuntimeError::ExplicitSubsystemRefusal(_)
            ));

            // Send new unique payload and assert exact echo on the SAME handle and channel
            let unique_payload = b"unique-independent-channel-payload-994";
            independent_ch
                .data(unique_payload.as_ref())
                .await
                .expect("independent channel must remain alive after atomic channel failure");

            let reply = tokio::time::timeout(Duration::from_secs(2), independent_ch.wait())
                .await
                .expect("bounded echo wait")
                .expect("echo reply present");

            match reply {
                ChannelMsg::Data { ref data } => {
                    assert_eq!(
                        data.as_ref(),
                        unique_payload.as_ref(),
                        "independent channel exact data echo matches"
                    );
                }
                other => panic!("expected ChannelMsg::Data, got {other:?}"),
            }

            let _ = independent_ch.close().await;
        })
        .await;
    }

    #[tokio::test]
    async fn test_task_reap_harness_regressions() {
        // 1. Direct REAL fixture regression for startup failure:
        // Startup failure due to authentication rejection reaps server session cleanly
        // with real server completion witness and preserves original error without detaching inner task.
        let (start_fail_tx, _start_fail_rx) = tokio::sync::mpsc::unbounded_channel();
        let (start_comp_tx, mut start_comp_rx) = tokio::sync::mpsc::unbounded_channel();
        let startup_fail_behavior = TestServerBehavior {
            server_started_tx: Some(Arc::new(start_fail_tx)),
            server_completed_tx: Some(Arc::new(start_comp_tx)),
            ..Default::default()
        };
        let bad_startup_res =
            TestSshFixture::try_start_custom(startup_fail_behavior, "wronguser", "wrongpass").await;
        let err_str = match bad_startup_res {
            Err(e) => e,
            Ok(_) => panic!("startup must fail with invalid credentials"),
        };
        assert!(
            err_str.contains("authentication rejected"),
            "original error preserved: {err_str}"
        );
        let comp_witness = tokio::time::timeout(Duration::from_secs(2), start_comp_rx.recv()).await;
        assert!(
            comp_witness.is_ok() && comp_witness.unwrap().is_some(),
            "server completion witness observed upon startup failure"
        );

        // 2. Direct REAL fixture regression for body panic:
        // Injected client panic inside run_scoped preserves panic payload
        // and guarantees underlying server session completes before unwinding propagates.
        let (panic_started_tx, mut panic_started_rx) = tokio::sync::mpsc::unbounded_channel();
        let (panic_completed_tx, mut panic_completed_rx) = tokio::sync::mpsc::unbounded_channel();
        let panic_behavior = TestServerBehavior {
            server_started_tx: Some(Arc::new(panic_started_tx)),
            server_completed_tx: Some(Arc::new(panic_completed_tx)),
            ..Default::default()
        };

        let scoped_task = tokio::spawn(async move {
            TestSshFixture::run_scoped(panic_behavior, |fixture| async move {
                panic!(
                    "injected client panic in fixture task: {}",
                    fixture.session_id
                );
            })
            .await;
        });

        // Server started witness
        let started_res =
            tokio::time::timeout(Duration::from_secs(2), panic_started_rx.recv()).await;
        assert!(started_res.is_ok() && started_res.unwrap().is_some());

        // Await the panicking scoped task
        let panic_res = scoped_task.await;
        assert!(panic_res.is_err(), "client panic caught as JoinError");
        let join_err = panic_res.unwrap_err();
        assert!(join_err.is_panic(), "must be a panic JoinError");
        let panic_any = join_err.into_panic();
        let panic_msg = panic_any
            .downcast_ref::<String>()
            .map(|s| s.as_str())
            .or_else(|| panic_any.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(
            panic_msg.contains("injected client panic in fixture task: test-sess-1"),
            "panic payload preserved: {panic_msg}"
        );

        // Server session completion witness proved before panic propagation
        let completed_res =
            tokio::time::timeout(Duration::from_secs(2), panic_completed_rx.recv()).await;
        assert!(
            completed_res.is_ok() && completed_res.unwrap().is_some(),
            "server session completion witness proved before panic propagation"
        );

        // 3. Direct REAL fixture regression for pending-body timeout:
        // Spawned acquisition task remains pending while server holds channel open.
        // On timeout, outer timeout_join elapses while task is live, test body panics with sentinel,
        // run_scoped reaps the owned task and cleanly shuts down the server,
        // and caller catches the panic payload with proof that the local acquisition drop witness
        // fired exactly once and the real server session completed.
        let open_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (pending_open_tx, mut pending_open_rx) = tokio::sync::mpsc::unbounded_channel();
        let pending_open_release = Arc::new(tokio::sync::Notify::new());
        let (pending_started_tx, mut pending_started_rx) = tokio::sync::mpsc::unbounded_channel();
        let (pending_completed_tx, pending_completed_rx) = tokio::sync::mpsc::unbounded_channel();
        let pending_completed_rx = Arc::new(tokio::sync::Mutex::new(pending_completed_rx));
        let pending_completed_rx_inner = Arc::clone(&pending_completed_rx);

        let drop_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let drop_count_clone = Arc::clone(&drop_count);
        let drop_count_inner = Arc::clone(&drop_count);

        let pending_behavior = TestServerBehavior {
            open_count: Some(Arc::clone(&open_count)),
            open_received_tx: Some(Arc::new(pending_open_tx)),
            open_release_rx: Some(Arc::clone(&pending_open_release)),
            server_started_tx: Some(Arc::new(pending_started_tx)),
            server_completed_tx: Some(Arc::new(pending_completed_tx)),
            ..Default::default()
        };

        const CASE3_PANIC_SENTINEL: &str =
            "controlled test failure: pending-body-timeout-reap-proof-20261105";

        let scoped_res = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(
            TestSshFixture::run_scoped(pending_behavior, |fixture| async move {
                let mgr = fixture.mgr.clone();
                let sid = fixture.session_id.clone();
                let hid = fixture.host_id.clone();
                let ep = fixture.endpoint.clone();
                let gen = fixture.generation;

                // Verify server session started witness
                let started_res =
                    tokio::time::timeout(Duration::from_secs(2), pending_started_rx.recv()).await;
                assert!(
                    started_res.is_ok() && started_res.unwrap().is_some(),
                    "server session started witness observed"
                );

                struct LocalAcquisitionDropWitness {
                    counter: Arc<std::sync::atomic::AtomicUsize>,
                }
                impl Drop for LocalAcquisitionDropWitness {
                    fn drop(&mut self) {
                        self.counter.fetch_add(1, Ordering::SeqCst);
                    }
                }

                let mut pending_task = fixture.spawn_task(async move {
                    let _drop_witness = LocalAcquisitionDropWitness {
                        counter: drop_count_clone,
                    };
                    mgr.acquire_atomic_sftp_bundle(&sid, &hid, &ep, gen, Duration::from_secs(5))
                        .await
                });

                // Witness server received open request proving task started and polled
                let open_witness =
                    tokio::time::timeout(Duration::from_secs(2), pending_open_rx.recv()).await;
                assert!(open_witness.is_ok() && open_witness.unwrap().is_some());
                assert_eq!(open_count.load(Ordering::SeqCst), 1);
                assert_eq!(
                    fixture.handle.atomic_sftp_gate().state(),
                    AtomicSftpGateState::Opening
                );

                // Outer bounded wait on task without detaching: must ACTUALLY elapse while task is still pending
                let timeout_res = pending_task.timeout_join(Duration::from_millis(100)).await;
                assert!(
                    timeout_res.is_err(),
                    "task timeout_join must elapse while acquisition remains pending"
                );

                // Assert drop witness and server completion witness have not yet fired
                assert_eq!(
                    drop_count_inner.load(Ordering::SeqCst),
                    0,
                    "drop witness must not yet have fired while task remains live"
                );
                assert!(
                    pending_completed_rx_inner.lock().await.try_recv().is_err(),
                    "server completed witness must not yet have fired while task remains live"
                );

                // Note: we intentionally do NOT manually release pending_open_release here!
                // We intentionally do NOT manually abort or join pending_task here!
                // run_scoped cleanup is required to release staged controls and reap the live task!
                panic!("{CASE3_PANIC_SENTINEL}");
            }),
        ))
        .await;

        assert!(
            scoped_res.is_err(),
            "run_scoped must unwind with injected panic"
        );
        let panic_any = scoped_res.unwrap_err();
        let panic_msg = panic_any
            .downcast_ref::<String>()
            .map(|s| s.as_str())
            .or_else(|| panic_any.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(
            panic_msg.contains(CASE3_PANIC_SENTINEL),
            "original sentinel preserved: {panic_msg}"
        );
        assert!(
            !panic_msg.contains("cleanup failed"),
            "cleanup must not have failed: {panic_msg}"
        );

        // Assert local acquisition drop witness fired exactly once
        assert_eq!(
            drop_count.load(Ordering::SeqCst),
            1,
            "local drop witness fired exactly once during task reap"
        );

        // Verify that real underlying server completed witness was fired
        let pending_comp_res = tokio::time::timeout(
            Duration::from_secs(2),
            pending_completed_rx.lock().await.recv(),
        )
        .await;
        assert!(
            pending_comp_res.is_ok() && pending_comp_res.unwrap().is_some(),
            "server session completion witness proved after pending timeout and teardown"
        );

        // 4. Normal startup and scoped completion with started/completed witnesses
        let (normal_started_tx, mut normal_started_rx) = tokio::sync::mpsc::unbounded_channel();
        let (normal_completed_tx, mut normal_completed_rx) = tokio::sync::mpsc::unbounded_channel();
        let normal_behavior = TestServerBehavior {
            server_started_tx: Some(Arc::new(normal_started_tx)),
            server_completed_tx: Some(Arc::new(normal_completed_tx)),
            ..Default::default()
        };
        TestSshFixture::run_scoped(normal_behavior, |_fixture| async move {
            // normal execution
        })
        .await;
        let norm_started =
            tokio::time::timeout(Duration::from_secs(2), normal_started_rx.recv()).await;
        assert!(norm_started.is_ok() && norm_started.unwrap().is_some());
        let norm_completed =
            tokio::time::timeout(Duration::from_secs(2), normal_completed_rx.recv()).await;
        assert!(norm_completed.is_ok() && norm_completed.unwrap().is_some());
    }

    // ------------------------------------------------------------------------
    // Coordinator Facade & RAII Regressions (sftp-atomic-write-coordinator)
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn test_coordinator_success_through_native_facade() {
        let dest = "/var/test_file.txt";
        let initial_content = b"original content 123";
        let new_content = b"brand new updated content from native coordinator 456";

        let mut initial_files = HashMap::new();
        initial_files.insert(dest.to_string(), make_test_target_file(initial_content));

        let final_files = Arc::new(Mutex::new(HashMap::new()));
        let transcript = Arc::new(Mutex::new(Vec::new()));

        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(initial_files),
            final_files: Some(Arc::clone(&final_files)),
            wire_transcript: Some(Arc::clone(&transcript)),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let res = fixture
                .mgr
                .execute_atomic_sftp_text_write(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    dest,
                    new_content,
                    Duration::from_secs(10),
                )
                .await;

            // 1. Verify confirmed commit outcome and receipt
            assert!(
                res.is_confirmed(),
                "outcome must be confirmed commit: {res:?}"
            );
            assert!(
                !res.reconnect_required(),
                "clean commit must not require reconnect"
            );
            assert_eq!(res.destination(), Some(dest));

            let receipt = match res {
                SftpAtomicCoordinatorOutcome::ConfirmedCommit(r) => r,
                other => panic!("expected ConfirmedCommit, got {other:?}"),
            };
            assert_eq!(receipt.destination, dest);
            assert_eq!(receipt.bytes_written, new_content.len() as u64);

            // 2. Verify resulting peer target bytes in fake file system
            let files_guard = final_files.lock().unwrap();
            let target_file = files_guard
                .get(dest)
                .expect("destination file must exist in server map");
            assert_eq!(
                target_file.data, new_content,
                "target file data must match new content"
            );

            // Verify no temp file left behind
            for path in files_guard.keys() {
                assert_eq!(
                    path, dest,
                    "only destination path should exist, found extra file: {path}"
                );
            }
            drop(files_guard);

            // 3. Verify gate transitioned back to Idle after adapter dropped
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle,
                "gate must be Idle after successful commit"
            );

            // 4. Verify actual ordered wire transcript
            let ops = transcript.lock().unwrap();
            assert_eq!(
                ops.len(),
                11,
                "expected exactly 11 ordered wire ops: {ops:?}"
            );
            // 1. Initial Lstat on target
            assert!(
                matches!(&ops[0], MockWireOp::Lstat { path } if path == dest),
                "initial Lstat target"
            );
            // 2. Open temp file in same directory with 0600 and CREATE|EXCLUDE
            let temp_path = match &ops[1] {
                MockWireOp::Open {
                    filename,
                    pflags,
                    mode,
                } => {
                    assert!(
                        filename.starts_with("/var/.shellaxon-text-") && filename.ends_with(".tmp"),
                        "exclusive same-parent temp file creation: {filename}"
                    );
                    assert!(
                        pflags.contains(OpenFlags::CREATE) && pflags.contains(OpenFlags::EXCLUDE)
                    );
                    assert_eq!(*mode, Some(0o600));
                    filename.clone()
                }
                other => panic!("expected Open at index 1, got {other:?}"),
            };
            // 3. Write chunk to temp handle
            let handle_id = match &ops[2] {
                MockWireOp::Write {
                    handle,
                    offset,
                    len,
                } => {
                    assert_eq!(*offset, 0);
                    assert_eq!(*len, new_content.len());
                    handle.clone()
                }
                other => panic!("expected Write at index 2, got {other:?}"),
            };
            // 4. Fstat temp handle (size verification)
            assert!(
                matches!(&ops[3], MockWireOp::Fstat { handle } if handle == &handle_id),
                "Fstat temp handle (size verification)"
            );
            // 5. Read temp handle (readback verification)
            assert!(
                matches!(&ops[4], MockWireOp::Read { handle, offset, .. } if handle == &handle_id && *offset == 0),
                "Read temp handle"
            );
            // 6. FSetStat on temp handle (attrs sync)
            assert!(
                matches!(&ops[5], MockWireOp::FSetStat { handle, .. } if handle == &handle_id),
                "FSetStat basic attrs"
            );
            // 7. Fstat temp handle (attrs verification)
            assert!(
                matches!(&ops[6], MockWireOp::Fstat { handle } if handle == &handle_id),
                "Fstat temp handle (attrs verification)"
            );
            // 8. Fsync temp handle
            assert!(
                matches!(&ops[7], MockWireOp::Fsync { handle } if handle.contains(&handle_id)),
                "Fsync temp handle"
            );
            // 9. Close temp handle
            assert!(
                matches!(&ops[8], MockWireOp::Close { handle } if handle == &handle_id),
                "Close temp handle"
            );
            // 10. Final target Lstat before rename
            assert!(
                matches!(&ops[9], MockWireOp::Lstat { path } if path == dest),
                "final target Lstat before rename"
            );
            // 11. Posix rename commit
            assert!(
                matches!(&ops[10], MockWireOp::Rename { oldpath, newpath } if oldpath == &temp_path && newpath == dest),
                "posix-rename to target"
            );

            // Verify receipt SHA256 matches actual content SHA256
            let expected_sha256 = {
                use sha2::Digest;
                let mut hasher = sha2::Sha256::new();
                hasher.update(new_content);
                hex::encode(hasher.finalize())
            };
            assert_eq!(receipt.sha256_hex, expected_sha256, "receipt SHA256 must match new content SHA256");
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_invalid_budgets_and_identity_rejection() {
        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            ..Default::default()
        };
        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let mgr = &fixture.mgr;
            let sid = &fixture.session_id;
            let hid = &fixture.host_id;
            let ep = &fixture.endpoint;
            let gen = fixture.generation;

            // 1. Budget is zero
            let res = mgr
                .execute_atomic_sftp_text_write(
                    sid,
                    hid,
                    ep,
                    gen,
                    "/var/test.txt",
                    b"test",
                    Duration::ZERO,
                )
                .await;
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                        SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
                    )
                ),
                "zero budget must be refused pre-dispatch: {res:?}"
            );
            assert!(!res.reconnect_required());

            // 2. Budget > 120s
            let res = mgr
                .execute_atomic_sftp_text_write(
                    sid,
                    hid,
                    ep,
                    gen,
                    "/var/test.txt",
                    b"test",
                    Duration::from_secs(121),
                )
                .await;
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                        SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
                    )
                ),
                "budget > 120s must be refused pre-dispatch: {res:?}"
            );
            assert!(!res.reconnect_required());

            // 3. Expected generation == 0
            let res = mgr
                .execute_atomic_sftp_text_write(
                    sid,
                    hid,
                    ep,
                    0,
                    "/var/test.txt",
                    b"test",
                    Duration::from_secs(10),
                )
                .await;
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                        SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
                    )
                ),
                "generation 0 must be refused pre-dispatch: {res:?}"
            );
            assert!(!res.reconnect_required());

            // 4. Missing / nonexistent session id
            let res = mgr
                .execute_atomic_sftp_text_write(
                    "nonexistent-session",
                    hid,
                    ep,
                    gen,
                    "/var/test.txt",
                    b"test",
                    Duration::from_secs(10),
                )
                .await;
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                        SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
                    )
                ),
                "missing session must be refused: {res:?}"
            );
            assert!(!res.reconnect_required());

            // 5. Host mismatch
            let res = mgr
                .execute_atomic_sftp_text_write(
                    sid,
                    "mismatched-host",
                    ep,
                    gen,
                    "/var/test.txt",
                    b"test",
                    Duration::from_secs(10),
                )
                .await;
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                        SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
                    )
                ),
                "host mismatch must be refused: {res:?}"
            );
            assert!(!res.reconnect_required());

            // 6. Endpoint mismatch
            let res = mgr
                .execute_atomic_sftp_text_write(
                    sid,
                    hid,
                    "192.168.1.1:22",
                    gen,
                    "/var/test.txt",
                    b"test",
                    Duration::from_secs(10),
                )
                .await;
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                        SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
                    )
                ),
                "endpoint mismatch must be refused: {res:?}"
            );
            assert!(!res.reconnect_required());

            // 7. Cancel token already asserted
            fixture.handle.cancel_token.store(true, Ordering::SeqCst);
            let res = mgr
                .execute_atomic_sftp_text_write(
                    sid,
                    hid,
                    ep,
                    gen,
                    "/var/test.txt",
                    b"test",
                    Duration::from_secs(10),
                )
                .await;
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                        SftpAtomicRuntimeError::PreDispatchInvalidContext(_)
                    )
                ),
                "asserted cancel token must be refused: {res:?}"
            );
            assert!(!res.reconnect_required());

            // Gate must remain Idle across all preflight refusals
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle,
                "gate must remain Idle"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_concurrent_busy_no_extra_open() {
        let open_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let open_count_clone = Arc::clone(&open_count);

        let behavior = TestServerBehavior {
            open_count: Some(open_count_clone),
            sftp_extensions: Some(default_extensions()),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // Put the gate into Acquired state to simulate an active concurrent operation
            fixture
                .handle
                .atomic_sftp_gate()
                .try_start_opening()
                .expect("start opening");
            fixture
                .handle
                .atomic_sftp_gate()
                .mark_acquired()
                .expect("mark acquired");

            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Acquired
            );

            let res = fixture
                .mgr
                .execute_atomic_sftp_text_write(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    "/var/test.txt",
                    b"busy test",
                    Duration::from_secs(5),
                )
                .await;

            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(SftpAtomicRuntimeError::Busy)
                ),
                "concurrent acquisition must fail with Busy: {res:?}"
            );
            assert!(
                !res.reconnect_required(),
                "busy failure must NOT require reconnect"
            );

            // Assert no extra channel opens were dispatched
            assert_eq!(
                open_count.load(Ordering::SeqCst),
                0,
                "zero channel opens must be attempted on busy refusal"
            );

            // Cleanly release acquired gate back to Idle
            fixture
                .handle
                .atomic_sftp_gate()
                .release_acquired()
                .expect("release acquired");
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_liveness_drift_during_waits_fails_closed() {
        let dest = "/var/drift_test.txt";
        let initial_content = b"original content";

        let mut initial_files = HashMap::new();
        initial_files.insert(dest.to_string(), make_test_target_file(initial_content));

        let final_files = Arc::new(Mutex::new(HashMap::new()));
        let cancel_token = Arc::new(AtomicBool::new(false));
        let cancel_token_cb = Arc::clone(&cancel_token);

        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(initial_files),
            final_files: Some(Arc::clone(&final_files)),
            custom_cancel_token: Some(Arc::clone(&cancel_token)),
            peer_faults: Some(PeerFaults {
                on_write_received: Some(Arc::new(move || {
                    cancel_token_cb.store(true, Ordering::SeqCst);
                })),
                ..Default::default()
            }),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let res = fixture
                .mgr
                .execute_atomic_sftp_text_write(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    dest,
                    b"new mutated content that must not commit",
                    Duration::from_secs(10),
                )
                .await;

            // Writer detects liveness invalidation before rename: cross-session removal prohibited -> temp retained
            match res {
                SftpAtomicCoordinatorOutcome::PreCommitFailure {
                    destination,
                    cleanup_outcome,
                    ..
                } => {
                    assert_eq!(destination, dest);
                    assert!(
                        matches!(
                            cleanup_outcome,
                            crate::session::sftp_atomic::writer::TempCleanupOutcome::Retained { .. }
                        ),
                        "temp file must be retained when liveness drifts during write (cross-session removal prohibited): {cleanup_outcome:?}"
                    );
                }
                other => panic!("expected PreCommitFailure, got {other:?}"),
            }

            // Target in server map must be untouched
            let files = final_files.lock().unwrap();
            let target = files.get(dest).expect("target file must still exist");
            assert_eq!(
                target.data, initial_content,
                "target content must be untouched"
            );
            drop(files);

            // Gate must be latched Indeterminate due to retained temp file
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate,
                "gate must be latched Indeterminate after liveness invalidation with retained temp file"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_precommit_failure_cleanup_variants() {
        let dest = "/var/precommit_var.txt";
        let initial_content = b"original precommit content";

        // Part A: Write failure with clean removal -> gate Idle
        {
            let mut initial_files = HashMap::new();
            initial_files.insert(dest.to_string(), make_test_target_file(initial_content));
            let final_files = Arc::new(Mutex::new(HashMap::new()));
            let behavior = TestServerBehavior {
                sftp_extensions: Some(default_extensions()),
                initial_files: Some(initial_files),
                final_files: Some(Arc::clone(&final_files)),
                peer_faults: Some(PeerFaults {
                    fault_on_write: Some(StatusCode::Failure),
                    ..Default::default()
                }),
                ..Default::default()
            };

            TestSshFixture::run_scoped(behavior, |fixture| async move {
                let res = fixture
                    .mgr
                    .execute_atomic_sftp_text_write(
                        &fixture.session_id,
                        &fixture.host_id,
                        &fixture.endpoint,
                        fixture.generation,
                        dest,
                        b"failing write data",
                        Duration::from_secs(10),
                    )
                    .await;

                match &res {
                    SftpAtomicCoordinatorOutcome::PreCommitFailure {
                        cleanup_outcome, ..
                    } => {
                        assert!(
                            matches!(
                                cleanup_outcome,
                                crate::session::sftp_atomic::writer::TempCleanupOutcome::CleanlyRemoved { .. }
                            ),
                            "expected clean removal: {cleanup_outcome:?}"
                        );
                    }
                    other => panic!("expected PreCommitFailure, got {other:?}"),
                }
                assert!(
                    !res.reconnect_required(),
                    "clean removal does not require reconnect"
                );
                assert_eq!(
                    fixture.handle.atomic_sftp_gate().state(),
                    AtomicSftpGateState::Idle,
                    "gate must be Idle after clean removal"
                );
            })
            .await;
        }

        // Part B: Write failure with remove refusal -> Retained -> gate Indeterminate
        {
            let mut initial_files = HashMap::new();
            initial_files.insert(dest.to_string(), make_test_target_file(initial_content));
            let final_files = Arc::new(Mutex::new(HashMap::new()));
            let behavior = TestServerBehavior {
                sftp_extensions: Some(default_extensions()),
                initial_files: Some(initial_files),
                final_files: Some(Arc::clone(&final_files)),
                peer_faults: Some(PeerFaults {
                    fault_on_write: Some(StatusCode::Failure),
                    fault_on_remove: Some(StatusCode::PermissionDenied),
                    ..Default::default()
                }),
                ..Default::default()
            };

            TestSshFixture::run_scoped(behavior, |fixture| async move {
                let res = fixture
                    .mgr
                    .execute_atomic_sftp_text_write(
                        &fixture.session_id,
                        &fixture.host_id,
                        &fixture.endpoint,
                        fixture.generation,
                        dest,
                        b"failing write data",
                        Duration::from_secs(10),
                    )
                    .await;

                match &res {
                    SftpAtomicCoordinatorOutcome::PreCommitFailure {
                        cleanup_outcome, ..
                    } => {
                        assert!(
                            matches!(
                                cleanup_outcome,
                                crate::session::sftp_atomic::writer::TempCleanupOutcome::Retained {
                                    ..
                                }
                            ),
                            "expected Retained cleanup outcome: {cleanup_outcome:?}"
                        );
                    }
                    other => panic!("expected PreCommitFailure, got {other:?}"),
                }
                assert!(
                    res.reconnect_required(),
                    "retained temp file requires reconnect"
                );
                assert_eq!(
                    fixture.handle.atomic_sftp_gate().state(),
                    AtomicSftpGateState::Indeterminate,
                    "gate must be latched Indeterminate after retained temp file"
                );
            })
            .await;
        }

        // Part C: Explicit OPEN refusal -> NotCreated -> gate Idle
        {
            let mut initial_files = HashMap::new();
            initial_files.insert(dest.to_string(), make_test_target_file(initial_content));
            let final_files = Arc::new(Mutex::new(HashMap::new()));
            let transcript = Arc::new(Mutex::new(Vec::new()));
            let behavior = TestServerBehavior {
                sftp_extensions: Some(default_extensions()),
                initial_files: Some(initial_files),
                final_files: Some(Arc::clone(&final_files)),
                wire_transcript: Some(Arc::clone(&transcript)),
                peer_faults: Some(PeerFaults {
                    fault_on_open: Some(StatusCode::PermissionDenied),
                    ..Default::default()
                }),
                ..Default::default()
            };

            TestSshFixture::run_scoped(behavior, |fixture| async move {
                let res = fixture
                    .mgr
                    .execute_atomic_sftp_text_write(
                        &fixture.session_id,
                        &fixture.host_id,
                        &fixture.endpoint,
                        fixture.generation,
                        dest,
                        b"data for open refusal",
                        Duration::from_secs(10),
                    )
                    .await;

                match &res {
                    SftpAtomicCoordinatorOutcome::PreCommitFailure {
                        cleanup_outcome, ..
                    } => {
                        assert!(
                            matches!(
                                cleanup_outcome,
                                crate::session::sftp_atomic::writer::TempCleanupOutcome::NotCreated
                            ),
                            "expected NotCreated cleanup outcome: {cleanup_outcome:?}"
                        );
                    }
                    other => panic!("expected PreCommitFailure, got {other:?}"),
                }
                assert!(
                    !res.reconnect_required(),
                    "clean open refusal does not require reconnect"
                );
                assert_eq!(
                    fixture.handle.atomic_sftp_gate().state(),
                    AtomicSftpGateState::Idle,
                    "gate must be Idle after clean open refusal"
                );

                // Original target untouched
                let files = final_files.lock().unwrap();
                let target = files.get(dest).expect("target file must still exist");
                assert_eq!(target.data, initial_content);
                // Zero extra files (no temp file created)
                assert_eq!(files.len(), 1);
                drop(files);

                // Zero remove ops dispatched
                let ops = transcript.lock().unwrap();
                let removes = ops
                    .iter()
                    .filter(|op| matches!(op, MockWireOp::Remove { .. }))
                    .count();
                assert_eq!(
                    removes, 0,
                    "no remove dispatched when temp was never created"
                );
            })
            .await;
        }

        // Part D: Server creates temp but OPEN ACK withheld -> UnknownOwnership -> gate Indeterminate
        {
            let mut initial_files = HashMap::new();
            initial_files.insert(dest.to_string(), make_test_target_file(initial_content));
            let final_files = Arc::new(Mutex::new(HashMap::new()));
            let transcript = Arc::new(Mutex::new(Vec::new()));
            let behavior = TestServerBehavior {
                sftp_extensions: Some(default_extensions()),
                initial_files: Some(initial_files),
                final_files: Some(Arc::clone(&final_files)),
                wire_transcript: Some(Arc::clone(&transcript)),
                peer_faults: Some(PeerFaults {
                    withhold_open_ack: true,
                    ..Default::default()
                }),
                ..Default::default()
            };

            TestSshFixture::run_scoped(behavior, |fixture| async move {
                // Acquire bundle with short protocol timeout (200ms)
                let bundle = fixture
                    .mgr
                    .acquire_atomic_sftp_bundle(
                        &fixture.session_id,
                        &fixture.host_id,
                        &fixture.endpoint,
                        fixture.generation,
                        Duration::from_millis(200),
                    )
                    .await
                    .expect("bundle acquired");

                // Execute write with longer write budget (4s)
                let res = bundle.execute_write(dest, b"data for unknown ownership", Duration::from_secs(4)).await;

                match &res {
                    SftpAtomicCoordinatorOutcome::PreCommitFailure {
                        cleanup_outcome, ..
                    } => {
                        assert!(
                            matches!(
                                cleanup_outcome,
                                crate::session::sftp_atomic::writer::TempCleanupOutcome::UnknownOwnership { .. }
                            ),
                            "expected UnknownOwnership cleanup outcome: {cleanup_outcome:?}"
                        );
                    }
                    other => panic!("expected PreCommitFailure, got {other:?}"),
                }
                assert!(
                    res.reconnect_required(),
                    "unknown ownership requires reconnect"
                );
                assert_eq!(
                    fixture.handle.atomic_sftp_gate().state(),
                    AtomicSftpGateState::Indeterminate,
                    "gate must be latched Indeterminate after unknown ownership"
                );

                // Original target untouched
                let files = final_files.lock().unwrap();
                let target = files.get(dest).expect("target file must still exist");
                assert_eq!(target.data, initial_content);
                drop(files);

                // No unowned remove/retry
                let ops = transcript.lock().unwrap();
                let removes = ops.iter().filter(|op| matches!(op, MockWireOp::Remove { .. })).count();
                assert_eq!(removes, 0, "no unowned remove dispatched on unknown ownership");
                let renames = ops.iter().filter(|op| matches!(op, MockWireOp::Rename { .. })).count();
                assert_eq!(renames, 0, "no rename dispatched on unknown ownership");
            })
            .await;
        }

        // Part E: Write failure with withheld REMOVE ACK -> RemovalUncertain -> gate Indeterminate
        {
            let mut initial_files = HashMap::new();
            initial_files.insert(dest.to_string(), make_test_target_file(initial_content));
            let final_files = Arc::new(Mutex::new(HashMap::new()));
            let transcript = Arc::new(Mutex::new(Vec::new()));
            let behavior = TestServerBehavior {
                sftp_extensions: Some(default_extensions()),
                initial_files: Some(initial_files),
                final_files: Some(Arc::clone(&final_files)),
                wire_transcript: Some(Arc::clone(&transcript)),
                peer_faults: Some(PeerFaults {
                    fault_on_write: Some(StatusCode::Failure),
                    withhold_remove_ack: true,
                    ..Default::default()
                }),
                ..Default::default()
            };

            TestSshFixture::run_scoped(behavior, |fixture| async move {
                // Acquire bundle with short protocol timeout (200ms)
                let bundle = fixture
                    .mgr
                    .acquire_atomic_sftp_bundle(
                        &fixture.session_id,
                        &fixture.host_id,
                        &fixture.endpoint,
                        fixture.generation,
                        Duration::from_millis(200),
                    )
                    .await
                    .expect("bundle acquired");

                // Execute write with longer write budget (4s)
                let res = bundle.execute_write(dest, b"data for removal uncertain", Duration::from_secs(4)).await;

                match &res {
                    SftpAtomicCoordinatorOutcome::PreCommitFailure {
                        cleanup_outcome, ..
                    } => {
                        assert!(
                            matches!(
                                cleanup_outcome,
                                crate::session::sftp_atomic::writer::TempCleanupOutcome::RemovalUncertain { .. }
                            ),
                            "expected RemovalUncertain cleanup outcome: {cleanup_outcome:?}"
                        );
                    }
                    other => panic!("expected PreCommitFailure, got {other:?}"),
                }
                assert!(
                    res.reconnect_required(),
                    "removal uncertain requires reconnect"
                );
                assert_eq!(
                    fixture.handle.atomic_sftp_gate().state(),
                    AtomicSftpGateState::Indeterminate,
                    "gate must be latched Indeterminate after removal uncertain"
                );

                // Original target untouched, no rename
                let files = final_files.lock().unwrap();
                let target = files.get(dest).expect("target file must still exist");
                assert_eq!(target.data, initial_content);
                drop(files);

                let ops = transcript.lock().unwrap();
                let renames = ops.iter().filter(|op| matches!(op, MockWireOp::Rename { .. })).count();
                assert_eq!(renames, 0, "no rename dispatched on removal uncertain");
            })
            .await;
        }
    }

    #[tokio::test]
    async fn test_coordinator_single_total_deadline_enforcement() {
        let dest = "/var/deadline_test.txt";
        let initial_content = b"original content";

        let mut initial_files = HashMap::new();
        initial_files.insert(dest.to_string(), make_test_target_file(initial_content));

        let write_notified = Arc::new(tokio::sync::Notify::new());
        let write_notified_server = Arc::clone(&write_notified);

        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(initial_files),
            peer_faults: Some(PeerFaults {
                withhold_write_ack: true,
                write_received_notify: Some(write_notified_server),
                ..Default::default()
            }),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let start = tokio::time::Instant::now();
            let total_budget = Duration::from_millis(500);

            let res = fixture
                .mgr
                .execute_atomic_sftp_text_write(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    dest,
                    b"write that will time out",
                    total_budget,
                )
                .await;

            let elapsed = start.elapsed();
            assert!(
                elapsed >= Duration::from_millis(450) && elapsed <= Duration::from_millis(2500),
                "operation must elapse boundedly near total budget (elapsed {elapsed:?})"
            );

            // Deadline fired: either writer timed out internally and retained temp, or outer timeout_at fired InFlightInterruption
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::InFlightInterruption { .. }
                        | SftpAtomicCoordinatorOutcome::PreCommitFailure {
                            cleanup_outcome:
                                crate::session::sftp_atomic::writer::TempCleanupOutcome::Retained {
                                    ..
                                },
                            ..
                        }
                ),
                "expected InFlightInterruption or PreCommitFailure with Retained on deadline expiry: {res:?}"
            );
            assert!(
                res.reconnect_required(),
                "in-flight interruption requires reconnect"
            );
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate,
                "gate must be latched Indeterminate"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_unpolled_future_zero_write_safe_release() {
        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let bundle = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await
                .expect("bundle acquired");

            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Acquired
            );

            // Construct execution future but do NOT poll it
            let write_fut = bundle.execute_write(
                "/var/unpolled.txt",
                b"never written",
                Duration::from_secs(5),
            );

            // Drop future without polling
            drop(write_fut);

            // Gate must be safely released to Idle (zero writes dispatched, no latch)
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle,
                "unpolled future drop must safely release gate to Idle"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_polled_dropped_while_write_held_latches_indeterminate() {
        let dest = "/var/drop_held_test.txt";
        let initial_content = b"original content";

        let mut initial_files = HashMap::new();
        initial_files.insert(dest.to_string(), make_test_target_file(initial_content));

        let write_notified = Arc::new(tokio::sync::Notify::new());
        let write_notified_server = Arc::clone(&write_notified);
        let transcript = Arc::new(Mutex::new(Vec::new()));

        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(initial_files),
            wire_transcript: Some(Arc::clone(&transcript)),
            peer_faults: Some(PeerFaults {
                withhold_write_ack: true,
                write_received_notify: Some(write_notified_server),
                ..Default::default()
            }),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // Open sibling independent channel first
            let mut independent_ch = {
                let client = fixture.handle.client_handle.lock().await;
                client
                    .channel_open_session()
                    .await
                    .expect("sibling channel open")
            };

            // Spawn write task
            let mgr = fixture.mgr.clone();
            let sid = fixture.session_id.clone();
            let hid = fixture.host_id.clone();
            let ep = fixture.endpoint.clone();
            let gen = fixture.generation;

            let mut task = fixture.spawn_task(async move {
                mgr.execute_atomic_sftp_text_write(
                    &sid,
                    &hid,
                    &ep,
                    gen,
                    dest,
                    b"held write payload",
                    Duration::from_secs(10),
                )
                .await
            });

            // Causal witness: wait until server receives WRITE packet
            let witness =
                tokio::time::timeout(Duration::from_secs(3), write_notified.notified()).await;
            assert!(
                witness.is_ok(),
                "causal witness: server must receive write packet"
            );

            // Abort and await the in-flight task
            task.abort_and_await().await;

            // Assert gate is latched Indeterminate
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate,
                "gate must be latched Indeterminate after dropping in-flight polled write"
            );

            // Assert no subsequent rename was dispatched
            let ops = transcript.lock().unwrap();
            let has_rename = ops.iter().any(|op| matches!(op, MockWireOp::Rename { .. }));
            assert!(!has_rename, "zero rename on interrupted in-flight write");
            drop(ops);

            // Sibling channel remains operational and receives unique echo
            let payload = b"sibling-payload-after-abort-883";
            independent_ch
                .data(payload.as_ref())
                .await
                .expect("sibling channel send");
            let reply = tokio::time::timeout(Duration::from_secs(2), independent_ch.wait())
                .await
                .expect("bounded echo wait")
                .expect("reply present");
            match reply {
                ChannelMsg::Data { ref data } => {
                    assert_eq!(
                        data.as_ref(),
                        payload.as_ref(),
                        "sibling channel echo intact"
                    );
                }
                other => panic!("expected ChannelMsg::Data, got {other:?}"),
            }
            let _ = independent_ch.close().await;
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_commit_dispatched_uncertain_loss_of_ack() {
        let dest = "/var/uncertain_commit.txt";
        let initial_content = b"original content before commit";
        let new_content = b"committed data but ack withheld";

        let mut initial_files = HashMap::new();
        initial_files.insert(dest.to_string(), make_test_target_file(initial_content));

        let final_files = Arc::new(Mutex::new(HashMap::new()));
        let rename_notified = Arc::new(tokio::sync::Notify::new());
        let rename_notified_server = Arc::clone(&rename_notified);

        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(initial_files),
            final_files: Some(Arc::clone(&final_files)),
            peer_faults: Some(PeerFaults {
                process_rename_before_withhold: true,
                withhold_rename_ack: true,
                rename_received_notify: Some(rename_notified_server),
                ..Default::default()
            }),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // Open sibling independent channel first
            let mut independent_ch = {
                let client = fixture.handle.client_handle.lock().await;
                client
                    .channel_open_session()
                    .await
                    .expect("sibling channel open")
            };

            // Acquire bundle with SHORT protocol timeout (300ms)
            let bundle = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_millis(300),
                )
                .await
                .expect("bundle acquisition with short protocol timeout");

            // Execute write with LONGER write budget (4s)
            // Writer's posix_rename uses adapter.timeout (300ms), timing out long before the 4s write budget
            let res = bundle.execute_write(dest, new_content, Duration::from_secs(4)).await;

            // Direct match on exact CommitDispatchedUncertain (no OR branch!)
            match res {
                SftpAtomicCoordinatorOutcome::CommitDispatchedUncertain {
                    ref destination,
                    ref temp_path,
                    ref reason,
                } => {
                    assert_eq!(destination, dest);
                    assert!(
                        temp_path.starts_with("/var/.shellaxon-text-"),
                        "temp_path must be valid: {temp_path}"
                    );
                    assert!(
                        reason.to_lowercase().contains("timeout")
                            || reason.to_lowercase().contains("timed out"),
                        "reason must reflect timeout: {reason}"
                    );
                }
                other => panic!("expected CommitDispatchedUncertain variant directly, got {other:?}"),
            }

            assert!(res.is_uncertain(), "outcome must be uncertain");
            assert!(
                res.reconnect_required(),
                "uncertain commit requires reconnect"
            );
            assert_eq!(res.destination(), Some(dest));

            // Target was indeed updated on server (because process_rename_before_withhold was true)
            let files = final_files.lock().unwrap();
            let target = files.get(dest).expect("target must exist");
            assert_eq!(
                target.data, new_content,
                "target content was updated on peer"
            );
            drop(files);

            // Gate must be latched Indeterminate
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate,
                "gate must be latched Indeterminate"
            );

            // Repeat atomic acquisition on the same handle MUST be refused
            let repeat_acq = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await;
            assert!(
                matches!(
                    repeat_acq,
                    Err(SftpAtomicRuntimeError::PendingOpenUncertainty(_))
                ),
                "repeat atomic acquisition on indeterminate handle must fail with PendingOpenUncertainty: {repeat_acq:?}"
            );

            // Sibling channel remains operational and receives unique echo
            let payload = b"sibling-payload-after-uncertain-commit-441";
            independent_ch
                .data(payload.as_ref())
                .await
                .expect("sibling channel send");
            let reply = tokio::time::timeout(Duration::from_secs(2), independent_ch.wait())
                .await
                .expect("bounded echo wait")
                .expect("reply present");
            match reply {
                ChannelMsg::Data { ref data } => {
                    assert_eq!(
                        data.as_ref(),
                        payload.as_ref(),
                        "sibling channel echo intact"
                    );
                }
                other => panic!("expected ChannelMsg::Data, got {other:?}"),
            }
            let _ = independent_ch.close().await;
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_root_deadline_not_reset_held_acquisition_and_held_writer() {
        let dest = "/var/held_acq_and_writer.txt";
        let initial_content = b"original content";

        let mut initial_files = HashMap::new();
        initial_files.insert(dest.to_string(), make_test_target_file(initial_content));

        let write_notified = Arc::new(tokio::sync::Notify::new());
        let write_notified_server = Arc::clone(&write_notified);

        // Intentionally delay SFTP init by 400ms after peer stage witness, consuming ~400ms of total budget
        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(initial_files),
            init_delay: Some(Duration::from_millis(400)),
            peer_faults: Some(PeerFaults {
                withhold_write_ack: true,
                write_received_notify: Some(write_notified_server),
                ..Default::default()
            }),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let start = tokio::time::Instant::now();
            let total_budget = Duration::from_millis(1000);

            let res = fixture
                .mgr
                .execute_atomic_sftp_text_write(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    dest,
                    b"write that will time out with held acquisition",
                    total_budget,
                )
                .await;

            let elapsed = start.elapsed();
            // Total budget is 1000ms.
            // Acquisition takes ~400ms. If root budget was reset at writer entry, total elapsed would be 400ms + 1000ms = 1400ms+.
            // Because root budget is preserved without reset, total elapsed is bounded near ~1000ms.
            assert!(
                elapsed >= Duration::from_millis(950) && elapsed <= Duration::from_millis(1400),
                "operation must elapse boundedly near total budget (elapsed {elapsed:?}, expected 950ms..1400ms)"
            );

            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::InFlightInterruption { .. }
                        | SftpAtomicCoordinatorOutcome::PreCommitFailure {
                            cleanup_outcome:
                                crate::session::sftp_atomic::writer::TempCleanupOutcome::Retained {
                                    ..
                                },
                            ..
                        }
                ),
                "expected InFlightInterruption or PreCommitFailure with Retained on deadline expiry: {res:?}"
            );
            assert!(
                res.reconnect_required(),
                "in-flight interruption requires reconnect"
            );
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate,
                "gate must be latched Indeterminate"
            );
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_acquisition_only_expiration() {
        let dest = "/var/acq_only_expire.txt";
        let initial_content = b"original content";

        let mut initial_files = HashMap::new();
        initial_files.insert(dest.to_string(), make_test_target_file(initial_content));

        let open_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let open_count_clone = Arc::clone(&open_count);
        let (open_tx, mut open_rx) = tokio::sync::mpsc::unbounded_channel();
        let open_release = Arc::new(tokio::sync::Notify::new());
        let transcript = Arc::new(Mutex::new(Vec::new()));

        // Hold channel open request so acquisition is in-flight across wire
        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(initial_files),
            open_count: Some(open_count_clone),
            open_received_tx: Some(Arc::new(open_tx)),
            open_release_rx: Some(Arc::clone(&open_release)),
            wire_transcript: Some(Arc::clone(&transcript)),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            let start = tokio::time::Instant::now();
            let total_budget = Duration::from_millis(300);

            let res = fixture
                .mgr
                .execute_atomic_sftp_text_write(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    dest,
                    b"write that will never be reached",
                    total_budget,
                )
                .await;

            let elapsed = start.elapsed();
            assert!(
                elapsed >= Duration::from_millis(250) && elapsed <= Duration::from_millis(1500),
                "acquisition expiration must elapse near total budget: {elapsed:?}"
            );

            // Causal open count must be exactly 1 and server witnessed the open attempt
            assert_eq!(
                open_count.load(Ordering::SeqCst),
                1,
                "server must have received exactly one channel open dispatch"
            );
            assert!(
                open_rx.try_recv().is_ok(),
                "causal channel open witness must have been observed by mock server"
            );

            // Writer was NEVER called! Exact PendingOpenUncertainty returned
            assert!(
                matches!(
                    res,
                    SftpAtomicCoordinatorOutcome::AcquisitionFailure(
                        SftpAtomicRuntimeError::PendingOpenUncertainty(_)
                    )
                ),
                "must return AcquisitionFailure(PendingOpenUncertainty), got {res:?}"
            );
            assert_eq!(
                res.destination(),
                None,
                "destination is None for acquisition failure"
            );
            assert!(
                res.reconnect_required(),
                "reconnect_required must be true for pending open uncertainty"
            );

            // Gate must be latched Indeterminate because open was dispatched and dropped in-flight (sticky unknown-open)
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate,
                "gate must be latched Indeterminate for unknown in-flight open"
            );

            // No writer wire operations were ever dispatched over SFTP
            {
                let ops = transcript.lock().unwrap();
                assert!(
                    ops.is_empty(),
                    "no writer wire operations dispatched on acquisition expiration, got {ops:?}"
                );
            }

            // Repeat atomic acquisition on this handle MUST be refused
            let repeat = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await;
            assert!(
                matches!(
                    repeat,
                    Err(SftpAtomicRuntimeError::PendingOpenUncertainty(_))
                ),
                "repeat acquisition refused on indeterminate gate: {repeat:?}"
            );

            // Release open so server task finishes cleanly
            open_release.notify_one();
        })
        .await;
    }

    #[tokio::test]
    async fn test_coordinator_pending_rename_ack_cancellation() {
        let dest = "/var/cancelled_rename.txt";
        let initial_content = b"original content before cancel";
        let new_content = b"new content committed before client cancel";

        let mut initial_files = HashMap::new();
        initial_files.insert(dest.to_string(), make_test_target_file(initial_content));

        let final_files = Arc::new(Mutex::new(HashMap::new()));
        let rename_notified = Arc::new(tokio::sync::Notify::new());
        let rename_notified_server = Arc::clone(&rename_notified);
        let transcript = Arc::new(Mutex::new(Vec::new()));

        let behavior = TestServerBehavior {
            sftp_extensions: Some(default_extensions()),
            initial_files: Some(initial_files),
            final_files: Some(Arc::clone(&final_files)),
            wire_transcript: Some(Arc::clone(&transcript)),
            peer_faults: Some(PeerFaults {
                process_rename_before_withhold: true,
                withhold_rename_ack: true,
                rename_received_notify: Some(rename_notified_server),
                ..Default::default()
            }),
            ..Default::default()
        };

        TestSshFixture::run_scoped(behavior, |fixture| async move {
            // Sibling independent channel open
            let mut independent_ch = {
                let client = fixture.handle.client_handle.lock().await;
                client
                    .channel_open_session()
                    .await
                    .expect("sibling channel open")
            };

            // Case-local Drop witness to assert cancellation drop semantics without manual unowned JoinHandle
            struct LocalDropWitness(Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for LocalDropWitness {
                fn drop(&mut self) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }

            let drop_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let drop_witness = LocalDropWitness(Arc::clone(&drop_count));

            // Spawn active coordinator task using fixture.spawn_task for registered ownership
            let mgr = fixture.mgr.clone();
            let sid = fixture.session_id.clone();
            let hid = fixture.host_id.clone();
            let ep = fixture.endpoint.clone();
            let gen = fixture.generation;
            let dest_str = dest.to_string();

            let mut coord_task = fixture.spawn_task(async move {
                let _witness = drop_witness;
                mgr.execute_atomic_sftp_text_write(
                    &sid,
                    &hid,
                    &ep,
                    gen,
                    &dest_str,
                    new_content,
                    Duration::from_secs(30),
                )
                .await
            });

            // Bounded causal witness that peer has received and applied rename
            tokio::time::timeout(Duration::from_secs(5), rename_notified.notified())
                .await
                .expect("bounded causal rename witness timeout elapsed");

            // Target on peer is already new!
            {
                let files = final_files.lock().unwrap();
                let target = files.get(dest).expect("target must exist");
                assert_eq!(
                    target.data, new_content,
                    "target content was already updated on peer"
                );
            }

            // Assert task future is still alive (not dropped) before abort
            assert_eq!(
                drop_count.load(Ordering::SeqCst),
                0,
                "task future must still be alive (not dropped) while withheld at rename ACK"
            );

            // Abort active coordinator future while rename ACK is pending using owned fixture abort_and_await
            coord_task.abort_and_await().await;

            // Assert task future was dropped exactly once after abort_and_await
            assert_eq!(
                drop_count.load(Ordering::SeqCst),
                1,
                "task future must be dropped exactly once after abort_and_await"
            );

            // Gate must be latched Indeterminate (sticky!)
            assert_eq!(
                fixture.handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Indeterminate,
                "gate must be latched Indeterminate after polled write dropped in-flight"
            );

            // Repeat atomic acquisition on this handle MUST be refused
            let repeat_acq = fixture
                .mgr
                .acquire_atomic_sftp_bundle(
                    &fixture.session_id,
                    &fixture.host_id,
                    &fixture.endpoint,
                    fixture.generation,
                    Duration::from_secs(5),
                )
                .await;
            assert!(
                matches!(
                    repeat_acq,
                    Err(SftpAtomicRuntimeError::PendingOpenUncertainty(_))
                ),
                "repeat atomic acquisition on indeterminate handle must fail with PendingOpenUncertainty"
            );

            // Verify wire transcript: no second rename, no remove, no retry after cancellation
            {
                let ops = transcript.lock().unwrap();
                let renames = ops
                    .iter()
                    .filter(|op| matches!(op, MockWireOp::Rename { .. }))
                    .count();
                assert_eq!(renames, 1, "exactly one rename dispatched; no second rename");
                let removes = ops
                    .iter()
                    .filter(|op| matches!(op, MockWireOp::Remove { .. }))
                    .count();
                assert_eq!(removes, 0, "no remove dispatched after cancellation");
            }

            // Sibling channel remains operational and receives unique exact echo
            let payload = b"sibling-payload-after-rename-cancellation-889";
            independent_ch
                .data(payload.as_ref())
                .await
                .expect("sibling channel send");
            let reply = tokio::time::timeout(Duration::from_secs(2), independent_ch.wait())
                .await
                .expect("bounded echo wait")
                .expect("reply present");
            match reply {
                ChannelMsg::Data { ref data } => {
                    assert_eq!(data.as_ref(), payload.as_ref(), "sibling echo intact");
                }
                other => panic!("expected ChannelMsg::Data, got {other:?}"),
            }
            let _ = independent_ch.close().await;

            // Fresh-handle gate invariant: an independent newly created test handle starts in Idle state
            let fresh_handle = SshSessionHandle::new_test_handle(
                "fresh-session".to_string(),
                "fresh-host".to_string(),
                "127.0.0.1".to_string(),
                2222,
                Arc::clone(&fixture.handle.client_handle),
                Arc::new(AtomicBool::new(false)),
                2,
                1700000001,
                Arc::new(AtomicBool::new(false)),
            );
            assert_eq!(
                fresh_handle.atomic_sftp_gate().state(),
                AtomicSftpGateState::Idle,
                "fresh handle starts with Idle gate invariant"
            );
        })
        .await;
    }
}
