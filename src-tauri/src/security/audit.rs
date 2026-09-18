//! Append-only hash-chained audit logging model.
//!
//! Security guarantees and honest limitations:
//! 1. Every audit record is cryptographically linked to the preceding record via SHA-256 hash.
//! 2. Plaintext secrets and raw command payloads are NEVER stored in audit events.
//! 3. A local hash chain detects in-chain modification, event reordering, and broken links,
//!    but cannot by itself prove absence of tail truncation or full-log replacement without
//!    an authenticated external checkpoint. It is tamper-evident, but does NOT provide
//!    absolute immutability on untrusted local storage.

use crate::security::digest::OperationDigest;
use crate::security::ids::{HostId, SessionId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEventType {
    ProposalCreated,
    ProposalEvaluated,
    ApprovalGranted,
    ApprovalConsumed,
    ApprovalRejected,
    RedactionApplied,
    /// A host configuration was deleted.
    HostDeleted,
}

impl AuditEventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditEventType::ProposalCreated => "PROPOSAL_CREATED",
            AuditEventType::ProposalEvaluated => "PROPOSAL_EVALUATED",
            AuditEventType::ApprovalGranted => "APPROVAL_GRANTED",
            AuditEventType::ApprovalConsumed => "APPROVAL_CONSUMED",
            AuditEventType::ApprovalRejected => "APPROVAL_REJECTED",
            AuditEventType::RedactionApplied => "REDACTION_APPLIED",
            AuditEventType::HostDeleted => "HOST_DELETED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditDecision {
    Allowed,
    Denied,
    SimulatedDemoOnly,
}

impl AuditDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuditDecision::Allowed => "ALLOWED",
            AuditDecision::Denied => "DENIED",
            AuditDecision::SimulatedDemoOnly => "SIMULATED_DEMO_ONLY",
        }
    }
}

/// Closed, typed audit detail codes with bounded safe renderings.
/// Security Invariant: Audit records never store free-form user/model text,
/// command strings, service names, file paths, or secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDetailCode {
    ProposalCreated,
    ProposalEvaluatedAllowed,
    ProposalEvaluatedDenied,
    ApprovalIssued,
    ApprovalConsumedSuccess,
    ApprovalRejectedUserDeclined,
    ApprovalRejectedExpired,
    ApprovalRejectedDigestMismatch,
    ApprovalRejectedPolicyDenied,
    ApprovalRejectedReplayDetected,
    ApprovalRejectedMissingGrant,
    ApprovalRejectedProposalMismatch,
    ApprovalRejectedHostMismatch,
    ApprovalRejectedSessionMismatch,
    ApprovalRejectedStaleRevision,
    ApprovalRejectedConfirmationFailed,
    RedactionPreviewApplied,
    ExecutionSuccess,
    ExecutionFailed,
    /// The host record was removed and every credential was removed with it.
    HostDeletedCleanupComplete,
    /// The host record was removed but at least one credential could not be
    /// removed, so a secret may still be present in the OS credential store.
    HostDeletedCleanupPartial,
}

impl AuditDetailCode {
    pub fn safe_summary(&self) -> &'static str {
        match self {
            AuditDetailCode::ProposalCreated => "proposal_created",
            AuditDetailCode::ProposalEvaluatedAllowed => "proposal_evaluation_allowed",
            AuditDetailCode::ProposalEvaluatedDenied => "proposal_evaluation_denied",
            AuditDetailCode::ApprovalIssued => "approval_grant_issued",
            AuditDetailCode::ApprovalConsumedSuccess => "approval_grant_consumed",
            AuditDetailCode::ApprovalRejectedUserDeclined => "approval_rejected_user_declined",
            AuditDetailCode::ApprovalRejectedExpired => "approval_rejected_expired",
            AuditDetailCode::ApprovalRejectedDigestMismatch => "approval_rejected_digest_mismatch",
            AuditDetailCode::ApprovalRejectedPolicyDenied => "approval_rejected_policy_denied",
            AuditDetailCode::ApprovalRejectedReplayDetected => "approval_rejected_replay_detected",
            AuditDetailCode::ApprovalRejectedMissingGrant => "approval_rejected_missing_grant",
            AuditDetailCode::ApprovalRejectedProposalMismatch => {
                "approval_rejected_proposal_mismatch"
            }
            AuditDetailCode::ApprovalRejectedHostMismatch => "approval_rejected_host_mismatch",
            AuditDetailCode::ApprovalRejectedSessionMismatch => {
                "approval_rejected_session_mismatch"
            }
            AuditDetailCode::ApprovalRejectedStaleRevision => {
                "approval_rejected_stale_policy_revision"
            }
            AuditDetailCode::ApprovalRejectedConfirmationFailed => {
                "approval_rejected_confirmation_failed"
            }
            AuditDetailCode::RedactionPreviewApplied => "redaction_preview_applied",
            AuditDetailCode::ExecutionSuccess => "execution_success",
            AuditDetailCode::ExecutionFailed => "execution_failed",
            AuditDetailCode::HostDeletedCleanupComplete => "host_deleted_cleanup_complete",
            AuditDetailCode::HostDeletedCleanupPartial => "host_deleted_cleanup_partial",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub sequence: u64,
    pub timestamp_utc: i64,
    pub event_type: AuditEventType,
    pub host_id: HostId,
    pub session_id: SessionId,
    pub proposal_digest: Option<OperationDigest>,
    pub decision: AuditDecision,
    pub detail_code: AuditDetailCode,
    pub detail_summary: String,
    pub previous_event_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuditChainError {
    #[error("Chain is empty")]
    EmptyChain,
    #[error("Invalid genesis event previous hash: expected {expected}, found {found}")]
    InvalidGenesisHash { expected: String, found: String },
    #[error("Sequence gap at index {index}: expected {expected}, found {found}")]
    SequenceMismatch {
        index: usize,
        expected: u64,
        found: u64,
    },
    #[error("Hash link broken at index {index}: previous hash {prev_hash} does not match predecessor hash {predecessor_hash}")]
    HashLinkBroken {
        index: usize,
        prev_hash: String,
        predecessor_hash: String,
    },
    #[error("Event content tampered at sequence {sequence}: computed hash {computed} does not match recorded {recorded}")]
    TamperedEvent {
        sequence: u64,
        computed: String,
        recorded: String,
    },
}

#[allow(clippy::too_many_arguments)]
pub fn compute_event_hash(
    sequence: u64,
    timestamp_utc: i64,
    event_type: &AuditEventType,
    host_id: &HostId,
    session_id: &SessionId,
    proposal_digest: Option<&OperationDigest>,
    decision: &AuditDecision,
    detail_summary: &str,
    previous_event_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"SHELLAXON_AUDIT_V2\x00");
    hasher.update(sequence.to_le_bytes());
    hasher.update(timestamp_utc.to_le_bytes());

    let evt_bytes = event_type.as_str().as_bytes();
    let evt_len = u32::try_from(evt_bytes.len()).expect("event_type len fits u32");
    hasher.update(evt_len.to_le_bytes());
    hasher.update(evt_bytes);

    let host_bytes = host_id.as_str().as_bytes();
    let host_len = u32::try_from(host_bytes.len()).expect("host_id len fits u32");
    hasher.update(host_len.to_le_bytes());
    hasher.update(host_bytes);

    let sess_bytes = session_id.as_str().as_bytes();
    let sess_len = u32::try_from(sess_bytes.len()).expect("session_id len fits u32");
    hasher.update(sess_len.to_le_bytes());
    hasher.update(sess_bytes);

    if let Some(d) = proposal_digest {
        let d_bytes = d.as_str().as_bytes();
        let d_len = u32::try_from(d_bytes.len()).expect("digest len fits u32");
        hasher.update(d_len.to_le_bytes());
        hasher.update(d_bytes);
    } else {
        hasher.update(0u32.to_le_bytes());
    }

    let dec_bytes = decision.as_str().as_bytes();
    let dec_len = u32::try_from(dec_bytes.len()).expect("decision len fits u32");
    hasher.update(dec_len.to_le_bytes());
    hasher.update(dec_bytes);

    let det_bytes = detail_summary.as_bytes();
    let det_len = u32::try_from(det_bytes.len()).expect("detail len fits u32");
    hasher.update(det_len.to_le_bytes());
    hasher.update(det_bytes);

    let prev_bytes = previous_event_hash.as_bytes();
    let prev_len = u32::try_from(prev_bytes.len()).expect("prev_hash len fits u32");
    hasher.update(prev_len.to_le_bytes());
    hasher.update(prev_bytes);

    hex::encode(hasher.finalize())
}

/// File the audit log is persisted to.
pub const AUDIT_LOG_FILE: &str = "audit_log.json";
/// File the most recently sealed log is written to.
///
/// One generation is kept. Keeping every generation would trade an unbounded active
/// log for an unbounded set of archives; keeping none would lose the history the
/// rotation exists to preserve.
pub const AUDIT_ARCHIVE_FILE: &str = "audit_log_archive.json";

/// Events the active log holds before it is sealed and a new one is started.
///
/// Rotation exists because the log grows with use. Without it the file eventually
/// outgrows what can be read, and an unreadable audit log cannot be verified at all.
///
/// The threshold is derived from the read limit rather than guessed: an event is
/// roughly 550 bytes serialised, so 50,000 events is about 27 MiB — comfortably
/// inside [`crate::storage::MAX_AUDIT_LOG_FILE_BYTES`] with room for the file to grow
/// between the last rotation check and the next write. A threshold above the read
/// limit would let the log become unreadable before it could ever be sealed.
pub const MAX_EVENTS_BEFORE_ROTATION: usize = 50_000;
/// File holding the chain-tail checkpoint, deliberately separate from the log.
pub const AUDIT_CHECKPOINT_FILE: &str = "audit_checkpoint.json";

/// A record of where the chain ended when it was last written.
///
/// Why a separate file
/// -------------------
/// A hash chain cannot detect its own tail being cut off: remove the last N events
/// and what remains is still a perfectly valid chain. Replacing the whole file with
/// a shorter, self-consistent one has the same property.
///
/// Writing the tail's sequence and head hash to a *different* file makes both
/// detectable, because the log can no longer contradict the checkpoint unnoticed.
/// It does not make tampering impossible — an attacker who can write both files can
/// still forge them — but it raises the bar from "delete a file" to "consistently
/// rewrite two files", and it catches accidental truncation outright.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditCheckpoint {
    pub sequence: u64,
    pub head_hash: String,
    pub written_at_utc: i64,
}

/// How a loaded log compares against its checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditIntegrity {
    /// No checkpoint exists: the log has never been written, or this is a fresh
    /// installation. Nothing can be concluded either way.
    Unanchored,
    /// The chain verifies internally and matches the checkpoint.
    Intact,
    /// The chain does not verify against itself.
    ChainBroken { detail: String },
    /// The log is shorter than the checkpoint: entries were removed from the tail.
    Truncated {
        expected_sequence: u64,
        found_sequence: u64,
    },
    /// The log's head differs from the checkpoint: the file was replaced.
    Replaced {
        expected_head: String,
        found_head: String,
    },
    /// The log file exceeds the size it is allowed to be read at.
    ///
    /// This is **not** evidence of tampering, and conflating it with `Truncated`
    /// would raise a false alarm. It is still a problem: an audit log that has grown
    /// past the read limit cannot be verified at all, which is why the log needs a
    /// retention policy rather than unbounded growth.
    TooLarge { size_bytes: u64, limit_bytes: u64 },
}

impl AuditIntegrity {
    /// True when the log can be trusted as a complete record.
    ///
    /// `TooLarge` is not trustworthy: an unverifiable log is not a verified one, even
    /// though the cause is size rather than tampering.
    pub fn is_trustworthy(&self) -> bool {
        matches!(self, AuditIntegrity::Intact | AuditIntegrity::Unanchored)
    }

    /// A short, user-facing description. Never contains event contents.
    pub fn summary(&self) -> String {
        match self {
            AuditIntegrity::Unanchored => "尚无审计链检查点".to_string(),
            AuditIntegrity::Intact => "审计链完整且与检查点一致".to_string(),
            AuditIntegrity::ChainBroken { detail } => {
                format!("审计链内部校验失败：{}", detail)
            }
            AuditIntegrity::Truncated {
                expected_sequence,
                found_sequence,
            } => format!(
                "审计日志比检查点短（检查点 {} 条，实际 {} 条），尾部记录可能已被删除",
                expected_sequence, found_sequence
            ),
            AuditIntegrity::Replaced {
                expected_head,
                found_head,
            } => format!(
                "审计日志末尾哈希与检查点不一致（期望 {}…，实际 {}…），文件可能已被整体替换",
                truncate_hash(expected_head),
                truncate_hash(found_head)
            ),
            AuditIntegrity::TooLarge {
                size_bytes,
                limit_bytes,
            } => format!(
                "审计日志已达 {} 字节，超过可读取上限 {} 字节，无法校验。这不代表日志被篡改，                 但该文件需要归档或清理后才能继续校验",
                size_bytes, limit_bytes
            ),
        }
    }
}

fn truncate_hash(hash: &str) -> String {
    hash.chars().take(12).collect()
}

/// Owns the audit log and its durable representation.
#[derive(Debug, Default)]
pub struct AuditLogStore {
    log: AuditLog,
    storage: Option<crate::storage::StorageManager>,
    /// The integrity finding from the last load, if any.
    last_integrity: Option<AuditIntegrity>,
}

impl AuditLogStore {
    pub fn new(storage: Option<crate::storage::StorageManager>) -> Self {
        let mut store = Self {
            log: AuditLog::new(),
            storage,
            last_integrity: None,
        };
        store.load_from_storage();
        store
    }

    /// Loads the log and compares it against its checkpoint.
    ///
    /// A failure to load is recorded rather than treated as "empty": silently
    /// starting a fresh chain would destroy the evidence that something is wrong.
    fn load_from_storage(&mut self) {
        let Some(ref storage) = self.storage else {
            return;
        };

        // Distinguish "the file is too large to read" from "there is no file". The
        // first is a real problem that must not be reported as tampering, and must
        // not be silently reported as an empty log either.
        // Read with the audit log's own limit. Using the configuration default here
        // would make a log fail to load long before rotation could seal it.
        let log_size = std::fs::metadata(storage.base_dir().join(AUDIT_LOG_FILE))
            .map(|m| m.len())
            .unwrap_or(0);
        if log_size > crate::storage::MAX_AUDIT_LOG_FILE_BYTES {
            self.last_integrity = Some(AuditIntegrity::TooLarge {
                size_bytes: log_size,
                limit_bytes: crate::storage::MAX_AUDIT_LOG_FILE_BYTES,
            });
            self.log = AuditLog::new();
            return;
        }

        let loaded: Option<AuditLog> = storage
            .load_envelope_with_limit::<AuditLog>(
                AUDIT_LOG_FILE,
                crate::storage::MAX_AUDIT_LOG_FILE_BYTES,
            )
            .ok()
            .flatten()
            .map(|envelope| envelope.payload);

        let checkpoint: Option<AuditCheckpoint> = storage
            .load_envelope::<AuditCheckpoint>(AUDIT_CHECKPOINT_FILE)
            .ok()
            .flatten()
            .map(|envelope| envelope.payload);

        let log = loaded.unwrap_or_default();
        self.last_integrity = Some(Self::assess(&log, checkpoint.as_ref()));
        self.log = log;
    }

    /// Compares a log against its checkpoint.
    pub fn assess(log: &AuditLog, checkpoint: Option<&AuditCheckpoint>) -> AuditIntegrity {
        // Internal consistency first: a broken chain makes any checkpoint comparison
        // meaningless.
        if let Err(e) = log.verify_chain() {
            return AuditIntegrity::ChainBroken {
                detail: e.to_string(),
            };
        }

        let Some(checkpoint) = checkpoint else {
            return AuditIntegrity::Unanchored;
        };

        // A log that has been rotated is empty but not unanchored: its chain start is
        // the sealed log's head, which is exactly what the checkpoint recorded. Falling
        // back to 0/"" here would report a freshly rotated log as truncated.
        let found_sequence = log
            .events()
            .last()
            .map(|e| e.sequence)
            .unwrap_or_else(|| log.chain_start_sequence().saturating_sub(1));
        if found_sequence < checkpoint.sequence {
            return AuditIntegrity::Truncated {
                expected_sequence: checkpoint.sequence,
                found_sequence,
            };
        }

        let found_head = log
            .events()
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| log.chain_start_prev_hash().to_string());
        if found_head != checkpoint.head_hash {
            return AuditIntegrity::Replaced {
                expected_head: checkpoint.head_hash.clone(),
                found_head,
            };
        }

        AuditIntegrity::Intact
    }

    pub fn log(&self) -> &AuditLog {
        &self.log
    }

    pub fn log_mut(&mut self) -> &mut AuditLog {
        &mut self.log
    }

    /// The integrity finding from the last load.
    pub fn last_integrity(&self) -> Option<&AuditIntegrity> {
        self.last_integrity.as_ref()
    }

    /// Seals the active log and starts a new one chained to it.
    ///
    /// Returns true when a rotation happened. The new log's first event links back to
    /// the sealed log's head and continues its sequence numbering, so the trail stays
    /// continuous across the boundary rather than appearing to restart.
    pub fn rotate_if_needed(&mut self, now_utc: i64) -> bool {
        if self.log.len() < MAX_EVENTS_BEFORE_ROTATION {
            return false;
        }

        let Some(last) = self.log.events().last() else {
            return false;
        };
        let sealed_head = last.event_hash.clone();
        let next_sequence = self.log.next_sequence();

        // Archive first. If this fails the active log is left untouched, so a failed
        // rotation loses nothing.
        if let Some(ref storage) = self.storage {
            let envelope = crate::storage::PersistedEnvelope::new(self.log.clone(), now_utc);
            if storage
                .save_envelope(AUDIT_ARCHIVE_FILE, &envelope)
                .is_err()
            {
                return false;
            }
        }

        self.log = AuditLog::chained_from(&sealed_head, next_sequence);
        true
    }

    /// Writes the log and advances the checkpoint.
    pub fn persist(&self, now_utc: i64) {
        let Some(ref storage) = self.storage else {
            return;
        };

        let envelope = crate::storage::PersistedEnvelope::new(self.log.clone(), now_utc);
        if storage.save_envelope(AUDIT_LOG_FILE, &envelope).is_err() {
            return;
        }

        // The checkpoint is written after the log, so a crash between the two leaves
        // the checkpoint behind rather than ahead. That ordering reports "truncated"
        // on the next load, which is the conservative direction: it never claims more
        // entries exist than are actually present.
        let Some(last) = self.log.events().last() else {
            return;
        };
        let checkpoint = AuditCheckpoint {
            sequence: last.sequence,
            head_hash: last.event_hash.clone(),
            written_at_utc: now_utc,
        };
        let envelope = crate::storage::PersistedEnvelope::new(checkpoint, now_utc);
        let _ = storage.save_envelope(AUDIT_CHECKPOINT_FILE, &envelope);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
    /// Hash the first retained event chains back to.
    ///
    /// Genesis for a fresh log; the sealed log's head after a rotation. Without this
    /// a rotated log would have to restart from genesis, silently breaking the link
    /// to everything before it — which is the one thing an audit trail must not do.
    #[serde(default = "default_chain_start_prev_hash")]
    chain_start_prev_hash: String,
    /// Sequence number the first retained event carries.
    ///
    /// Continues across rotations so an event's position in the overall trail is
    /// preserved rather than restarting at 1.
    #[serde(default = "default_chain_start_sequence")]
    chain_start_sequence: u64,
}

fn default_chain_start_prev_hash() -> String {
    GENESIS_PREV_HASH.to_string()
}

fn default_chain_start_sequence() -> u64 {
    1
}

impl Default for AuditLog {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditLog {
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            chain_start_prev_hash: GENESIS_PREV_HASH.to_string(),
            chain_start_sequence: 1,
        }
    }

    /// Starts a log whose first event chains back to `prev_hash`.
    ///
    /// Used after sealing a log: the new one continues the same trail rather than
    /// pretending to be a fresh genesis.
    pub fn chained_from(prev_hash: &str, next_sequence: u64) -> Self {
        Self {
            events: Vec::new(),
            chain_start_prev_hash: prev_hash.to_string(),
            chain_start_sequence: next_sequence.max(1),
        }
    }

    /// Hash the first retained event chains back to.
    pub fn chain_start_prev_hash(&self) -> &str {
        &self.chain_start_prev_hash
    }

    /// Sequence the first retained event carries.
    pub fn chain_start_sequence(&self) -> u64 {
        self.chain_start_sequence
    }

    /// Sequence the next recorded event would carry.
    pub fn next_sequence(&self) -> u64 {
        self.chain_start_sequence + self.events.len() as u64
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Appends a new event, automatically chaining with the previous event's hash.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        timestamp_utc: i64,
        event_type: AuditEventType,
        host_id: HostId,
        session_id: SessionId,
        proposal_digest: Option<OperationDigest>,
        decision: AuditDecision,
        detail_code: AuditDetailCode,
    ) -> &AuditEvent {
        let sequence = self.next_sequence();
        let previous_event_hash = match self.events.last() {
            Some(last) => last.event_hash.clone(),
            None => self.chain_start_prev_hash.clone(),
        };

        let detail_summary = detail_code.safe_summary().to_string();

        let event_hash = compute_event_hash(
            sequence,
            timestamp_utc,
            &event_type,
            &host_id,
            &session_id,
            proposal_digest.as_ref(),
            &decision,
            &detail_summary,
            &previous_event_hash,
        );

        let event = AuditEvent {
            sequence,
            timestamp_utc,
            event_type,
            host_id,
            session_id,
            proposal_digest,
            decision,
            detail_code,
            detail_summary,
            previous_event_hash,
            event_hash,
        };

        self.events.push(event);
        self.events.last().expect("just pushed")
    }

    /// Verifies the full cryptographic hash chain of the audit log.
    pub fn verify_chain(&self) -> Result<(), AuditChainError> {
        if self.events.is_empty() {
            return Ok(());
        }

        for (idx, event) in self.events.iter().enumerate() {
            // Sequences continue from wherever this log's chain started, so a rotated
            // log keeps its events' positions in the overall trail.
            let expected_sequence = self.chain_start_sequence + idx as u64;
            if event.sequence != expected_sequence {
                return Err(AuditChainError::SequenceMismatch {
                    index: idx,
                    expected: expected_sequence,
                    found: event.sequence,
                });
            }

            if idx == 0 {
                if event.previous_event_hash != self.chain_start_prev_hash {
                    return Err(AuditChainError::InvalidGenesisHash {
                        expected: self.chain_start_prev_hash.clone(),
                        found: event.previous_event_hash.clone(),
                    });
                }
            } else {
                let predecessor = &self.events[idx - 1];
                if event.previous_event_hash != predecessor.event_hash {
                    return Err(AuditChainError::HashLinkBroken {
                        index: idx,
                        prev_hash: event.previous_event_hash.clone(),
                        predecessor_hash: predecessor.event_hash.clone(),
                    });
                }
            }

            // Verify detail matches closed code safe summary
            if event.detail_summary != event.detail_code.safe_summary() {
                return Err(AuditChainError::TamperedEvent {
                    sequence: event.sequence,
                    computed: event.detail_code.safe_summary().to_string(),
                    recorded: event.detail_summary.clone(),
                });
            }

            // Recompute hash
            let computed = compute_event_hash(
                event.sequence,
                event.timestamp_utc,
                &event.event_type,
                &event.host_id,
                &event.session_id,
                event.proposal_digest.as_ref(),
                &event.decision,
                &event.detail_summary,
                &event.previous_event_hash,
            );

            if computed != event.event_hash {
                return Err(AuditChainError::TamperedEvent {
                    sequence: event.sequence,
                    computed,
                    recorded: event.event_hash.clone(),
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod checkpoint_tests {
    use super::*;

    fn log_for(entries: usize, host: &str) -> AuditLog {
        let mut log = AuditLog::new();
        for i in 0..entries {
            log.record(
                1_700_000_000 + i as i64,
                AuditEventType::ProposalEvaluated,
                HostId::new(host),
                SessionId::new("sess-1"),
                None,
                AuditDecision::Allowed,
                AuditDetailCode::ProposalEvaluatedAllowed,
            );
        }
        log
    }

    fn log_with(entries: usize) -> AuditLog {
        log_for(entries, "host-1")
    }

    fn checkpoint_for(log: &AuditLog) -> AuditCheckpoint {
        let last = log.events().last().expect("non-empty");
        AuditCheckpoint {
            sequence: last.sequence,
            head_hash: last.event_hash.clone(),
            written_at_utc: 1_700_000_000,
        }
    }

    /// An oversized log must be reported as its own condition, not as tampering.
    /// Conflating the two would raise a false "your log was modified" alarm.
    /// Rotation must keep the trail continuous: the new log links back to the sealed
    /// one and continues its numbering, and the sealed log is archived.
    #[test]
    fn rotation_seals_the_log_and_keeps_the_chain_continuous() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_rotate_{}", uuid::Uuid::new_v4()));
        let storage = crate::storage::StorageManager::new(&temp_dir);

        let mut store = AuditLogStore::new(Some(storage.clone()));
        for _ in 0..MAX_EVENTS_BEFORE_ROTATION {
            store.log_mut().record(
                1_700_000_000,
                AuditEventType::ProposalEvaluated,
                HostId::new("host-1"),
                SessionId::new("sess-1"),
                None,
                AuditDecision::Allowed,
                AuditDetailCode::ProposalEvaluatedAllowed,
            );
        }
        store.persist(1_700_000_000);

        let sealed_head = store
            .log()
            .events()
            .last()
            .expect("non-empty")
            .event_hash
            .clone();

        assert!(store.rotate_if_needed(1_700_000_001), "the log rotates");
        assert!(store.log().is_empty(), "the active log starts empty");
        assert_eq!(
            store.log().chain_start_prev_hash(),
            sealed_head,
            "the new log links back to the sealed head"
        );
        assert_eq!(
            store.log().chain_start_sequence(),
            MAX_EVENTS_BEFORE_ROTATION as u64 + 1,
            "numbering continues rather than restarting at 1"
        );

        // The sealed log is on disk.
        let archived = storage
            .load_envelope_with_limit::<AuditLog>(
                AUDIT_ARCHIVE_FILE,
                crate::storage::MAX_AUDIT_LOG_FILE_BYTES,
            )
            .expect("read archive")
            .expect("archive exists");
        assert_eq!(archived.payload.len(), MAX_EVENTS_BEFORE_ROTATION);

        // The next event continues the sequence and chains from the sealed head.
        let event = store.log_mut().record(
            1_700_000_002,
            AuditEventType::ProposalEvaluated,
            HostId::new("host-1"),
            SessionId::new("sess-1"),
            None,
            AuditDecision::Allowed,
            AuditDetailCode::ProposalEvaluatedAllowed,
        );
        assert_eq!(event.sequence, MAX_EVENTS_BEFORE_ROTATION as u64 + 1);
        assert_eq!(event.previous_event_hash, sealed_head);
        assert!(store.log().verify_chain().is_ok());

        // A rotated log must not be reported as truncated: its chain start is what the
        // pre-rotation checkpoint recorded.
        let checkpoint = AuditCheckpoint {
            sequence: MAX_EVENTS_BEFORE_ROTATION as u64,
            head_hash: sealed_head,
            written_at_utc: 1_700_000_000,
        };
        let empty_after_rotation = AuditLog::chained_from(
            checkpoint.head_hash.as_str(),
            MAX_EVENTS_BEFORE_ROTATION as u64 + 1,
        );
        assert_eq!(
            AuditLogStore::assess(&empty_after_rotation, Some(&checkpoint)),
            AuditIntegrity::Intact,
            "a freshly rotated log is intact, not truncated"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// The rotation threshold must leave room for the file to grow before the read
    /// limit is hit.
    ///
    /// These two numbers live in different modules, so nothing but a test keeps them
    /// consistent. A threshold above the limit would let the log become unreadable
    /// before it could ever be sealed — which is the failure rotation exists to
    /// prevent.
    #[test]
    fn the_rotation_threshold_fits_inside_the_read_limit() {
        // Serialise a realistic log and measure the per-event cost rather than
        // assuming one.
        let sample = log_with(500);
        let serialised = serde_json::to_vec(&sample).expect("serialise");
        let bytes_per_event = serialised.len() as u64 / 500;

        let worst_case = bytes_per_event * MAX_EVENTS_BEFORE_ROTATION as u64;
        assert!(
            worst_case < crate::storage::MAX_AUDIT_LOG_FILE_BYTES,
            "rotating at {MAX_EVENTS_BEFORE_ROTATION} events would produce about              {worst_case} bytes, which exceeds the {} byte read limit",
            crate::storage::MAX_AUDIT_LOG_FILE_BYTES
        );

        // And leave real headroom, not a hair's margin: the file keeps growing between
        // the rotation check and the next write.
        assert!(
            worst_case * 2 < crate::storage::MAX_AUDIT_LOG_FILE_BYTES,
            "the threshold should leave at least a 2x margin, got {worst_case} of {}",
            crate::storage::MAX_AUDIT_LOG_FILE_BYTES
        );
    }

    /// The sealed log must still verify on its own, so the archive is usable as
    /// evidence rather than just a dump.
    #[test]
    fn a_sealed_log_still_verifies() {
        let sealed = log_with(64);
        assert!(sealed.verify_chain().is_ok());
        assert_eq!(sealed.chain_start_sequence(), 1);
        assert_eq!(sealed.chain_start_prev_hash(), GENESIS_PREV_HASH);
    }

    #[test]
    fn an_oversized_log_is_reported_as_such_and_is_not_trustworthy() {
        let integrity = AuditIntegrity::TooLarge {
            size_bytes: 100_000_000,
            limit_bytes: 8_000_000,
        };
        let summary = integrity.summary();
        assert!(summary.contains("超过可读取上限"));
        assert!(summary.contains("不代表日志被篡改"));
        // Unverifiable is not the same as verified.
        assert!(!integrity.is_trustworthy());
    }

    #[test]
    fn a_matching_log_and_checkpoint_are_intact() {
        let log = log_with(5);
        let checkpoint = checkpoint_for(&log);
        assert_eq!(
            AuditLogStore::assess(&log, Some(&checkpoint)),
            AuditIntegrity::Intact
        );
        assert!(AuditLogStore::assess(&log, Some(&checkpoint)).is_trustworthy());
    }

    /// A chain with no checkpoint cannot be judged, and must not be reported as
    /// verified.
    #[test]
    fn a_log_without_a_checkpoint_is_unanchored() {
        let log = log_with(3);
        let integrity = AuditLogStore::assess(&log, None);
        assert_eq!(integrity, AuditIntegrity::Unanchored);
        // Unanchored is not evidence of tampering, so it is not treated as failure.
        assert!(integrity.is_trustworthy());
    }

    /// Cutting entries off the tail leaves a self-consistent chain, which is exactly
    /// why the chain alone cannot detect it.
    #[test]
    fn tail_deletion_is_detected() {
        let full = log_with(10);
        let checkpoint = checkpoint_for(&full);

        // The chain alone still verifies...
        let mut truncated = full.clone();
        truncated.events.truncate(6);
        assert!(
            truncated.verify_chain().is_ok(),
            "a truncated chain is still internally valid"
        );

        // ...but the checkpoint catches it.
        let integrity = AuditLogStore::assess(&truncated, Some(&checkpoint));
        match integrity {
            AuditIntegrity::Truncated {
                expected_sequence,
                found_sequence,
            } => {
                assert_eq!(expected_sequence, 10);
                assert_eq!(found_sequence, 6);
            }
            other => panic!("expected Truncated, got {other:?}"),
        }
        assert!(!AuditLogStore::assess(&truncated, Some(&checkpoint)).is_trustworthy());
    }

    /// Replacing the file with a different but equally valid chain must be caught.
    #[test]
    fn wholesale_replacement_is_detected() {
        let original = log_with(4);
        let checkpoint = checkpoint_for(&original);

        // Same length, genuinely different content, and internally valid — the
        // shape of a forged log that is not simply a truncation.
        let replacement = log_for(4, "host-2");
        assert!(replacement.verify_chain().is_ok());
        assert_ne!(replacement.events().len(), 0);

        match AuditLogStore::assess(&replacement, Some(&checkpoint)) {
            AuditIntegrity::Replaced {
                expected_head,
                found_head,
            } => {
                assert_eq!(expected_head, checkpoint.head_hash);
                assert_ne!(found_head, expected_head);
            }
            other => panic!("expected Replaced, got {other:?}"),
        }
    }

    #[test]
    fn an_internally_broken_chain_is_reported_before_any_checkpoint_comparison() {
        let mut log = log_with(4);
        // Tamper with a middle entry so the chain no longer links up.
        if let Some(event) = log.events.get_mut(1) {
            event.detail_summary = "tampered".to_string();
        }
        let checkpoint = checkpoint_for(&log);

        match AuditLogStore::assess(&log, Some(&checkpoint)) {
            AuditIntegrity::ChainBroken { detail } => assert!(!detail.is_empty()),
            other => panic!("expected ChainBroken, got {other:?}"),
        }
    }

    /// Summaries are shown to users and must not leak event contents.
    #[test]
    fn summaries_describe_the_problem_without_event_contents() {
        let log = log_with(3);
        let checkpoint = checkpoint_for(&log);

        let mut truncated = log.clone();
        truncated.events.truncate(1);
        let summary = AuditLogStore::assess(&truncated, Some(&checkpoint)).summary();
        assert!(summary.contains("尾部"));
        // No host ids or summaries from the events themselves.
        assert!(!summary.contains("host-1"));
        assert!(!summary.contains("sess-1"));
    }

    #[test]
    fn the_store_persists_and_restores_the_chain() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_audit_{}", uuid::Uuid::new_v4()));
        let storage = crate::storage::StorageManager::new(&temp_dir);

        {
            let mut store = AuditLogStore::new(Some(storage.clone()));
            store.log_mut().record(
                1_700_000_000,
                AuditEventType::ProposalEvaluated,
                HostId::new("host-1"),
                SessionId::new("sess-1"),
                None,
                AuditDecision::Allowed,
                AuditDetailCode::ProposalEvaluatedAllowed,
            );
            store.persist(1_700_000_000);
        }

        // Reopening must restore the chain, not start a fresh one.
        let reopened = AuditLogStore::new(Some(storage));
        assert_eq!(reopened.log().len(), 1);
        assert_eq!(reopened.last_integrity(), Some(&AuditIntegrity::Intact));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
