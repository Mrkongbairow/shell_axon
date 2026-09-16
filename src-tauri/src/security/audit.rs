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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self { events: Vec::new() }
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
        let sequence = (self.events.len() as u64) + 1;
        let previous_event_hash = match self.events.last() {
            Some(last) => last.event_hash.clone(),
            None => GENESIS_PREV_HASH.to_string(),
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
            let expected_sequence = (idx as u64) + 1;
            if event.sequence != expected_sequence {
                return Err(AuditChainError::SequenceMismatch {
                    index: idx,
                    expected: expected_sequence,
                    found: event.sequence,
                });
            }

            if idx == 0 {
                if event.previous_event_hash != GENESIS_PREV_HASH {
                    return Err(AuditChainError::InvalidGenesisHash {
                        expected: GENESIS_PREV_HASH.to_string(),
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
