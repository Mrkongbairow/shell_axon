//! Single-use approval grants bound to exact proposal digests.

use crate::security::digest::OperationDigest;
use crate::security::ids::{ApprovalGrantId, HostId, PolicyRevision, ProposalId, SessionId};
use std::fmt;

/// Internal approval grant bound to exact proposal digest, host, session, and policy revision.
/// Security invariant: Approval grants are internal and NEVER derive Serialize/Deserialize.
/// Approval nonces are never printed in logs, serialized, or exposed in errors.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalGrant {
    pub id: ApprovalGrantId,
    pub proposal_id: ProposalId,
    pub proposal_digest: OperationDigest,
    pub bound_host_id: HostId,
    pub bound_session_id: SessionId,
    pub bound_session_generation: u64,
    pub bound_policy_revision: PolicyRevision,
    pub granted_at_utc: i64,
    pub expires_at_utc: i64,
    pub(crate) single_use_nonce: String,
    pub consumed: bool,
}

impl ApprovalGrant {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: ApprovalGrantId,
        proposal_id: ProposalId,
        proposal_digest: OperationDigest,
        bound_host_id: HostId,
        bound_session_id: SessionId,
        bound_session_generation: u64,
        bound_policy_revision: PolicyRevision,
        granted_at_utc: i64,
        expires_at_utc: i64,
        single_use_nonce: String,
    ) -> Self {
        Self {
            id,
            proposal_id,
            proposal_digest,
            bound_host_id,
            bound_session_id,
            bound_session_generation,
            bound_policy_revision,
            granted_at_utc,
            expires_at_utc,
            single_use_nonce,
            consumed: false,
        }
    }

    pub fn nonce(&self) -> &str {
        &self.single_use_nonce
    }

    /// Checks whether the approval grant is valid at `current_time_utc`.
    /// Fails closed at `now >= expires_at_utc`.
    pub fn is_expired(&self, current_time_utc: i64) -> bool {
        current_time_utc >= self.expires_at_utc
    }
}

impl fmt::Debug for ApprovalGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalGrant")
            .field("id", &self.id)
            .field("proposal_id", &self.proposal_id)
            .field("proposal_digest", &self.proposal_digest)
            .field("bound_host_id", &self.bound_host_id)
            .field("bound_session_id", &self.bound_session_id)
            .field("bound_session_generation", &self.bound_session_generation)
            .field("bound_policy_revision", &self.bound_policy_revision)
            .field("granted_at_utc", &self.granted_at_utc)
            .field("expires_at_utc", &self.expires_at_utc)
            .field("single_use_nonce", &"[REDACTED_NONCE]")
            .field("consumed", &self.consumed)
            .finish()
    }
}
