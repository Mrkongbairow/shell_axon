//! Security broker: central enforcement boundary for Shellaxon.
//!
//! Validates proposal digests, host bindings, session bindings, policy revisions,
//! expiry, and single-use nonces before delegating to the executor.

use crate::security::approval::ApprovalGrant;
use crate::security::audit::{
    AuditDecision, AuditDetailCode, AuditEventType, AuditIntegrity, AuditLog, AuditLogStore,
};
use crate::security::capability::Capability;
use crate::security::digest::OperationDigest;
use crate::security::executor::{DemoNoopExecutor, ExecutionOutcome, OperationExecutor};
use crate::security::ids::{ApprovalGrantId, HostId, ProposalId, SessionId};
use crate::security::policy::{ExecutionMode, PolicyEvaluation, SecurityPolicy};
use crate::security::proposal::OperationProposal;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use thiserror::Error;

pub const MAX_PENDING_PROPOSALS: usize = 128;
pub const MAX_ACTIVE_GRANTS: usize = 128;
pub const MAX_REPLAY_TOMBSTONES: usize = 256;

pub trait Clock: Send + Sync {
    fn now_utc(&self) -> i64;
}

#[derive(Debug, Clone, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> i64 {
        chrono::Utc::now().timestamp()
    }
}

#[derive(Debug)]
pub struct MockClock {
    time: AtomicI64,
}

impl MockClock {
    pub fn new(initial_timestamp: i64) -> Self {
        Self {
            time: AtomicI64::new(initial_timestamp),
        }
    }

    pub fn set(&self, timestamp: i64) {
        self.time.store(timestamp, Ordering::SeqCst);
    }

    pub fn advance(&self, seconds: i64) {
        self.time.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_utc(&self) -> i64 {
        self.time.load(Ordering::SeqCst)
    }
}

/// Sanitized security error conditions.
/// Security Invariant: Error variants NEVER echo untrusted caller strings,
/// canary secret tokens, raw digests, or internal mutex details.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum SecurityError {
    #[error("Validation failed: {0}")]
    Validation(String),

    #[error("Pending proposal not found")]
    MissingProposal,

    #[error("Duplicate proposal ID rejected")]
    DuplicateProposal,

    #[error("Pending proposal store is at maximum capacity")]
    PendingStoreFull,

    #[error("Active approval grant store is at maximum capacity")]
    GrantStoreFull,

    #[error("Approval grant not found")]
    MissingApproval,

    #[error("Digest mismatch: payload tampered")]
    DigestMismatch,

    #[error("Proposal ID mismatch")]
    ProposalMismatch,

    #[error("Target host mismatch")]
    HostMismatch,

    #[error("Session mismatch")]
    SessionMismatch,

    #[error("Policy revision mismatch")]
    StalePolicyRevision,

    #[error("Operation or approval has expired")]
    Expired,

    #[error("Approval grant has already been consumed: replay attack detected")]
    ReplayDetected,

    #[error("Capability escalation detected")]
    CapabilityEscalation,

    #[error("Policy mode is 'SuggestOnly': direct execution is blocked")]
    SuggestOnlyBlocked,

    #[error("Cryptographic random number generation failed")]
    RngFailure,

    #[error("Execution rejected: {0}")]
    ExecutionFailed(String),
}

/// Cryptographic random byte generator interface.
pub trait SecureRng: Send + Sync {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), SecurityError>;
}

/// OS-backed cryptographically secure randomness via getrandom.
#[derive(Debug, Clone, Default)]
pub struct OsSecureRng;

impl SecureRng for OsSecureRng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), SecurityError> {
        getrandom::getrandom(dest).map_err(|_| SecurityError::RngFailure)
    }
}

/// Test RNG that unconditionally fails to verify fail-closed semantics.
#[derive(Debug, Clone, Default)]
pub struct FailingRng;

impl SecureRng for FailingRng {
    fn fill_bytes(&self, _dest: &mut [u8]) -> Result<(), SecurityError> {
        Err(SecurityError::RngFailure)
    }
}

/// Deterministic RNG for reproducible test suites.
#[derive(Debug)]
pub struct DeterministicRng {
    counter: AtomicU64,
}

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        Self {
            counter: AtomicU64::new(seed),
        }
    }
}

impl SecureRng for DeterministicRng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), SecurityError> {
        let mut val = self.counter.fetch_add(1, Ordering::SeqCst);
        let mut hasher = Sha256::new();
        hasher.update(val.to_le_bytes());
        let hash = hasher.finalize();
        for (i, byte) in dest.iter_mut().enumerate() {
            *byte = hash[i % hash.len()] ^ (val as u8);
            val = val.wrapping_add(1);
        }
        Ok(())
    }
}

/// Standalone OS-random ID generator.
pub fn generate_os_random_id(prefix: &str) -> Result<String, SecurityError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| SecurityError::RngFailure)?;
    let u = uuid::Builder::from_random_bytes(bytes).into_uuid();
    Ok(format!("{}-{}", prefix, u))
}

/// Standalone OS-random nonce generator.
pub fn generate_os_random_nonce() -> Result<String, SecurityError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| SecurityError::RngFailure)?;
    Ok(hex::encode(bytes))
}

/// Cryptographically hashes a consumed nonce for safe in-memory tombstoning.
pub fn hash_nonce(nonce: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"SHELLAXON_NONCE_TOMBSTONE\x00");
    hasher.update(nonce.as_bytes());
    hex::encode(hasher.finalize())
}

/// Bounded replay tombstone recording consumed grants without preserving plaintext nonces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayTombstone {
    pub nonce_hash: String,
    pub grant_id: ApprovalGrantId,
    pub expires_at_utc: i64,
}

pub struct SecurityBroker {
    policy: SecurityPolicy,
    pending_proposals: HashMap<ProposalId, OperationProposal>,
    pub(crate) active_grants: HashMap<ApprovalGrantId, ApprovalGrant>,
    replay_tombstones: Vec<ReplayTombstone>,
    /// The audit chain and its durable representation.
    audit_log: AuditLogStore,
    clock: Arc<dyn Clock>,
    executor: Box<dyn OperationExecutor>,
    rng: Arc<dyn SecureRng>,
}

impl SecurityBroker {
    pub fn new(policy: SecurityPolicy, clock: Arc<dyn Clock>) -> Self {
        Self::with_rng(policy, clock, Arc::new(OsSecureRng))
    }

    pub fn with_rng(
        policy: SecurityPolicy,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn SecureRng>,
    ) -> Self {
        Self {
            policy,
            pending_proposals: HashMap::new(),
            active_grants: HashMap::new(),
            replay_tombstones: Vec::new(),
            audit_log: AuditLogStore::new(None),
            clock,
            executor: Box::new(DemoNoopExecutor),
            rng,
        }
    }

    pub fn with_system_clock(policy: SecurityPolicy) -> Self {
        Self::new(policy, Arc::new(SystemClock))
    }

    pub fn confirm_per_operation(clock: Arc<dyn Clock>) -> Result<Self, SecurityError> {
        let policy = SecurityPolicy::confirm_per_operation()?;
        Ok(Self::new(policy, clock))
    }

    pub fn confirm_per_operation_with_system_clock() -> Result<Self, SecurityError> {
        let policy = SecurityPolicy::confirm_per_operation()?;
        Ok(Self::with_system_clock(policy))
    }

    pub fn policy(&self) -> &SecurityPolicy {
        &self.policy
    }

    pub fn audit_log(&self) -> &AuditLog {
        self.audit_log.log()
    }

    /// Attaches durable storage to the audit chain and loads any existing log.
    ///
    /// Called during application startup. Without it the chain lives only in memory
    /// and is lost on restart — which is precisely when an audit trail is needed.
    pub fn attach_audit_storage(&mut self, storage: crate::storage::StorageManager) {
        self.audit_log = AuditLogStore::new(Some(storage));
    }

    /// The integrity finding from the last load, if the chain has been loaded.
    pub fn audit_integrity(&self) -> Option<&AuditIntegrity> {
        self.audit_log.last_integrity()
    }

    /// Records an audit event and persists the chain.
    ///
    /// Every mutation goes through here so the log on disk can never lag behind the
    /// in-memory chain: an audit trail that only exists in memory is lost on restart,
    /// which is exactly when it is needed.
    // The parameter set mirrors the audit event's own shape, exactly as
    // `AuditLog::record` does; splitting it would only move the same list elsewhere.
    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &mut self,
        timestamp_utc: i64,
        event_type: AuditEventType,
        host_id: HostId,
        session_id: SessionId,
        proposal_digest: Option<OperationDigest>,
        decision: AuditDecision,
        detail_code: AuditDetailCode,
    ) {
        // Seal the current log first if it has grown to the rotation threshold, so the
        // file never outgrows what can be read back.
        self.audit_log.rotate_if_needed(timestamp_utc);

        self.audit_log.log_mut().record(
            timestamp_utc,
            event_type,
            host_id,
            session_id,
            proposal_digest,
            decision,
            detail_code,
        );
        self.audit_log.persist(timestamp_utc);
    }

    /// Records that a host configuration was deleted.
    ///
    /// The detail code distinguishes a complete cleanup from a partial one, so the
    /// chain records whether a credential may still be present in the OS store. A
    /// deletion that looked successful but left a secret behind is exactly the event
    /// an auditor needs to see, and it is indistinguishable from a clean deletion
    /// unless it is recorded here.
    ///
    /// The event carries identifiers and a summary code only — never a hostname,
    /// address, or credential.
    pub fn record_host_deletion(
        &mut self,
        now_utc: i64,
        host_id: &str,
        session_id: &str,
        cleanup_complete: bool,
    ) -> bool {
        if host_id.trim().is_empty() {
            return false;
        }

        let detail_code = if cleanup_complete {
            AuditDetailCode::HostDeletedCleanupComplete
        } else {
            AuditDetailCode::HostDeletedCleanupPartial
        };

        self.record_audit(
            now_utc,
            AuditEventType::HostDeleted,
            HostId::new(host_id),
            SessionId::new(session_id),
            None,
            AuditDecision::Allowed,
            detail_code,
        );

        true
    }

    /// Fallible policy update: validates policy, requires strictly increasing revision,
    /// invalidates all pending proposals and active grants, and prunes expired tombstones.
    pub fn update_policy(&mut self, new_policy: SecurityPolicy) -> Result<(), SecurityError> {
        new_policy.validate()?;
        if new_policy.revision.0 <= self.policy.revision.0 {
            return Err(SecurityError::StalePolicyRevision);
        }

        let now = self.clock.now_utc();
        self.pending_proposals.clear();
        self.active_grants.clear();
        self.prune_expired_tombstones(now);
        self.policy = new_policy;
        Ok(())
    }

    pub fn current_time(&self) -> i64 {
        self.clock.now_utc()
    }

    pub fn generate_id(&self, prefix: &str) -> Result<String, SecurityError> {
        let mut bytes = [0u8; 16];
        self.rng.fill_bytes(&mut bytes)?;
        let u = uuid::Builder::from_random_bytes(bytes).into_uuid();
        Ok(format!("{}-{}", prefix, u))
    }

    pub fn generate_nonce(&self) -> Result<String, SecurityError> {
        let mut bytes = [0u8; 32];
        self.rng.fill_bytes(&mut bytes)?;
        Ok(hex::encode(bytes))
    }

    pub fn prune_expired_proposals(&mut self, now: i64) {
        self.pending_proposals.retain(|_, p| !p.is_expired(now));
    }

    pub fn prune_expired_grants(&mut self, now: i64) {
        self.active_grants.retain(|_, g| !g.is_expired(now));
    }

    pub fn prune_expired_tombstones(&mut self, now: i64) {
        self.replay_tombstones.retain(|t| now < t.expires_at_utc);
    }

    /// Stores an evaluated proposal in the bounded pending-proposal store.
    /// Rejects duplicates and caps outstanding proposals at MAX_PENDING_PROPOSALS.
    pub fn store_pending_proposal(
        &mut self,
        proposal: OperationProposal,
    ) -> Result<(), SecurityError> {
        proposal.validate()?;

        let now = self.clock.now_utc();
        self.prune_expired_proposals(now);

        if self.pending_proposals.contains_key(&proposal.id) {
            return Err(SecurityError::DuplicateProposal);
        }

        if self.pending_proposals.len() >= MAX_PENDING_PROPOSALS {
            return Err(SecurityError::PendingStoreFull);
        }

        self.pending_proposals.insert(proposal.id.clone(), proposal);
        Ok(())
    }

    pub fn get_pending_proposal(&self, id: &ProposalId) -> Option<&OperationProposal> {
        self.pending_proposals.get(id)
    }

    pub fn pending_proposals_count(&self) -> usize {
        self.pending_proposals.len()
    }

    pub fn active_grants_count(&self) -> usize {
        self.active_grants.len()
    }

    pub fn replay_tombstones_count(&self) -> usize {
        self.replay_tombstones.len()
    }

    pub fn is_replay_tombstoned(&self, grant_id: &ApprovalGrantId) -> bool {
        self.replay_tombstones
            .iter()
            .any(|t| &t.grant_id == grant_id)
    }

    /// Evaluates an operation proposal and records the evaluation in the audit log.
    pub fn evaluate_proposal(&mut self, proposal: &OperationProposal) -> PolicyEvaluation {
        let now = self.clock.now_utc();
        let eval = self.policy.evaluate(proposal, now);

        let decision = if eval.permitted {
            AuditDecision::Allowed
        } else {
            AuditDecision::Denied
        };
        let detail_code = if eval.permitted {
            AuditDetailCode::ProposalEvaluatedAllowed
        } else {
            AuditDetailCode::ProposalEvaluatedDenied
        };

        self.record_audit(
            now,
            AuditEventType::ProposalEvaluated,
            proposal.host_id.clone(),
            proposal.session_id.clone(),
            Some(proposal.digest.clone()),
            decision,
            detail_code,
        );

        eval
    }

    /// Issues an approval grant for a stored evaluated proposal after explicit user confirmation.
    /// Verifies proposal is still current and caller digest matches the stored/recomputed digest exactly.
    /// Fails closed if policy denies, capacity is full, or RNG fails.
    pub fn grant_approval(
        &mut self,
        proposal_id: &ProposalId,
        caller_digest: &OperationDigest,
        user_confirmed: bool,
    ) -> Result<ApprovalGrant, SecurityError> {
        let now = self.clock.now_utc();
        self.prune_expired_proposals(now);
        self.prune_expired_grants(now);

        let proposal = self
            .pending_proposals
            .get(proposal_id)
            .ok_or(SecurityError::MissingProposal)?
            .clone();

        if !user_confirmed {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                proposal.host_id.clone(),
                proposal.session_id.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedUserDeclined,
            );
            return Err(SecurityError::ExecutionFailed(
                "User confirmation was not provided".to_string(),
            ));
        }

        // Check if proposal has expired
        if proposal.is_expired(now) {
            self.pending_proposals.remove(proposal_id);
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                proposal.host_id.clone(),
                proposal.session_id.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedExpired,
            );
            return Err(SecurityError::Expired);
        }

        // Verify proposal integrity and caller digest match using exact equality
        if caller_digest != &proposal.digest || !proposal.verify_digest() {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                proposal.host_id.clone(),
                proposal.session_id.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedDigestMismatch,
            );
            return Err(SecurityError::DigestMismatch);
        }

        // Defensive check: SuggestOnly mode must never issue an approval grant
        if self.policy.mode == ExecutionMode::SuggestOnly {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                proposal.host_id.clone(),
                proposal.session_id.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedPolicyDenied,
            );
            return Err(SecurityError::SuggestOnlyBlocked);
        }

        // Policy evaluation
        let eval = self.policy.evaluate(&proposal, now);
        if !eval.permitted {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                proposal.host_id.clone(),
                proposal.session_id.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedPolicyDenied,
            );
            if self.policy.mode == ExecutionMode::SuggestOnly {
                return Err(SecurityError::SuggestOnlyBlocked);
            } else {
                return Err(SecurityError::CapabilityEscalation);
            }
        }

        if self.active_grants.len() >= MAX_ACTIVE_GRANTS {
            return Err(SecurityError::GrantStoreFull);
        }

        // Cryptographic generation via secure RNG trait
        let nonce = self.generate_nonce()?;
        let grant_id_str = self.generate_id("grant")?;
        let grant_id = ApprovalGrantId::new(grant_id_str);

        let grant = ApprovalGrant::new(
            grant_id.clone(),
            proposal.id.clone(),
            proposal.digest.clone(),
            proposal.host_id.clone(),
            proposal.session_id.clone(),
            proposal.session_generation,
            self.policy.revision,
            now,
            proposal.expires_at_utc,
            nonce,
        );

        self.active_grants.insert(grant_id, grant.clone());

        self.record_audit(
            now,
            AuditEventType::ApprovalGranted,
            proposal.host_id.clone(),
            proposal.session_id.clone(),
            Some(proposal.digest.clone()),
            AuditDecision::Allowed,
            AuditDetailCode::ApprovalIssued,
        );

        Ok(grant)
    }

    /// Validates an approval grant against a proposal, current host, session, and policy revision,
    /// consumes the grant (single-use), and executes via the attached executor.
    /// Validates an approval grant against a proposal, current host, session, and policy revision,
    /// consumes the grant (single-use), records replay tombstone, and evicts pending proposal.
    pub fn validate_and_consume_grant(
        &mut self,
        grant_id: &ApprovalGrantId,
        proposal: &OperationProposal,
        requested_host: &HostId,
        requested_session: &SessionId,
    ) -> Result<ApprovalGrant, SecurityError> {
        if self.policy.mode == ExecutionMode::SuggestOnly {
            return Err(SecurityError::SuggestOnlyBlocked);
        }

        let now = self.clock.now_utc();
        self.prune_expired_tombstones(now);

        // 1. Check replay against tombstones
        if self
            .replay_tombstones
            .iter()
            .any(|t| &t.grant_id == grant_id)
        {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                requested_host.clone(),
                requested_session.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedReplayDetected,
            );
            return Err(SecurityError::ReplayDetected);
        }

        // 2. Check approval grant exists in active grants
        let grant = match self.active_grants.get(grant_id) {
            Some(g) => g.clone(),
            None => {
                self.record_audit(
                    now,
                    AuditEventType::ApprovalRejected,
                    requested_host.clone(),
                    requested_session.clone(),
                    Some(proposal.digest.clone()),
                    AuditDecision::Denied,
                    AuditDetailCode::ApprovalRejectedMissingGrant,
                );
                return Err(SecurityError::MissingApproval);
            }
        };

        // 3. Check nonce replay against tombstones
        let nonce_hash = hash_nonce(grant.nonce());
        if grant.consumed
            || self
                .replay_tombstones
                .iter()
                .any(|t| t.nonce_hash == nonce_hash)
        {
            self.active_grants.remove(grant_id);
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                requested_host.clone(),
                requested_session.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedReplayDetected,
            );
            return Err(SecurityError::ReplayDetected);
        }

        // 4. Check expiration (fails closed)
        if now >= grant.expires_at_utc {
            self.active_grants.remove(grant_id);
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                requested_host.clone(),
                requested_session.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedExpired,
            );
            return Err(SecurityError::Expired);
        }

        // 5. Check operation digest binding
        if grant.proposal_digest != proposal.digest || !proposal.verify_digest() {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                requested_host.clone(),
                requested_session.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedDigestMismatch,
            );
            return Err(SecurityError::DigestMismatch);
        }

        // 6. Check host binding
        if &grant.bound_host_id != requested_host || &proposal.host_id != requested_host {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                requested_host.clone(),
                requested_session.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedHostMismatch,
            );
            return Err(SecurityError::HostMismatch);
        }

        // 7. Check session binding and session generation
        if &grant.bound_session_id != requested_session
            || &proposal.session_id != requested_session
            || grant.bound_session_generation != proposal.session_generation
        {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                requested_host.clone(),
                requested_session.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedSessionMismatch,
            );
            return Err(SecurityError::SessionMismatch);
        }

        // 8. Check policy revision
        if grant.bound_policy_revision != self.policy.revision
            || proposal.policy_revision != self.policy.revision
        {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                requested_host.clone(),
                requested_session.clone(),
                Some(proposal.digest.clone()),
                AuditDecision::Denied,
                AuditDetailCode::ApprovalRejectedStaleRevision,
            );
            return Err(SecurityError::StalePolicyRevision);
        }

        // Remove active grant immediately upon consumption
        self.active_grants.remove(grant_id);

        // Store bounded replay tombstone
        if self.replay_tombstones.len() >= MAX_REPLAY_TOMBSTONES {
            self.replay_tombstones.remove(0);
        }
        self.replay_tombstones.push(ReplayTombstone {
            nonce_hash,
            grant_id: grant_id.clone(),
            expires_at_utc: grant.expires_at_utc,
        });

        let decision = if self.policy.mode == ExecutionMode::SuggestOnly {
            AuditDecision::SimulatedDemoOnly
        } else {
            AuditDecision::Allowed
        };

        self.record_audit(
            now,
            AuditEventType::ApprovalConsumed,
            requested_host.clone(),
            requested_session.clone(),
            Some(proposal.digest.clone()),
            decision,
            AuditDetailCode::ApprovalConsumedSuccess,
        );

        // Remove pending proposal after successful consumption
        self.pending_proposals.remove(&proposal.id);

        Ok(grant)
    }

    /// Validates an approval grant against a proposal, current host, session, and policy revision,
    /// consumes the grant (single-use), and executes via the attached executor.
    /// Removes the active grant immediately, records replay tombstone, and evicts pending proposal.
    pub fn validate_and_consume(
        &mut self,
        grant_id: &ApprovalGrantId,
        proposal: &OperationProposal,
        requested_host: &HostId,
        requested_session: &SessionId,
    ) -> Result<ExecutionOutcome, SecurityError> {
        let grant =
            self.validate_and_consume_grant(grant_id, proposal, requested_host, requested_session)?;
        self.executor
            .execute(&grant, proposal)
            .map_err(|e| SecurityError::ExecutionFailed(e.to_string()))
    }

    /// Prepares an approved execution by granting approval and immediately consuming/tombstoning it.
    /// Guarantees that the approval cannot be replayed even if remote execution subsequently fails.
    pub fn prepare_approved_execution(
        &mut self,
        proposal_id: &ProposalId,
        caller_digest: &OperationDigest,
        user_confirmed: bool,
    ) -> Result<(ApprovalGrant, OperationProposal), SecurityError> {
        let grant = self.grant_approval(proposal_id, caller_digest, user_confirmed)?;
        let proposal = self
            .pending_proposals
            .get(proposal_id)
            .ok_or(SecurityError::MissingProposal)?
            .clone();

        self.validate_and_consume_grant(
            &grant.id,
            &proposal,
            &proposal.host_id,
            &proposal.session_id,
        )?;

        Ok((grant, proposal))
    }

    /// Records an execution outcome (success or failure) in the audit log.
    pub fn record_execution_outcome(
        &mut self,
        host_id: &HostId,
        session_id: &SessionId,
        digest: Option<&OperationDigest>,
        success: bool,
    ) {
        let now = self.clock.now_utc();
        let (decision, detail_code) = if success {
            (AuditDecision::Allowed, AuditDetailCode::ExecutionSuccess)
        } else {
            (AuditDecision::Denied, AuditDetailCode::ExecutionFailed)
        };
        self.record_audit(
            now,
            AuditEventType::ApprovalConsumed,
            host_id.clone(),
            session_id.clone(),
            digest.cloned(),
            decision,
            detail_code,
        );
    }

    /// Invalidates and removes a pending proposal, recording the rejection in audit log.
    pub fn invalidate_pending_proposal(
        &mut self,
        proposal_id: &ProposalId,
        caller_digest: &OperationDigest,
        reason: &str,
    ) {
        let code = match reason {
            "user_declined" => AuditDetailCode::ApprovalRejectedUserDeclined,
            "expired" => AuditDetailCode::ApprovalRejectedExpired,
            "digest_mismatch" => AuditDetailCode::ApprovalRejectedDigestMismatch,
            "policy_denied" | "not_production_executable" | "invalid_grammar" | "demo_session" => {
                AuditDetailCode::ApprovalRejectedPolicyDenied
            }
            "replay" => AuditDetailCode::ApprovalRejectedReplayDetected,
            "host_mismatch" => AuditDetailCode::ApprovalRejectedHostMismatch,
            "session_lost" | "not_connected" => AuditDetailCode::ApprovalRejectedSessionMismatch,
            "stale_generation" => AuditDetailCode::ApprovalRejectedStaleRevision,
            "confirmation_failed" | "confirmation_error" | "timeout" => {
                AuditDetailCode::ApprovalRejectedConfirmationFailed
            }
            _ => AuditDetailCode::ApprovalRejectedPolicyDenied,
        };
        self.invalidate_pending_proposal_with_detail(proposal_id, caller_digest, code);
    }

    /// Invalidates and removes a pending proposal with an exact audit detail code.
    pub fn invalidate_pending_proposal_with_detail(
        &mut self,
        proposal_id: &ProposalId,
        caller_digest: &OperationDigest,
        detail_code: AuditDetailCode,
    ) {
        let now = self.clock.now_utc();
        if let Some(prop) = self.pending_proposals.remove(proposal_id) {
            self.record_audit(
                now,
                AuditEventType::ApprovalRejected,
                prop.host_id.clone(),
                prop.session_id.clone(),
                Some(caller_digest.clone()),
                AuditDecision::Denied,
                detail_code,
            );
        }
    }

    /// Invalidates and removes every pending proposal bound to a session, recording
    /// each rejection in the audit log.
    ///
    /// Called during session teardown: an approval must never survive the session
    /// (or session generation) that it was minted against.
    pub fn invalidate_pending_proposals_for_session(
        &mut self,
        session_id: &SessionId,
        detail_code: AuditDetailCode,
    ) -> usize {
        let doomed: Vec<ProposalId> = self
            .pending_proposals
            .iter()
            .filter(|(_, prop)| &prop.session_id == session_id)
            .map(|(id, _)| id.clone())
            .collect();

        let now = self.clock.now_utc();
        for id in &doomed {
            if let Some(prop) = self.pending_proposals.remove(id) {
                self.record_audit(
                    now,
                    AuditEventType::ApprovalRejected,
                    prop.host_id.clone(),
                    prop.session_id.clone(),
                    Some(prop.digest.clone()),
                    AuditDecision::Denied,
                    detail_code,
                );
            }
        }
        doomed.len()
    }

    /// Convenience workflow: look up stored proposal, grant approval, validate and consume.
    /// Only accepts proposal_id, digest, and user_confirmed.
    pub fn approve_and_consume_pending(
        &mut self,
        proposal_id: &ProposalId,
        caller_digest: &OperationDigest,
        user_confirmed: bool,
    ) -> Result<ExecutionOutcome, SecurityError> {
        let grant = self.grant_approval(proposal_id, caller_digest, user_confirmed)?;
        let proposal = self
            .pending_proposals
            .get(proposal_id)
            .ok_or(SecurityError::MissingProposal)?
            .clone();

        self.validate_and_consume(
            &grant.id,
            &proposal,
            &proposal.host_id,
            &proposal.session_id,
        )
    }

    /// Authorizes a file mutation against an active grant and its stored proposal,
    /// verifying session binding and capability path matching, then consumes the grant.
    pub fn authorize_file_mutation(
        &mut self,
        grant_id: &ApprovalGrantId,
        session_id: &SessionId,
        target_path: &str,
    ) -> Result<ApprovalGrant, SecurityError> {
        self.authorize_file_mutation_paths(grant_id, session_id, &[target_path])
    }

    /// Authorizes a file mutation against an active grant and its stored proposal,
    /// verifying session binding and capability path matching any candidate path,
    /// then consumes the grant.
    pub fn authorize_file_mutation_paths(
        &mut self,
        grant_id: &ApprovalGrantId,
        session_id: &SessionId,
        candidate_paths: &[&str],
    ) -> Result<ApprovalGrant, SecurityError> {
        let now = self.clock.now_utc();
        self.prune_expired_proposals(now);

        let grant = self
            .active_grants
            .get(grant_id)
            .ok_or(SecurityError::MissingApproval)?
            .clone();

        let proposal = self
            .pending_proposals
            .get(&grant.proposal_id)
            .ok_or(SecurityError::MissingProposal)?
            .clone();

        match &proposal.capability {
            Capability::FileWrite { path: cap_path } => {
                let matches = candidate_paths.iter().any(|target_path| {
                    *target_path == cap_path || target_path.starts_with(cap_path.as_str())
                });
                if !matches {
                    return Err(SecurityError::CapabilityEscalation);
                }
            }
            _ => return Err(SecurityError::CapabilityEscalation),
        }

        self.validate_and_consume(grant_id, &proposal, &proposal.host_id, session_id)?;

        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::capability::ServiceAction;
    use crate::security::proposal::ProposalOrigin;

    /// A broker in the mode the application actually runs in.
    fn broker_at(now: i64) -> SecurityBroker {
        let policy = SecurityPolicy::confirm_per_operation().expect("policy");
        SecurityBroker::new(policy, Arc::new(MockClock::new(now)))
    }

    fn proposal_at(broker: &SecurityBroker, now: i64, expires_at: i64) -> OperationProposal {
        OperationProposal::new(
            ProposalId::new("prop-grant-01"),
            ProposalOrigin::AiSuggestion {
                model_id: "test-model".to_string(),
                diagnostic_reason: "test".to_string(),
            },
            HostId::new("host-grant-01"),
            SessionId::new("sess-grant-01"),
            1,
            broker.policy().revision,
            Capability::ServiceControl {
                service_name: "app".to_string(),
                action: ServiceAction::Start,
            },
            "restart app".to_string(),
            now,
            expires_at,
        )
        .expect("build proposal")
    }

    /// A grant is single-use: consuming it must remove it, not leave it reusable.
    ///
    /// This is the invariant that makes approval meaningful. It is asserted directly
    /// here because the broker previously had no tests of its own — its behaviour was
    /// only exercised indirectly through the API layer.
    #[test]
    fn a_grant_is_removed_when_consumed() {
        let now = 1_700_000_000;
        let mut broker = broker_at(now);
        let proposal = proposal_at(&broker, now, now + 300);

        broker
            .store_pending_proposal(proposal.clone())
            .expect("store");

        let grant = broker
            .grant_approval(&proposal.id, &proposal.digest, true)
            .expect("grant");
        assert_eq!(broker.active_grants_count(), 1);

        let consumed = broker.validate_and_consume_grant(
            &grant.id,
            &proposal,
            &proposal.host_id,
            &proposal.session_id,
        );
        assert!(consumed.is_ok(), "the first consumption succeeds");
        assert_eq!(
            broker.active_grants_count(),
            0,
            "the grant is gone after consumption"
        );

        // A second attempt with the same grant must fail closed.
        let replay = broker.validate_and_consume_grant(
            &grant.id,
            &proposal,
            &proposal.host_id,
            &proposal.session_id,
        );
        assert!(replay.is_err(), "a consumed grant must not work twice");
    }

    /// Consuming a grant records a tombstone so the replay is recognisable, and the
    /// tombstone store is bounded rather than growing with every approval.
    #[test]
    fn replay_tombstones_are_recorded_and_bounded() {
        let now = 1_700_000_000;
        let mut broker = broker_at(now);

        for i in 0..(MAX_REPLAY_TOMBSTONES + 10) {
            let proposal = OperationProposal::new(
                ProposalId::new(format!("prop-{i}")),
                ProposalOrigin::AiSuggestion {
                    model_id: "test-model".to_string(),
                    diagnostic_reason: "test".to_string(),
                },
                HostId::new("host-grant-01"),
                SessionId::new("sess-grant-01"),
                1,
                broker.policy().revision,
                Capability::ServiceControl {
                    service_name: "app".to_string(),
                    action: ServiceAction::Start,
                },
                "restart app".to_string(),
                now,
                now + 300,
            )
            .expect("build proposal");

            broker
                .store_pending_proposal(proposal.clone())
                .expect("store");
            let grant = broker
                .grant_approval(&proposal.id, &proposal.digest, true)
                .expect("grant");
            broker
                .validate_and_consume_grant(
                    &grant.id,
                    &proposal,
                    &proposal.host_id,
                    &proposal.session_id,
                )
                .expect("consume");
        }

        assert!(
            broker.replay_tombstones_count() <= MAX_REPLAY_TOMBSTONES,
            "the tombstone store must stay bounded"
        );
    }

    /// Expired tombstones must be pruned, or the store would fill with entries for
    /// grants that can no longer be replayed anyway.
    #[test]
    fn expired_replay_tombstones_are_pruned() {
        let now = 1_700_000_000;
        let clock = Arc::new(MockClock::new(now));
        let policy = SecurityPolicy::confirm_per_operation().expect("policy");
        let mut broker = SecurityBroker::new(policy, clock.clone());

        let proposal = proposal_at(&broker, now, now + 300);
        broker
            .store_pending_proposal(proposal.clone())
            .expect("store");
        let grant = broker
            .grant_approval(&proposal.id, &proposal.digest, true)
            .expect("grant");
        broker
            .validate_and_consume_grant(
                &grant.id,
                &proposal,
                &proposal.host_id,
                &proposal.session_id,
            )
            .expect("consume");
        assert_eq!(broker.replay_tombstones_count(), 1);

        // Move past the grant's expiry and prune.
        clock.set(now + 400);
        broker.prune_expired_tombstones(now + 400);
        assert_eq!(
            broker.replay_tombstones_count(),
            0,
            "an expired tombstone is no longer needed"
        );
    }

    /// An expired proposal must not be approvable.
    #[test]
    fn an_expired_proposal_cannot_be_approved() {
        let now = 1_700_000_000;
        let clock = Arc::new(MockClock::new(now));
        let policy = SecurityPolicy::confirm_per_operation().expect("policy");
        let mut broker = SecurityBroker::new(policy, clock.clone());

        let proposal = proposal_at(&broker, now, now + 60);
        broker
            .store_pending_proposal(proposal.clone())
            .expect("store");

        // Past its expiry.
        clock.set(now + 120);
        let result = broker.grant_approval(&proposal.id, &proposal.digest, true);
        assert!(result.is_err(), "an expired proposal must not be granted");
    }
}
