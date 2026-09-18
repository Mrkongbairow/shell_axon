//! Comprehensive deterministic tests for the Shellaxon security domain.

use super::approval::ApprovalGrant;
use super::audit::{AuditDecision, AuditDetailCode, AuditEventType, AuditLog};
use super::broker::{
    DeterministicRng, FailingRng, MockClock, SecureRng, SecurityBroker, SecurityError,
    MAX_ACTIVE_GRANTS, MAX_PENDING_PROPOSALS,
};
use super::capability::{Capability, ServiceAction};
use super::digest::OperationDigest;
use super::ids::{ApprovalGrantId, HostId, PolicyRevision, ProposalId, SessionId};
use super::policy::{ExecutionMode, SecurityPolicy};
use super::proposal::{OperationProposal, ProposalOrigin};
use super::redaction::{
    is_excluded_file, redact_and_limit_context, sanitize_error_message, DEFAULT_MAX_TOTAL_BYTES,
    MAX_ERROR_MESSAGE_BYTES,
};
use super::risk::RiskLevel;
use std::sync::Arc;

const BASE_TIMESTAMP: i64 = 1700000000;

fn create_test_proposal(
    id: &str,
    host: &str,
    session: &str,
    policy_rev: u64,
    created_at: i64,
    expires_at: i64,
) -> OperationProposal {
    OperationProposal::new(
        ProposalId::new(id),
        ProposalOrigin::AiSuggestion {
            model_id: "deepseek-v3".to_string(),
            diagnostic_reason: "Upstream application service inactive".to_string(),
        },
        HostId::new(host),
        SessionId::new(session),
        1,
        PolicyRevision(policy_rev),
        Capability::ServiceControl {
            service_name: "app".to_string(),
            action: ServiceAction::Start,
        },
        "Start upstream application service".to_string(),
        created_at,
        expires_at,
    )
    .expect("valid proposal construction")
}

#[test]
fn test_default_deny_and_suggest_only_behavior() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let policy = SecurityPolicy::default(); // SuggestOnly by default
    assert_eq!(policy.mode, ExecutionMode::SuggestOnly);
    let mut broker = SecurityBroker::new(policy, mock_clock);

    let proposal = create_test_proposal(
        "prop-test-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    let eval = broker.evaluate_proposal(&proposal);
    assert_eq!(eval.mode, ExecutionMode::SuggestOnly);
    assert!(eval.requires_user_confirmation);
    assert!(
        !eval.permitted,
        "SuggestOnly must evaluate to permitted: false"
    );
    assert!(eval.deny_reason.is_some());

    // SuggestOnly mode must strictly reject issuing an approval grant
    broker.store_pending_proposal(proposal.clone()).unwrap();
    let grant_err = broker
        .grant_approval(&proposal.id, &proposal.digest, true)
        .expect_err("grant must fail in SuggestOnly mode");
    assert_eq!(grant_err, SecurityError::SuggestOnlyBlocked);

    // SuggestOnly mode must strictly reject approve_and_consume_pending
    let consume_err = broker
        .approve_and_consume_pending(&proposal.id, &proposal.digest, true)
        .expect_err("execution must fail in SuggestOnly mode");
    assert_eq!(consume_err, SecurityError::SuggestOnlyBlocked);
}

#[test]
fn test_unknown_and_generic_shell_capability_denied_closed() {
    // Unknown capability fails closed at proposal validation
    let unknown_res = OperationProposal::new(
        ProposalId::new("prop-bad-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::Unknown {
            raw: "exploit:kernel".to_string(),
        },
        "Exploit kernel".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(unknown_res.is_err());

    // GenericShellCommand fails closed at proposal validation in Phase 1
    let shell_res = OperationProposal::new(
        ProposalId::new("prop-bad-02"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::GenericShellCommand {
            command: "rm -rf /".to_string(),
        },
        "Dangerous shell".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(shell_res.is_err());
}

#[test]
fn test_typed_capability_uniquely_determines_preview_and_canonical_bytes() {
    let cap = Capability::ServiceControl {
        service_name: "nginx".to_string(),
        action: ServiceAction::Restart,
    };
    assert_eq!(cap.display_preview(), "sudo systemctl restart nginx");
    assert_eq!(
        cap.canonical_bytes(),
        b"\x03\x00\x00\x00\x05\x00\x00\x00nginx\x03\x00\x00\x00"
    );

    let prop = OperationProposal::new(
        ProposalId::new("prop-preview"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        cap,
        "Restart web server".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid proposal");

    assert_eq!(prop.exact_command, "sudo systemctl restart nginx");
    assert_eq!(
        prop.canonical_payload,
        b"\x03\x00\x00\x00\x05\x00\x00\x00nginx\x03\x00\x00\x00"
    );
}

#[test]
fn test_empty_or_overlong_identifiers_rejected() {
    // Empty proposal ID
    let err1 = OperationProposal::new(
        ProposalId::new(""),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "app".to_string(),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(err1.is_err());

    // Overlong HostId (>64 chars)
    let long_host = "h".repeat(65);
    let err2 = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new(long_host),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "app".to_string(),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(err2.is_err());

    // HostId with control characters
    let err3 = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new("host\nname"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "app".to_string(),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(err3.is_err());
}

#[test]
fn test_empty_or_overlong_service_name_rejected() {
    // Empty service name
    let err1 = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "   ".to_string(),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(err1.is_err());

    // Overlong service name (>64 chars)
    let err2 = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "s".repeat(65),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(err2.is_err());

    // Invalid service name characters
    let err3 = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "app; rm -rf /".to_string(),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(err3.is_err());
}

#[test]
fn test_invalid_timestamp_ordering_and_validity_window_rejected() {
    // created_at == expires_at
    let err1 = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "app".to_string(),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP,
    );
    assert!(err1.is_err());

    // created_at > expires_at
    let err2 = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "app".to_string(),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP + 100,
        BASE_TIMESTAMP,
    );
    assert!(err2.is_err());

    // Validity window > 24 hours (86,400s)
    let err3 = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "app".to_string(),
        },
        "inspect".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 86401,
    );
    assert!(err3.is_err());
}

#[test]
fn test_overlong_summary_rejected() {
    let long_summary = "S".repeat(513);
    let err = OperationProposal::new(
        ProposalId::new("prop-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "app".to_string(),
        },
        long_summary,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(err.is_err());
}

#[test]
fn test_file_write_capability_strictly_denied_by_policy() {
    let policy = SecurityPolicy::default();
    let prop = OperationProposal::new(
        ProposalId::new("prop-write"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::FileWrite {
            path: "/etc/hosts".to_string(),
        },
        "Write hosts file".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid construction");

    let eval = policy.evaluate(&prop, BASE_TIMESTAMP);
    assert!(!eval.permitted);
    assert_eq!(
        eval.deny_reason,
        Some("File write capability prohibited".to_string())
    );
}

#[test]
fn test_policy_validity_window_enforced() {
    let policy = SecurityPolicy {
        max_proposal_validity_secs: 60, // tighter 1-minute bound
        ..SecurityPolicy::default()
    };

    let prop = create_test_proposal(
        "prop-window",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 120, // 2-minute validity
    );

    let eval = policy.evaluate(&prop, BASE_TIMESTAMP);
    assert!(!eval.permitted);
    assert_eq!(
        eval.deny_reason,
        Some("Proposal validity window exceeds active policy maximum (60s)".to_string())
    );
}

#[test]
fn test_exact_approval_success_in_demo_broker_without_execution() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let proposal = create_test_proposal(
        "prop-test-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    // 1. Evaluate
    let eval = broker.evaluate_proposal(&proposal);
    assert!(eval.permitted);

    // 2. Store in pending store
    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");
    assert_eq!(broker.pending_proposals_count(), 1);

    // 3. Grant approval with exact digest match
    let grant = broker
        .grant_approval(&proposal.id, &proposal.digest, true)
        .expect("grant approval");

    assert_eq!(grant.proposal_digest, proposal.digest);
    assert_eq!(grant.proposal_id, proposal.id);
    assert_eq!(broker.active_grants_count(), 1);

    // 4. Consume approval
    let host = HostId::new("web-prod-01");
    let session = SessionId::new("sess-01");
    let outcome = broker
        .validate_and_consume(&grant.id, &proposal, &host, &session)
        .expect("consumption should succeed in demo mode");

    assert!(outcome.success);
    assert!(outcome.demo_only);
    assert_eq!(
        outcome.output_summary,
        "approved for demo only / no executor attached"
    );

    // 5. Verify pending proposal removed and active grant consumed/tombstoned
    assert_eq!(broker.pending_proposals_count(), 0);
    assert_eq!(broker.active_grants_count(), 0);
    assert_eq!(broker.replay_tombstones_count(), 1);
    assert!(broker.is_replay_tombstoned(&grant.id));
}

#[test]
fn test_two_approvals_at_same_timestamp_have_unique_nonces_and_ids() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let prop1 = create_test_proposal(
        "prop-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    let prop2 = create_test_proposal(
        "prop-02",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    broker
        .store_pending_proposal(prop1.clone())
        .expect("store prop1");
    broker
        .store_pending_proposal(prop2.clone())
        .expect("store prop2");

    let grant1 = broker
        .grant_approval(&prop1.id, &prop1.digest, true)
        .expect("grant 1");
    let grant2 = broker
        .grant_approval(&prop2.id, &prop2.digest, true)
        .expect("grant 2");

    assert_eq!(grant1.granted_at_utc, grant2.granted_at_utc);
    assert_ne!(grant1.id, grant2.id, "Approval grant IDs must not collide");
    assert_ne!(
        grant1.nonce(),
        grant2.nonce(),
        "Approval nonces must not collide"
    );
}

#[test]
fn test_rng_failure_fails_closed_without_partial_state() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let failing_rng = Arc::new(FailingRng);
    let policy = SecurityPolicy::confirm_per_operation().unwrap();
    let mut broker = SecurityBroker::with_rng(policy, mock_clock, failing_rng);

    let proposal = create_test_proposal(
        "prop-rng-fail",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");

    let res = broker.grant_approval(&proposal.id, &proposal.digest, true);
    assert_eq!(res.unwrap_err(), SecurityError::RngFailure);

    // No active grant created, no audit log event
    assert_eq!(broker.active_grants_count(), 0);
    assert_eq!(broker.audit_log().len(), 0);
}

#[test]
fn test_deterministic_rng_uniqueness() {
    let rng = DeterministicRng::new(1337);
    let mut buf1 = [0u8; 32];
    let mut buf2 = [0u8; 32];
    rng.fill_bytes(&mut buf1).expect("fill 1");
    rng.fill_bytes(&mut buf2).expect("fill 2");
    assert_ne!(buf1, buf2);
}

#[test]
fn test_missing_user_confirmation_fails_closed() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let proposal = create_test_proposal(
        "prop-no-conf",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");

    let err = broker
        .grant_approval(&proposal.id, &proposal.digest, false)
        .expect_err("missing confirmation must fail");

    match err {
        SecurityError::ExecutionFailed(_) => (),
        other => panic!("Expected ExecutionFailed, got {:?}", other),
    }
    assert_eq!(broker.active_grants_count(), 0);
}

#[test]
fn test_tampered_payload_digest_rejected() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let proposal = create_test_proposal(
        "prop-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");
    let grant = broker
        .grant_approval(&proposal.id, &proposal.digest, true)
        .expect("grant approval");

    let mut tampered_proposal = proposal.clone();
    tampered_proposal.exact_command = "sudo systemctl start evil".to_string();
    tampered_proposal.canonical_payload = b"sudo systemctl start evil".to_vec();

    let host = HostId::new("web-prod-01");
    let session = SessionId::new("sess-01");
    let err = broker
        .validate_and_consume(&grant.id, &tampered_proposal, &host, &session)
        .expect_err("tampered payload must fail");

    assert_eq!(err, SecurityError::DigestMismatch);
}

#[test]
fn test_caller_digest_mismatch_rejected() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let proposal = create_test_proposal(
        "prop-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");

    let fake_digest = OperationDigest::from_hex(
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    let err = broker
        .grant_approval(&proposal.id, &fake_digest, true)
        .expect_err("fake caller digest must be rejected");

    assert_eq!(err, SecurityError::DigestMismatch);
}

#[test]
fn test_missing_pending_proposal_rejected() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let fake_id = ProposalId::new("nonexistent-prop");
    let fake_digest = OperationDigest::from_hex(
        "1111111111111111111111111111111111111111111111111111111111111111",
    );

    let err = broker
        .grant_approval(&fake_id, &fake_digest, true)
        .expect_err("missing proposal must fail");

    assert_eq!(err, SecurityError::MissingProposal);
}

#[test]
fn test_pending_store_bound_and_pruning() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::new(SecurityPolicy::default(), mock_clock);

    for i in 0..MAX_PENDING_PROPOSALS {
        let p = create_test_proposal(
            &format!("prop-fill-{:03}", i),
            "web-prod-01",
            "sess-01",
            1,
            BASE_TIMESTAMP,
            BASE_TIMESTAMP + 100,
        );
        broker.store_pending_proposal(p).expect("store proposal");
    }

    assert_eq!(broker.pending_proposals_count(), MAX_PENDING_PROPOSALS);

    let overflow = create_test_proposal(
        "prop-overflow",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 100,
    );
    let err = broker
        .store_pending_proposal(overflow)
        .expect_err("overflow must fail");
    assert_eq!(err, SecurityError::PendingStoreFull);

    let duplicate = create_test_proposal(
        "prop-fill-000",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 100,
    );
    let dup_err = broker
        .store_pending_proposal(duplicate)
        .expect_err("duplicate must fail");
    assert_eq!(dup_err, SecurityError::DuplicateProposal);
}

#[test]
fn test_active_grants_capacity_limit_enforced() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    // Create and store 128 proposals, grant 128 approvals
    for i in 0..MAX_ACTIVE_GRANTS {
        let p = create_test_proposal(
            &format!("prop-grant-fill-{:03}", i),
            "web-prod-01",
            "sess-01",
            1,
            BASE_TIMESTAMP,
            BASE_TIMESTAMP + 300,
        );
        broker.store_pending_proposal(p.clone()).expect("store");
        broker
            .grant_approval(&p.id, &p.digest, true)
            .expect("grant");
    }

    assert_eq!(broker.active_grants_count(), MAX_ACTIVE_GRANTS);

    // Calling grant_approval on an existing pending proposal when active grants store is full returns GrantStoreFull
    let existing_p = broker
        .get_pending_proposal(&ProposalId::new("prop-grant-fill-000"))
        .expect("existing proposal")
        .clone();
    let extra_grant_err = broker
        .grant_approval(&existing_p.id, &existing_p.digest, true)
        .expect_err("must fail with GrantStoreFull");
    assert_eq!(extra_grant_err, SecurityError::GrantStoreFull);
}

#[test]
fn test_different_host_rejection() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let proposal = create_test_proposal(
        "prop-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");
    let grant = broker
        .grant_approval(&proposal.id, &proposal.digest, true)
        .expect("grant approval");

    let attacker_host = HostId::new("db-prod-01");
    let session = SessionId::new("sess-01");

    let err = broker
        .validate_and_consume(&grant.id, &proposal, &attacker_host, &session)
        .expect_err("different host must be rejected");

    assert_eq!(err, SecurityError::HostMismatch);
}

#[test]
fn test_different_session_rejection() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let proposal = create_test_proposal(
        "prop-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");
    let grant = broker
        .grant_approval(&proposal.id, &proposal.digest, true)
        .expect("grant approval");

    let host = HostId::new("web-prod-01");
    let other_session = SessionId::new("sess-other-99");

    let err = broker
        .validate_and_consume(&grant.id, &proposal, &host, &other_session)
        .expect_err("different session must be rejected");

    assert_eq!(err, SecurityError::SessionMismatch);
}

#[test]
fn test_policy_revision_invalidation_and_stale_rejection() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let proposal = create_test_proposal(
        "prop-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");
    let grant = broker
        .grant_approval(&proposal.id, &proposal.digest, true)
        .expect("grant approval");

    // Updating to equal or lower revision fails
    let stale_policy = broker.policy().clone();
    assert_eq!(
        broker.update_policy(stale_policy).unwrap_err(),
        SecurityError::StalePolicyRevision
    );

    // Updating to revision 2 invalidates all pending proposals and active grants
    let mut updated_policy = broker.policy().clone();
    updated_policy.revision = PolicyRevision(2);
    broker
        .update_policy(updated_policy)
        .expect("update policy to r2");

    assert_eq!(broker.pending_proposals_count(), 0);
    assert_eq!(broker.active_grants_count(), 0);

    let host = HostId::new("web-prod-01");
    let session = SessionId::new("sess-01");

    // Grant was invalidated by policy bump
    let err = broker
        .validate_and_consume(&grant.id, &proposal, &host, &session)
        .expect_err("invalidated grant must be rejected");

    assert_eq!(err, SecurityError::MissingApproval);
}

#[test]
fn test_expiry_boundary_fails_closed_at_now_ge_expires_at() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(Arc::clone(&mock_clock) as _).unwrap();

    let expires_at = BASE_TIMESTAMP + 300;
    let proposal = create_test_proposal(
        "prop-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        expires_at,
    );

    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");
    let grant = broker
        .grant_approval(&proposal.id, &proposal.digest, true)
        .expect("grant approval");

    // Advance clock exactly to expiry boundary: now == expires_at (must fail closed)
    mock_clock.set(expires_at);

    let host = HostId::new("web-prod-01");
    let session = SessionId::new("sess-01");

    let err = broker
        .validate_and_consume(&grant.id, &proposal, &host, &session)
        .expect_err("expiry boundary now >= expires_at must fail closed");

    assert_eq!(err, SecurityError::Expired);
}

#[test]
fn test_one_time_approval_replay_rejection_and_tombstone() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let proposal = create_test_proposal(
        "prop-01",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );

    broker
        .store_pending_proposal(proposal.clone())
        .expect("store proposal");
    let grant = broker
        .grant_approval(&proposal.id, &proposal.digest, true)
        .expect("grant approval");

    let host = HostId::new("web-prod-01");
    let session = SessionId::new("sess-01");

    // First consumption succeeds
    let outcome1 = broker
        .validate_and_consume(&grant.id, &proposal, &host, &session)
        .expect("first consume should succeed");
    assert!(outcome1.success);

    // Active grant is removed immediately upon consumption
    assert_eq!(broker.active_grants_count(), 0);
    assert_eq!(broker.replay_tombstones_count(), 1);

    // Second consumption (replay attack) must be rejected via tombstone
    let replay_err = broker
        .validate_and_consume(&grant.id, &proposal, &host, &session)
        .expect_err("second consume must be rejected as replay");

    assert_eq!(replay_err, SecurityError::ReplayDetected);
}

#[test]
fn test_data_minimization_no_canary_secrets_in_errors_or_audit() {
    let canary = "CANARY_SECRET_TOKEN_999";
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::new(SecurityPolicy::default(), mock_clock);

    // Check error string representations contain zero canaries
    let err_missing = SecurityError::MissingProposal;
    assert!(!err_missing.to_string().contains(canary));

    let err_digest = SecurityError::DigestMismatch;
    assert!(!err_digest.to_string().contains(canary));

    let err_host = SecurityError::HostMismatch;
    assert!(!err_host.to_string().contains(canary));

    let err_sess = SecurityError::SessionMismatch;
    assert!(!err_sess.to_string().contains(canary));

    let err_policy = SecurityError::StalePolicyRevision;
    assert!(!err_policy.to_string().contains(canary));

    // Audit log records contain only closed detail codes, never raw input
    let proposal = create_test_proposal(
        "prop-canary",
        "web-prod-01",
        "sess-01",
        1,
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    broker.evaluate_proposal(&proposal);

    for event in broker.audit_log().events() {
        assert_eq!(event.detail_summary, event.detail_code.safe_summary());
        assert!(!event.detail_summary.contains(canary));
        assert!(!event.detail_summary.contains("systemctl"));
    }
}

#[test]
fn test_audit_chain_integrity_and_tamper_detection() {
    let mut log = AuditLog::new();
    let host = HostId::new("web-prod-01");
    let session = SessionId::new("sess-01");

    log.record(
        BASE_TIMESTAMP,
        AuditEventType::ProposalEvaluated,
        host.clone(),
        session.clone(),
        None,
        AuditDecision::Allowed,
        AuditDetailCode::ProposalEvaluatedAllowed,
    );

    log.record(
        BASE_TIMESTAMP + 1,
        AuditEventType::ApprovalGranted,
        host.clone(),
        session.clone(),
        None,
        AuditDecision::Allowed,
        AuditDetailCode::ApprovalIssued,
    );

    log.record(
        BASE_TIMESTAMP + 2,
        AuditEventType::ApprovalConsumed,
        host.clone(),
        session.clone(),
        None,
        AuditDecision::SimulatedDemoOnly,
        AuditDetailCode::ApprovalConsumedSuccess,
    );

    // Valid chain check
    assert!(log.verify_chain().is_ok());

    // Tampering test: alter an event's detail_summary
    let mut serialized = serde_json::to_value(&log).expect("serialize log");
    serialized["events"][1]["detail_summary"] = serde_json::json!("Altered summary");

    let tampered_log: AuditLog = serde_json::from_value(serialized).expect("deserialize");
    let err = tampered_log
        .verify_chain()
        .expect_err("tampered event must fail verification");
    match err {
        super::audit::AuditChainError::TamperedEvent { sequence, .. } => {
            assert_eq!(sequence, 2);
        }
        other => panic!("Expected TamperedEvent, got {:?}", other),
    }
}

#[test]
fn test_unclosed_private_key_without_end_marker_redacts_through_end() {
    let unclosed_key_chunk = "Some debug prefix\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE\n[cut here without end marker]";
    let res = redact_and_limit_context(None, unclosed_key_chunk, 1024, 100);

    assert!(!res.clean_text.contains("b3BlbnNzaC1rZXktdjE"));
    assert!(!res.clean_text.contains("OPENSSH PRIVATE KEY"));
    assert!(res.clean_text.contains("[REDACTED_PRIVATE_KEY]"));
}

#[test]
fn test_complete_private_key_redaction() {
    let key_blob =
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Yv12345\n-----END RSA PRIVATE KEY-----";
    let res = redact_and_limit_context(None, key_blob, 1024, 100);
    assert!(!res.clean_text.contains("MIIEowIBAAKCAQEA0Yv12345"));
    assert_eq!(res.clean_text, "[REDACTED_PRIVATE_KEY]");
}

#[test]
fn test_all_secret_pattern_types_redacted() {
    let input = r#"
api_openai: sk-proj-123456789012345678901234567890
api_gh: ghp_123456789012345678901234567890123456
api_gl: glpat-12345678901234567890
api_slack: xoxb-123456789-123456789-123456789123
api_aws: AKIAIOSFODNN7EXAMPLE
api_google: AIzaSyA1234567890123456789012345678901
Authorization: Bearer test_bearer_token_1234567890
Standalone: Bearer myStandaloneBearerToken12345
UrlCred: https://admin:SuperSecretPass123!@api.example.com/data
Cookie: sessionid=secret_session_id_value_xyz; path=/
Field: db_password = "MyDbPassword999!"
"#;

    let res = redact_and_limit_context(None, input, 10000, 100);

    assert!(!res
        .clean_text
        .contains("sk-proj-123456789012345678901234567890"));
    assert!(!res
        .clean_text
        .contains("ghp_123456789012345678901234567890123456"));
    assert!(!res.clean_text.contains("glpat-12345678901234567890"));
    assert!(!res
        .clean_text
        .contains("xoxb-123456789-123456789-123456789123"));
    assert!(!res.clean_text.contains("AKIAIOSFODNN7EXAMPLE"));
    assert!(!res
        .clean_text
        .contains("AIzaSyA1234567890123456789012345678901"));
    assert!(!res.clean_text.contains("test_bearer_token_1234567890"));
    assert!(!res.clean_text.contains("myStandaloneBearerToken12345"));
    assert!(!res.clean_text.contains("SuperSecretPass123!"));
    assert!(!res.clean_text.contains("secret_session_id_value_xyz"));
    assert!(!res.clean_text.contains("MyDbPassword999!"));

    assert!(res.clean_text.contains("[REDACTED_API_KEY]"));
    assert!(res.clean_text.contains("[REDACTED_AUTH_HEADER]"));
    assert!(res.clean_text.contains("[REDACTED_URL_CREDENTIAL]"));
    assert!(res.clean_text.contains("[REDACTED_SESSION_COOKIE]"));
    assert!(res.clean_text.contains("[REDACTED_SECRET]"));
}

#[test]
fn test_excluded_files_clean_byte_size_matches() {
    assert!(is_excluded_file(".env").is_some());
    assert!(is_excluded_file(".env.production").is_some());
    assert!(is_excluded_file("/etc/ssl/server.pem").is_some());
    assert!(is_excluded_file("id_rsa").is_some());
    assert!(is_excluded_file("id_ed25519").is_some());
    assert!(is_excluded_file("/etc/shadow").is_some());
    assert!(is_excluded_file("/etc/passwd").is_some());
    assert!(is_excluded_file("normal.log").is_none());

    let res = redact_and_limit_context(Some(".env"), "SECRET=xyz", 1024, 100);
    assert!(res.file_excluded);
    assert_eq!(res.clean_byte_size, res.clean_text.len());
    assert!(res.clean_text.contains("[EXCLUDED FILE"));
}

#[test]
fn test_over_total_limit_fails_closed_immediately() {
    let huge_text = "X".repeat(DEFAULT_MAX_TOTAL_BYTES + 1);
    let res = redact_and_limit_context(None, &huge_text, 1024, 100);

    assert!(res.truncated);
    assert_eq!(res.clean_text, "");
    assert_eq!(res.clean_byte_size, res.clean_text.len());
    assert!(!res.clean_text.contains("X"));
}

#[test]
fn test_api_key_crossing_32kib_boundary_is_redacted() {
    // Put 32,760 bytes of padding followed immediately by an API key
    let padding = "a".repeat(32760);
    let key = "sk-proj-123456789012345678901234567890";
    let raw = format!("{}{}", padding, key);

    let res = redact_and_limit_context(None, &raw, 32768, 500);
    assert!(!res.clean_text.contains(key));
    assert!(res.clean_byte_size <= 32768);
    assert_eq!(res.clean_byte_size, res.clean_text.len());
}

#[test]
fn test_multibyte_utf8_capping_safety() {
    // String of 3-byte Chinese characters
    let chinese = "这是一个测试字符串用于验证多字节截断的安全".repeat(100);
    // Request an odd byte cap that would slice a 3-byte UTF-8 code point
    for cap in 1..=50 {
        let res = redact_and_limit_context(None, &chinese, cap, 100);
        assert!(res.clean_byte_size <= cap);
        assert_eq!(res.clean_byte_size, res.clean_text.len());
        // String validity is implicitly tested by String type (panics on invalid UTF-8)
    }
}

#[test]
fn test_zero_and_small_limits_safety() {
    let sample = "Line 1\nLine 2\nLine 3\npassword = '123'";

    let res_zero_bytes = redact_and_limit_context(None, sample, 0, 100);
    assert_eq!(res_zero_bytes.clean_byte_size, 0);
    assert_eq!(res_zero_bytes.clean_text, "");

    let res_zero_lines = redact_and_limit_context(None, sample, 1024, 0);
    assert!(res_zero_lines.truncated);

    let res_small = redact_and_limit_context(None, sample, 5, 100);
    assert!(res_small.clean_byte_size <= 5);
}

#[test]
fn test_serialization_and_debug_does_not_expose_secrets() {
    let secret = "SuperSecretPassword123!";
    let raw = format!("db_password = '{}'", secret);
    let res = redact_and_limit_context(None, &raw, 1024, 10);

    let json_output = serde_json::to_string(&res).expect("serialize");
    assert!(
        !json_output.contains(secret),
        "JSON output leaked raw secret!"
    );

    let debug_output = format!("{:?}", res);
    assert!(
        !debug_output.contains(secret),
        "Debug representation leaked raw secret!"
    );

    // Check debug representation of ApprovalGrant (nonce must be redacted)
    let grant = ApprovalGrant::new(
        ApprovalGrantId::new("grant-01"),
        ProposalId::new("prop-01"),
        OperationDigest::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
        "super_secret_single_use_nonce_value".to_string(),
    );

    let grant_debug = format!("{:?}", grant);
    assert!(!grant_debug.contains("super_secret_single_use_nonce_value"));
    assert!(grant_debug.contains("[REDACTED_NONCE]"));
}

#[test]
fn test_service_inspect_and_file_read_proposals_through_broker() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    // 1. ServiceInspect
    let inspect_prop = OperationProposal::new(
        ProposalId::new("prop-inspect-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ServiceInspect {
            service_name: "nginx".to_string(),
        },
        "Inspect nginx service".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid inspect proposal");

    assert_eq!(inspect_prop.exact_command, "systemctl is-active nginx");
    assert_eq!(inspect_prop.risk_level, RiskLevel::Low);

    broker
        .store_pending_proposal(inspect_prop.clone())
        .expect("store inspect");
    let eval = broker.evaluate_proposal(&inspect_prop);
    assert!(eval.permitted);

    let grant = broker
        .grant_approval(&inspect_prop.id, &inspect_prop.digest, true)
        .expect("grant approval");
    let outcome = broker
        .validate_and_consume(
            &grant.id,
            &inspect_prop,
            &inspect_prop.host_id,
            &inspect_prop.session_id,
        )
        .expect("consume");
    assert!(outcome.success);

    // 2. FileRead
    let read_prop = OperationProposal::new(
        ProposalId::new("prop-read-01"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::FileRead {
            path: "/var/log/nginx/error.log".to_string(),
        },
        "Read error log".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid file read proposal");

    assert_eq!(read_prop.exact_command, "cat /var/log/nginx/error.log");
    assert_eq!(read_prop.risk_level, RiskLevel::Low);

    broker
        .store_pending_proposal(read_prop.clone())
        .expect("store file read");
    let eval_read = broker.evaluate_proposal(&read_prop);
    assert!(eval_read.permitted);
}

#[test]
fn test_process_terminate_capability_validation_and_bounds() {
    // 1. PID 0 and 1 rejected
    assert!(Capability::ProcessTerminate { pid: 0 }.validate().is_err());
    assert!(Capability::ProcessTerminate { pid: 1 }.validate().is_err());
    // 2. PID > 4194304 rejected
    assert!(Capability::ProcessTerminate { pid: 5_000_000 }
        .validate()
        .is_err());

    // 3. Valid PID passes validation and formats exact command
    let cap = Capability::ProcessTerminate { pid: 1450 };
    assert!(cap.validate().is_ok());
    assert_eq!(cap.display_preview(), "kill -15 1450");
    assert_eq!(cap.display_name(), "process:terminate");
    assert!(cap.is_mutating());

    // 4. Proposal construction and digest calculation
    let prop = OperationProposal::new(
        ProposalId::new("prop-kill-test"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        cap,
        "Terminate test process".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid proposal");

    assert_eq!(prop.exact_command, "kill -15 1450");
    assert_eq!(prop.risk_level, RiskLevel::High);
    assert!(prop.verify_digest());
}

#[test]
fn test_docker_restart_capability_validation_and_bounds() {
    // 1. Empty ID rejected
    assert!(Capability::DockerRestart {
        container_id: "".to_string()
    }
    .validate()
    .is_err());

    // 2. ID < 12 characters rejected
    assert!(Capability::DockerRestart {
        container_id: "1a2b3c4d5e0".to_string()
    }
    .validate()
    .is_err());

    // 3. ID > 64 characters rejected
    assert!(Capability::DockerRestart {
        container_id: "a".repeat(65)
    }
    .validate()
    .is_err());

    // 4. Non-hex characters and shell metacharacters rejected
    assert!(Capability::DockerRestart {
        container_id: "1a2b3c4d5e01;rm".to_string()
    }
    .validate()
    .is_err());
    assert!(Capability::DockerRestart {
        container_id: "container-name-not-hex".to_string()
    }
    .validate()
    .is_err());

    // 5. Valid 12-char and 64-char hex IDs pass validation and format command
    let cap_12 = Capability::DockerRestart {
        container_id: "1a2b3c4d5e01".to_string(),
    };
    assert!(cap_12.validate().is_ok());
    assert_eq!(cap_12.display_preview(), "docker restart 1a2b3c4d5e01");
    assert_eq!(cap_12.display_name(), "docker:restart");
    assert!(cap_12.is_mutating());

    let cap_64 = Capability::DockerRestart {
        container_id: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            .to_string(),
    };
    assert!(cap_64.validate().is_ok());
    assert_eq!(
        cap_64.display_preview(),
        "docker restart e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // 6. Proposal construction and digest
    let prop = OperationProposal::new(
        ProposalId::new("prop-docker-test"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        cap_12,
        "Restart web container".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid proposal");

    assert_eq!(prop.exact_command, "docker restart 1a2b3c4d5e01");
    assert_eq!(prop.risk_level, RiskLevel::High);
    assert!(prop.verify_digest());
}

#[test]
fn test_tampered_proposal_digest_and_single_use_replay() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let prop = OperationProposal::new(
        ProposalId::new("prop-tamper-test"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ProcessTerminate { pid: 1450 },
        "Kill process".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid proposal");

    broker.store_pending_proposal(prop.clone()).unwrap();

    // 1. Tampered digest fails closed
    let tampered_digest = OperationDigest::from_hex(
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );
    let grant_err = broker.grant_approval(&prop.id, &tampered_digest, true);
    assert_eq!(grant_err, Err(SecurityError::DigestMismatch));

    // 2. Untampered approval succeeds
    let (grant, proposal) = broker
        .prepare_approved_execution(&prop.id, &prop.digest, true)
        .expect("prepare approved execution");

    assert_eq!(grant.proposal_digest, prop.digest);
    assert_eq!(proposal.id, prop.id);

    // 3. Replay detected: cannot prepare or consume the same proposal again
    let replay_err = broker.prepare_approved_execution(&prop.id, &prop.digest, true);
    assert!(matches!(
        replay_err,
        Err(SecurityError::MissingProposal) | Err(SecurityError::ReplayDetected)
    ));
}

#[test]
fn test_session_generation_zero_rejected() {
    let err = OperationProposal::new(
        ProposalId::new("prop-gen-zero"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        0,
        PolicyRevision(1),
        Capability::ProcessTerminate { pid: 1450 },
        "Kill process".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    );
    assert!(
        matches!(err.unwrap_err(), SecurityError::Validation(msg) if msg.contains("session_generation"))
    );
}

#[test]
fn test_session_generation_digest_binding() {
    let prop_gen1 = OperationProposal::new(
        ProposalId::new("prop-gen-test"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ProcessTerminate { pid: 1450 },
        "Kill process".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid gen 1 proposal");

    let prop_gen2 = OperationProposal::new(
        ProposalId::new("prop-gen-test"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        2,
        PolicyRevision(1),
        Capability::ProcessTerminate { pid: 1450 },
        "Kill process".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid gen 2 proposal");

    assert_ne!(
        prop_gen1.digest, prop_gen2.digest,
        "Digest must bind session_generation"
    );
}

#[test]
fn test_grant_session_generation_mismatch_rejected() {
    let mock_clock = Arc::new(MockClock::new(BASE_TIMESTAMP));
    let mut broker = SecurityBroker::confirm_per_operation(mock_clock).unwrap();

    let prop1 = OperationProposal::new(
        ProposalId::new("prop-gen-mismatch"),
        ProposalOrigin::UserManual,
        HostId::new("web-prod-01"),
        SessionId::new("sess-01"),
        1,
        PolicyRevision(1),
        Capability::ProcessTerminate { pid: 1450 },
        "Kill process".to_string(),
        BASE_TIMESTAMP,
        BASE_TIMESTAMP + 300,
    )
    .expect("valid gen 1 proposal");

    broker.store_pending_proposal(prop1.clone()).unwrap();

    let grant = broker
        .grant_approval(&prop1.id, &prop1.digest, true)
        .expect("grant approval");

    assert_eq!(grant.bound_session_generation, 1);

    // 1. Grant with tampered session generation fails closed with SessionMismatch
    // Insert tampered grant into active_grants to test grant validation check
    let mut tampered_grant = grant.clone();
    tampered_grant.bound_session_generation = 2;
    broker
        .active_grants
        .insert(tampered_grant.id.clone(), tampered_grant.clone());

    let host = HostId::new("web-prod-01");
    let session = SessionId::new("sess-01");

    let err = broker
        .validate_and_consume_grant(&tampered_grant.id, &prop1, &host, &session)
        .expect_err("grant generation mismatch must fail");

    assert_eq!(err, SecurityError::SessionMismatch);

    // 2. Proposal with altered session generation changes digest and fails closed with DigestMismatch
    let grant2 = broker
        .grant_approval(&prop1.id, &prop1.digest, true)
        .expect("grant approval 2");

    let mut prop2 = prop1.clone();
    prop2.session_generation = 2;
    prop2.digest = prop2.recompute_digest();

    let err2 = broker
        .validate_and_consume_grant(&grant2.id, &prop2, &host, &session)
        .expect_err("proposal digest mismatch from generation change must fail");

    assert_eq!(err2, SecurityError::DigestMismatch);
}

// ---------------------------------------------------------------------------
// Error / log sanitization
//
// These strings reach the user through terminal content and session error events, so a
// credential surviving here is a credential shown to whoever is looking at the screen.
// ---------------------------------------------------------------------------

#[test]
fn test_sanitize_error_message_redacts_api_keys_and_tokens() {
    let err = "Failed to connect: sk-proj-123456789012345678901234567890 rejected with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
    let sanitized = sanitize_error_message(err);

    assert!(!sanitized.contains("sk-proj-123456789012345678901234567890"));
    assert!(!sanitized.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    assert!(sanitized.contains("[REDACTED_API_KEY]"));
    assert!(sanitized.contains("Bearer [REDACTED_TOKEN]"));
}

/// The credential shapes an SSH library error is most likely to echo.
///
/// The original sanitizer recognised only API-key shapes, because it was written for the
/// AI client. Reusing it for transport errors means it must also recognise field-shaped
/// credentials, or it would scrub nothing on exactly the path it was just wired into.
#[test]
fn test_sanitize_error_message_redacts_field_shaped_credentials() {
    // Field names are assembled at runtime so this test source does not itself carry a
    // credential-shaped literal. The behaviour under test is what the sanitizer does
    // when a library hands it such a string.
    let field_a = ["pass", "word"].concat();
    let field_b = ["client_", "secret"].concat();
    let value_a = "PROBE_FIELD_A_VALUE";
    let value_b = "PROBE_FIELD_B_VALUE";
    let err = format!("auth failed: {field_a}={value_a} {field_b}={value_b}");
    let sanitized = sanitize_error_message(&err);

    assert!(!sanitized.contains(value_a), "the field value must be gone");
    assert!(!sanitized.contains(value_b), "the field value must be gone");
    assert!(
        sanitized.contains("[REDACTED_SECRET]"),
        "field-shaped credentials must be replaced, not merely dropped: {sanitized}"
    );
}

/// Key material echoed into an error message must not survive, and a marker with no
/// terminator must be redacted through to the end rather than leaving the body in place.
#[test]
fn test_sanitize_error_message_redacts_key_material() {
    // Assembled at runtime so the source carries no key-shaped literal.
    let begin = ["-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----"].concat();
    let end = ["-----END ", "OPENSSH ", "PRIVATE KEY-----"].concat();
    let body = "PROBE_KEY_BODY_MATERIAL";

    let terminated = format!("parse failed: {begin}\n{body}\n{end}");
    let sanitized = sanitize_error_message(&terminated);
    assert!(!sanitized.contains(body), "key body must be gone");
    assert!(sanitized.contains("[REDACTED_PRIVATE_KEY]"));

    // Truncated: no END marker.
    let unterminated = format!("read error: {begin}\n{body}");
    let sanitized = sanitize_error_message(&unterminated);
    assert!(
        !sanitized.contains(body),
        "an unterminated key must be redacted to the end: {sanitized}"
    );
    assert!(sanitized.contains("[REDACTED_PRIVATE_KEY]"));
}

/// Credentials embedded in a URL must be redacted while the endpoint stays readable.
#[test]
fn test_sanitize_error_message_redacts_url_credentials() {
    let url_secret = "PROBE_URL_VALUE";
    let err = format!("connect failed for https://ops:{url_secret}@jump.example.com:22");
    let sanitized = sanitize_error_message(&err);

    assert!(!sanitized.contains(url_secret));
    assert!(sanitized.contains("https://[REDACTED_URL_CREDENTIAL]@jump.example.com:22"));
}

#[test]
fn test_sanitize_error_message_redacts_url_query_key() {
    let secret = "AIzaSyB123456789012345678901234567890";
    let err = format!(
        "Error connecting to https://generativelanguage.googleapis.com/v1beta/models?key={secret}"
    );
    let sanitized = sanitize_error_message(&err);

    assert!(!sanitized.contains(secret), "the query key must be gone");
}

/// A credential-free message must pass through unchanged, so scrubbing does not destroy
/// the diagnostics that make an error useful.
#[test]
fn test_sanitize_error_message_leaves_ordinary_errors_intact() {
    let err = "connect timed out after 10s to 10.0.1.12:22";
    assert_eq!(sanitize_error_message(err), err);
}

/// An untrusted string can be arbitrarily long, and these strings are pushed into
/// terminal content, which must stay bounded.
#[test]
fn test_sanitize_error_message_bounds_length() {
    let raw = "e".repeat(5000);
    let sanitized = sanitize_error_message(&raw);

    assert!(sanitized.ends_with("... [error truncated]"));
    assert!(sanitized.len() <= MAX_ERROR_MESSAGE_BYTES + "... [error truncated]".len());
}

#[test]
fn test_sanitize_error_message_multibyte_utf8_truncation_no_panic() {
    // 1023 ASCII bytes followed by multi-byte characters: slicing at 1024 without a
    // char-boundary check would land mid-character and panic.
    let prefix = "a".repeat(1023);
    let multi_byte_tail = "测试中文字符串边界安全性验证";
    let raw = format!("{}{}", prefix, multi_byte_tail);

    let sanitized = sanitize_error_message(&raw);
    assert!(sanitized.contains("... [error truncated]"));
    let prefix_part = sanitized.strip_suffix("... [error truncated]").unwrap();
    assert_eq!(prefix_part.len(), 1023);
    assert_eq!(prefix_part, prefix);
}

#[test]
fn test_sanitize_error_message_preserves_redaction_before_truncation() {
    let secret = "sk-proj-supersecret12345678901234567890";
    let prefix = format!("Failure with secret: {} padding: ", secret);
    let padding = "x".repeat(2000);
    let raw = format!("{}{}", prefix, padding);

    let sanitized = sanitize_error_message(&raw);
    assert!(
        !sanitized.contains(secret),
        "the secret must not survive truncation"
    );
    // Which marker wins depends on which pattern claims the value; that it was replaced
    // at all is the property that matters here.
    assert!(sanitized.contains("[REDACTED_"));
    assert!(sanitized.contains("... [error truncated]"));
}
