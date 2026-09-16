//! Abstract executor interface for remote operations.
//!
//! Invariant: In Phase 1, there is NO production executor, NO process spawning,
//! NO SSH connection, and NO network activity.
//! The broker evaluates and binds approvals in total isolation.

use crate::security::approval::ApprovalGrant;
use crate::security::proposal::OperationProposal;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOutcome {
    pub success: bool,
    pub status_code: i32,
    pub output_summary: String,
    pub demo_only: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExecutionError {
    #[error("No production executor attached in Phase 1 (broker-only test environment)")]
    NoExecutorAttached,
    #[error("Operation execution rejected: {0}")]
    Rejected(String),
}

/// Abstract executor trait for operations.
pub trait OperationExecutor: Send + Sync {
    fn execute(
        &self,
        approval: &ApprovalGrant,
        proposal: &OperationProposal,
    ) -> Result<ExecutionOutcome, ExecutionError>;
}

/// Safe demo executor for Phase 1.
/// Strictly returns a demo-approved status without executing any process or contacting any network.
#[derive(Debug, Default, Clone)]
pub struct DemoNoopExecutor;

impl OperationExecutor for DemoNoopExecutor {
    fn execute(
        &self,
        approval: &ApprovalGrant,
        proposal: &OperationProposal,
    ) -> Result<ExecutionOutcome, ExecutionError> {
        // Assert invariants: approval must be valid and bound to proposal
        if approval.proposal_digest != proposal.digest {
            return Err(ExecutionError::Rejected(
                "Approval digest does not match proposal".to_string(),
            ));
        }

        Ok(ExecutionOutcome {
            success: true,
            status_code: 0,
            output_summary: "approved for demo only / no executor attached".to_string(),
            demo_only: true,
        })
    }
}
