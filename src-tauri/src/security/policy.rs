//! Deny-by-default security policy engine.

use crate::security::broker::SecurityError;
use crate::security::capability::Capability;
use crate::security::ids::PolicyRevision;
use crate::security::proposal::OperationProposal;
use crate::security::risk::RiskLevel;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ExecutionMode {
    /// Suggestion only: AI suggestions are formatted for inspection.
    /// No execution can take place; this is the enforced default in Phase 1.
    #[default]
    SuggestOnly,
    /// Explicit human confirmation required for each operation (Phase 4).
    ConfirmPerOperation,
    /// Prohibited in Phase 1; automated execution of verified read-only operations.
    AutoExecuteReadOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPolicy {
    pub revision: PolicyRevision,
    pub mode: ExecutionMode,
    pub allowed_capabilities: HashSet<String>,
    pub max_proposal_validity_secs: i64,
    pub require_human_confirmation: bool,
    pub allow_cross_host_operations: bool,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        let mut allowed = HashSet::new();
        allowed.insert("service:inspect".to_string());
        allowed.insert("service:control".to_string());
        allowed.insert("file:read".to_string());
        allowed.insert("process:terminate".to_string());
        allowed.insert("docker:restart".to_string());
        allowed.insert("sftp:create_file".to_string());
        allowed.insert("sftp:create_dir".to_string());
        allowed.insert("sftp:rename".to_string());
        allowed.insert("sftp:delete".to_string());
        allowed.insert("sftp:write_text".to_string());
        allowed.insert("sftp:upload".to_string());

        Self {
            revision: PolicyRevision(1),
            mode: ExecutionMode::SuggestOnly,
            allowed_capabilities: allowed,
            max_proposal_validity_secs: 300,
            require_human_confirmation: true,
            allow_cross_host_operations: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyEvaluation {
    pub permitted: bool,
    pub mode: ExecutionMode,
    pub requires_user_confirmation: bool,
    pub risk_level: RiskLevel,
    pub reason: String,
    pub deny_reason: Option<String>,
}

impl SecurityPolicy {
    /// Validates safe bounds of the security policy itself.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.revision.0 == 0 {
            return Err(SecurityError::Validation(
                "Policy revision must be greater than zero".into(),
            ));
        }
        if self.max_proposal_validity_secs <= 0 || self.max_proposal_validity_secs > 86400 {
            return Err(SecurityError::Validation(
                "Policy max_proposal_validity_secs must be between 1 and 86400 seconds".into(),
            ));
        }
        for cap in &self.allowed_capabilities {
            if cap.trim().is_empty() || cap == "shell:execute" || cap == "unknown" {
                return Err(SecurityError::Validation(
                    "Security policy contains prohibited or invalid capability".into(),
                ));
            }
        }
        if self.mode == ExecutionMode::ConfirmPerOperation && !self.require_human_confirmation {
            return Err(SecurityError::Validation(
                "ConfirmPerOperation mode requires require_human_confirmation to be true".into(),
            ));
        }
        Ok(())
    }

    /// Constructs the fail-closed default SuggestOnly policy.
    pub fn suggest_only() -> Self {
        Self::default()
    }

    /// Constructs a validated policy requiring human confirmation per operation.
    pub fn confirm_per_operation() -> Result<Self, SecurityError> {
        let policy = Self {
            mode: ExecutionMode::ConfirmPerOperation,
            require_human_confirmation: true,
            ..Self::default()
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Constructs a validated security policy opting into an additional typed capability.
    /// Fails closed if the capability is empty, prohibited ("shell:execute"), or unknown.
    pub fn with_opted_in_capability(mut self, capability: &str) -> Result<Self, SecurityError> {
        let trimmed = capability.trim();
        if trimmed.is_empty() || trimmed == "shell:execute" || trimmed == "unknown" {
            return Err(SecurityError::Validation(
                "Security policy contains prohibited or invalid capability".into(),
            ));
        }
        self.allowed_capabilities.insert(trimmed.to_string());
        self.validate()?;
        Ok(self)
    }

    /// Replaces the allowed capabilities set with safe validation.
    pub fn with_allowed_capabilities(
        mut self,
        capabilities: HashSet<String>,
    ) -> Result<Self, SecurityError> {
        self.allowed_capabilities = capabilities;
        self.validate()?;
        Ok(self)
    }

    /// Evaluates an operation proposal according to the deny-by-default security policy.
    pub fn evaluate(
        &self,
        proposal: &OperationProposal,
        current_time_utc: i64,
    ) -> PolicyEvaluation {
        // 0. Explicit proposal validation (fails closed)
        if let Err(err) = proposal.validate() {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: RiskLevel::Critical,
                reason: "Proposal validation failed".to_string(),
                deny_reason: Some(format!("Proposal validation failed: {}", err)),
            };
        }

        // 1. Check expiration (fails closed at now >= expires_at_utc)
        if proposal.is_expired(current_time_utc) {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: proposal.risk_level,
                reason: "Operation proposal has expired".to_string(),
                deny_reason: Some("Proposal expired".to_string()),
            };
        }

        // 2. Enforce active policy's tighter max_proposal_validity_secs
        let proposal_window = proposal.expires_at_utc - proposal.created_at_utc;
        if proposal_window > self.max_proposal_validity_secs {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: proposal.risk_level,
                reason: "Proposal validity window exceeds maximum allowed by active policy"
                    .to_string(),
                deny_reason: Some(format!(
                    "Proposal validity window exceeds active policy maximum ({}s)",
                    self.max_proposal_validity_secs
                )),
            };
        }

        // 3. Reject negative validity windows
        if proposal.expires_at_utc <= proposal.created_at_utc {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: RiskLevel::Critical,
                reason: "Invalid proposal timestamp: created_at must precede expires_at"
                    .to_string(),
                deny_reason: Some("Malformed timestamps".to_string()),
            };
        }

        // 4. Check proposal integrity
        if !proposal.verify_digest() {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: proposal.risk_level,
                reason: "Proposal digest mismatch: payload tampering detected".to_string(),
                deny_reason: Some("Digest mismatch / payload tampering".to_string()),
            };
        }

        // 5. Check policy revision match
        if proposal.policy_revision != self.revision {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: proposal.risk_level,
                reason: "Policy revision mismatch: proposal revision does not match active policy"
                    .to_string(),
                deny_reason: Some("Stale policy revision".to_string()),
            };
        }

        // 6. Generic shell strings remain High/Critical and are strictly denied by Phase 1 default
        if proposal.capability.is_generic_shell() {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: proposal.risk_level,
                reason: "Generic shell command execution is strictly prohibited by security policy"
                    .to_string(),
                deny_reason: Some("Generic shell command prohibited".to_string()),
            };
        }

        // 7. File write capability is prohibited by default policy unless explicitly opted in
        if matches!(proposal.capability, Capability::FileWrite { .. })
            && !self.allowed_capabilities.contains("file:write")
        {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: proposal.risk_level,
                reason: "File write capability is prohibited by default security policy"
                    .to_string(),
                deny_reason: Some("File write capability prohibited".to_string()),
            };
        }

        // 8. Check capability whitelist
        let cap_name = proposal.capability.display_name();
        if !self.allowed_capabilities.contains(cap_name)
            || matches!(proposal.capability, Capability::Unknown { .. })
        {
            return PolicyEvaluation {
                permitted: false,
                mode: self.mode,
                requires_user_confirmation: true,
                risk_level: RiskLevel::Critical,
                reason: "Capability is not permitted by security policy".to_string(),
                deny_reason: Some("Capability not permitted".to_string()),
            };
        }

        // 9. Check execution mode constraints
        match self.mode {
            ExecutionMode::SuggestOnly => {
                // In SuggestOnly mode, execution is prohibited; permitted must be false.
                PolicyEvaluation {
                    permitted: false,
                    mode: ExecutionMode::SuggestOnly,
                    requires_user_confirmation: true,
                    risk_level: proposal.risk_level,
                    reason: "Policy mode is 'SuggestOnly': live execution is strictly prohibited"
                        .to_string(),
                    deny_reason: Some("SuggestOnly mode prohibits live execution".to_string()),
                }
            }
            ExecutionMode::ConfirmPerOperation => PolicyEvaluation {
                permitted: true,
                mode: ExecutionMode::ConfirmPerOperation,
                requires_user_confirmation: true,
                risk_level: proposal.risk_level,
                reason: "Operation permitted pending explicit user confirmation".to_string(),
                deny_reason: None,
            },
            ExecutionMode::AutoExecuteReadOnly => {
                if proposal.risk_level.is_auto_approvable() && !proposal.capability.is_mutating() {
                    PolicyEvaluation {
                        permitted: true,
                        mode: ExecutionMode::AutoExecuteReadOnly,
                        requires_user_confirmation: false,
                        risk_level: proposal.risk_level,
                        reason: "Read-only operation permitted for automated execution".to_string(),
                        deny_reason: None,
                    }
                } else {
                    PolicyEvaluation {
                        permitted: false,
                        mode: ExecutionMode::AutoExecuteReadOnly,
                        requires_user_confirmation: true,
                        risk_level: proposal.risk_level,
                        reason: "Non-read-only operation cannot be auto-executed".to_string(),
                        deny_reason: Some(
                            "Auto-execution restricted to low-risk read-only actions".to_string(),
                        ),
                    }
                }
            }
        }
    }
}
