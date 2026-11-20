//! AI assistant and diagnostic advisor data models.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecklistItem {
    pub text: String,
    pub completed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposedOperationCard {
    #[serde(alias = "proposalId")]
    pub proposal_id: String,
    pub digest: String,
    #[serde(alias = "hostId")]
    pub host_id: String,
    pub capability: String,
    pub command: String,
    pub summary: String,
    pub risk: String,
    #[serde(alias = "requiresConfirmation")]
    pub requires_confirmation: bool,
    #[serde(alias = "expiresAtUtc")]
    pub expires_at_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiChatMessage {
    pub id: String,
    pub role: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checklist: Option<Vec<ChecklistItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", alias = "proposedOperation")]
    pub proposed_operation: Option<ProposedOperationCard>,
    #[serde(alias = "createdAtUtc")]
    pub created_at_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextSnippet {
    pub title: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiChatRequest {
    pub prompt: String,
    #[serde(alias = "hostId")]
    pub host_id: Option<String>,
    #[serde(alias = "sessionId")]
    pub session_id: Option<String>,
    #[serde(alias = "includeTerminalBuffer")]
    pub include_terminal_buffer: bool,
    #[serde(alias = "includeNginxLog")]
    pub include_nginx_log: bool,
    #[serde(alias = "customContext")]
    pub custom_context: Vec<ContextSnippet>,
    #[serde(default, alias = "isDemo")]
    pub is_demo: bool,
    #[serde(default, alias = "providerId")]
    pub provider_id: Option<String>,
    #[serde(default, alias = "requestId")]
    pub request_id: Option<String>,
    #[serde(default, alias = "conversationId")]
    pub conversation_id: Option<String>,
    #[serde(default, alias = "logSnapshotId")]
    pub log_snapshot_id: Option<String>,
    #[serde(default, alias = "logApprovalToken")]
    pub log_approval_token: Option<String>,
}
