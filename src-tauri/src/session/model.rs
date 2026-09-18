//! Session and terminal data models.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Disconnected,
    Connecting,
    Connected,
    /// A disconnect/reconnect is in flight. Treated as "not connected" by every
    /// equality check, so security-relevant gates fail closed during teardown.
    Disconnecting,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyChallengeState {
    Pending,
    Prompting,
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHostKeyChallenge {
    pub challenge_id: String,
    pub host_profile_id: String,
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub key_type: String,
    pub session_id: String,
    pub session_generation: u64,
    pub created_at_utc: i64,
    pub expires_at_utc: i64,
    pub state: HostKeyChallengeState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyChallengeSummary {
    #[serde(alias = "challengeId")]
    pub challenge_id: String,
    #[serde(alias = "hostId")]
    pub host_id: String,
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    #[serde(alias = "keyType")]
    pub key_type: String,
    #[serde(alias = "expiresAtUtc")]
    pub expires_at_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    #[serde(alias = "sessionId")]
    pub session_id: String,
    #[serde(alias = "hostId")]
    pub host_id: String,
    #[serde(alias = "hostName")]
    pub host_name: String,
    pub status: SessionStatus,
    #[serde(alias = "connectedAtUtc")]
    pub connected_at_utc: Option<i64>,
    #[serde(alias = "lastActivityUtc")]
    pub last_activity_utc: i64,
    #[serde(alias = "errorMessage")]
    pub error_message: Option<String>,
    #[serde(alias = "isDemo")]
    pub is_demo: bool,
    #[serde(alias = "pendingHostKeyChallenge", default)]
    pub pending_host_key_challenge: Option<HostKeyChallengeSummary>,
    /// Authoritative session generation for this session id.
    ///
    /// Advanced on every disconnect/reconnect. Frontend consumers must treat a
    /// reported generation as authoritative and discard any event, terminal
    /// chunk, transfer or approval bound to an older generation. This is the
    /// single source of truth for "is this event still about the live session?".
    #[serde(default)]
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalLineType {
    Input,
    Output,
    Error,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalLine {
    #[serde(alias = "lineType")]
    pub line_type: TerminalLineType,
    pub content: String,
    #[serde(alias = "timestampUtc")]
    pub timestamp_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOutputChunk {
    #[serde(alias = "sessionId")]
    pub session_id: String,
    pub lines: Vec<TerminalLine>,
    #[serde(alias = "activePrompt")]
    pub active_prompt: String,
}
