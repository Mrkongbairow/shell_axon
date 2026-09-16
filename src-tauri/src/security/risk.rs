//! Conservative risk classification for operation proposals.

use crate::security::capability::Capability;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
            RiskLevel::Critical => "critical",
        }
    }

    /// Whether this risk level is ever eligible for automated execution.
    /// In accordance with security invariants:
    /// High and Critical are NEVER auto-approvable under any circumstances.
    pub fn is_auto_approvable(&self) -> bool {
        match self {
            RiskLevel::Low => true,
            RiskLevel::Medium => false,
            RiskLevel::High | RiskLevel::Critical => false,
        }
    }
}

/// Conservative risk classifier.
///
/// Invariant: Shell metacharacter deny-lists are NOT a security boundary.
/// Generic shell strings are ALWAYS classified as High or Critical and are NEVER auto-approvable.
pub fn classify_risk(capability: &Capability, command_text: &str) -> RiskLevel {
    match capability {
        Capability::ServiceInspect { .. } => RiskLevel::Low,
        Capability::FileRead { .. } => RiskLevel::Low,
        Capability::ServiceControl { .. } => RiskLevel::High,
        Capability::FileWrite { .. } => RiskLevel::High,
        Capability::ProcessTerminate { .. } => RiskLevel::High,
        Capability::DockerRestart { .. } => RiskLevel::High,
        Capability::SftpCreateFile { .. } => RiskLevel::High,
        Capability::SftpCreateDir { .. } => RiskLevel::High,
        Capability::SftpRename { .. } => RiskLevel::High,
        Capability::SftpDelete { .. } => RiskLevel::High,
        Capability::SftpWriteText { .. } => RiskLevel::High,
        Capability::SftpUpload { .. } => RiskLevel::High,
        Capability::GenericShellCommand { .. } => {
            // Generic shell commands are high-risk at minimum.
            // Check for obviously critical destructive patterns:
            let lower = command_text.to_lowercase();
            if lower.contains("rm ")
                || lower.contains("mkfs")
                || lower.contains("dd ")
                || lower.contains("reboot")
                || lower.contains("shutdown")
                || lower.contains("fdisk")
                || lower.contains("> /")
                || lower.contains("iptables")
                || lower.contains("ufw")
            {
                RiskLevel::Critical
            } else {
                RiskLevel::High
            }
        }
        Capability::Unknown { .. } => RiskLevel::Critical,
    }
}
