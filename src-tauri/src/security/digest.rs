//! Deterministic canonical operation digest computation.
//!
//! Security invariant: Do not rely on debug-string serialization or JSON key ordering.
//! Canonical digest encoding format is explicitly versioned, byte-oriented, and hashed with SHA-256.

use crate::security::broker::SecurityError;
use crate::security::capability::Capability;
use crate::security::ids::{HostId, PolicyRevision, ProposalId, SessionId};
use crate::security::proposal::ProposalOrigin;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

const CANONICAL_MAGIC: &[u8] = b"SHELLAXON_DIGEST_V4\x00";

/// Strongly typed cryptographic digest of a canonical operation proposal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OperationDigest(String);

impl OperationDigest {
    pub fn from_hex(hex: impl Into<String>) -> Self {
        Self(hex.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validates whether a string is exactly 64 hexadecimal characters.
    pub fn is_valid_hex(s: &str) -> bool {
        s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
    }

    pub fn parse(s: impl AsRef<str>) -> Result<Self, SecurityError> {
        let s = s.as_ref();
        if Self::is_valid_hex(s) {
            Ok(Self(s.to_string()))
        } else {
            Err(SecurityError::Validation(
                "Invalid digest syntax: must be 64 hexadecimal characters".into(),
            ))
        }
    }
}

impl fmt::Display for OperationDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Computes a deterministic canonical digest for an operation proposal.
///
/// Encoded layout (V4):
/// - Magic `SHELLAXON_DIGEST_V4\x00`
/// - 4 bytes (u32 LE): ProposalId byte length + UTF-8 bytes
/// - 4 bytes (u32 LE): Origin canonical byte length + bytes
/// - 4 bytes (u32 LE): Display summary byte length + UTF-8 bytes
/// - 4 bytes (u32 LE): HostId byte length + UTF-8 bytes
/// - 4 bytes (u32 LE): SessionId byte length + UTF-8 bytes
/// - 8 bytes (u64 LE): session_generation
/// - 8 bytes (u64 LE): PolicyRevision
/// - 4 bytes (u32 LE): Capability canonical byte length + bytes
/// - 4 bytes (u32 LE): Canonical operation payload byte length + bytes
/// - 8 bytes (i64 LE): Created at timestamp
/// - 8 bytes (i64 LE): Expires at timestamp
#[allow(clippy::too_many_arguments)]
pub fn compute_canonical_digest(
    proposal_id: &ProposalId,
    origin: &ProposalOrigin,
    display_summary: &str,
    host_id: &HostId,
    session_id: &SessionId,
    session_generation: u64,
    policy_revision: PolicyRevision,
    capability: &Capability,
    canonical_operation: &[u8],
    created_at_utc: i64,
    expires_at_utc: i64,
) -> OperationDigest {
    let mut buf = Vec::with_capacity(512);

    // 1. Magic header
    buf.extend_from_slice(CANONICAL_MAGIC);

    // 2. Proposal ID
    let id_bytes = proposal_id.as_str().as_bytes();
    let id_len = u32::try_from(id_bytes.len()).expect("proposal_id fits u32");
    buf.extend_from_slice(&id_len.to_le_bytes());
    buf.extend_from_slice(id_bytes);

    // 3. Origin
    let origin_bytes = origin.canonical_bytes();
    let origin_len = u32::try_from(origin_bytes.len()).expect("origin fits u32");
    buf.extend_from_slice(&origin_len.to_le_bytes());
    buf.extend_from_slice(&origin_bytes);

    // 4. Display summary
    let sum_bytes = display_summary.as_bytes();
    let sum_len = u32::try_from(sum_bytes.len()).expect("summary fits u32");
    buf.extend_from_slice(&sum_len.to_le_bytes());
    buf.extend_from_slice(sum_bytes);

    // 5. Host ID (target)
    let host_bytes = host_id.as_str().as_bytes();
    let host_len = u32::try_from(host_bytes.len()).expect("host_id fits u32");
    buf.extend_from_slice(&host_len.to_le_bytes());
    buf.extend_from_slice(host_bytes);

    // 6. Session ID
    let sess_bytes = session_id.as_str().as_bytes();
    let sess_len = u32::try_from(sess_bytes.len()).expect("session_id fits u32");
    buf.extend_from_slice(&sess_len.to_le_bytes());
    buf.extend_from_slice(sess_bytes);

    // 7. Session generation
    buf.extend_from_slice(&session_generation.to_le_bytes());

    // 8. Policy revision
    buf.extend_from_slice(&policy_revision.0.to_le_bytes());

    // 9. Typed capability canonical bytes
    let cap_bytes = capability.canonical_bytes();
    let cap_len = u32::try_from(cap_bytes.len()).expect("capability fits u32");
    buf.extend_from_slice(&cap_len.to_le_bytes());
    buf.extend_from_slice(&cap_bytes);

    // 10. Unambiguous canonical operation bytes
    let op_len = u32::try_from(canonical_operation.len()).expect("operation fits u32");
    buf.extend_from_slice(&op_len.to_le_bytes());
    buf.extend_from_slice(canonical_operation);

    // 11. Validity window
    buf.extend_from_slice(&created_at_utc.to_le_bytes());
    buf.extend_from_slice(&expires_at_utc.to_le_bytes());

    // Hash with SHA-256
    let hash = Sha256::digest(&buf);
    OperationDigest(hex::encode(hash))
}
