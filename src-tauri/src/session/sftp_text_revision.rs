// Staged for the production SFTP text-save path; not every internal helper has a
// live caller yet, and the unused-surface lint is tracked in docs/tech-debt.md.
#![allow(dead_code)]

//! Native SFTP text revision token core (Phase 1).
//!
//! Provides native-minted revision evidence for optimistic conflict detection
//! during remote text editing over SFTP v3.
//!
//! # Architectural Scope & Limitations
//! - Pure crate-private in-memory module:
//!   - Zero serde IPC / configuration persistence.
//!   - Zero remote or local filesystem I/O.
//!   - Zero background tasks, timers, or async runtimes.
//! - Pure memory model with supplied snapshot evidence:
//!   - Not an actual wire read, remote collection, or active SftpManager lifecycle integration.
//!   - Records and compares supplied metadata rather than performing remote preservation or write operations.
//! - Non-Claims:
//!   - NO distributed Compare-And-Swap (SFTP v3 protocol does not provide atomic CAS).
//!   - NO stable inode identity guarantees across servers or remote filesystems.
//!   - NO complete ACL, extended attribute (xattr), or hardlink preservation.
//!   - NO general rollback mechanism.
//! - Caller authority must come from verified native session state at later integration phases.
//!   Frontend cannot mint, deserialize, or inject revision tokens or evidence.

use std::collections::HashMap;
use std::fmt;
use std::time::{Duration, Instant};

#[cfg(test)]
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

/// Maximum file byte size allowed for native text revisions (512 KiB).
pub(crate) const MAX_REVISION_FILE_BYTES: usize = 512 * 1024;

/// Global capacity limit for unexpired revision records across all sessions.
pub(crate) const MAX_GLOBAL_REVISIONS: usize = 64;

/// Per-owner capacity limit for unexpired revision records per (session_id, session_generation).
pub(crate) const MAX_PER_OWNER_REVISIONS: usize = 16;

/// Freshness lifetime for issued revision tokens (10 minutes).
pub(crate) const REVISION_TTL: Duration = Duration::from_secs(600);

/// POSIX file type mask: `S_IFMT = 0o170000`.
pub(crate) const S_IFMT: u32 = 0o170000;

/// POSIX regular file bitflag: `S_IFREG = 0o100000`.
pub(crate) const S_IFREG: u32 = 0o100000;

/// Unsupported special permission bits mask: setuid (`0o4000`), setgid (`0o2000`), sticky (`0o1000`).
pub(crate) const POSIX_SPECIAL_BITS_MASK: u32 = 0o7000;

/// Basic POSIX permission bits mask (`0o777`).
pub(crate) const POSIX_BASIC_PERMISSIONS_MASK: u32 = 0o777;

/// Typed errors produced during revision creation, validation, or registry operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RevisionError {
    InvalidContext(&'static str),
    OversizedContent { size: usize, max: usize },
    InvalidUtf8,
    ContainsNulByte,
    NotRegularFile,
    MissingMetadata(&'static str),
    InconsistentMetadata(&'static str),
    EntropyFailure,
    GlobalCapacityExceeded,
    SessionCapacityExceeded,
    TokenNotFound,
    TokenExpired,
    TokenCollision,
    ExpiryOverflow,
    SessionMismatch { expected: String, actual: String },
    GenerationMismatch { expected: u64, actual: u64 },
    HostMismatch { expected: String, actual: String },
    EndpointMismatch { expected: String, actual: String },
    PathMismatch { expected: String, actual: String },
}

impl fmt::Display for RevisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidContext(msg) => write!(f, "Invalid revision context: {msg}"),
            Self::OversizedContent { size, max } => {
                write!(f, "Content size ({size} bytes) exceeds limit ({max} bytes)")
            }
            Self::InvalidUtf8 => write!(f, "Content is not valid UTF-8"),
            Self::ContainsNulByte => write!(f, "Content contains prohibited NUL byte"),
            Self::NotRegularFile => write!(f, "Target is not a regular file"),
            Self::MissingMetadata(msg) => {
                write!(f, "Supplied metadata is missing required attribute: {msg}")
            }
            Self::InconsistentMetadata(msg) => {
                write!(f, "Supplied read metadata is inconsistent: {msg}")
            }
            Self::EntropyFailure => write!(f, "Cryptographic entropy source failed"),
            Self::GlobalCapacityExceeded => {
                write!(
                    f,
                    "Global revision registry capacity limit ({MAX_GLOBAL_REVISIONS}) reached"
                )
            }
            Self::SessionCapacityExceeded => {
                write!(
                    f,
                    "Per-session revision capacity limit ({MAX_PER_OWNER_REVISIONS}) reached"
                )
            }
            Self::TokenNotFound => write!(f, "Revision token not found"),
            Self::TokenExpired => write!(f, "Revision token has expired"),
            Self::TokenCollision => {
                write!(f, "Revision token collision detected; issuance refused")
            }
            Self::ExpiryOverflow => write!(f, "Revision token expiration calculation overflowed"),
            Self::SessionMismatch { expected, actual } => write!(
                f,
                "Revision session mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::GenerationMismatch { expected, actual } => write!(
                f,
                "Revision session generation mismatch: expected {expected}, got {actual}"
            ),
            Self::HostMismatch { expected, actual } => write!(
                f,
                "Revision host mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::EndpointMismatch { expected, actual } => write!(
                f,
                "Revision endpoint mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::PathMismatch { expected, actual } => write!(
                f,
                "Revision remote path mismatch: expected '{expected}', got '{actual}'"
            ),
        }
    }
}

impl std::error::Error for RevisionError {}

/// Typed conflict details when comparing a fresh read snapshot against an original snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub(crate) enum RevisionConflict {
    ContentHashMismatch { expected: String, actual: String },
    SizeMismatch { expected: u64, actual: u64 },
    MtimeMismatch { expected: u32, actual: u32 },
    PermissionsMismatch { expected: u32, actual: u32 },
    UidMismatch { expected: u32, actual: u32 },
    GidMismatch { expected: u32, actual: u32 },
}

impl fmt::Display for RevisionConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContentHashMismatch { expected, actual } => write!(
                f,
                "Remote content SHA-256 hash changed (expected {expected}, actual {actual})"
            ),
            Self::SizeMismatch { expected, actual } => write!(
                f,
                "Remote file size changed (expected {expected} bytes, actual {actual} bytes)"
            ),
            Self::MtimeMismatch { expected, actual } => write!(
                f,
                "Remote modification time changed (expected {expected}, actual {actual})"
            ),
            Self::PermissionsMismatch { expected, actual } => write!(
                f,
                "Remote permissions changed (expected 0o{expected:o}, actual 0o{actual:o})"
            ),
            Self::UidMismatch { expected, actual } => write!(
                f,
                "Remote UID changed (expected {expected}, actual {actual})"
            ),
            Self::GidMismatch { expected, actual } => write!(
                f,
                "Remote GID changed (expected {expected}, actual {actual})"
            ),
        }
    }
}

impl std::error::Error for RevisionConflict {}

/// Native binding context identifying the remote session and canonical path.
///
/// Must be constructed exclusively from verified native state; rejects empty,
/// relative, NUL-containing, or ambiguous path traversal components.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SftpRevisionContext {
    host_id: String,
    session_id: String,
    endpoint: String,
    session_generation: u64,
    remote_path: String,
}

impl SftpRevisionContext {
    pub(crate) fn new(
        host_id: impl Into<String>,
        session_id: impl Into<String>,
        endpoint: impl Into<String>,
        session_generation: u64,
        remote_path: impl Into<String>,
    ) -> Result<Self, RevisionError> {
        let host_id = host_id.into();
        let session_id = session_id.into();
        let endpoint = endpoint.into();
        let remote_path = remote_path.into();

        if host_id.trim().is_empty() {
            return Err(RevisionError::InvalidContext("host_id cannot be empty"));
        }
        if host_id.contains('\0') {
            return Err(RevisionError::InvalidContext(
                "host_id cannot contain NUL byte",
            ));
        }
        if session_id.trim().is_empty() {
            return Err(RevisionError::InvalidContext("session_id cannot be empty"));
        }
        if session_id.contains('\0') {
            return Err(RevisionError::InvalidContext(
                "session_id cannot contain NUL byte",
            ));
        }
        if endpoint.trim().is_empty() {
            return Err(RevisionError::InvalidContext("endpoint cannot be empty"));
        }
        if endpoint.contains('\0') {
            return Err(RevisionError::InvalidContext(
                "endpoint cannot contain NUL byte",
            ));
        }
        if session_generation == 0 {
            return Err(RevisionError::InvalidContext(
                "session_generation must be greater than zero",
            ));
        }
        if remote_path.trim().is_empty() {
            return Err(RevisionError::InvalidContext("remote_path cannot be empty"));
        }
        if remote_path.contains('\0') {
            return Err(RevisionError::InvalidContext(
                "remote_path cannot contain NUL byte",
            ));
        }
        if !remote_path.starts_with('/') {
            return Err(RevisionError::InvalidContext(
                "remote_path must be an absolute path starting with '/'",
            ));
        }
        if remote_path == "/" {
            return Err(RevisionError::InvalidContext(
                "remote_path cannot be root directory",
            ));
        }
        if remote_path.ends_with('/') {
            return Err(RevisionError::InvalidContext(
                "remote_path cannot contain trailing slash alias",
            ));
        }
        if remote_path.contains("//") {
            return Err(RevisionError::InvalidContext(
                "remote_path cannot contain consecutive slash aliases",
            ));
        }
        for segment in remote_path.split('/') {
            if segment == "." || segment == ".." {
                return Err(RevisionError::InvalidContext(
                    "remote_path cannot contain relative traversal segments ('.' or '..')",
                ));
            }
        }

        Ok(Self {
            host_id,
            session_id,
            endpoint,
            session_generation,
            remote_path,
        })
    }

    pub(crate) fn host_id(&self) -> &str {
        &self.host_id
    }

    pub(crate) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub(crate) fn session_generation(&self) -> u64 {
        self.session_generation
    }

    pub(crate) fn remote_path(&self) -> &str {
        &self.remote_path
    }
}

/// Basic file attributes supplied from native read operations before or after reading.
///
/// NOTE: This struct represents supplied native attribute evidence; it is not a wire read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SftpFileAttributes {
    size_bytes: Option<u64>,
    permissions: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u32>,
}

impl SftpFileAttributes {
    pub(crate) fn new(
        size_bytes: Option<u64>,
        permissions: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        mtime: Option<u32>,
    ) -> Self {
        Self {
            size_bytes,
            permissions,
            uid,
            gid,
            mtime,
        }
    }

    pub(crate) fn regular(
        size_bytes: u64,
        permissions: u32,
        uid: u32,
        gid: u32,
        mtime: u32,
    ) -> Self {
        Self {
            size_bytes: Some(size_bytes),
            permissions: Some(permissions),
            uid: Some(uid),
            gid: Some(gid),
            mtime: Some(mtime),
        }
    }

    pub(crate) fn size_bytes(&self) -> Option<u64> {
        self.size_bytes
    }

    pub(crate) fn permissions(&self) -> Option<u32> {
        self.permissions
    }

    pub(crate) fn uid(&self) -> Option<u32> {
        self.uid
    }

    pub(crate) fn gid(&self) -> Option<u32> {
        self.gid
    }

    pub(crate) fn mtime(&self) -> Option<u32> {
        self.mtime
    }
}

/// Verified read snapshot retaining only SHA-256 and verified POSIX file metadata.
///
/// Raw file content bytes are discarded upon snapshot construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SftpTextReadSnapshot {
    content_sha256: String,
    size_bytes: u64,
    permissions: u32,
    uid: u32,
    gid: u32,
    mtime: u32,
}

impl SftpTextReadSnapshot {
    /// Constructs a verified read snapshot from raw bounded bytes and consistent before/after attributes.
    ///
    /// Validates:
    /// - Length <= `MAX_REVISION_FILE_BYTES` (512 KiB).
    /// - Valid UTF-8 encoding.
    /// - Absence of NUL (`\0`) bytes.
    /// - Both pre and post attributes supply all required POSIX metadata (size, mode, uid, gid, mtime).
    /// - Mode bits in both attributes denote a regular file (`(mode & S_IFMT) == S_IFREG`).
    /// - Mode bits in both attributes do not contain special permission bits (`(mode & POSIX_SPECIAL_BITS_MASK) == 0`).
    /// - Consistency across pre and post attributes (size, mtime, permissions, uid, gid).
    /// - Post attribute size matches the exact byte count.
    pub(crate) fn from_verified_read(
        bytes: &[u8],
        pre_attrs: &SftpFileAttributes,
        post_attrs: &SftpFileAttributes,
    ) -> Result<Self, RevisionError> {
        if bytes.len() > MAX_REVISION_FILE_BYTES {
            return Err(RevisionError::OversizedContent {
                size: bytes.len(),
                max: MAX_REVISION_FILE_BYTES,
            });
        }
        if std::str::from_utf8(bytes).is_err() {
            return Err(RevisionError::InvalidUtf8);
        }
        if bytes.contains(&0) {
            return Err(RevisionError::ContainsNulByte);
        }

        let pre_size = pre_attrs.size_bytes.ok_or(RevisionError::MissingMetadata(
            "pre-read size_bytes is missing",
        ))?;
        let pre_mode = pre_attrs.permissions.ok_or(RevisionError::MissingMetadata(
            "pre-read permissions/mode is missing",
        ))?;
        let pre_uid = pre_attrs
            .uid
            .ok_or(RevisionError::MissingMetadata("pre-read uid is missing"))?;
        let pre_gid = pre_attrs
            .gid
            .ok_or(RevisionError::MissingMetadata("pre-read gid is missing"))?;
        let pre_mtime = pre_attrs
            .mtime
            .ok_or(RevisionError::MissingMetadata("pre-read mtime is missing"))?;

        let post_size = post_attrs.size_bytes.ok_or(RevisionError::MissingMetadata(
            "post-read size_bytes is missing",
        ))?;
        let post_mode = post_attrs
            .permissions
            .ok_or(RevisionError::MissingMetadata(
                "post-read permissions/mode is missing",
            ))?;
        let post_uid = post_attrs
            .uid
            .ok_or(RevisionError::MissingMetadata("post-read uid is missing"))?;
        let post_gid = post_attrs
            .gid
            .ok_or(RevisionError::MissingMetadata("post-read gid is missing"))?;
        let post_mtime = post_attrs
            .mtime
            .ok_or(RevisionError::MissingMetadata("post-read mtime is missing"))?;

        if (pre_mode & S_IFMT) != S_IFREG || (post_mode & S_IFMT) != S_IFREG {
            return Err(RevisionError::NotRegularFile);
        }
        if (pre_mode & POSIX_SPECIAL_BITS_MASK) != 0 || (post_mode & POSIX_SPECIAL_BITS_MASK) != 0 {
            return Err(RevisionError::NotRegularFile);
        }

        if pre_size != post_size {
            return Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read size_bytes differ",
            ));
        }
        if pre_mtime != post_mtime {
            return Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read mtime differ",
            ));
        }
        if pre_mode != post_mode {
            return Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read permissions differ",
            ));
        }
        if pre_uid != post_uid {
            return Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read uid differ",
            ));
        }
        if pre_gid != post_gid {
            return Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read gid differ",
            ));
        }
        if post_size != bytes.len() as u64 {
            return Err(RevisionError::InconsistentMetadata(
                "attribute size_bytes does not match read byte length",
            ));
        }

        let digest = Sha256::digest(bytes);
        let content_sha256 = hex::encode(digest);

        Ok(Self {
            content_sha256,
            size_bytes: post_size,
            permissions: post_mode,
            uid: post_uid,
            gid: post_gid,
            mtime: post_mtime,
        })
    }

    pub(crate) fn content_sha256(&self) -> &str {
        &self.content_sha256
    }

    pub(crate) fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    pub(crate) fn permissions(&self) -> u32 {
        self.permissions
    }

    pub(crate) fn uid(&self) -> u32 {
        self.uid
    }

    pub(crate) fn gid(&self) -> u32 {
        self.gid
    }

    pub(crate) fn mtime(&self) -> u32 {
        self.mtime
    }

    /// Compares a later supplied fresh native snapshot against this original snapshot.
    pub(crate) fn check_conflict(&self, fresh: &Self) -> Result<(), RevisionConflict> {
        if self.content_sha256 != fresh.content_sha256 {
            return Err(RevisionConflict::ContentHashMismatch {
                expected: self.content_sha256.clone(),
                actual: fresh.content_sha256.clone(),
            });
        }
        if self.size_bytes != fresh.size_bytes {
            return Err(RevisionConflict::SizeMismatch {
                expected: self.size_bytes,
                actual: fresh.size_bytes,
            });
        }
        if self.mtime != fresh.mtime {
            return Err(RevisionConflict::MtimeMismatch {
                expected: self.mtime,
                actual: fresh.mtime,
            });
        }
        if self.permissions != fresh.permissions {
            return Err(RevisionConflict::PermissionsMismatch {
                expected: self.permissions,
                actual: fresh.permissions,
            });
        }
        if self.uid != fresh.uid {
            return Err(RevisionConflict::UidMismatch {
                expected: self.uid,
                actual: fresh.uid,
            });
        }
        if self.gid != fresh.gid {
            return Err(RevisionConflict::GidMismatch {
                expected: self.gid,
                actual: fresh.gid,
            });
        }
        Ok(())
    }
}

/// A registered revision record held in the native registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SftpTextRevisionRecord {
    token: String,
    context: SftpRevisionContext,
    snapshot: SftpTextReadSnapshot,
    issued_at: Instant,
    expires_at: Instant,
}

impl SftpTextRevisionRecord {
    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    pub(crate) fn context(&self) -> &SftpRevisionContext {
        &self.context
    }

    pub(crate) fn snapshot(&self) -> &SftpTextReadSnapshot {
        &self.snapshot
    }

    pub(crate) fn issued_at(&self) -> Instant {
        self.issued_at
    }

    pub(crate) fn expires_at(&self) -> Instant {
        self.expires_at
    }

    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    pub(crate) fn check_conflict(
        &self,
        fresh: &SftpTextReadSnapshot,
    ) -> Result<(), RevisionConflict> {
        self.snapshot.check_conflict(fresh)
    }
}

/// Monotonic clock abstraction for revision expiration and testing.
pub(crate) trait RevisionClock: Send + Sync {
    fn now(&self) -> Instant;
}

/// Production monotonic clock using `Instant::now()`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SystemRevisionClock;

impl RevisionClock for SystemRevisionClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct FakeRevisionClock {
    current: Arc<Mutex<Instant>>,
}

#[cfg(test)]
impl FakeRevisionClock {
    pub(crate) fn new(start: Instant) -> Self {
        Self {
            current: Arc::new(Mutex::new(start)),
        }
    }

    pub(crate) fn advance(&self, duration: Duration) {
        let mut guard = self.current.lock().expect("fake clock lock");
        *guard += duration;
    }
}

#[cfg(test)]
impl RevisionClock for FakeRevisionClock {
    fn now(&self) -> Instant {
        *self.current.lock().expect("fake clock lock")
    }
}

/// Entropy source abstraction for opaque token generation.
pub(crate) trait EntropySource: Send + Sync {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RevisionError>;
}

/// Production entropy source backed by native OS cryptographic randomness.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct OsEntropySource;

impl EntropySource for OsEntropySource {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RevisionError> {
        getrandom::getrandom(dest).map_err(|_| RevisionError::EntropyFailure)
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct FailingEntropySource;

#[cfg(test)]
impl EntropySource for FailingEntropySource {
    fn fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), RevisionError> {
        Err(RevisionError::EntropyFailure)
    }
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct DeterministicEntropySource {
    pattern: [u8; 32],
}

#[cfg(test)]
impl DeterministicEntropySource {
    pub(crate) fn new(pattern: [u8; 32]) -> Self {
        Self { pattern }
    }
}

#[cfg(test)]
impl EntropySource for DeterministicEntropySource {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RevisionError> {
        if dest.len() != 32 {
            return Err(RevisionError::EntropyFailure);
        }
        dest.copy_from_slice(&self.pattern);
        Ok(())
    }
}

/// Bounded in-memory registry of active revision records.
///
/// Enforces:
/// - Maximum 64 unexpired tokens globally.
/// - Maximum 16 unexpired tokens per `(session_id, session_generation)`.
/// - 10-minute monotonic freshness (`REVISION_TTL`).
/// - Strict refusal when at either full capacity, preserving all unexpired entries.
/// - Strict refusal on active token collision, preserving existing entries.
/// - Prunes expired records on `issue` and lookup.
pub(crate) struct SftpTextRevisionRegistry<C = SystemRevisionClock, R = OsEntropySource> {
    records: HashMap<String, SftpTextRevisionRecord>,
    clock: C,
    entropy: R,
}

impl SftpTextRevisionRegistry<SystemRevisionClock, OsEntropySource> {
    pub(crate) fn new() -> Self {
        Self {
            records: HashMap::new(),
            clock: SystemRevisionClock,
            entropy: OsEntropySource,
        }
    }
}

#[cfg(test)]
impl<C: RevisionClock, R: EntropySource> SftpTextRevisionRegistry<C, R> {
    pub(crate) fn with_clock_and_entropy(clock: C, entropy: R) -> Self {
        Self {
            records: HashMap::new(),
            clock,
            entropy,
        }
    }
}

impl<C: RevisionClock, R: EntropySource> SftpTextRevisionRegistry<C, R> {
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, token: &str) -> bool {
        self.records.contains_key(token)
    }

    pub(crate) fn active_count_for_session(
        &self,
        session_id: &str,
        session_generation: u64,
    ) -> usize {
        self.records
            .values()
            .filter(|r| {
                r.context.session_id() == session_id
                    && r.context.session_generation() == session_generation
            })
            .count()
    }

    /// Prunes expired records based on the supplied monotonic instant.
    pub(crate) fn prune_expired(&mut self, now: Instant) -> usize {
        let before = self.records.len();
        self.records.retain(|_, record| !record.is_expired(now));
        before.saturating_sub(self.records.len())
    }

    /// Issues a new unguessable revision token for a verified read snapshot.
    ///
    /// Prunes expired entries first. If capacity is exhausted after pruning,
    /// refuses issuance with a typed error without evicting active tokens.
    /// Refuses active-token collisions without overwriting existing records.
    pub(crate) fn issue(
        &mut self,
        context: SftpRevisionContext,
        snapshot: SftpTextReadSnapshot,
    ) -> Result<String, RevisionError> {
        let now = self.clock.now();
        self.prune_expired(now);

        if self.records.len() >= MAX_GLOBAL_REVISIONS {
            return Err(RevisionError::GlobalCapacityExceeded);
        }

        let owner_count = self
            .records
            .values()
            .filter(|r| {
                r.context.session_id() == context.session_id()
                    && r.context.session_generation() == context.session_generation()
            })
            .count();

        if owner_count >= MAX_PER_OWNER_REVISIONS {
            return Err(RevisionError::SessionCapacityExceeded);
        }

        let mut rand_bytes = [0u8; 32];
        self.entropy.fill_bytes(&mut rand_bytes)?;
        let token = format!("rev-sftp-{}", hex::encode(rand_bytes));

        if self.records.contains_key(&token) {
            return Err(RevisionError::TokenCollision);
        }

        let expires_at = now
            .checked_add(REVISION_TTL)
            .ok_or(RevisionError::ExpiryOverflow)?;

        let record = SftpTextRevisionRecord {
            token: token.clone(),
            context,
            snapshot,
            issued_at: now,
            expires_at,
        };

        self.records.insert(token.clone(), record);
        Ok(token)
    }

    /// Performs validated lookup of a revision token against expected native context.
    ///
    /// Refuses with typed errors on token absence, expiration, or any context mismatch
    /// (session_id, session_generation, host_id, endpoint, or remote_path).
    pub(crate) fn lookup_validated(
        &mut self,
        token: &str,
        expected_context: &SftpRevisionContext,
    ) -> Result<&SftpTextRevisionRecord, RevisionError> {
        let now = self.clock.now();

        let is_expired = match self.records.get(token) {
            Some(r) => r.is_expired(now),
            None => return Err(RevisionError::TokenNotFound),
        };

        if is_expired {
            self.records.remove(token);
            return Err(RevisionError::TokenExpired);
        }

        let record = self.records.get(token).expect("record exists");
        if record.context.session_id() != expected_context.session_id() {
            return Err(RevisionError::SessionMismatch {
                expected: expected_context.session_id().to_string(),
                actual: record.context.session_id().to_string(),
            });
        }
        if record.context.session_generation() != expected_context.session_generation() {
            return Err(RevisionError::GenerationMismatch {
                expected: expected_context.session_generation(),
                actual: record.context.session_generation(),
            });
        }
        if record.context.host_id() != expected_context.host_id() {
            return Err(RevisionError::HostMismatch {
                expected: expected_context.host_id().to_string(),
                actual: record.context.host_id().to_string(),
            });
        }
        if record.context.endpoint() != expected_context.endpoint() {
            return Err(RevisionError::EndpointMismatch {
                expected: expected_context.endpoint().to_string(),
                actual: record.context.endpoint().to_string(),
            });
        }
        if record.context.remote_path() != expected_context.remote_path() {
            return Err(RevisionError::PathMismatch {
                expected: expected_context.remote_path().to_string(),
                actual: record.context.remote_path().to_string(),
            });
        }

        Ok(self.records.get(token).expect("record exists"))
    }

    /// Performs validated lookup and returns an owned clone of the record.
    pub(crate) fn lookup_validated_cloned(
        &mut self,
        token: &str,
        expected_context: &SftpRevisionContext,
    ) -> Result<SftpTextRevisionRecord, RevisionError> {
        self.lookup_validated(token, expected_context).cloned()
    }

    /// Explicitly revokes a single token.
    pub(crate) fn revoke_token(&mut self, token: &str) -> bool {
        self.records.remove(token).is_some()
    }

    /// Revokes all revision records belonging to a specific session and generation.
    ///
    /// Leaves records of other sessions or other generations untouched.
    pub(crate) fn revoke_context(&mut self, session_id: &str, session_generation: u64) -> usize {
        let before = self.records.len();
        self.records.retain(|_, r| {
            !(r.context.session_id() == session_id
                && r.context.session_generation() == session_generation)
        });
        before.saturating_sub(self.records.len())
    }

    /// Revokes all revision records for a given session across all generations.
    pub(crate) fn revoke_session(&mut self, session_id: &str) -> usize {
        let before = self.records.len();
        self.records
            .retain(|_, r| r.context.session_id() != session_id);
        before.saturating_sub(self.records.len())
    }

    /// Native lifecycle cleanup uses a captured cutoff, never a future generation.
    pub(crate) fn revoke_through_generation(&mut self, session_id: &str, cutoff: u64) -> usize {
        let before = self.records.len();
        self.records.retain(|_, r| {
            r.context.session_id() != session_id || r.context.session_generation() > cutoff
        });
        before.saturating_sub(self.records.len())
    }

    /// Models session reconnect lifecycle hook: purges tokens from superseded generation.
    pub(crate) fn on_session_reconnected(
        &mut self,
        session_id: &str,
        old_generation: u64,
    ) -> usize {
        self.revoke_context(session_id, old_generation)
    }

    /// Models session disconnect lifecycle hook: purges tokens from closed generation.
    pub(crate) fn on_session_disconnected(&mut self, session_id: &str, generation: u64) -> usize {
        self.revoke_context(session_id, generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_context(generation: u64, path: &str) -> SftpRevisionContext {
        SftpRevisionContext::new(
            "host-prod-01",
            "sess-alpha",
            "192.168.1.100:22",
            generation,
            path,
        )
        .expect("valid context")
    }

    fn sample_regular_attributes(bytes_len: usize) -> SftpFileAttributes {
        SftpFileAttributes::regular(bytes_len as u64, S_IFREG | 0o644, 1000, 1000, 1730000000)
    }

    #[test]
    fn test_exact_byte_hash_unicode_and_newlines() {
        let text = "First line\nSecond line\r\nUnicode: 🦀 简体中文 繁體中文 日本語\nFinal line.";
        let bytes = text.as_bytes();
        let attrs = sample_regular_attributes(bytes.len());

        let snapshot = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs)
            .expect("snapshot construction must succeed");

        let expected_digest = Sha256::digest(bytes);
        let expected_hex = hex::encode(expected_digest);

        assert_eq!(snapshot.content_sha256(), expected_hex);
        assert_eq!(snapshot.size_bytes(), bytes.len() as u64);
        assert_eq!(snapshot.permissions(), S_IFREG | 0o644);
        assert_eq!(snapshot.uid(), 1000);
        assert_eq!(snapshot.gid(), 1000);
        assert_eq!(snapshot.mtime(), 1730000000);
    }

    #[test]
    fn test_revoke_through_generation_preserves_newer_and_other_owners() {
        let attrs = sample_regular_attributes(1);
        let snapshot = SftpTextReadSnapshot::from_verified_read(b"x", &attrs, &attrs).unwrap();
        let mut registry = SftpTextRevisionRegistry::new();
        let mut records = Vec::new();
        for (session, generation) in [("owner", 1), ("owner", 2), ("owner", 3), ("other", 1)] {
            let context =
                SftpRevisionContext::new("host", session, "host:22", generation, "/file").unwrap();
            let token = registry.issue(context.clone(), snapshot.clone()).unwrap();
            records.push((token, context));
        }
        assert_eq!(registry.revoke_through_generation("owner", 2), 2);
        for (i, (token, context)) in records.iter().enumerate() {
            assert_eq!(registry.lookup_validated(token, context).is_ok(), i >= 2);
        }
        assert_eq!(registry.revoke_through_generation("owner", u64::MAX), 1);
        assert!(registry
            .lookup_validated(&records[3].0, &records[3].1)
            .is_ok());
    }

    #[test]
    fn test_empty_valid_file() {
        let bytes = b"";
        let attrs = sample_regular_attributes(0);

        let snapshot = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs)
            .expect("empty file snapshot must succeed");

        let expected_empty_hash =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(snapshot.content_sha256(), expected_empty_hash);
        assert_eq!(snapshot.size_bytes(), 0);
    }

    #[test]
    fn test_invalid_utf8_nul_oversize_nonregular_inconsistent_never_mint() {
        let valid_attrs = sample_regular_attributes(4);

        // 1. Invalid UTF-8
        let bad_utf8 = b"\xff\xfe\x00\x01";
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(bad_utf8, &valid_attrs, &valid_attrs),
            Err(RevisionError::InvalidUtf8)
        );

        // 2. NUL byte inside valid UTF-8
        let nul_bytes = b"ab\0c";
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(nul_bytes, &valid_attrs, &valid_attrs),
            Err(RevisionError::ContainsNulByte)
        );

        // 3. Oversize (> 512 KiB)
        let oversize_len = MAX_REVISION_FILE_BYTES + 1;
        let oversize_bytes = vec![b'x'; oversize_len];
        let oversize_attrs = sample_regular_attributes(oversize_len);
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(
                &oversize_bytes,
                &oversize_attrs,
                &oversize_attrs
            ),
            Err(RevisionError::OversizedContent {
                size: oversize_len,
                max: MAX_REVISION_FILE_BYTES,
            })
        );

        // 4. Non-regular files:
        // 4a. Directory mode (S_IFDIR)
        let dir_attrs =
            SftpFileAttributes::new(Some(4), Some(0o040755), Some(1000), Some(1000), Some(100));
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(b"test", &dir_attrs, &dir_attrs),
            Err(RevisionError::NotRegularFile)
        );

        // 4b. Permission-only raw bits lacking S_IFREG (e.g. 0o644)
        let raw_perm_only =
            SftpFileAttributes::new(Some(4), Some(0o644), Some(1000), Some(1000), Some(100));
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(b"test", &raw_perm_only, &raw_perm_only),
            Err(RevisionError::NotRegularFile)
        );

        // 4c. Special permission bits set (setuid 0o4000)
        let setuid_attrs = SftpFileAttributes::new(
            Some(4),
            Some(S_IFREG | 0o4644),
            Some(1000),
            Some(1000),
            Some(100),
        );
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(b"test", &setuid_attrs, &setuid_attrs),
            Err(RevisionError::NotRegularFile)
        );

        // 5. Missing required metadata on otherwise valid input
        let missing_size = SftpFileAttributes::new(
            None,
            Some(S_IFREG | 0o644),
            Some(1000),
            Some(1000),
            Some(100),
        );
        assert!(matches!(
            SftpTextReadSnapshot::from_verified_read(b"test", &missing_size, &missing_size),
            Err(RevisionError::MissingMetadata(_))
        ));

        let missing_mode =
            SftpFileAttributes::new(Some(4), None, Some(1000), Some(1000), Some(100));
        assert!(matches!(
            SftpTextReadSnapshot::from_verified_read(b"test", &missing_mode, &missing_mode),
            Err(RevisionError::MissingMetadata(_))
        ));

        let missing_uid =
            SftpFileAttributes::new(Some(4), Some(S_IFREG | 0o644), None, Some(1000), Some(100));
        assert!(matches!(
            SftpTextReadSnapshot::from_verified_read(b"test", &missing_uid, &missing_uid),
            Err(RevisionError::MissingMetadata(_))
        ));

        let missing_gid =
            SftpFileAttributes::new(Some(4), Some(S_IFREG | 0o644), Some(1000), None, Some(100));
        assert!(matches!(
            SftpTextReadSnapshot::from_verified_read(b"test", &missing_gid, &missing_gid),
            Err(RevisionError::MissingMetadata(_))
        ));

        let missing_mtime =
            SftpFileAttributes::new(Some(4), Some(S_IFREG | 0o644), Some(1000), Some(1000), None);
        assert!(matches!(
            SftpTextReadSnapshot::from_verified_read(b"test", &missing_mtime, &missing_mtime),
            Err(RevisionError::MissingMetadata(_))
        ));

        // 6. Inconsistent metadata: size mismatch between pre and post
        let pre_attrs_sz = SftpFileAttributes::regular(10, S_IFREG | 0o644, 1000, 1000, 100);
        let post_attrs_sz = SftpFileAttributes::regular(12, S_IFREG | 0o644, 1000, 1000, 100);
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(b"0123456789", &pre_attrs_sz, &post_attrs_sz),
            Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read size_bytes differ"
            ))
        );

        // 7. Inconsistent metadata: post size does not match byte len
        let post_attrs_bad_len = SftpFileAttributes::regular(15, S_IFREG | 0o644, 1000, 1000, 100);
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(
                b"0123456789",
                &post_attrs_bad_len,
                &post_attrs_bad_len
            ),
            Err(RevisionError::InconsistentMetadata(
                "attribute size_bytes does not match read byte length"
            ))
        );

        // 8. Inconsistent metadata: mtime drift between pre and post
        let pre_mtime = SftpFileAttributes::regular(10, S_IFREG | 0o644, 1000, 1000, 100);
        let post_mtime = SftpFileAttributes::regular(10, S_IFREG | 0o644, 1000, 1000, 200);
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(b"0123456789", &pre_mtime, &post_mtime),
            Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read mtime differ"
            ))
        );

        // 9. Inconsistent metadata: permissions drift between pre and post
        let pre_perm = SftpFileAttributes::regular(10, S_IFREG | 0o644, 1000, 1000, 100);
        let post_perm = SftpFileAttributes::regular(10, S_IFREG | 0o600, 1000, 1000, 100);
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(b"0123456789", &pre_perm, &post_perm),
            Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read permissions differ"
            ))
        );

        // 10. Inconsistent metadata: uid drift between pre and post
        let pre_uid_drift = SftpFileAttributes::regular(10, S_IFREG | 0o644, 1000, 1000, 100);
        let post_uid_drift = SftpFileAttributes::regular(10, S_IFREG | 0o644, 2000, 1000, 100);
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(
                b"0123456789",
                &pre_uid_drift,
                &post_uid_drift
            ),
            Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read uid differ"
            ))
        );

        // 11. Inconsistent metadata: gid drift between pre and post
        let pre_gid_drift = SftpFileAttributes::regular(10, S_IFREG | 0o644, 1000, 1000, 100);
        let post_gid_drift = SftpFileAttributes::regular(10, S_IFREG | 0o644, 1000, 2000, 100);
        assert_eq!(
            SftpTextReadSnapshot::from_verified_read(
                b"0123456789",
                &pre_gid_drift,
                &post_gid_drift
            ),
            Err(RevisionError::InconsistentMetadata(
                "pre-read and post-read gid differ"
            ))
        );
    }

    #[test]
    fn test_context_field_mismatches_and_invalid_inputs() {
        // Validation errors on SftpRevisionContext::new
        assert!(matches!(
            SftpRevisionContext::new("", "sess-1", "10.0.0.1:22", 1, "/a/b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h\u{0}1", "sess-1", "10.0.0.1:22", 1, "/a/b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "", "10.0.0.1:22", 1, "/a/b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess\u{0}1", "10.0.0.1:22", 1, "/a/b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "", 1, "/a/b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1\0:22", 1, "/a/b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 0, "/a/b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 1, ""),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 1, "relative/path"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 1, "/"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 1, "/a/b/"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 1, "/a//b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 1, "/a/../b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 1, "/a/./b"),
            Err(RevisionError::InvalidContext(_))
        ));
        assert!(matches!(
            SftpRevisionContext::new("h-1", "sess-1", "10.0.0.1:22", 1, "/a/\0b"),
            Err(RevisionError::InvalidContext(_))
        ));

        // Registry lookup mismatches
        let mut registry = SftpTextRevisionRegistry::new();
        let ctx = sample_context(1, "/var/log/syslog");
        let bytes = b"system log entries";
        let attrs = sample_regular_attributes(bytes.len());
        let snapshot = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();

        let token = registry.issue(ctx, snapshot).unwrap();

        // Session mismatch
        let mismatch_session = SftpRevisionContext::new(
            "host-prod-01",
            "sess-other",
            "192.168.1.100:22",
            1,
            "/var/log/syslog",
        )
        .unwrap();
        assert!(matches!(
            registry.lookup_validated(&token, &mismatch_session),
            Err(RevisionError::SessionMismatch { .. })
        ));

        // Generation mismatch
        let mismatch_gen = SftpRevisionContext::new(
            "host-prod-01",
            "sess-alpha",
            "192.168.1.100:22",
            2,
            "/var/log/syslog",
        )
        .unwrap();
        assert!(matches!(
            registry.lookup_validated(&token, &mismatch_gen),
            Err(RevisionError::GenerationMismatch { .. })
        ));

        // Host mismatch
        let mismatch_host = SftpRevisionContext::new(
            "host-other",
            "sess-alpha",
            "192.168.1.100:22",
            1,
            "/var/log/syslog",
        )
        .unwrap();
        assert!(matches!(
            registry.lookup_validated(&token, &mismatch_host),
            Err(RevisionError::HostMismatch { .. })
        ));

        // Endpoint mismatch
        let mismatch_endpoint = SftpRevisionContext::new(
            "host-prod-01",
            "sess-alpha",
            "10.0.0.50:22",
            1,
            "/var/log/syslog",
        )
        .unwrap();
        assert!(matches!(
            registry.lookup_validated(&token, &mismatch_endpoint),
            Err(RevisionError::EndpointMismatch { .. })
        ));

        // Path mismatch
        let mismatch_path = SftpRevisionContext::new(
            "host-prod-01",
            "sess-alpha",
            "192.168.1.100:22",
            1,
            "/var/log/other.log",
        )
        .unwrap();
        assert!(matches!(
            registry.lookup_validated(&token, &mismatch_path),
            Err(RevisionError::PathMismatch { .. })
        ));
    }

    #[test]
    fn test_expiry_at_boundary_and_monotonic_fake_time() {
        let t0 = Instant::now();
        let fake_clock = FakeRevisionClock::new(t0);
        let mut registry =
            SftpTextRevisionRegistry::with_clock_and_entropy(fake_clock.clone(), OsEntropySource);

        let ctx = sample_context(1, "/etc/nginx/nginx.conf");
        let bytes = b"worker_processes 1;";
        let attrs = sample_regular_attributes(bytes.len());
        let snapshot = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();

        let token = registry.issue(ctx.clone(), snapshot).unwrap();

        // At t0 + 599s: not expired
        fake_clock.advance(Duration::from_secs(599));
        let record = registry
            .lookup_validated(&token, &ctx)
            .expect("should remain valid at 599s");
        assert_eq!(record.token(), token);

        // At t0 + 600s: exactly at boundary -> expired
        fake_clock.advance(Duration::from_secs(1));
        assert_eq!(
            registry.lookup_validated(&token, &ctx),
            Err(RevisionError::TokenExpired)
        );

        // The expired token was pruned from registry during lookup
        assert_eq!(registry.len(), 0);

        // Subsequent lookup -> TokenNotFound
        assert_eq!(
            registry.lookup_validated(&token, &ctx),
            Err(RevisionError::TokenNotFound)
        );
    }

    #[test]
    fn test_global_and_per_owner_capacity_preserving_old_live_tokens() {
        let mut registry = SftpTextRevisionRegistry::new();
        let bytes = b"config line";
        let attrs = sample_regular_attributes(bytes.len());

        // Part 1: Per-owner capacity (16 records per session/generation)
        let mut tokens_s1 = Vec::new();
        for i in 0..MAX_PER_OWNER_REVISIONS {
            let ctx = SftpRevisionContext::new(
                "host-1",
                "sess-1",
                "10.0.0.1:22",
                1,
                format!("/app/config_{i}.txt"),
            )
            .unwrap();
            let snap = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
            let tok = registry.issue(ctx, snap).unwrap();
            tokens_s1.push(tok);
        }
        assert_eq!(registry.len(), 16);

        // Attempting 17th issue on same session and generation must fail closed
        let ctx_extra = SftpRevisionContext::new(
            "host-1",
            "sess-1",
            "10.0.0.1:22",
            1,
            "/app/config_overflow.txt",
        )
        .unwrap();
        let snap_extra = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
        assert_eq!(
            registry.issue(ctx_extra, snap_extra),
            Err(RevisionError::SessionCapacityExceeded)
        );

        // Verify that all 16 initial tokens are preserved
        assert_eq!(registry.len(), 16);
        for (i, tok) in tokens_s1.iter().enumerate() {
            let ctx_check = SftpRevisionContext::new(
                "host-1",
                "sess-1",
                "10.0.0.1:22",
                1,
                format!("/app/config_{i}.txt"),
            )
            .unwrap();
            assert!(registry.lookup_validated(tok, &ctx_check).is_ok());
        }

        // Part 2: Fill remaining 3 sessions to reach global cap (64 total)
        for s in 2..=4 {
            let s_id = format!("sess-{s}");
            for i in 0..MAX_PER_OWNER_REVISIONS {
                let ctx = SftpRevisionContext::new(
                    "host-1",
                    &s_id,
                    "10.0.0.1:22",
                    1,
                    format!("/app/sess_{s}_file_{i}.txt"),
                )
                .unwrap();
                let snap = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
                registry.issue(ctx, snap).unwrap();
            }
        }
        assert_eq!(registry.len(), MAX_GLOBAL_REVISIONS);

        // Attempting 65th issue on a new session must fail closed
        let ctx_s5 =
            SftpRevisionContext::new("host-1", "sess-5", "10.0.0.1:22", 1, "/app/new.txt").unwrap();
        let snap_s5 = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
        assert_eq!(
            registry.issue(ctx_s5, snap_s5),
            Err(RevisionError::GlobalCapacityExceeded)
        );

        // Registry length remains exactly 64; no live records were evicted
        assert_eq!(registry.len(), MAX_GLOBAL_REVISIONS);
    }

    #[test]
    fn test_expiration_releases_capacity() {
        let t0 = Instant::now();
        let fake_clock = FakeRevisionClock::new(t0);
        let mut registry =
            SftpTextRevisionRegistry::with_clock_and_entropy(fake_clock.clone(), OsEntropySource);

        let bytes = b"payload";
        let attrs = sample_regular_attributes(bytes.len());

        // Fill session to 16 tokens
        for i in 0..MAX_PER_OWNER_REVISIONS {
            let ctx = SftpRevisionContext::new(
                "h-1",
                "sess-alpha",
                "10.0.0.1:22",
                1,
                format!("/file_{i}.txt"),
            )
            .unwrap();
            let snap = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
            registry.issue(ctx, snap).unwrap();
        }
        assert_eq!(registry.len(), 16);

        // Advance fake clock past REVISION_TTL (601 seconds)
        fake_clock.advance(Duration::from_secs(601));

        // Issuing a new token now prunes the 16 expired tokens and succeeds
        let ctx_new =
            SftpRevisionContext::new("h-1", "sess-alpha", "10.0.0.1:22", 1, "/file_fresh.txt")
                .unwrap();
        let snap_new = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
        let new_token = registry
            .issue(ctx_new.clone(), snap_new)
            .expect("issue should succeed after expired records are pruned");

        assert_eq!(registry.len(), 1);
        assert!(registry.lookup_validated(&new_token, &ctx_new).is_ok());
    }

    #[test]
    fn test_explicit_context_and_generation_revocation_isolation() {
        let mut registry = SftpTextRevisionRegistry::new();
        let bytes = b"data";
        let attrs = sample_regular_attributes(bytes.len());

        // Session 1 Generation 1: 3 tokens
        let mut s1_g1_tokens = Vec::new();
        for i in 0..3 {
            let ctx = SftpRevisionContext::new(
                "h-1",
                "sess-1",
                "10.0.0.1:22",
                1,
                format!("/s1_g1_{i}.txt"),
            )
            .unwrap();
            let snap = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
            s1_g1_tokens.push(registry.issue(ctx, snap).unwrap());
        }

        // Session 1 Generation 2: 2 tokens (e.g. after reconnection)
        let mut s1_g2_tokens = Vec::new();
        for i in 0..2 {
            let ctx = SftpRevisionContext::new(
                "h-1",
                "sess-1",
                "10.0.0.1:22",
                2,
                format!("/s1_g2_{i}.txt"),
            )
            .unwrap();
            let snap = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
            s1_g2_tokens.push(registry.issue(ctx, snap).unwrap());
        }

        // Session 2 Generation 1: 4 tokens (independent session)
        let mut s2_g1_tokens = Vec::new();
        for i in 0..4 {
            let ctx = SftpRevisionContext::new(
                "h-1",
                "sess-2",
                "10.0.0.1:22",
                1,
                format!("/s2_g1_{i}.txt"),
            )
            .unwrap();
            let snap = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
            s2_g1_tokens.push(registry.issue(ctx, snap).unwrap());
        }

        assert_eq!(registry.len(), 9);

        // 1. Revoke (sess-1, gen 1) via on_session_reconnected
        let purged = registry.on_session_reconnected("sess-1", 1);
        assert_eq!(purged, 3);
        assert_eq!(registry.len(), 6);

        // Verify s1_g1 tokens are revoked
        for tok in &s1_g1_tokens {
            assert!(!registry.contains(tok));
        }

        // Verify s1_g2 and s2_g1 tokens remain completely intact
        for tok in &s1_g2_tokens {
            assert!(registry.contains(tok));
        }
        for tok in &s2_g1_tokens {
            assert!(registry.contains(tok));
        }

        // 2. Disconnect sess-2 via on_session_disconnected
        let purged_s2 = registry.on_session_disconnected("sess-2", 1);
        assert_eq!(purged_s2, 4);
        assert_eq!(registry.len(), 2);

        // sess-1 gen 2 tokens still remain intact
        for tok in &s1_g2_tokens {
            assert!(registry.contains(tok));
        }
    }

    #[test]
    fn test_opaque_token_uniqueness_and_entropy_failure_fail_closed() {
        // Uniqueness under normal entropy
        let mut registry = SftpTextRevisionRegistry::new();
        let bytes = b"entropy test";
        let attrs = sample_regular_attributes(bytes.len());

        let mut tokens = std::collections::HashSet::new();
        for i in 0..10 {
            let ctx =
                SftpRevisionContext::new("h-1", "s-1", "10.0.0.1:22", 1, format!("/t_{i}.txt"))
                    .unwrap();
            let snap = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();
            let tok = registry.issue(ctx, snap).unwrap();
            assert!(tok.starts_with("rev-sftp-"));
            assert!(tokens.insert(tok));
        }
        assert_eq!(tokens.len(), 10);

        // Fail-closed semantics under injected entropy failure
        let mut failing_registry = SftpTextRevisionRegistry::with_clock_and_entropy(
            SystemRevisionClock,
            FailingEntropySource,
        );
        let ctx = SftpRevisionContext::new("h-1", "s-1", "10.0.0.1:22", 1, "/fail.txt").unwrap();
        let snap = SftpTextReadSnapshot::from_verified_read(bytes, &attrs, &attrs).unwrap();

        assert_eq!(
            failing_registry.issue(ctx, snap),
            Err(RevisionError::EntropyFailure)
        );
        assert_eq!(failing_registry.len(), 0);
    }

    #[test]
    fn test_active_token_collision_refused_preserving_existing_record() {
        let deterministic_entropy = DeterministicEntropySource::new([0xaa; 32]);
        let mut registry = SftpTextRevisionRegistry::with_clock_and_entropy(
            SystemRevisionClock,
            deterministic_entropy,
        );

        let ctx1 = SftpRevisionContext::new("h-1", "s-1", "10.0.0.1:22", 1, "/first.txt").unwrap();
        let bytes1 = b"first content";
        let attrs1 = sample_regular_attributes(bytes1.len());
        let snap1 = SftpTextReadSnapshot::from_verified_read(bytes1, &attrs1, &attrs1).unwrap();

        let token1 = registry
            .issue(ctx1.clone(), snap1)
            .expect("first issue must succeed");
        assert_eq!(registry.len(), 1);

        // Attempt second issue that produces identical token due to deterministic entropy
        let ctx2 =
            SftpRevisionContext::new("h-1", "s-1", "10.0.0.1:22", 1, "/second_colliding.txt")
                .unwrap();
        let bytes2 = b"second content";
        let attrs2 = sample_regular_attributes(bytes2.len());
        let snap2 = SftpTextReadSnapshot::from_verified_read(bytes2, &attrs2, &attrs2).unwrap();

        let collision_result = registry.issue(ctx2, snap2);
        assert_eq!(collision_result, Err(RevisionError::TokenCollision));

        // Registry length remains 1
        assert_eq!(registry.len(), 1);

        // Verify the original record remains completely intact and was not overwritten
        let record = registry
            .lookup_validated(&token1, &ctx1)
            .expect("first record must remain intact");
        assert_eq!(record.context().remote_path(), "/first.txt");
        assert_eq!(record.snapshot().size_bytes(), bytes1.len() as u64);
    }

    #[test]
    fn test_same_size_same_mtime_changed_content_conflict() {
        let content_a = b"0123456789";
        let content_b = b"012345678X"; // Same byte length (10), different content

        let attrs = sample_regular_attributes(10);

        let snap_a = SftpTextReadSnapshot::from_verified_read(content_a, &attrs, &attrs).unwrap();
        let snap_b = SftpTextReadSnapshot::from_verified_read(content_b, &attrs, &attrs).unwrap();

        // Sizes and mtimes are identical
        assert_eq!(snap_a.size_bytes(), snap_b.size_bytes());
        assert_eq!(snap_a.mtime(), snap_b.mtime());

        // SHA-256 hashes differ
        assert_ne!(snap_a.content_sha256(), snap_b.content_sha256());

        // Must detect content hash conflict rather than relying on stat only
        let conflict = snap_a.check_conflict(&snap_b);
        assert!(matches!(
            conflict,
            Err(RevisionConflict::ContentHashMismatch { expected, actual })
                if expected == snap_a.content_sha256() && actual == snap_b.content_sha256()
        ));
    }

    #[test]
    fn test_unchanged_snapshot_matches_and_attribute_drift() {
        let content = b"unchanged content";
        let attrs = sample_regular_attributes(content.len());

        let original = SftpTextReadSnapshot::from_verified_read(content, &attrs, &attrs).unwrap();
        let fresh_identical =
            SftpTextReadSnapshot::from_verified_read(content, &attrs, &attrs).unwrap();

        // Exact match
        assert_eq!(original.check_conflict(&fresh_identical), Ok(()));

        // Fresh valid snapshot has both different bytes/hash and size 999.
        // The existing production check correctly prioritizes SHA-256 over size,
        // returning ContentHashMismatch. Assert ContentHashMismatch with correct
        // hashes and explicitly assert the 17 and 999 byte sizes.
        let drifted_size_attrs =
            SftpFileAttributes::regular(999, S_IFREG | 0o644, 1000, 1000, 1730000000);
        let drifted_size_bytes = vec![b'a'; 999];
        let drifted_size_snap = SftpTextReadSnapshot::from_verified_read(
            &drifted_size_bytes,
            &drifted_size_attrs,
            &drifted_size_attrs,
        )
        .unwrap();
        assert_eq!(original.size_bytes(), 17);
        assert_eq!(drifted_size_snap.size_bytes(), 999);
        assert_ne!(
            original.content_sha256(),
            drifted_size_snap.content_sha256()
        );
        assert_eq!(
            original.check_conflict(&drifted_size_snap),
            Err(RevisionConflict::ContentHashMismatch {
                expected: original.content_sha256().to_string(),
                actual: drifted_size_snap.content_sha256().to_string(),
            })
        );

        // Mtime drift
        let drifted_mtime_attrs = SftpFileAttributes::regular(
            content.len() as u64,
            S_IFREG | 0o644,
            1000,
            1000,
            1730009999,
        );
        let drifted_mtime_snap = SftpTextReadSnapshot::from_verified_read(
            content,
            &drifted_mtime_attrs,
            &drifted_mtime_attrs,
        )
        .unwrap();
        assert!(matches!(
            original.check_conflict(&drifted_mtime_snap),
            Err(RevisionConflict::MtimeMismatch {
                expected: 1730000000,
                actual: 1730009999
            })
        ));

        // Permissions drift
        let drifted_perm_attrs = SftpFileAttributes::regular(
            content.len() as u64,
            S_IFREG | 0o777,
            1000,
            1000,
            1730000000,
        );
        let drifted_perm_snap = SftpTextReadSnapshot::from_verified_read(
            content,
            &drifted_perm_attrs,
            &drifted_perm_attrs,
        )
        .unwrap();
        assert!(matches!(
            original.check_conflict(&drifted_perm_snap),
            Err(RevisionConflict::PermissionsMismatch {
                expected: 0o100644,
                actual: 0o100777
            })
        ));

        // UID drift
        let drifted_uid_attrs = SftpFileAttributes::regular(
            content.len() as u64,
            S_IFREG | 0o644,
            2000,
            1000,
            1730000000,
        );
        let drifted_uid_snap = SftpTextReadSnapshot::from_verified_read(
            content,
            &drifted_uid_attrs,
            &drifted_uid_attrs,
        )
        .unwrap();
        assert!(matches!(
            original.check_conflict(&drifted_uid_snap),
            Err(RevisionConflict::UidMismatch {
                expected: 1000,
                actual: 2000
            })
        ));

        // GID drift
        let drifted_gid_attrs = SftpFileAttributes::regular(
            content.len() as u64,
            S_IFREG | 0o644,
            1000,
            3000,
            1730000000,
        );
        let drifted_gid_snap = SftpTextReadSnapshot::from_verified_read(
            content,
            &drifted_gid_attrs,
            &drifted_gid_attrs,
        )
        .unwrap();
        assert!(matches!(
            original.check_conflict(&drifted_gid_snap),
            Err(RevisionConflict::GidMismatch {
                expected: 1000,
                actual: 3000
            })
        ));
    }
}
