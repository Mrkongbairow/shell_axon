//! Production-grade session-bound SFTP operations and isolated demo backend.
//!
//! Enforces Security Invariants:
//! 1. Production operations are strictly bound to live SSH session handles keyed by exact `(session_id, session_generation)`.
//! 2. Mutating operations MUST pass through the native typed security review / proposal / broker pipeline.
//! 3. Renderer is unprivileged: never accepts local file paths from renderer and never emits them.
//! 4. Demo operations are strictly isolated to in-memory VFS with no real network path.
//! 5. Explicit fail-closed backend isolation: missing handles in non-demo mode return errors and never fall back to demo.

use crate::security::broker::generate_os_random_id;
use crate::security::ids::ProposalId;
use crate::session::transport::SshSessionHandle;
use russh_sftp::protocol::OpenFlags;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const MAX_PREVIEW_BYTES: u64 = 512 * 1024; // 512 KiB
pub const MAX_UPLOAD_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
pub const MAX_DOWNLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const MAX_DIR_ENTRIES: usize = 2000;
pub const MAX_PENDING_TICKETS: usize = 32;
pub const MAX_CONCURRENT_TRANSFERS: usize = 4;
pub const TICKET_TTL_SECS: i64 = 300; // 5 minutes
pub const CHUNK_SIZE: usize = 64 * 1024; // 64 KiB
pub const EVENT_SFTP_PROGRESS: &str = "shellaxon://sftp-transfer-progress";
pub const SFTP_CONTROL_TIMEOUT: Duration = Duration::from_secs(15);
pub const SFTP_TRANSFER_IO_TIMEOUT: Duration = Duration::from_secs(30);

fn closed_remote_error(operation: &str) -> String {
    format!("{}；远端错误详情已隐藏", operation)
}

async fn bounded_remote<F, T, E>(future: F, operation: &str) -> Result<T, String>
where
    F: Future<Output = Result<T, E>>,
{
    match tokio::time::timeout(SFTP_CONTROL_TIMEOUT, future).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(closed_remote_error(operation)),
        Err(_) => Err(format!("{}超时，操作已终止", operation)),
    }
}

async fn wait_for_cancel(cancel: &AtomicBool, handle: &SshSessionHandle) {
    loop {
        if cancel.load(Ordering::SeqCst) || handle.is_disconnected() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn bounded_remote_transfer<F, T, E>(
    future: F,
    cancel: &AtomicBool,
    handle: &SshSessionHandle,
    operation: &str,
) -> Result<T, String>
where
    F: Future<Output = Result<T, E>>,
{
    tokio::select! {
        result = tokio::time::timeout(SFTP_TRANSFER_IO_TIMEOUT, future) => {
            match result {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(_)) => Err(closed_remote_error(operation)),
                Err(_) => Err(format!("{}超时，操作已终止", operation)),
            }
        }
        _ = wait_for_cancel(cancel, handle) => Err("传输已取消或 SSH 连接已断开".to_string()),
    }
}

/// Strongly-typed SFTP directory entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpEntry {
    pub name: String,
    pub is_directory: bool,
    #[serde(default)]
    pub is_symlink: bool,
    pub size_bytes: u64,
    pub formatted_size: String,
    pub permissions: String,
    pub modified_at: String,
}

/// Transfer progress event emitted to Tauri listeners.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpTransferProgressEvent {
    pub transfer_id: String,
    pub session_id: String,
    pub generation: u64,
    pub direction: String, // "upload" | "download"
    pub filename: String,
    pub bytes_completed: u64,
    pub bytes_total: u64,
    pub progress_percent: u8,
    pub speed_formatted: String,
    pub status: String, // "in_progress" | "completed" | "failed" | "cancelled"
    pub error_message: Option<String>,
}

/// Event sink trait for emitting SFTP transfer progress events.
pub trait SftpEventSink: Send + Sync {
    fn emit_transfer_progress(&self, event: &SftpTransferProgressEvent) -> Result<(), String>;
}

/// Default in-memory event sink for deterministic tests.
#[derive(Default)]
pub struct InMemorySftpEventSink {
    pub events: Mutex<Vec<SftpTransferProgressEvent>>,
}

impl InMemorySftpEventSink {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded_events(&self) -> Vec<SftpTransferProgressEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl SftpEventSink for InMemorySftpEventSink {
    fn emit_transfer_progress(&self, event: &SftpTransferProgressEvent) -> Result<(), String> {
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

/// Formats byte count into human-readable representation.
pub fn format_file_size(size_bytes: u64) -> String {
    if size_bytes < 1024 {
        format!("{} B", size_bytes)
    } else if size_bytes < 1024 * 1024 {
        format!("{:.1} KB", size_bytes as f64 / 1024.0)
    } else if size_bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", size_bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", size_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Formats POSIX mode permissions into `drwxr-xr-x` string.
pub fn format_permissions(mode: Option<u32>, is_dir: bool, is_symlink: bool) -> String {
    let prefix = if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    };
    match mode {
        Some(m) => {
            let r1 = if m & 0o400 != 0 { 'r' } else { '-' };
            let w1 = if m & 0o200 != 0 { 'w' } else { '-' };
            let x1 = if m & 0o100 != 0 { 'x' } else { '-' };
            let r2 = if m & 0o040 != 0 { 'r' } else { '-' };
            let w2 = if m & 0o020 != 0 { 'w' } else { '-' };
            let x2 = if m & 0o010 != 0 { 'x' } else { '-' };
            let r3 = if m & 0o004 != 0 { 'r' } else { '-' };
            let w3 = if m & 0o002 != 0 { 'w' } else { '-' };
            let x3 = if m & 0o001 != 0 { 'x' } else { '-' };
            format!(
                "{}{}{}{}{}{}{}{}{}{}",
                prefix, r1, w1, x1, r2, w2, x2, r3, w3, x3
            )
        }
        None => {
            if is_dir {
                "drwxr-xr-x".to_string()
            } else {
                "-rw-r--r--".to_string()
            }
        }
    }
}

/// Formats UNIX epoch mtime to human readable UTC date time string.
pub fn format_mtime(mtime: Option<u32>) -> String {
    match mtime {
        Some(t) => {
            if let Some(dt) = chrono::DateTime::from_timestamp(t as i64, 0) {
                dt.format("%Y-%m-%d %H:%M").to_string()
            } else {
                String::new()
            }
        }
        None => String::new(),
    }
}

/// Validates whether an entry name is safe without transformation.
pub fn is_safe_entry_name(name: &str) -> bool {
    let trimmed = name.trim();
    name == trimmed
        && !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.contains('\0')
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.chars().any(|c| c.is_control())
}

/// Strict shared remote-path validator and canonicalizer.
///
/// Rules:
/// - Absolute Unix-style path starting with `/`.
/// - Rejects NUL and ASCII control characters.
/// - Rejects backslashes (`\`).
/// - Input capped at 4096 UTF-8 bytes.
/// - Collapses repeated `/` and `.` components.
/// - Rejects `..` components (fail closed, no directory traversal).
/// - Preserves `/` only where valid.
pub fn canonicalize_remote_path(path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("路径不能为空".to_string());
    }
    if path != path.trim() {
        return Err("远端路径首尾禁止包含空白字符".to_string());
    }
    if path.len() > 4096 {
        return Err("路径长度超过 4096 字节上限".to_string());
    }
    if path.contains('\0') || path.chars().any(|c| c.is_control()) {
        return Err("路径包含控制字符或空字符".to_string());
    }
    if path.contains('\\') {
        return Err("远端路径禁止包含反斜杠 ('\\')".to_string());
    }
    if !path.starts_with('/') {
        return Err("远端路径必须是以 '/' 开头的绝对路径".to_string());
    }

    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err("路径中严禁包含路径穿越组件 ('..')".to_string());
        }
        parts.push(seg);
    }

    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// Explicit Unix path splitter that does NOT use platform-native `Path`.
/// Guarantees exact Unix `/` handling across Windows, Linux, and macOS.
pub fn split_unix_parent_filename(path: &str) -> Result<(String, String), String> {
    let norm = canonicalize_remote_path(path)?;
    if norm == "/" {
        return Err("根路径无法分离父目录与文件名".to_string());
    }
    let idx = norm.rfind('/').ok_or_else(|| "无法解析路径".to_string())?;
    let parent = if idx == 0 {
        "/".to_string()
    } else {
        norm[..idx].to_string()
    };
    let filename = norm[idx + 1..].to_string();
    if filename.is_empty() {
        return Err("文件名不能为空".to_string());
    }
    Ok((parent, filename))
}

// ---------------------------------------------------------------------------
// Backend-only payload tickets and secure random staging
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UploadTicket {
    pub ticket_id: String,
    pub proposal_id: ProposalId,
    pub session_id: String,
    pub session_generation: u64,
    pub remote_path: String,
    pub staging_path: PathBuf,
    pub size_bytes: u64,
    pub file_hash: String,
    pub display_filename: String,
    pub created_at_utc: i64,
}

#[derive(Debug, Clone)]
pub struct TextTicket {
    pub ticket_id: String,
    pub proposal_id: ProposalId,
    pub session_id: String,
    pub session_generation: u64,
    pub remote_path: String,
    pub content: Vec<u8>,
    pub size_bytes: u64,
    pub content_hash: String,
    pub created_at_utc: i64,
}

#[derive(Debug, Clone)]
pub enum BackendTicket {
    Upload(UploadTicket),
    Text(TextTicket),
}

impl BackendTicket {
    pub fn cleanup(self) {
        if let Self::Upload(ticket) = self {
            let _ = std::fs::remove_file(ticket.staging_path);
        }
    }
}

/// Prefix shared by every per-process staging directory name.
const STAGING_DIR_PREFIX: &str = "process_";

/// Suffix of the sibling liveness-lock file that guards a staging directory.
const STAGING_LOCK_SUFFIX: &str = ".lock";

/// Upper bound on how many direct children of the staging base directory a
/// single startup sweep inspects, keeping worst-case startup work bounded.
const MAX_STAGING_SWEEP_ENTRIES: usize = 256;

/// Opens `lock_path` and holds it exclusively for the lifetime of the returned
/// handle, creating the file first when `create` is set.
///
/// While the handle is alive no other process can take the same lock, so a peer
/// can tell whether the owning process is still running by attempting the same
/// exclusive open. On Windows this uses `share_mode(0)` (deny all sharing);
/// elsewhere an advisory exclusive lock is taken via [`std::fs::File::try_lock`].
fn open_exclusive_lock(lock_path: &Path, create: bool) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    if create {
        opts.create(true);
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Deny every other handle so a concurrent instance's probe fails while
        // we hold the lock.
        opts.share_mode(0);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let file = opts.open(lock_path)?;

    #[cfg(not(windows))]
    {
        // Advisory exclusive lock; `WouldBlock` means a live process holds it.
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "staging liveness lock is held by a live process",
                ));
            }
            Err(std::fs::TryLockError::Error(inner)) => return Err(inner),
        }
    }

    Ok(file)
}

/// Path of the sibling liveness-lock file that guards the directory `dir_name`.
fn staging_lock_path(base: &Path, dir_name: &str) -> PathBuf {
    base.join(format!("{dir_name}{STAGING_LOCK_SUFFIX}"))
}

/// Runs `remove` only when `lock_path` is not held by a live process.
///
/// The probe handle is released before `remove` runs, because on Windows an
/// exclusively-held file cannot itself be deleted. Returns `true` on removal.
fn reclaim_if_unlocked(lock_path: &Path, remove: impl FnOnce() -> std::io::Result<()>) -> bool {
    match open_exclusive_lock(lock_path, false) {
        Ok(guard) => {
            drop(guard);
            remove().is_ok()
        }
        // Still held by a running instance (or unreadable): never touch it.
        Err(_) => false,
    }
}

/// Sweeps `base` for staging artifacts left behind by processes that are no
/// longer running, and reclaims them.
///
/// A staging directory's liveness lock is always created *before* the directory
/// itself, so a visible `process_*` directory always already has a lock: a
/// concurrent sweep can never delete a directory that another instance is still
/// bringing up. Cleanup is best-effort and never reports an error, so it can
/// never prevent the application from starting.
fn sweep_abandoned_staging_directories(base: &Path) {
    let entries = match std::fs::read_dir(base) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    // Bounded: only the first `MAX_STAGING_SWEEP_ENTRIES` direct children are
    // inspected, so worst-case startup work stays bounded.
    for entry in entries.flatten().take(MAX_STAGING_SWEEP_ENTRIES) {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with(STAGING_DIR_PREFIX) {
            continue;
        }

        let path = entry.path();

        if path.is_dir() {
            // A directory is only ever created after its lock is already held,
            // so a directory without a sibling lock can only be a leftover from
            // a build that predates this mechanism: it is safe to reclaim.
            let lock_path = staging_lock_path(base, &name);
            if !lock_path.exists() {
                let _ = std::fs::remove_dir_all(&path);
                continue;
            }
            let _ = reclaim_if_unlocked(&lock_path, || {
                std::fs::remove_dir_all(&path)?;
                let _ = std::fs::remove_file(&lock_path);
                Ok(())
            });
        } else if let Some(dir_name) = name.strip_suffix(STAGING_LOCK_SUFFIX) {
            // Orphan lock file: its directory never materialised, i.e. the
            // process died right after taking the lock. Reclaim it if unlocked;
            // if it is still held, another instance is mid-startup.
            if base.join(dir_name).exists() {
                // The matching directory entry drives its own reclamation.
                continue;
            }
            let _ = reclaim_if_unlocked(&path, || std::fs::remove_file(&path));
        }
    }
}

/// Backend-owned per-process random staging directory.
pub struct StagingDirectory {
    path: PathBuf,
    /// Path of the sibling liveness-lock file held for this directory.
    lock_path: PathBuf,
    /// Liveness guard: holds an exclusive OS lock on `lock_path` while this
    /// directory is alive, so concurrent instances can recognise it as owned by
    /// a running process. `None` only after [`Drop`] has released it.
    lock_guard: Option<std::fs::File>,
}

impl StagingDirectory {
    /// The shared, process-wide staging base for this platform.
    ///
    /// Production uses a per-user protected location on Windows and the system
    /// temp directory elsewhere. It is deliberately *shared*: every instance and
    /// every thread writes here, so one sweep can reclaim artifacts left behind
    /// by dead instances. A caller that needs to reason about the exact contents
    /// of a base (notably a test) must therefore use [`StagingDirectory::new_in`]
    /// with a directory of its own.
    fn default_base() -> Result<PathBuf, String> {
        #[cfg(all(windows, not(test)))]
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "无法定位当前用户的受保护应用数据目录".to_string())?
            .join("Shellaxon")
            .join("staging");

        #[cfg(any(not(windows), test))]
        let base = std::env::temp_dir().join("shellaxon-staging");

        Ok(base)
    }

    /// Creates a staging directory under the shared platform default.
    pub fn new() -> Result<Self, String> {
        Self::new_in(Self::default_base()?)
    }

    /// Creates a staging directory under an explicit `base`.
    ///
    /// The base is injectable so callers can isolate their staging area. Tests
    /// give every test its own unique base: the shared default is written by
    /// every process and thread, so a concurrent sweep or liveness probe from an
    /// unrelated instance can transiently hold a lock file open and make a
    /// best-effort delete fail — which is a property of the *environment*, not of
    /// the staging code.
    pub fn new_in(base: PathBuf) -> Result<Self, String> {
        let rand_id =
            generate_os_random_id("stg").map_err(|_| "生成暂存目录随机标识失败".to_string())?;

        std::fs::create_dir_all(&base).map_err(|_| "创建受保护暂存根目录失败".to_string())?;

        // Reclaim staging artifacts abandoned by earlier, now-dead instances
        // before creating our own. Best-effort: never blocks startup.
        sweep_abandoned_staging_directories(&base);

        let stem = format!("{}{}_{}", STAGING_DIR_PREFIX, std::process::id(), rand_id);
        let path = base.join(&stem);
        let lock_path = staging_lock_path(&base, &stem);

        // Take the liveness lock *before* creating the directory, so the
        // directory is never observable by a concurrent sweep without a held
        // lock. Roll back on any failure so nothing is left behind.
        let lock_guard = match open_exclusive_lock(&lock_path, true) {
            Ok(guard) => guard,
            Err(_) => return Err("创建暂存目录存活锁失败".to_string()),
        };

        if std::fs::create_dir(&path).is_err() {
            drop(lock_guard);
            let _ = std::fs::remove_file(&lock_path);
            return Err("创建独占暂存目录失败".to_string());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o700);
            if std::fs::set_permissions(&path, perms).is_err() {
                drop(lock_guard);
                let _ = std::fs::remove_dir_all(&path);
                let _ = std::fs::remove_file(&lock_path);
                return Err("设置暂存目录权限失败".to_string());
            }
        }

        Ok(Self {
            path,
            lock_path,
            lock_guard: Some(lock_guard),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Creates an opaque random staging file with restrictive permissions.
    /// Never includes the user-selected filename in the staging path.
    pub fn create_staging_file(&self) -> Result<(PathBuf, std::fs::File), String> {
        let rand_id =
            generate_os_random_id("up").map_err(|_| "生成暂存文件标识失败".to_string())?;
        let file_path = self.path.join(format!("stg_{}.dat", rand_id));

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            let file = opts
                .open(&file_path)
                .map_err(|_| "无法以限制权限创建暂存文件".to_string())?;
            Ok((file_path, file))
        }

        #[cfg(not(unix))]
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            let file = opts
                .open(&file_path)
                .map_err(|_| "无法创建暂存文件".to_string())?;
            Ok((file_path, file))
        }
    }
}

/// Best-effort removal with a few short retries.
///
/// A concurrent instance's liveness probe opens a staging lock file with
/// deny-all sharing (`share_mode(0)` on Windows, an advisory lock elsewhere), so
/// a delete can transiently fail while that probe holds the file. A handful of
/// short retries close that window. `NotFound` is treated as success.
///
/// If the artifact is *still* held after the retries it is left behind — that is
/// expected, not a leak: an orphaned lock file whose directory no longer exists
/// is reclaimed by the next startup sweep
/// ([`sweep_abandoned_staging_directories`]), so a residual is self-healing.
fn remove_best_effort_with_retry(path: &Path, remove: impl Fn(&Path) -> std::io::Result<()>) {
    const ATTEMPTS: u32 = 5;
    const RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

    for attempt in 0..ATTEMPTS {
        match remove(path) {
            Ok(()) => return,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if attempt + 1 < ATTEMPTS => std::thread::sleep(RETRY_DELAY),
            Err(_) => return,
        }
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        // Release the liveness lock first: on Windows an exclusively-held file
        // would otherwise block removal of the lock file itself.
        //
        // Releasing the lock re-opens a narrow window: another instance that is
        // starting up may probe this exact lock file to decide whether we are
        // still alive, opening it with deny-all sharing
        // (`open_exclusive_lock(..., false)` -> `share_mode(0)`), and on Windows a
        // file held with deny-all sharing cannot be deleted. That probe is
        // short-lived, so `remove_best_effort_with_retry` absorbs the transient
        // failure instead of giving up on the first error.
        //
        // If an artifact still survives after the retries it is left behind on
        // purpose: this is expected and self-healing, not a leak. The next
        // startup sweep (`sweep_abandoned_staging_directories`) reclaims an
        // orphaned lock file whose staging directory is gone, and a staging
        // directory whose lock is free.
        drop(self.lock_guard.take());
        remove_best_effort_with_retry(&self.path, |path| std::fs::remove_dir_all(path));
        remove_best_effort_with_retry(&self.lock_path, |path| std::fs::remove_file(path));
    }
}

pub struct BackendTicketStore {
    tickets: Mutex<HashMap<String, BackendTicket>>,
    staging: StagingDirectory,
}

impl BackendTicketStore {
    fn with_staging(staging: StagingDirectory) -> Self {
        Self {
            tickets: Mutex::new(HashMap::new()),
            staging,
        }
    }

    pub fn new() -> Result<Self, String> {
        Ok(Self::with_staging(StagingDirectory::new()?))
    }

    /// Test-only constructor that isolates the staging base.
    #[cfg(test)]
    fn new_in(base: PathBuf) -> Result<Self, String> {
        Ok(Self::with_staging(StagingDirectory::new_in(base)?))
    }

    pub fn staging(&self) -> &StagingDirectory {
        &self.staging
    }

    pub fn staging_dir(&self) -> &Path {
        self.staging.path()
    }

    pub fn prune_expired(&self, now_utc: i64) {
        let mut map = self.tickets.lock().unwrap();
        let mut to_remove = Vec::new();
        for (id, ticket) in map.iter() {
            let created = match ticket {
                BackendTicket::Upload(t) => t.created_at_utc,
                BackendTicket::Text(t) => t.created_at_utc,
            };
            if now_utc >= created + TICKET_TTL_SECS {
                to_remove.push(id.clone());
            }
        }
        for id in to_remove {
            if let Some(BackendTicket::Upload(t)) = map.remove(&id) {
                let _ = std::fs::remove_file(&t.staging_path);
            }
        }
    }

    pub fn insert(&self, ticket: BackendTicket, now_utc: i64) -> Result<String, String> {
        self.prune_expired(now_utc);
        let mut map = self.tickets.lock().unwrap();
        if map.len() >= MAX_PENDING_TICKETS {
            return Err("待处理提议凭据达到上限 (32)，请先完成或取消现有操作".to_string());
        }
        let (id, key) = match &ticket {
            BackendTicket::Upload(t) => (t.ticket_id.clone(), t.proposal_id.to_string()),
            BackendTicket::Text(t) => (t.ticket_id.clone(), t.proposal_id.to_string()),
        };
        if map.contains_key(&key) {
            if let BackendTicket::Upload(t) = &ticket {
                let _ = std::fs::remove_file(&t.staging_path);
            }
            return Err("该提议已存在后端暂存凭据，拒绝覆盖".to_string());
        }
        map.insert(key, ticket);
        Ok(id)
    }

    /// Atomically takes the ticket exactly once (one-shot consumption).
    pub fn take(&self, proposal_id: &str) -> Option<BackendTicket> {
        let mut map = self.tickets.lock().unwrap();
        map.remove(proposal_id)
    }

    pub fn remove_and_cleanup(&self, proposal_id: &str) {
        let mut map = self.tickets.lock().unwrap();
        if let Some(BackendTicket::Upload(t)) = map.remove(proposal_id) {
            let _ = std::fs::remove_file(&t.staging_path);
        }
    }

    pub fn cleanup_session(&self, session_id: &str, generation: Option<u64>) {
        let mut map = self.tickets.lock().unwrap();
        let mut to_remove = Vec::new();
        for (key, ticket) in map.iter() {
            let (sid, gen) = match ticket {
                BackendTicket::Upload(t) => (&t.session_id, t.session_generation),
                BackendTicket::Text(t) => (&t.session_id, t.session_generation),
            };
            if sid == session_id && generation.is_none_or(|g| gen <= g) {
                to_remove.push(key.clone());
            }
        }
        for key in to_remove {
            if let Some(BackendTicket::Upload(t)) = map.remove(&key) {
                let _ = std::fs::remove_file(&t.staging_path);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Active Transfer Manager
// ---------------------------------------------------------------------------

struct TransferRecord {
    session_id: String,
    generation: u64,
    cancel_token: Arc<AtomicBool>,
}

pub struct TransferManager {
    transfers: Mutex<HashMap<String, TransferRecord>>,
}

impl Default for TransferManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TransferManager {
    pub fn new() -> Self {
        Self {
            transfers: Mutex::new(HashMap::new()),
        }
    }

    pub fn register_transfer(
        &self,
        transfer_id: &str,
        session_id: &str,
        generation: u64,
    ) -> Result<Arc<AtomicBool>, String> {
        let mut map = self.transfers.lock().unwrap();
        let session_active = map
            .values()
            .filter(|r| r.session_id == session_id && !r.cancel_token.load(Ordering::SeqCst))
            .count();
        if session_active >= MAX_CONCURRENT_TRANSFERS {
            return Err("并发传输数量达到上限 (4)，请等待前序传输完成".to_string());
        }
        if map.contains_key(transfer_id) {
            return Err("传输标识已存在，拒绝覆盖活动传输".to_string());
        }
        let cancel = Arc::new(AtomicBool::new(false));
        map.insert(
            transfer_id.to_string(),
            TransferRecord {
                session_id: session_id.to_string(),
                generation,
                cancel_token: cancel.clone(),
            },
        );
        Ok(cancel)
    }

    pub fn cancel_transfer(&self, session_id: &str, transfer_id: &str) -> bool {
        let map = self.transfers.lock().unwrap();
        if let Some(rec) = map.get(transfer_id) {
            if rec.session_id == session_id {
                rec.cancel_token.store(true, Ordering::SeqCst);
                return true;
            }
        }
        false
    }

    pub fn remove_transfer(&self, transfer_id: &str) {
        let mut map = self.transfers.lock().unwrap();
        map.remove(transfer_id);
    }

    pub fn cancel_session(&self, session_id: &str, generation: Option<u64>) {
        let map = self.transfers.lock().unwrap();
        for rec in map.values() {
            if rec.session_id == session_id && generation.is_none_or(|g| rec.generation <= g) {
                rec.cancel_token.store(true, Ordering::SeqCst);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Demo VFS Backend
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DemoSftpBackend {
    vfs: Arc<Mutex<HashMap<String, Vec<SftpEntry>>>>,
}

impl Default for DemoSftpBackend {
    fn default() -> Self {
        let mut b = Self {
            vfs: Arc::new(Mutex::new(HashMap::new())),
        };
        b.init_fixtures();
        b
    }
}

impl DemoSftpBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn init_fixtures(&mut self) {
        let www_entries = vec![
            SftpEntry {
                name: "app".to_string(),
                is_directory: true,
                is_symlink: false,
                size_bytes: 4096,
                formatted_size: "4.0 KB".to_string(),
                permissions: "drwxr-xr-x".to_string(),
                modified_at: "2026-09-10 14:12".to_string(),
            },
            SftpEntry {
                name: "nginx.conf".to_string(),
                is_directory: false,
                is_symlink: false,
                size_bytes: 2840,
                formatted_size: "2.8 KB".to_string(),
                permissions: "-rw-r--r--".to_string(),
                modified_at: "2026-09-09 18:30".to_string(),
            },
            SftpEntry {
                name: "error.log".to_string(),
                is_directory: false,
                is_symlink: false,
                size_bytes: 14520,
                formatted_size: "14.5 KB".to_string(),
                permissions: "-rw-r--r--".to_string(),
                modified_at: "2026-09-10 16:55".to_string(),
            },
        ];

        let app_entries = vec![
            SftpEntry {
                name: "index.js".to_string(),
                is_directory: false,
                is_symlink: false,
                size_bytes: 1024,
                formatted_size: "1.0 KB".to_string(),
                permissions: "-rw-r--r--".to_string(),
                modified_at: "2026-09-10 14:15".to_string(),
            },
            SftpEntry {
                name: "package.json".to_string(),
                is_directory: false,
                is_symlink: false,
                size_bytes: 512,
                formatted_size: "512 B".to_string(),
                permissions: "-rw-r--r--".to_string(),
                modified_at: "2026-09-10 14:10".to_string(),
            },
            SftpEntry {
                name: "logs".to_string(),
                is_directory: true,
                is_symlink: false,
                size_bytes: 4096,
                formatted_size: "4.0 KB".to_string(),
                permissions: "drwxr-xr-x".to_string(),
                modified_at: "2026-09-10 14:00".to_string(),
            },
        ];

        let mut map = self.vfs.lock().unwrap();
        map.insert("/var/www".to_string(), www_entries);
        map.insert("/var/www/app".to_string(), app_entries);
    }

    pub fn list_directory(&self, path: &str) -> Result<Vec<SftpEntry>, String> {
        let norm = canonicalize_remote_path(path)?;
        let map = self.vfs.lock().unwrap();
        if let Some(entries) = map.get(&norm) {
            let mut list = entries.clone();
            list.sort_by(|a, b| match (a.is_directory, b.is_directory) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
            });
            Ok(list)
        } else {
            Ok(Vec::new())
        }
    }

    pub fn read_file(&self, path: &str) -> Result<String, String> {
        let norm = canonicalize_remote_path(path)?;
        if norm == "/var/www/nginx.conf" {
            Ok(r#"server {
    listen 80;
    server_name localhost;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
    }
}
"#
            .to_string())
        } else if norm == "/var/www/app/package.json" {
            Ok(r#"{
  "name": "demo-app",
  "version": "1.0.0",
  "main": "index.js"
}
"#
            .to_string())
        } else if norm == "/var/www/app/index.js" {
            Ok(r#"console.log("Hello from Shellaxon Demo!");
"#
            .to_string())
        } else {
            let (_parent, filename) = split_unix_parent_filename(&norm)?;
            Ok(format!(
                "# Content of {}\n# Simulated demonstration file\n",
                filename
            ))
        }
    }

    pub fn create_file(&self, path: &str) -> Result<bool, String> {
        let norm = canonicalize_remote_path(path)?;
        let (parent, filename) = split_unix_parent_filename(&norm)?;
        let mut map = self.vfs.lock().unwrap();
        let entries = map.entry(parent).or_default();
        if entries.iter().any(|e| e.name == filename) {
            return Err(format!("目标文件已存在: {}", filename));
        }
        entries.push(SftpEntry {
            name: filename,
            is_directory: false,
            is_symlink: false,
            size_bytes: 0,
            formatted_size: "0 B".to_string(),
            permissions: "-rw-r--r--".to_string(),
            modified_at: "刚刚".to_string(),
        });
        Ok(true)
    }

    pub fn create_dir(&self, path: &str) -> Result<bool, String> {
        let norm = canonicalize_remote_path(path)?;
        let (parent, filename) = split_unix_parent_filename(&norm)?;
        let mut map = self.vfs.lock().unwrap();
        let entries = map.entry(parent).or_default();
        if entries.iter().any(|e| e.name == filename) {
            return Err(format!("目标目录已存在: {}", filename));
        }
        entries.push(SftpEntry {
            name: filename,
            is_directory: true,
            is_symlink: false,
            size_bytes: 4096,
            formatted_size: "4.0 KB".to_string(),
            permissions: "drwxr-xr-x".to_string(),
            modified_at: "刚刚".to_string(),
        });
        map.entry(norm).or_default();
        Ok(true)
    }

    pub fn rename(&self, source: &str, destination: &str) -> Result<bool, String> {
        let src_norm = canonicalize_remote_path(source)?;
        let dst_norm = canonicalize_remote_path(destination)?;
        let (src_parent, src_file) = split_unix_parent_filename(&src_norm)?;
        let (_dst_parent, dst_file) = split_unix_parent_filename(&dst_norm)?;

        let mut map = self.vfs.lock().unwrap();
        if let Some(entries) = map.get_mut(&src_parent) {
            for e in entries.iter_mut() {
                if e.name == src_file {
                    e.name = dst_file;
                    return Ok(true);
                }
            }
        }
        Err("源文件未找到".to_string())
    }

    pub fn delete(&self, path: &str, is_dir: bool) -> Result<bool, String> {
        let norm = canonicalize_remote_path(path)?;
        let (parent, filename) = split_unix_parent_filename(&norm)?;

        let mut map = self.vfs.lock().unwrap();
        if is_dir {
            if let Some(child_entries) = map.get(&norm) {
                if !child_entries.is_empty() {
                    return Err("目录非空，禁止删除".to_string());
                }
            }
            map.remove(&norm);
        }

        if let Some(entries) = map.get_mut(&parent) {
            let initial = entries.len();
            entries.retain(|e| e.name != filename);
            if entries.len() < initial {
                return Ok(true);
            }
        }
        Err("目标未找到".to_string())
    }

    pub fn write_text(&self, path: &str, content: &[u8]) -> Result<bool, String> {
        let norm = canonicalize_remote_path(path)?;
        let (parent, filename) = split_unix_parent_filename(&norm)?;
        let mut map = self.vfs.lock().unwrap();
        let entries = map.entry(parent).or_default();
        for e in entries.iter_mut() {
            if e.name == filename {
                e.size_bytes = content.len() as u64;
                e.formatted_size = format_file_size(e.size_bytes);
                e.modified_at = "刚刚".to_string();
                return Ok(true);
            }
        }
        entries.push(SftpEntry {
            name: filename,
            is_directory: false,
            is_symlink: false,
            size_bytes: content.len() as u64,
            formatted_size: format_file_size(content.len() as u64),
            permissions: "-rw-r--r--".to_string(),
            modified_at: "刚刚".to_string(),
        });
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// Production SFTP Backend
// ---------------------------------------------------------------------------

type SftpClientSession = Arc<tokio::sync::Mutex<russh_sftp::client::SftpSession>>;
type SftpClientCell = Arc<tokio::sync::OnceCell<SftpClientSession>>;
type SftpClientsMap = HashMap<(String, u64), SftpClientCell>;

pub struct ProductionSftpBackend {
    clients: tokio::sync::Mutex<SftpClientsMap>,
}

impl Default for ProductionSftpBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ProductionSftpBackend {
    pub fn new() -> Self {
        Self {
            clients: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Lazily opens and reuses an SFTP client bound to exact `(session_id, generation)`.
    /// Invariant: The `clients` map lock is NOT held across `.await`, preventing serialization
    /// of unrelated sessions and deadlocks.
    pub async fn get_client(
        &self,
        handle: &SshSessionHandle,
    ) -> Result<Arc<tokio::sync::Mutex<russh_sftp::client::SftpSession>>, String> {
        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        if handle.generation == 0 {
            return Err("会话代次无效".to_string());
        }

        let key = (handle.session_id.clone(), handle.generation);
        let cell = {
            let mut map = self.clients.lock().await;
            map.entry(key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::OnceCell::new()))
                .clone()
        };

        let init_res = cell
            .get_or_try_init(|| async {
                let sftp_sess =
                    bounded_remote(handle.open_sftp_session(), "打开 SFTP 子系统通道失败").await?;
                sftp_sess.set_timeout(SFTP_CONTROL_TIMEOUT.as_secs());
                Ok(Arc::new(tokio::sync::Mutex::new(sftp_sess)))
            })
            .await;

        match init_res {
            Ok(client) => Ok(client.clone()),
            Err(e) => {
                let mut map = self.clients.lock().await;
                map.remove(&key);
                Err(e)
            }
        }
    }

    /// Drops cached SFTP clients for a session.
    pub async fn drop_session(&self, session_id: &str, generation: Option<u64>) {
        let mut map = self.clients.lock().await;
        map.retain(|(sid, gen), _| !(sid == session_id && generation.is_none_or(|g| *gen <= g)));
    }
}

// ---------------------------------------------------------------------------
// RAII Guards for Clean Transfers
// ---------------------------------------------------------------------------

struct PartFileGuard<'a> {
    path: &'a Path,
    armed: bool,
}

struct OwnedFileGuard {
    path: PathBuf,
    armed: bool,
}

impl OwnedFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }
}

impl Drop for OwnedFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn remove_remote_temp_best_effort(sftp: &russh_sftp::client::SftpSession, path: &str) {
    let _ = tokio::time::timeout(SFTP_CONTROL_TIMEOUT, sftp.remove_file(path)).await;
}

fn create_restrictive_local_file(path: &Path) -> Result<std::fs::File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        options
            .open(path)
            .map_err(|_| "创建受限权限的本地临时文件失败".to_string())
    }

    #[cfg(not(unix))]
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        options
            .open(path)
            .map_err(|_| "创建独占本地临时文件失败".to_string())
    }
}

impl<'a> PartFileGuard<'a> {
    fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<'a> Drop for PartFileGuard<'a> {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(self.path);
        }
    }
}

struct TransferGuard<'a> {
    manager: &'a TransferManager,
    transfer_id: String,
    armed: bool,
}

impl<'a> TransferGuard<'a> {
    fn new(manager: &'a TransferManager, transfer_id: String) -> Self {
        Self {
            manager,
            transfer_id,
            armed: true,
        }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<'a> Drop for TransferGuard<'a> {
    fn drop(&mut self) {
        if self.armed {
            self.manager.remove_transfer(&self.transfer_id);
        }
    }
}

// ---------------------------------------------------------------------------
// Unified SftpManager
// ---------------------------------------------------------------------------

pub struct SftpManager {
    demo: DemoSftpBackend,
    prod: ProductionSftpBackend,
    tickets: Arc<BackendTicketStore>,
    transfers: Arc<TransferManager>,
    event_sink: Arc<std::sync::RwLock<Arc<dyn SftpEventSink>>>,
}

impl Default for SftpManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SftpManager {
    pub fn try_new() -> Result<Self, String> {
        let tickets = Arc::new(BackendTicketStore::new()?);
        Ok(Self {
            demo: DemoSftpBackend::new(),
            prod: ProductionSftpBackend::new(),
            tickets,
            transfers: Arc::new(TransferManager::new()),
            event_sink: Arc::new(std::sync::RwLock::new(Arc::new(
                InMemorySftpEventSink::new(),
            ))),
        })
    }

    pub fn new() -> Self {
        Self::try_new().expect("初始化安全 SFTP 暂存区失败")
    }

    pub fn set_event_sink(&self, sink: Arc<dyn SftpEventSink>) {
        let mut w = self.event_sink.write().unwrap();
        *w = sink;
    }

    pub fn event_sink(&self) -> Arc<dyn SftpEventSink> {
        self.event_sink.read().unwrap().clone()
    }

    pub fn tickets(&self) -> Arc<BackendTicketStore> {
        self.tickets.clone()
    }

    pub fn transfers(&self) -> Arc<TransferManager> {
        self.transfers.clone()
    }

    pub fn demo_backend(&self) -> &DemoSftpBackend {
        &self.demo
    }

    pub async fn on_session_disconnected(&self, session_id: &str, generation: Option<u64>) {
        self.transfers.cancel_session(session_id, generation);
        self.tickets.cleanup_session(session_id, generation);
        self.prod.drop_session(session_id, generation).await;
    }

    pub fn cancel_transfer(&self, session_id: &str, transfer_id: &str) -> bool {
        self.transfers.cancel_transfer(session_id, transfer_id)
    }

    /// Internal validation helper for production SFTP calls. Fail closed.
    fn validate_production_handle<'a>(
        handle: Option<&'a SshSessionHandle>,
        session_id: &str,
        generation: u64,
    ) -> Result<&'a SshSessionHandle, String> {
        let h = handle.ok_or_else(|| {
            "未找到活动的 SSH 会话句柄，禁止在生产模式下使用演示环境 (FAIL CLOSED)".to_string()
        })?;
        if h.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        if h.generation == 0 {
            return Err("会话代次无效".to_string());
        }
        if h.session_id != session_id || h.generation != generation {
            return Err("会话 ID 或代次与当前连接不匹配".to_string());
        }
        Ok(h)
    }

    // -----------------------------------------------------------------------
    // List directory
    // -----------------------------------------------------------------------
    pub async fn list_directory(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        path: &str,
    ) -> Result<Vec<SftpEntry>, String> {
        let norm_path = canonicalize_remote_path(path)?;
        if is_demo {
            return self.demo.list_directory(&norm_path);
        }

        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = client_lock.lock().await;

        let dir = bounded_remote(sftp.read_dir(&norm_path), "读取远端目录失败").await?;

        let mut entries = Vec::new();
        for item in dir {
            let raw_name = item.file_name();
            if !is_safe_entry_name(&raw_name) {
                continue;
            }

            let ft = item.file_type();
            let is_dir = ft.is_dir();
            let is_symlink = ft.is_symlink();
            let meta = item.metadata();
            let size = meta.len();
            let permissions = format_permissions(meta.permissions, is_dir, is_symlink);
            let modified_at = format_mtime(meta.mtime);

            entries.push(SftpEntry {
                name: raw_name,
                is_directory: is_dir,
                is_symlink,
                size_bytes: size,
                formatted_size: format_file_size(size),
                permissions,
                modified_at,
            });

            if entries.len() >= MAX_DIR_ENTRIES {
                break;
            }
        }

        entries.sort_by(|a, b| match (a.is_directory, b.is_directory) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
        });

        Ok(entries)
    }

    // -----------------------------------------------------------------------
    // Read file text preview
    // -----------------------------------------------------------------------
    pub async fn read_file(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        path: &str,
    ) -> Result<String, String> {
        let norm_path = canonicalize_remote_path(path)?;
        if is_demo {
            return self.demo.read_file(&norm_path);
        }

        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = client_lock.lock().await;

        let mut file = bounded_remote(sftp.open(&norm_path), "打开远端文件预览失败").await?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut total_read = 0u64;

        loop {
            if handle.is_disconnected() {
                return Err("SSH 会话已断开连接".to_string());
            }
            let n = bounded_remote(file.read(&mut chunk), "读取远端文件数据失败").await?;
            if n == 0 {
                break;
            }
            total_read += n as u64;
            if total_read > MAX_PREVIEW_BYTES {
                return Err(format!(
                    "文件过大 (超过 {} 字节预览上限)，无法进行文本预览",
                    MAX_PREVIEW_BYTES
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        if buf.contains(&0) {
            return Err("检测到二进制数据，无法进行文本预览".to_string());
        }

        let text = std::str::from_utf8(&buf)
            .map_err(|_| "文件不是有效的 UTF-8 编码，无法进行文本预览".to_string())?;

        Ok(text.to_string())
    }

    // -----------------------------------------------------------------------
    // Typed mutation executions (post-native-confirmation)
    // -----------------------------------------------------------------------
    pub async fn execute_create_file(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        path: &str,
    ) -> Result<bool, String> {
        let norm = canonicalize_remote_path(path)?;
        if is_demo {
            return self.demo.create_file(&norm);
        }
        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = client_lock.lock().await;
        if bounded_remote(sftp.try_exists(&norm), "检查远端目标状态失败").await? {
            return Err("目标已存在，拒绝覆盖或截断".to_string());
        }
        let mut file = bounded_remote(
            sftp.open_with_flags(
                &norm,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
            ),
            "独占创建远端文件失败",
        )
        .await?;
        if let Err(error) = bounded_remote(file.flush(), "同步远端文件失败").await {
            drop(file);
            remove_remote_temp_best_effort(&sftp, &norm).await;
            return Err(error);
        }
        if let Err(error) = bounded_remote(file.close(), "关闭远端文件失败").await {
            remove_remote_temp_best_effort(&sftp, &norm).await;
            return Err(error);
        }
        Ok(true)
    }

    pub async fn execute_create_dir(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        path: &str,
    ) -> Result<bool, String> {
        let norm = canonicalize_remote_path(path)?;
        if is_demo {
            return self.demo.create_dir(&norm);
        }
        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = client_lock.lock().await;
        if bounded_remote(sftp.try_exists(&norm), "检查远端目标状态失败").await? {
            return Err("目标已存在，拒绝创建目录".to_string());
        }
        bounded_remote(sftp.create_dir(&norm), "创建远端目录失败").await?;
        Ok(true)
    }

    pub async fn execute_rename(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        source: &str,
        destination: &str,
    ) -> Result<bool, String> {
        let src_norm = canonicalize_remote_path(source)?;
        let dst_norm = canonicalize_remote_path(destination)?;
        if is_demo {
            return self.demo.rename(&src_norm, &dst_norm);
        }
        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = client_lock.lock().await;
        if !bounded_remote(sftp.try_exists(&src_norm), "检查远端源路径失败").await? {
            return Err("远端源路径不存在".to_string());
        }
        if bounded_remote(sftp.try_exists(&dst_norm), "检查远端目标路径失败").await? {
            return Err("远端目标路径已存在，拒绝覆盖".to_string());
        }
        bounded_remote(sftp.rename(&src_norm, &dst_norm), "重命名远端路径失败").await?;
        Ok(true)
    }

    pub async fn execute_delete(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        path: &str,
        is_dir: bool,
    ) -> Result<bool, String> {
        let norm = canonicalize_remote_path(path)?;
        if is_demo {
            return self.demo.delete(&norm, is_dir);
        }
        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = client_lock.lock().await;

        if is_dir {
            let dir = bounded_remote(sftp.read_dir(&norm), "检查远端目录是否为空失败").await?;
            for item in dir {
                let name = item.file_name();
                if name != "." && name != ".." {
                    return Err("目标目录非空，禁止删除".to_string());
                }
            }
            bounded_remote(sftp.remove_dir(&norm), "删除远端目录失败").await?;
        } else {
            bounded_remote(sftp.remove_file(&norm), "删除远端文件失败").await?;
        }
        Ok(true)
    }

    pub async fn execute_write_text(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        path: &str,
        content: &[u8],
    ) -> Result<bool, String> {
        let norm = canonicalize_remote_path(path)?;
        if is_demo {
            return self.demo.write_text(&norm, content);
        }
        let _ = Self::validate_production_handle(handle, session_id, generation)?;
        let _ = content;
        Err("当前 SFTP v3 后端无法证明覆盖写入具备原子回滚语义，已拒绝生产环境文本保存".to_string())
    }

    pub async fn execute_upload(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        ticket: &UploadTicket,
    ) -> Result<bool, String> {
        let norm = canonicalize_remote_path(&ticket.remote_path)?;
        let transfer_id = format!("xfer-up-{}", ticket.ticket_id);

        if is_demo {
            let sink = self.event_sink();
            let _ = sink.emit_transfer_progress(&SftpTransferProgressEvent {
                transfer_id: transfer_id.clone(),
                session_id: ticket.session_id.clone(),
                generation: ticket.session_generation,
                direction: "upload".to_string(),
                filename: ticket.display_filename.clone(),
                bytes_completed: ticket.size_bytes,
                bytes_total: ticket.size_bytes,
                progress_percent: 100,
                speed_formatted: "10.0 MB/s".to_string(),
                status: "completed".to_string(),
                error_message: None,
            });
            let _ = std::fs::remove_file(&ticket.staging_path);
            return self.demo.create_file(&norm);
        }

        let handle = Self::validate_production_handle(
            handle,
            &ticket.session_id,
            ticket.session_generation,
        )?;
        let _staging_guard = OwnedFileGuard::new(ticket.staging_path.clone());

        // Keep one verified open handle from the blocking snapshot check through upload.
        // This prevents a path replacement between hashing and streaming.
        let staging_path = ticket.staging_path.clone();
        let expected_size = ticket.size_bytes;
        let expected_hash = ticket.file_hash.clone();
        let verified_file =
            tokio::task::spawn_blocking(move || -> Result<std::fs::File, String> {
                use std::io::{Read, Seek, SeekFrom};

                let mut file = std::fs::File::open(&staging_path)
                    .map_err(|_| "无法打开暂存文件进行校验".to_string())?;
                let metadata = file
                    .metadata()
                    .map_err(|_| "无法读取暂存文件元数据".to_string())?;
                if !metadata.is_file() || metadata.len() != expected_size {
                    return Err("暂存文件类型或大小与已授权凭据不匹配".to_string());
                }

                let mut hasher = sha2::Sha256::new();
                let mut buffer = [0u8; CHUNK_SIZE];
                let mut total = 0u64;
                loop {
                    let count = file
                        .read(&mut buffer)
                        .map_err(|_| "读取暂存数据校验失败".to_string())?;
                    if count == 0 {
                        break;
                    }
                    total = total.saturating_add(count as u64);
                    if total > MAX_UPLOAD_BYTES || total > expected_size {
                        return Err("暂存文件大小在校验期间发生变化".to_string());
                    }
                    hasher.update(&buffer[..count]);
                }
                if total != expected_size || hex::encode(hasher.finalize()) != expected_hash {
                    return Err("暂存文件内容与已授权凭据不匹配".to_string());
                }
                file.seek(SeekFrom::Start(0))
                    .map_err(|_| "无法重置暂存文件读取位置".to_string())?;
                Ok(file)
            })
            .await
            .map_err(|_| "暂存文件校验任务异常终止".to_string())??;

        let cancel_token = self.transfers.register_transfer(
            &transfer_id,
            &ticket.session_id,
            ticket.session_generation,
        )?;

        let mut xfer_guard = TransferGuard::new(&self.transfers, transfer_id.clone());

        let mut local_file = tokio::fs::File::from_std(verified_file);

        let client_lock = self.prod.get_client(handle).await?;
        let sftp = client_lock.lock().await;

        if bounded_remote(sftp.try_exists(&norm), "检查远端上传目标状态失败").await? {
            return Err("远端上传目标已存在，拒绝覆盖".to_string());
        }

        let (remote_parent, _) = split_unix_parent_filename(&norm)?;
        let remote_temp_id = generate_os_random_id("remote-up")
            .map_err(|_| "生成远端临时文件标识失败".to_string())?;
        let remote_temp = if remote_parent == "/" {
            format!("/.shellaxon-upload-{}.tmp", remote_temp_id)
        } else {
            format!("{}/.shellaxon-upload-{}.tmp", remote_parent, remote_temp_id)
        };

        let mut remote_file = match bounded_remote_transfer(
            sftp.open_with_flags(
                &remote_temp,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
            ),
            &cancel_token,
            handle,
            "独占创建远端上传临时文件失败",
        )
        .await
        {
            Ok(file) => file,
            Err(error) => {
                remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                return Err(error);
            }
        };

        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut transferred = 0u64;
        let total = ticket.size_bytes;
        let sink = self.event_sink();
        let start_time = std::time::Instant::now();

        loop {
            if cancel_token.load(Ordering::SeqCst) || handle.is_disconnected() {
                let _ = sink.emit_transfer_progress(&SftpTransferProgressEvent {
                    transfer_id: transfer_id.clone(),
                    session_id: ticket.session_id.clone(),
                    generation: ticket.session_generation,
                    direction: "upload".to_string(),
                    filename: ticket.display_filename.clone(),
                    bytes_completed: transferred,
                    bytes_total: total,
                    progress_percent: (transferred.saturating_mul(100))
                        .checked_div(total)
                        .unwrap_or(100)
                        .min(100) as u8,
                    speed_formatted: "0 B/s".to_string(),
                    status: "cancelled".to_string(),
                    error_message: Some("上传已被取消或连接断开".to_string()),
                });
                drop(remote_file);
                remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                return Err("上传已被取消或连接断开".to_string());
            }

            let n =
                match tokio::time::timeout(SFTP_TRANSFER_IO_TIMEOUT, local_file.read(&mut buffer))
                    .await
                {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => {
                        drop(remote_file);
                        remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                        return Err("读取暂存数据失败".to_string());
                    }
                    Err(_) => {
                        drop(remote_file);
                        remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                        return Err("读取暂存数据超时".to_string());
                    }
                };
            if n == 0 {
                break;
            }

            transferred += n as u64;
            if transferred > MAX_UPLOAD_BYTES || transferred > total {
                drop(remote_file);
                remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                return Err("上传流字节超出限制或与元数据不匹配".to_string());
            }

            if let Err(error) = bounded_remote_transfer(
                remote_file.write_all(&buffer[..n]),
                &cancel_token,
                handle,
                "写入远端上传数据失败",
            )
            .await
            {
                drop(remote_file);
                remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                return Err(error);
            }

            let elapsed = start_time.elapsed().as_secs_f64();
            let speed = if elapsed > 0.1 {
                format_file_size((transferred as f64 / elapsed) as u64) + "/s"
            } else {
                "计算中...".to_string()
            };
            let percent = (transferred.saturating_mul(100))
                .checked_div(total)
                .unwrap_or(100)
                .min(100) as u8;

            let _ = sink.emit_transfer_progress(&SftpTransferProgressEvent {
                transfer_id: transfer_id.clone(),
                session_id: ticket.session_id.clone(),
                generation: ticket.session_generation,
                direction: "upload".to_string(),
                filename: ticket.display_filename.clone(),
                bytes_completed: transferred,
                bytes_total: total,
                progress_percent: percent,
                speed_formatted: speed,
                status: "in_progress".to_string(),
                error_message: None,
            });
        }

        if transferred != total || cancel_token.load(Ordering::SeqCst) || handle.is_disconnected() {
            drop(remote_file);
            remove_remote_temp_best_effort(&sftp, &remote_temp).await;
            return Err("上传在最终确认前被取消、断开或字节数不匹配".to_string());
        }

        if let Err(error) = bounded_remote_transfer(
            remote_file.flush(),
            &cancel_token,
            handle,
            "刷新远端上传临时文件失败",
        )
        .await
        {
            drop(remote_file);
            remove_remote_temp_best_effort(&sftp, &remote_temp).await;
            return Err(error);
        }
        if let Err(error) = bounded_remote_transfer(
            remote_file.sync_all(),
            &cancel_token,
            handle,
            "同步远端上传临时文件失败",
        )
        .await
        {
            drop(remote_file);
            remove_remote_temp_best_effort(&sftp, &remote_temp).await;
            return Err(error);
        }
        if let Err(error) = bounded_remote_transfer(
            remote_file.close(),
            &cancel_token,
            handle,
            "关闭远端上传临时文件失败",
        )
        .await
        {
            remove_remote_temp_best_effort(&sftp, &remote_temp).await;
            return Err(error);
        }

        if cancel_token.load(Ordering::SeqCst) || handle.is_disconnected() {
            remove_remote_temp_best_effort(&sftp, &remote_temp).await;
            return Err("上传在最终提交前被取消或连接断开".to_string());
        }
        match bounded_remote(sftp.try_exists(&norm), "最终检查远端上传目标状态失败").await
        {
            Ok(false) => {}
            Ok(true) => {
                remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                return Err("远端上传目标在传输期间被创建，拒绝覆盖".to_string());
            }
            Err(error) => {
                remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                return Err(error);
            }
        }

        match bounded_remote(
            sftp.hardlink(&remote_temp, &norm),
            "原子提交远端上传文件失败",
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                return Err("远端服务器不支持安全的无覆盖提交，已拒绝上传且未修改目标".to_string());
            }
            Err(error) => {
                remove_remote_temp_best_effort(&sftp, &remote_temp).await;
                return Err(error);
            }
        }
        remove_remote_temp_best_effort(&sftp, &remote_temp).await;

        xfer_guard.disarm();
        self.transfers.remove_transfer(&transfer_id);

        let _ = sink.emit_transfer_progress(&SftpTransferProgressEvent {
            transfer_id: transfer_id.clone(),
            session_id: ticket.session_id.clone(),
            generation: ticket.session_generation,
            direction: "upload".to_string(),
            filename: ticket.display_filename.clone(),
            bytes_completed: total,
            bytes_total: total,
            progress_percent: 100,
            speed_formatted: "完成".to_string(),
            status: "completed".to_string(),
            error_message: None,
        });

        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Download file with atomic replace and .part cleanup
    // -----------------------------------------------------------------------
    pub async fn execute_download(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        remote_path: &str,
        dest_path: &Path,
    ) -> Result<String, String> {
        let norm = canonicalize_remote_path(remote_path)?;
        let (_parent_rem, filename) = split_unix_parent_filename(&norm)?;

        // Ensure parent directory exists and is a valid directory
        let parent_dir = dest_path
            .parent()
            .ok_or_else(|| "下载目标路径无效".to_string())?;
        if !parent_dir.is_dir() {
            return Err("下载目标所在父目录不存在或不是有效目录".to_string());
        }

        // Fail closed on an existing destination that is not a plain file.
        //
        // `symlink_metadata` deliberately does not follow the link, so a symlink is
        // seen as a symlink. Replacing one would silently redirect or destroy
        // something the user did not choose — and an existing directory would make the
        // final rename fail with a confusing error instead of a clear one.
        if let Ok(meta) = std::fs::symlink_metadata(dest_path) {
            if meta.file_type().is_symlink() {
                return Err(
                    "下载目标是一个符号链接，已拒绝覆盖。请选择一个普通文件路径。".to_string(),
                );
            }
            if meta.is_dir() {
                return Err("下载目标是一个目录，已拒绝覆盖。请指定文件名。".to_string());
            }
        }

        let transfer_id = format!(
            "xfer-dl-{}",
            generate_os_random_id("dl").map_err(|_| "生成下载传输标识失败".to_string())?
        );

        // Sibling .part path with CSPRNG suffix
        let part_filename = format!(
            ".{}.part.{}",
            filename,
            generate_os_random_id("rnd").map_err(|_| "生成下载临时文件标识失败".to_string())?
        );
        let part_path = parent_dir.join(part_filename);

        let mut part_guard = PartFileGuard::new(&part_path);
        let cancel_token =
            self.transfers
                .register_transfer(&transfer_id, session_id, generation)?;
        let mut xfer_guard = TransferGuard::new(&self.transfers, transfer_id.clone());
        let sink = self.event_sink();

        let part_path_for_open = part_path.clone();
        let part_std =
            tokio::task::spawn_blocking(move || create_restrictive_local_file(&part_path_for_open))
                .await
                .map_err(|_| "创建本地临时下载文件的任务异常终止".to_string())??;
        let mut local_part = tokio::fs::File::from_std(part_std);

        if is_demo {
            let content = self.demo.read_file(&norm)?;
            local_part
                .write_all(content.as_bytes())
                .await
                .map_err(|_| "写入本地临时下载文件失败".to_string())?;
            local_part
                .flush()
                .await
                .map_err(|_| "刷新本地临时下载文件失败".to_string())?;
            local_part
                .sync_all()
                .await
                .map_err(|_| "同步本地临时下载文件失败".to_string())?;
            drop(local_part);
            atomic_replace_or_fail(&part_path, dest_path)?;
            part_guard.disarm();
            xfer_guard.disarm();
            self.transfers.remove_transfer(&transfer_id);

            let _ = sink.emit_transfer_progress(&SftpTransferProgressEvent {
                transfer_id: transfer_id.clone(),
                session_id: session_id.to_string(),
                generation,
                direction: "download".to_string(),
                filename,
                bytes_completed: content.len() as u64,
                bytes_total: content.len() as u64,
                progress_percent: 100,
                speed_formatted: "完成".to_string(),
                status: "completed".to_string(),
                error_message: None,
            });
            return Ok(transfer_id);
        }

        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = client_lock.lock().await;

        let total_size = bounded_remote(sftp.metadata(&norm), "读取远端下载文件元数据失败")
            .await?
            .len();
        if total_size > MAX_DOWNLOAD_BYTES {
            return Err(format!(
                "下载文件超过最大限制 ({} 字节)",
                MAX_DOWNLOAD_BYTES
            ));
        }

        let mut remote_file = bounded_remote_transfer(
            sftp.open(&norm),
            &cancel_token,
            handle,
            "打开远端下载文件失败",
        )
        .await?;

        let mut buffer = vec![0u8; CHUNK_SIZE];
        let mut transferred = 0u64;
        let start_time = std::time::Instant::now();

        loop {
            if cancel_token.load(Ordering::SeqCst) || handle.is_disconnected() {
                drop(local_part);
                let _ = sink.emit_transfer_progress(&SftpTransferProgressEvent {
                    transfer_id: transfer_id.clone(),
                    session_id: session_id.to_string(),
                    generation,
                    direction: "download".to_string(),
                    filename: filename.clone(),
                    bytes_completed: transferred,
                    bytes_total: if total_size > 0 {
                        total_size
                    } else {
                        transferred
                    },
                    progress_percent: 0,
                    speed_formatted: "0 B/s".to_string(),
                    status: "cancelled".to_string(),
                    error_message: Some("下载已被取消或连接已断开".to_string()),
                });
                return Err("下载已被取消或连接已断开".to_string());
            }

            let n = match bounded_remote_transfer(
                remote_file.read(&mut buffer),
                &cancel_token,
                handle,
                "读取远端下载数据失败",
            )
            .await
            {
                Ok(n) => n,
                Err(error) => {
                    drop(local_part);
                    return Err(error);
                }
            };
            if n == 0 {
                break;
            }

            transferred += n as u64;
            if transferred > MAX_DOWNLOAD_BYTES {
                drop(local_part);
                return Err(format!(
                    "下载文件超过最大限制 ({} 字节)",
                    MAX_DOWNLOAD_BYTES
                ));
            }

            if tokio::time::timeout(SFTP_TRANSFER_IO_TIMEOUT, local_part.write_all(&buffer[..n]))
                .await
                .map_err(|_| ())
                .and_then(|result| result.map_err(|_| ()))
                .is_err()
            {
                drop(local_part);
                return Err("写入本地下载文件失败或超时".to_string());
            }

            let elapsed = start_time.elapsed().as_secs_f64();
            let speed = if elapsed > 0.1 {
                format_file_size((transferred as f64 / elapsed) as u64) + "/s"
            } else {
                "计算中...".to_string()
            };

            let percent = (transferred.saturating_mul(100))
                .checked_div(total_size)
                .unwrap_or(0)
                .min(100) as u8;

            let _ = sink.emit_transfer_progress(&SftpTransferProgressEvent {
                transfer_id: transfer_id.clone(),
                session_id: session_id.to_string(),
                generation,
                direction: "download".to_string(),
                filename: filename.clone(),
                bytes_completed: transferred,
                bytes_total: total_size,
                progress_percent: percent,
                speed_formatted: speed,
                status: "in_progress".to_string(),
                error_message: None,
            });
        }

        if transferred != total_size {
            drop(local_part);
            return Err("远端文件大小在下载期间发生变化，拒绝提交".to_string());
        }
        if cancel_token.load(Ordering::SeqCst) || handle.is_disconnected() {
            drop(local_part);
            return Err("下载在最终提交前被取消或连接断开".to_string());
        }

        match tokio::time::timeout(SFTP_TRANSFER_IO_TIMEOUT, local_part.flush()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                drop(local_part);
                return Err("刷新本地下载文件失败".to_string());
            }
            Err(_) => {
                drop(local_part);
                return Err("刷新本地下载文件超时".to_string());
            }
        }
        match tokio::time::timeout(SFTP_TRANSFER_IO_TIMEOUT, local_part.sync_all()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                drop(local_part);
                return Err("同步本地下载文件失败".to_string());
            }
            Err(_) => {
                drop(local_part);
                return Err("同步本地下载文件超时".to_string());
            }
        }
        drop(local_part);

        if cancel_token.load(Ordering::SeqCst) || handle.is_disconnected() {
            return Err("下载在最终提交前被取消或连接断开".to_string());
        }

        atomic_replace_or_fail(&part_path, dest_path)?;
        part_guard.disarm();
        xfer_guard.disarm();
        self.transfers.remove_transfer(&transfer_id);

        let _ = sink.emit_transfer_progress(&SftpTransferProgressEvent {
            transfer_id: transfer_id.clone(),
            session_id: session_id.to_string(),
            generation,
            direction: "download".to_string(),
            filename,
            bytes_completed: transferred,
            bytes_total: if total_size > 0 {
                total_size
            } else {
                transferred
            },
            progress_percent: 100,
            speed_formatted: "完成".to_string(),
            status: "completed".to_string(),
            error_message: None,
        });

        Ok(transfer_id)
    }
}

/// Atomically replaces or renames a source file to destination in 100% safe Rust.
pub fn atomic_replace_or_fail(part_path: &Path, dest_path: &Path) -> Result<(), String> {
    std::fs::rename(part_path, dest_path).map_err(|_| "原子化提交下载文件失败".to_string())
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::ids::ProposalId;

    /// A staging base private to a single test.
    ///
    /// The production base is shared by every process and thread. Using it from
    /// tests makes them race with each other (and with any other running
    /// instance): a peer's sweep can transiently hold a lock file open and make a
    /// best-effort delete fail. Each test that asserts on the contents of a base
    /// therefore gets its own directory here.
    fn unique_test_base() -> PathBuf {
        let id = generate_os_random_id("tbase").expect("random test base id");
        std::env::temp_dir().join(format!("shellaxon-staging-test-{id}"))
    }

    /// A `BackendTicketStore` bound to a private staging base.
    ///
    /// Dereferences to the store, and removes the private base on drop, so tests
    /// neither share the process-wide staging directory nor leave temporary
    /// directories behind.
    struct IsolatedTicketStore {
        base: PathBuf,
        store: BackendTicketStore,
    }

    impl IsolatedTicketStore {
        fn new() -> Self {
            let base = unique_test_base();
            let store = BackendTicketStore::new_in(base.clone()).expect("isolated ticket store");
            Self { base, store }
        }
    }

    impl std::ops::Deref for IsolatedTicketStore {
        type Target = BackendTicketStore;

        fn deref(&self) -> &Self::Target {
            &self.store
        }
    }

    impl Drop for IsolatedTicketStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn test_path_canonicalization_and_validation() {
        assert_eq!(canonicalize_remote_path("/").unwrap(), "/");
        assert_eq!(
            canonicalize_remote_path("/var/www/app").unwrap(),
            "/var/www/app"
        );
        assert_eq!(
            canonicalize_remote_path("///var//www/./app/").unwrap(),
            "/var/www/app"
        );
        assert_eq!(
            canonicalize_remote_path("/var/log/nginx.conf").unwrap(),
            "/var/log/nginx.conf"
        );

        // Traversal rejection
        assert!(canonicalize_remote_path("/var/www/../etc/passwd").is_err());
        assert!(canonicalize_remote_path("/..").is_err());
        assert!(canonicalize_remote_path("/a/b/c/..").is_err());

        // Relative path rejection
        assert!(canonicalize_remote_path("var/www").is_err());
        assert!(canonicalize_remote_path("").is_err());

        // Backslash rejection
        assert!(canonicalize_remote_path("/var\\www").is_err());

        // Control characters & NUL rejection
        assert!(canonicalize_remote_path("/var/www\0/app").is_err());
        assert!(canonicalize_remote_path("/var/www\n/app").is_err());
        assert!(canonicalize_remote_path("/var/www\r/app").is_err());

        // Never silently change the user-reviewed target.
        assert!(canonicalize_remote_path(" /var/www/app").is_err());
        assert!(canonicalize_remote_path("/var/www/app ").is_err());
        assert_eq!(
            canonicalize_remote_path("/var/www/a file.txt").unwrap(),
            "/var/www/a file.txt"
        );

        // Length limit
        let long_path = format!("/{}", "a".repeat(4096));
        assert!(canonicalize_remote_path(&long_path).is_err());
    }

    #[test]
    fn test_split_unix_parent_filename() {
        assert_eq!(
            split_unix_parent_filename("/var/www/app").unwrap(),
            ("/var/www".to_string(), "app".to_string())
        );
        assert_eq!(
            split_unix_parent_filename("/file.txt").unwrap(),
            ("/".to_string(), "file.txt".to_string())
        );
        assert!(split_unix_parent_filename("/").is_err());
    }

    #[tokio::test]
    async fn test_explicit_fail_closed_backend_isolation() {
        let mgr = SftpManager::new();

        // Non-demo call with None handle MUST fail, never fall back to demo VFS
        let list_res = mgr
            .list_directory(None, false, "sess-prod", 1, "/var/www")
            .await;
        assert!(list_res.is_err());
        assert!(list_res.unwrap_err().contains("FAIL CLOSED"));

        let read_res = mgr
            .read_file(None, false, "sess-prod", 1, "/var/www/nginx.conf")
            .await;
        assert!(read_res.is_err());
        assert!(read_res.unwrap_err().contains("FAIL CLOSED"));

        let create_res = mgr
            .execute_create_file(None, false, "sess-prod", 1, "/var/www/new.txt")
            .await;
        assert!(create_res.is_err());
        assert!(create_res.unwrap_err().contains("FAIL CLOSED"));

        let upload_ticket = UploadTicket {
            ticket_id: "tkt-01".to_string(),
            proposal_id: ProposalId::new("prop-01"),
            session_id: "sess-prod".to_string(),
            session_generation: 1,
            remote_path: "/var/www/up.txt".to_string(),
            staging_path: PathBuf::from("nonexistent"),
            size_bytes: 0,
            file_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            display_filename: "up.txt".to_string(),
            created_at_utc: 1000,
        };
        let upload_res = mgr.execute_upload(None, false, &upload_ticket).await;
        assert!(upload_res.is_err());
        assert!(upload_res.unwrap_err().contains("FAIL CLOSED"));

        let tmp = std::env::temp_dir();
        let download_res = mgr
            .execute_download(
                None,
                false,
                "sess-prod",
                1,
                "/var/www/test",
                &tmp.join("dest.txt"),
            )
            .await;
        assert!(download_res.is_err());
        assert!(download_res.unwrap_err().contains("FAIL CLOSED"));
    }

    #[test]
    fn test_demo_vfs_read_and_mutations() {
        let mgr = SftpManager::new();
        let entries = mgr
            .demo
            .list_directory("/var/www/app")
            .expect("list directory");
        assert!(entries.iter().any(|e| e.name == "index.js"));
        assert!(!entries.iter().any(|e| e.name == ".."));

        let content = mgr
            .demo
            .read_file("/var/www/nginx.conf")
            .expect("read file");
        assert!(content.contains("proxy_pass"));

        // Create file
        assert!(mgr.demo.create_file("/var/www/app/test.txt").unwrap());
        let updated = mgr.demo.list_directory("/var/www/app").unwrap();
        assert!(updated.iter().any(|e| e.name == "test.txt"));

        // Rename file
        assert!(mgr
            .demo
            .rename("/var/www/app/test.txt", "/var/www/app/renamed.txt")
            .unwrap());
        let after_rename = mgr.demo.list_directory("/var/www/app").unwrap();
        assert!(!after_rename.iter().any(|e| e.name == "test.txt"));
        assert!(after_rename.iter().any(|e| e.name == "renamed.txt"));

        // Delete file
        assert!(mgr.demo.delete("/var/www/app/renamed.txt", false).unwrap());
        let after_delete = mgr.demo.list_directory("/var/www/app").unwrap();
        assert!(!after_delete.iter().any(|e| e.name == "renamed.txt"));
    }

    #[test]
    fn test_ticket_store_lifecycle_and_pruning() {
        let store = IsolatedTicketStore::new();

        let text_ticket = TextTicket {
            ticket_id: "tkt-01".to_string(),
            proposal_id: ProposalId::new("prop-01"),
            session_id: "sess-01".to_string(),
            session_generation: 1,
            remote_path: "/var/www/test.txt".to_string(),
            content: b"hello world".to_vec(),
            size_bytes: 11,
            content_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            created_at_utc: 1000,
        };

        store
            .insert(BackendTicket::Text(text_ticket), 1000)
            .unwrap();

        // Stale ticket pruned
        store.prune_expired(1000 + TICKET_TTL_SECS + 1);
        assert!(store.take("prop-01").is_none());
    }

    #[test]
    fn test_duplicate_ticket_key_is_rejected_and_new_staging_is_cleaned() {
        use std::io::Write;

        let store = IsolatedTicketStore::new();
        let now = 1_700_000_000;
        let proposal_id = ProposalId::new("prop-duplicate");
        let first = TextTicket {
            ticket_id: "text-first".to_string(),
            proposal_id: proposal_id.clone(),
            session_id: "sess-01".to_string(),
            session_generation: 1,
            remote_path: "/safe/first.txt".to_string(),
            content: b"first".to_vec(),
            size_bytes: 5,
            content_hash: hex::encode(sha2::Sha256::digest(b"first")),
            created_at_utc: now,
        };
        store.insert(BackendTicket::Text(first), now).unwrap();

        let (staging_path, mut staging_file) = store.staging().create_staging_file().unwrap();
        staging_file.write_all(b"second").unwrap();
        drop(staging_file);
        let duplicate = UploadTicket {
            ticket_id: "upload-second".to_string(),
            proposal_id: proposal_id.clone(),
            session_id: "sess-01".to_string(),
            session_generation: 1,
            remote_path: "/safe/second.txt".to_string(),
            staging_path: staging_path.clone(),
            size_bytes: 6,
            file_hash: hex::encode(sha2::Sha256::digest(b"second")),
            display_filename: "second.txt".to_string(),
            created_at_utc: now,
        };

        assert!(store.insert(BackendTicket::Upload(duplicate), now).is_err());
        assert!(!staging_path.exists());
        assert!(matches!(
            store.take("prop-duplicate"),
            Some(BackendTicket::Text(_))
        ));
    }

    #[test]
    fn test_closed_remote_errors_never_echo_untrusted_details() {
        let hostile = "server-secret\n\x1b[31m".repeat(500);
        let mapped = closed_remote_error("读取远端目录失败");
        assert!(!mapped.contains(&hostile));
        assert!(!mapped.chars().any(|ch| ch.is_control()));
        assert!(mapped.len() < 128);
    }

    #[test]
    fn test_transfer_manager_limits_and_cancellation() {
        let mgr = TransferManager::new();
        let cancel1 = mgr.register_transfer("xfer-1", "sess-1", 1).unwrap();
        let _cancel2 = mgr.register_transfer("xfer-2", "sess-1", 1).unwrap();
        let _cancel3 = mgr.register_transfer("xfer-3", "sess-1", 1).unwrap();
        let _cancel4 = mgr.register_transfer("xfer-4", "sess-1", 1).unwrap();

        // 5th concurrent transfer on same session fails
        assert!(mgr.register_transfer("xfer-5", "sess-1", 1).is_err());

        // Cancel transfer
        assert!(!cancel1.load(Ordering::SeqCst));
        assert!(mgr.cancel_transfer("sess-1", "xfer-1"));
        assert!(cancel1.load(Ordering::SeqCst));

        // Different session cancel has no effect on sess-1
        assert!(!mgr.cancel_transfer("sess-2", "xfer-2"));

        // Session teardown cancels all transfers
        mgr.cancel_session("sess-1", Some(1));
        assert!(_cancel2.load(Ordering::SeqCst));
    }

    #[test]
    fn test_atomic_replace_and_part_cleanup() {
        let temp_dir = std::env::temp_dir().join(format!("test_atomic_{}", date_now()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let dest = temp_dir.join("final_dest.txt");
        let part = temp_dir.join("final_dest.txt.part.123");

        // Write initial dest file
        std::fs::write(&dest, b"initial content").unwrap();

        // Write part file
        std::fs::write(&part, b"new updated content").unwrap();

        // Atomic replace
        atomic_replace_or_fail(&part, &dest).unwrap();

        // Dest has updated content and part is gone
        assert_eq!(std::fs::read(&dest).unwrap(), b"new updated content");
        assert!(!part.exists());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    fn date_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }

    #[test]
    fn test_path_unicode_and_cjk_handling() {
        // Valid Unicode / CJK paths are accepted
        assert_eq!(
            canonicalize_remote_path("/data/日本語/ファイル").unwrap(),
            "/data/日本語/ファイル"
        );
        assert_eq!(
            canonicalize_remote_path("/mnt/数据库/备份").unwrap(),
            "/mnt/数据库/备份"
        );
        // Repeated separators collapsed
        assert_eq!(
            canonicalize_remote_path("///mnt///数据库///").unwrap(),
            "/mnt/数据库"
        );
    }

    #[test]
    fn test_path_empty_terminal_and_root_variations() {
        // Root is fine
        assert_eq!(canonicalize_remote_path("/").unwrap(), "/");
        // Trailing slashes collapse
        assert_eq!(canonicalize_remote_path("/var/").unwrap(), "/var");
        // Dot collapses
        assert_eq!(
            canonicalize_remote_path("/./var/./www").unwrap(),
            "/var/www"
        );
        // Length boundary
        let exactly_4096 = format!("/{}", "x".repeat(4095));
        assert_eq!(exactly_4096.len(), 4096);
        assert!(canonicalize_remote_path(&exactly_4096).is_ok());
        let over_4096 = format!("/{}", "x".repeat(4096));
        assert!(canonicalize_remote_path(&over_4096).is_err());
    }

    #[test]
    fn test_entry_name_safety_validation() {
        assert!(is_safe_entry_name("normal_file.txt"));
        assert!(is_safe_entry_name(".hidden"));
        assert!(!is_safe_entry_name(""));
        assert!(!is_safe_entry_name("  "));
        assert!(!is_safe_entry_name("."));
        assert!(!is_safe_entry_name(".."));
        assert!(!is_safe_entry_name("file\0name"));
        assert!(!is_safe_entry_name("dir/file"));
        assert!(!is_safe_entry_name("dir\\file"));
        assert!(!is_safe_entry_name("file\nname"));
        assert!(!is_safe_entry_name("file\rname"));
        assert!(!is_safe_entry_name("\x1b[31mhidden\x1b[0m"));
        // Unicode filenames are safe
        assert!(is_safe_entry_name("文件.txt"));
        assert!(is_safe_entry_name("café.md"));
    }

    #[test]
    fn test_ticket_one_shot_consumption_prevents_reuse() {
        let store = IsolatedTicketStore::new();
        let text_ticket = TextTicket {
            ticket_id: "tkt-one-shot".to_string(),
            proposal_id: ProposalId::new("prop-one-shot"),
            session_id: "sess-a".to_string(),
            session_generation: 3,
            remote_path: "/var/www/test.txt".to_string(),
            content: b"one-shot content".to_vec(),
            size_bytes: 16,
            content_hash: "abc123".to_string(),
            created_at_utc: 5000,
        };
        store
            .insert(BackendTicket::Text(text_ticket), 5000)
            .unwrap();

        // First take succeeds
        let taken = store.take("prop-one-shot");
        assert!(taken.is_some());

        // Second take returns None (one-shot consumed)
        let taken_again = store.take("prop-one-shot");
        assert!(taken_again.is_none());
    }

    #[test]
    fn test_ticket_field_binding_session_generation() {
        let store = IsolatedTicketStore::new();
        let ticket = TextTicket {
            ticket_id: "tkt-bind".to_string(),
            proposal_id: ProposalId::new("prop-bind"),
            session_id: "sess-bind".to_string(),
            session_generation: 5,
            remote_path: "/etc/config.toml".to_string(),
            content: b"key=value".to_vec(),
            size_bytes: 9,
            content_hash: "hash_bind".to_string(),
            created_at_utc: 8000,
        };
        store.insert(BackendTicket::Text(ticket), 8000).unwrap();

        // Verify fields on the taken ticket
        let taken = store.take("prop-bind");
        match taken {
            Some(BackendTicket::Text(t)) => {
                assert_eq!(t.session_id, "sess-bind");
                assert_eq!(t.session_generation, 5);
                assert_eq!(t.remote_path, "/etc/config.toml");
                assert_eq!(t.size_bytes, 9);
                assert_eq!(t.content_hash, "hash_bind");
                assert_eq!(t.content, b"key=value");
            }
            _ => panic!("Expected Text ticket"),
        }
    }

    #[test]
    fn test_ticket_cleanup_on_session_disconnect() {
        let store = IsolatedTicketStore::new();

        // Insert tickets for two sessions
        let t1 = TextTicket {
            ticket_id: "tkt-s1".to_string(),
            proposal_id: ProposalId::new("prop-s1"),
            session_id: "sess-1".to_string(),
            session_generation: 2,
            remote_path: "/a".to_string(),
            content: Vec::new(),
            size_bytes: 0,
            content_hash: "h1".to_string(),
            created_at_utc: 100,
        };
        let t2 = TextTicket {
            ticket_id: "tkt-s2".to_string(),
            proposal_id: ProposalId::new("prop-s2"),
            session_id: "sess-2".to_string(),
            session_generation: 1,
            remote_path: "/b".to_string(),
            content: Vec::new(),
            size_bytes: 0,
            content_hash: "h2".to_string(),
            created_at_utc: 100,
        };
        store.insert(BackendTicket::Text(t1), 100).unwrap();
        store.insert(BackendTicket::Text(t2), 100).unwrap();

        // Cleanup sess-1 only
        store.cleanup_session("sess-1", Some(2));

        // sess-1 ticket is gone
        assert!(store.take("prop-s1").is_none());
        // sess-2 ticket remains
        assert!(store.take("prop-s2").is_some());
    }

    #[test]
    fn test_ticket_cleanup_generation_boundary() {
        let store = IsolatedTicketStore::new();
        let t_gen3 = TextTicket {
            ticket_id: "tkt-g3".to_string(),
            proposal_id: ProposalId::new("prop-g3"),
            session_id: "sess-x".to_string(),
            session_generation: 3,
            remote_path: "/c".to_string(),
            content: Vec::new(),
            size_bytes: 0,
            content_hash: "h3".to_string(),
            created_at_utc: 200,
        };
        let t_gen5 = TextTicket {
            ticket_id: "tkt-g5".to_string(),
            proposal_id: ProposalId::new("prop-g5"),
            session_id: "sess-x".to_string(),
            session_generation: 5,
            remote_path: "/d".to_string(),
            content: Vec::new(),
            size_bytes: 0,
            content_hash: "h5".to_string(),
            created_at_utc: 200,
        };
        store.insert(BackendTicket::Text(t_gen3), 200).unwrap();
        store.insert(BackendTicket::Text(t_gen5), 200).unwrap();

        // Cleanup up to generation 4 => gen3 cleaned, gen5 survives
        store.cleanup_session("sess-x", Some(4));
        assert!(store.take("prop-g3").is_none());
        assert!(store.take("prop-g5").is_some());
    }

    #[test]
    fn test_ticket_capacity_limit() {
        let store = IsolatedTicketStore::new();
        for i in 0..MAX_PENDING_TICKETS {
            let t = TextTicket {
                ticket_id: format!("tkt-cap-{}", i),
                proposal_id: ProposalId::new(format!("prop-cap-{}", i)),
                session_id: "sess-cap".to_string(),
                session_generation: 1,
                remote_path: format!("/cap-{}", i),
                content: Vec::new(),
                size_bytes: 0,
                content_hash: format!("h-{}", i),
                created_at_utc: 10000,
            };
            store.insert(BackendTicket::Text(t), 10000).unwrap();
        }

        // Next insert should fail
        let overflow = TextTicket {
            ticket_id: "tkt-over".to_string(),
            proposal_id: ProposalId::new("prop-over"),
            session_id: "sess-cap".to_string(),
            session_generation: 1,
            remote_path: "/over".to_string(),
            content: Vec::new(),
            size_bytes: 0,
            content_hash: "hover".to_string(),
            created_at_utc: 10000,
        };
        assert!(store.insert(BackendTicket::Text(overflow), 10000).is_err());
    }

    #[test]
    fn test_transfer_cancel_different_session_rejected() {
        let mgr = TransferManager::new();
        let _tok = mgr.register_transfer("xfer-a", "sess-a", 1).unwrap();
        // Cancel from different session fails
        assert!(!mgr.cancel_transfer("sess-b", "xfer-a"));
        // Cancel from correct session succeeds
        assert!(mgr.cancel_transfer("sess-a", "xfer-a"));
    }

    #[test]
    fn test_transfer_remove_clears_slot() {
        let mgr = TransferManager::new();
        let _t1 = mgr.register_transfer("x1", "s1", 1).unwrap();
        let _t2 = mgr.register_transfer("x2", "s1", 1).unwrap();
        let _t3 = mgr.register_transfer("x3", "s1", 1).unwrap();
        let _t4 = mgr.register_transfer("x4", "s1", 1).unwrap();

        // Full
        assert!(mgr.register_transfer("x5", "s1", 1).is_err());

        // Remove one frees a slot
        mgr.remove_transfer("x1");
        assert!(mgr.register_transfer("x5", "s1", 1).is_ok());
    }

    #[test]
    fn test_transfer_session_cancel_with_generation_boundary() {
        let mgr = TransferManager::new();
        let tok_g1 = mgr.register_transfer("xfer-g1", "sess-g", 1).unwrap();
        let tok_g3 = mgr.register_transfer("xfer-g3", "sess-g", 3).unwrap();
        let tok_g5 = mgr.register_transfer("xfer-g5", "sess-g", 5).unwrap();

        // Cancel up to generation 3: g1 and g3 cancelled, g5 survives
        mgr.cancel_session("sess-g", Some(3));
        assert!(tok_g1.load(Ordering::SeqCst));
        assert!(tok_g3.load(Ordering::SeqCst));
        assert!(!tok_g5.load(Ordering::SeqCst));
    }

    /// A directory at the destination must be refused before any work starts, rather
    /// than failing later at the rename with a confusing error.
    #[tokio::test]
    async fn test_download_refuses_a_directory_destination() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_dl_dir_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mgr = SftpManager::new();
        let dir_dest = temp_dir.join("a-directory");
        std::fs::create_dir_all(&dir_dest).unwrap();

        let err = mgr
            .execute_download(None, true, "sess-dl-01", 1, "/remote/file.txt", &dir_dest)
            .await
            .expect_err("a directory destination must be refused");
        assert!(err.contains("目录"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A symlink at the destination must be refused rather than replaced: the user
    /// chose a path, not whatever it happens to point at.
    ///
    /// Unix-only because creating a symlink on Windows needs elevation, so the test
    /// could not run there without changing its meaning.
    #[cfg(unix)]
    #[tokio::test]
    async fn test_download_refuses_a_symlink_destination() {
        use std::os::unix::fs::symlink;

        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_dl_link_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mgr = SftpManager::new();
        let target = temp_dir.join("real-target.txt");
        std::fs::write(&target, b"do not replace me").unwrap();
        let link_dest = temp_dir.join("a-link.txt");
        symlink(&target, &link_dest).unwrap();

        let err = mgr
            .execute_download(None, true, "sess-dl-01", 1, "/remote/file.txt", &link_dest)
            .await
            .expect_err("a symlink destination must be refused");
        assert!(err.contains("符号链接"), "unexpected error: {err}");

        // The link and its target are both untouched.
        assert_eq!(std::fs::read(&target).unwrap(), b"do not replace me");
        assert!(std::fs::symlink_metadata(&link_dest)
            .unwrap()
            .file_type()
            .is_symlink());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_download_preservation_on_atomic_failure() {
        let temp_dir = std::env::temp_dir().join(format!("test_preserve_{}", date_now()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let dest = temp_dir.join("important.dat");
        std::fs::write(&dest, b"original critical data").unwrap();

        // Simulate a .part file that doesn't exist (simulating failed download)
        let part = temp_dir.join(".important.dat.part.rand999");
        // atomic_replace_or_fail should fail because part doesn't exist
        let result = atomic_replace_or_fail(&part, &dest);
        assert!(result.is_err());

        // Original file is preserved
        assert_eq!(std::fs::read(&dest).unwrap(), b"original critical data");

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_part_file_guard_cleanup_on_drop() {
        let temp_dir = std::env::temp_dir().join(format!("test_guard_{}", date_now()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let part_path = temp_dir.join("test.part.xyz");
        std::fs::write(&part_path, b"partial download data").unwrap();
        assert!(part_path.exists());

        {
            let _guard = PartFileGuard::new(&part_path);
            // guard is armed; on drop, it should remove the file
        }
        assert!(!part_path.exists());

        // Test disarm: file should survive
        let part_path2 = temp_dir.join("test.part.abc");
        std::fs::write(&part_path2, b"completed data").unwrap();
        {
            let mut guard = PartFileGuard::new(&part_path2);
            guard.disarm();
        }
        assert!(part_path2.exists());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_transfer_guard_cleanup_on_drop() {
        let mgr = TransferManager::new();
        let _tok = mgr.register_transfer("guard-xfer", "s1", 1).unwrap();
        {
            let _guard = TransferGuard::new(&mgr, "guard-xfer".to_string());
            // guard is armed; on drop, it removes the transfer record
        }
        // Transfer slot freed: registering new one on same session works
        // even if 3 more are filled
        let _t2 = mgr.register_transfer("g2", "s1", 1).unwrap();
        let _t3 = mgr.register_transfer("g3", "s1", 1).unwrap();
        let _t4 = mgr.register_transfer("g4", "s1", 1).unwrap();
        let _t5 = mgr.register_transfer("g5", "s1", 1).unwrap();
        // Now full (4 active)
        assert!(mgr.register_transfer("g6", "s1", 1).is_err());
    }

    #[test]
    fn test_format_file_size_boundaries() {
        assert_eq!(format_file_size(0), "0 B");
        assert_eq!(format_file_size(1023), "1023 B");
        assert_eq!(format_file_size(1024), "1.0 KB");
        assert_eq!(format_file_size(1048575), "1024.0 KB");
        assert_eq!(format_file_size(1048576), "1.0 MB");
        assert_eq!(format_file_size(1073741823), "1024.0 MB");
        assert_eq!(format_file_size(1073741824), "1.0 GB");
    }

    #[test]
    fn test_format_permissions_modes() {
        assert_eq!(format_permissions(Some(0o755), true, false), "drwxr-xr-x");
        assert_eq!(format_permissions(Some(0o644), false, false), "-rw-r--r--");
        assert_eq!(format_permissions(Some(0o777), false, true), "lrwxrwxrwx");
        assert_eq!(format_permissions(None, true, false), "drwxr-xr-x");
        assert_eq!(format_permissions(None, false, false), "-rw-r--r--");
    }

    #[test]
    fn test_format_mtime_values() {
        assert_eq!(format_mtime(None), "");
        // Epoch 0 = 1970-01-01 00:00
        assert_eq!(format_mtime(Some(0)), "1970-01-01 00:00");
        // Known timestamp: 1694361600 = 2023-09-10 16:00 UTC
        let formatted = format_mtime(Some(1694361600));
        assert!(formatted.starts_with("2023-09-10"));
    }

    #[test]
    fn test_demo_backend_nonexistent_directory_returns_empty() {
        let demo = DemoSftpBackend::new();
        let entries = demo.list_directory("/nonexistent/path").unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn test_demo_backend_create_dir_and_navigate() {
        let demo = DemoSftpBackend::new();
        demo.create_dir("/var/www/new_dir").unwrap();

        let entries = demo.list_directory("/var/www").unwrap();
        assert!(entries
            .iter()
            .any(|e| e.name == "new_dir" && e.is_directory));

        // New dir starts empty
        let sub = demo.list_directory("/var/www/new_dir").unwrap();
        assert!(sub.is_empty());

        // Non-recursive delete of empty dir
        assert!(demo.delete("/var/www/new_dir", true).unwrap());
    }

    #[test]
    fn test_demo_backend_nonempty_dir_delete_rejected() {
        let demo = DemoSftpBackend::new();
        // /var/www/app has entries; deleting as directory should fail
        let result = demo.delete("/var/www/app", true);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("非空"));
    }

    #[test]
    fn test_demo_backend_duplicate_create_rejected() {
        let demo = DemoSftpBackend::new();
        // nginx.conf already exists in /var/www
        let result = demo.create_file("/var/www/nginx.conf");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("已存在"));
    }

    #[test]
    fn test_demo_backend_write_text_updates_metadata() {
        let demo = DemoSftpBackend::new();
        let new_content = b"updated content for nginx.conf";
        demo.write_text("/var/www/nginx.conf", new_content).unwrap();

        let entries = demo.list_directory("/var/www").unwrap();
        let entry = entries.iter().find(|e| e.name == "nginx.conf").unwrap();
        assert_eq!(entry.size_bytes, new_content.len() as u64);
    }

    #[tokio::test]
    async fn test_explicit_fail_closed_create_dir_rename_delete_write() {
        let mgr = SftpManager::new();

        // Non-demo create_dir with no handle => fail closed
        let res = mgr
            .execute_create_dir(None, false, "sess-p", 1, "/var/newdir")
            .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("FAIL CLOSED"));

        // Non-demo rename with no handle => fail closed
        let res = mgr
            .execute_rename(None, false, "sess-p", 1, "/a", "/b")
            .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("FAIL CLOSED"));

        // Non-demo delete with no handle => fail closed
        let res = mgr
            .execute_delete(None, false, "sess-p", 1, "/a", false)
            .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("FAIL CLOSED"));

        // Non-demo write_text with no handle => fail closed
        let res = mgr
            .execute_write_text(None, false, "sess-p", 1, "/a.txt", b"content")
            .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("FAIL CLOSED"));
    }

    #[tokio::test]
    async fn test_disconnect_teardown_cancels_and_cleans() {
        let mgr = SftpManager::new();

        // Register a transfer and ticket for sess-teardown
        let tok = mgr
            .transfers()
            .register_transfer("xfer-td", "sess-teardown", 2)
            .unwrap();
        assert!(!tok.load(Ordering::SeqCst));

        let ticket = TextTicket {
            ticket_id: "tkt-td".to_string(),
            proposal_id: ProposalId::new("prop-td"),
            session_id: "sess-teardown".to_string(),
            session_generation: 2,
            remote_path: "/td/file.txt".to_string(),
            content: b"teardown".to_vec(),
            size_bytes: 8,
            content_hash: "htd".to_string(),
            created_at_utc: 500,
        };
        mgr.tickets()
            .insert(BackendTicket::Text(ticket), 500)
            .unwrap();

        // Simulate disconnect
        mgr.on_session_disconnected("sess-teardown", Some(2)).await;

        // Transfer cancelled
        assert!(tok.load(Ordering::SeqCst));
        // Ticket cleaned
        assert!(mgr.tickets().take("prop-td").is_none());
    }

    #[test]
    fn test_event_sink_records_progress() {
        let sink = InMemorySftpEventSink::new();
        let event = SftpTransferProgressEvent {
            transfer_id: "xfer-evt".to_string(),
            session_id: "sess-evt".to_string(),
            generation: 1,
            direction: "upload".to_string(),
            filename: "test.bin".to_string(),
            bytes_completed: 1024,
            bytes_total: 2048,
            progress_percent: 50,
            speed_formatted: "1.0 MB/s".to_string(),
            status: "in_progress".to_string(),
            error_message: None,
        };
        sink.emit_transfer_progress(&event).unwrap();

        let events = sink.recorded_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].transfer_id, "xfer-evt");
        assert_eq!(events[0].progress_percent, 50);
        assert_eq!(events[0].direction, "upload");
    }

    #[test]
    fn test_staging_directory_lifecycle() {
        let base = unique_test_base();
        let stg = StagingDirectory::new_in(base.clone()).unwrap();
        assert!(stg.path().exists());
        assert!(stg.path().is_dir());

        // Can create staging files
        let (path, _file) = stg.create_staging_file().unwrap();
        assert!(path.exists());
        // Filename is opaque, never includes user filenames
        let fname = path.file_name().unwrap().to_string_lossy();
        assert!(fname.starts_with("stg_"));
        assert!(fname.ends_with(".dat"));

        // Cleanup on drop
        let stg_path = stg.path().to_path_buf();
        drop(stg);
        // Best-effort cleanup: directory should be removed
        assert!(!stg_path.exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_staging_sweep_removes_legacy_directory_without_lock() {
        let base = unique_test_base();
        std::fs::create_dir_all(&base).unwrap();

        // A leftover from a build that predates the liveness lock: it has no
        // sibling lock, so no live holder can exist.
        let legacy = base.join(format!(
            "process_999999_{}",
            generate_os_random_id("stg").unwrap()
        ));
        std::fs::create_dir_all(&legacy).unwrap();
        assert!(legacy.exists());

        let stg = StagingDirectory::new_in(base.clone()).unwrap();

        assert!(
            !legacy.exists(),
            "a legacy staging directory without a lock must be reclaimed"
        );
        assert!(stg.path().exists(), "the new staging directory must exist");
        assert_ne!(stg.path(), legacy.as_path());

        drop(stg);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_staging_sweep_preserves_directory_with_held_lock() {
        let base = unique_test_base();
        std::fs::create_dir_all(&base).unwrap();

        // Simulate a *live* peer instance: a staging directory whose sibling
        // lock is held exclusively. This is the key guard against deleting the
        // staging directory of another running Shellaxon instance.
        let live_name = format!("process_999998_{}", generate_os_random_id("stg").unwrap());
        let live = base.join(&live_name);
        std::fs::create_dir_all(&live).unwrap();
        let held = open_exclusive_lock(&staging_lock_path(&base, &live_name), true).unwrap();

        let stg = StagingDirectory::new_in(base.clone()).unwrap();

        assert!(
            live.exists(),
            "a staging directory whose liveness lock is held must never be reclaimed"
        );
        assert!(stg.path().exists());

        drop(held);
        drop(stg);
        let _ = std::fs::remove_dir_all(&live);
        let _ = std::fs::remove_file(staging_lock_path(&base, &live_name));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_staging_sweep_preserves_lock_held_before_directory_exists() {
        let base = unique_test_base();
        std::fs::create_dir_all(&base).unwrap();

        // The precise state of an instance that has taken its liveness lock but
        // has not yet created its directory: a held lock with no matching
        // directory. This is the window the previous design left open, and it
        // must never be reclaimed.
        let pending_name = format!("process_999995_{}", generate_os_random_id("stg").unwrap());
        let pending_lock = staging_lock_path(&base, &pending_name);
        let held = open_exclusive_lock(&pending_lock, true).unwrap();

        let stg = StagingDirectory::new_in(base.clone()).unwrap();
        assert!(stg.path().exists());
        assert!(
            pending_lock.exists(),
            "a lock held by a starting instance must never be reclaimed"
        );

        drop(held);
        drop(stg);
        let _ = std::fs::remove_file(&pending_lock);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_staging_drop_removes_directory_and_lock() {
        // A private base: with the shared one, an unrelated process's sweep can
        // probe this exact lock file while the drop deletes it, which is what
        // made this assertion flaky under concurrency. The assertions are
        // unchanged.
        let test_base = unique_test_base();
        let stg = StagingDirectory::new_in(test_base.clone()).unwrap();
        let dir = stg.path().to_path_buf();
        let base = dir.parent().unwrap().to_path_buf();
        let dir_name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let lock = staging_lock_path(&base, &dir_name);

        assert!(dir.exists());
        assert!(lock.exists(), "a live staging directory must hold its lock");

        drop(stg);

        assert!(
            !dir.exists(),
            "the staging directory must be removed on drop"
        );
        assert!(
            !lock.exists(),
            "the liveness lock file must be removed on drop (no lock leak)"
        );

        let _ = std::fs::remove_dir_all(&test_base);
    }

    #[test]
    fn test_staging_concurrent_instances_never_reclaim_each_other() {
        // Many instances start up concurrently against one shared base (a private
        // one, so only this test's threads contend). The liveness lock is taken
        // before the directory is created, so no instance may ever reclaim a
        // peer: every creation must succeed and every directory must survive
        // until it is dropped.
        let base = unique_test_base();
        std::fs::create_dir_all(&base).unwrap();

        let workers: Vec<std::thread::JoinHandle<()>> = (0..8)
            .map(|_| {
                let base = base.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        let stg = StagingDirectory::new_in(base.clone())
                            .expect("concurrent new must succeed");
                        assert!(
                            stg.path().is_dir(),
                            "a live staging directory must never be reclaimed by a peer"
                        );
                    }
                })
            })
            .collect();

        for worker in workers {
            worker.join().expect("worker thread must not panic");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_staging_sweep_failure_does_not_block_new() {
        let base = unique_test_base();
        std::fs::create_dir_all(&base).unwrap();

        // A stale directory that cannot be removed. On Windows its child file is
        // held with an exclusive share mode, which makes `remove_dir_all` fail;
        // on other platforms the removal simply succeeds. Either way the sweep
        // must stay best-effort.
        let stuck = base.join(format!(
            "process_999997_{}",
            generate_os_random_id("stg").unwrap()
        ));
        std::fs::create_dir_all(&stuck).unwrap();

        #[cfg(windows)]
        let blocker = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(stuck.join("stg_blocker.dat"))
                .unwrap()
        };

        // A cleanup failure must never surface as an error from `new`.
        let stg = StagingDirectory::new_in(base.clone()).unwrap();
        assert!(stg.path().exists());

        #[cfg(windows)]
        drop(blocker);
        let _ = std::fs::remove_dir_all(&stuck);
        drop(stg);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_upload_ticket_staging_cleanup_on_remove() {
        let store = IsolatedTicketStore::new();
        let (staging_path, _file) = store.staging().create_staging_file().unwrap();
        std::fs::write(&staging_path, b"upload data").unwrap();
        assert!(staging_path.exists());

        let ticket = UploadTicket {
            ticket_id: "tkt-stg".to_string(),
            proposal_id: ProposalId::new("prop-stg"),
            session_id: "sess-stg".to_string(),
            session_generation: 1,
            remote_path: "/upload/test.bin".to_string(),
            staging_path: staging_path.clone(),
            size_bytes: 11,
            file_hash: "fakehash".to_string(),
            display_filename: "test.bin".to_string(),
            created_at_utc: 1000,
        };
        store.insert(BackendTicket::Upload(ticket), 1000).unwrap();

        // remove_and_cleanup should delete staging file
        store.remove_and_cleanup("prop-stg");
        assert!(!staging_path.exists());
        assert!(store.take("prop-stg").is_none());
    }

    #[test]
    fn test_split_unix_path_does_not_use_platform_path() {
        // On Windows, std::path::Path would interpret backslashes differently.
        // Our function must work correctly regardless of platform.
        assert_eq!(
            split_unix_parent_filename("/var/log/syslog").unwrap(),
            ("/var/log".to_string(), "syslog".to_string())
        );
        assert_eq!(
            split_unix_parent_filename("/a").unwrap(),
            ("/".to_string(), "a".to_string())
        );
        // Deep path
        assert_eq!(
            split_unix_parent_filename("/a/b/c/d/e").unwrap(),
            ("/a/b/c/d".to_string(), "e".to_string())
        );
    }

    #[test]
    fn test_path_traversal_variants_rejected() {
        // Various traversal attempts
        assert!(canonicalize_remote_path("/..").is_err());
        assert!(canonicalize_remote_path("/../etc/passwd").is_err());
        assert!(canonicalize_remote_path("/var/../../etc/passwd").is_err());
        assert!(canonicalize_remote_path("/var/www/./../../etc").is_err());
        assert!(canonicalize_remote_path("/a/b/c/../../../../root").is_err());
        // But . alone collapses
        assert_eq!(canonicalize_remote_path("/./a/./b/.").unwrap(), "/a/b");
    }

    #[test]
    fn test_sftp_transfer_progress_event_serialization() {
        let event = SftpTransferProgressEvent {
            transfer_id: "xfer-ser".to_string(),
            session_id: "sess-ser".to_string(),
            generation: 42,
            direction: "download".to_string(),
            filename: "data.csv".to_string(),
            bytes_completed: 512000,
            bytes_total: 1024000,
            progress_percent: 50,
            speed_formatted: "500.0 KB/s".to_string(),
            status: "in_progress".to_string(),
            error_message: None,
        };
        let json = serde_json::to_string(&event).unwrap();
        // camelCase field names
        assert!(json.contains("transferId"));
        assert!(json.contains("sessionId"));
        assert!(json.contains("bytesCompleted"));
        assert!(json.contains("bytesTotal"));
        assert!(json.contains("progressPercent"));
        assert!(json.contains("speedFormatted"));
        assert!(json.contains("errorMessage"));
        // No snake_case leakage
        assert!(!json.contains("transfer_id"));
        assert!(!json.contains("session_id"));
    }

    #[test]
    fn test_sftp_entry_serialization_contract() {
        let entry = SftpEntry {
            name: "test.log".to_string(),
            is_directory: false,
            is_symlink: true,
            size_bytes: 4096,
            formatted_size: "4.0 KB".to_string(),
            permissions: "-rw-r--r--".to_string(),
            modified_at: "2026-01-01 00:00".to_string(),
        };
        let json = serde_json::to_string(&entry).unwrap();
        let parsed: SftpEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.name, "test.log");
        assert!(parsed.is_symlink);
        assert_eq!(parsed.size_bytes, 4096);
    }
}
