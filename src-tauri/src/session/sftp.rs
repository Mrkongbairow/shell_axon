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
use crate::session::sftp_text_revision::{
    SftpFileAttributes, SftpRevisionContext, SftpTextReadSnapshot, SftpTextRevisionRegistry,
};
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
pub const DEFAULT_LOG_TAIL_BYTES: u64 = 32 * 1024; // 32 KiB default
pub const MAX_LOG_TAIL_BYTES: u64 = 64 * 1024; // 64 KiB hard cap
pub const MAX_LOG_LINES: usize = 500; // bounded lines

/// Strongly-typed raw result of a bounded log-tail read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLogTailResult {
    pub content: String,
    pub total_bytes: u64,
    pub read_bytes: u64,
    pub truncated: bool,
    pub is_empty: bool,
    pub line_count: usize,
}

/// Validates that remote metadata attributes represent a regular file with a known size.
/// Rejects missing permissions, ambiguous file type (0), non-regular file types, and missing size.
pub fn validate_log_file_metadata(
    permissions: Option<u32>,
    size: Option<u64>,
) -> Result<u64, String> {
    let perms = permissions
        .ok_or_else(|| "无法获取远端文件权限与类型，拒绝作为常规日志文件查看".to_string())?;

    let file_type = perms & 0o170000;
    if file_type == 0 {
        return Err("文件类型未知或不明确，拒绝作为常规日志文件查看".to_string());
    }
    if file_type != 0o100000 {
        return Err("目标不是常规文件 (特殊设备、目录或 FIFO)，无法作为日志查看".to_string());
    }

    let file_size = size.ok_or_else(|| "无法获取远端文件大小，无法作为日志文件查看".to_string())?;

    Ok(file_size)
}

/// Gracefully decodes UTF-8 text from a raw tail byte slice.
/// If `is_truncated_start` is true (because we seeked into the middle of a file),
/// at most 3 legitimately split UTF-8 continuation bytes (0x80..=0xBF) are trimmed.
/// Excessive continuation bytes (> 3) or invalid leading bytes are strictly rejected.
/// Trailing incomplete UTF-8 bytes at EOF boundary are trimmed.
/// If content contains NUL (0x00) or invalid UTF-8 bytes in the body, returns an honest error.
pub fn decode_utf8_lossless_or_trim_boundaries(
    mut slice: &[u8],
    is_truncated_start: bool,
) -> Result<String, String> {
    if slice.is_empty() {
        return Ok(String::new());
    }

    if slice.contains(&0) {
        return Err("检测到二进制数据，无法作为日志文本查看".to_string());
    }

    // 1. If start was truncated, only legitimately split continuation bytes (at most 3) may be trimmed
    if is_truncated_start {
        let mut cont_count = 0;
        while cont_count < slice.len() && (slice[cont_count] & 0xC0 == 0x80) {
            cont_count += 1;
        }
        if cont_count > 3 {
            return Err("文件不是有效的 UTF-8 编码，无法作为日志文本查看".to_string());
        }
        slice = &slice[cont_count..];
    }

    if slice.is_empty() {
        return Ok(String::new());
    }

    // 2. Decode UTF-8; trim trailing incomplete character at EOF if any
    match std::str::from_utf8(slice) {
        Ok(valid_str) => Ok(valid_str.to_string()),
        Err(err) => {
            let valid_up_to = err.valid_up_to();

            // Check if error is solely at the end (incomplete sequence at EOF boundary)
            if err.error_len().is_none() {
                if valid_up_to == 0 {
                    return Ok(String::new());
                }
                let valid_str = std::str::from_utf8(&slice[..valid_up_to])
                    .map_err(|_| "文件不是有效的 UTF-8 编码，无法作为日志文本查看".to_string())?;
                return Ok(valid_str.to_string());
            }

            Err("文件不是有效的 UTF-8 编码，无法作为日志文本查看".to_string())
        }
    }
}

/// Reads a bounded log tail snapshot from an AsyncRead + AsyncSeek reader.
pub async fn read_log_tail_from_reader<R, F>(
    reader: &mut R,
    total_size: u64,
    is_regular: bool,
    max_bytes: Option<u64>,
    is_disconnected: F,
) -> Result<RawLogTailResult, String>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin,
    F: Fn() -> bool,
{
    if !is_regular {
        return Err("目标不是常规文件 (特殊设备、目录或 FIFO)，无法作为日志查看".to_string());
    }

    if is_disconnected() {
        return Err("SSH 会话已断开连接".to_string());
    }

    // 0 bytes: empty file
    if total_size == 0 {
        return Ok(RawLogTailResult {
            content: String::new(),
            total_bytes: 0,
            read_bytes: 0,
            truncated: false,
            is_empty: true,
            line_count: 0,
        });
    }

    // Bounded tail limit: default 32 KiB, hard max 64 KiB
    let tail_limit = max_bytes
        .unwrap_or(DEFAULT_LOG_TAIL_BYTES)
        .clamp(1, MAX_LOG_TAIL_BYTES);

    let (start_offset, byte_truncated) = if total_size > tail_limit {
        let offset = total_size.saturating_sub(tail_limit);
        (offset, true)
    } else {
        (0u64, false)
    };

    use tokio::io::AsyncSeekExt;
    if start_offset > 0 {
        match tokio::time::timeout(
            SFTP_CONTROL_TIMEOUT,
            reader.seek(std::io::SeekFrom::Start(start_offset)),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Err(closed_remote_error("定位远端文件读取位置失败")),
            Err(_) => return Err("定位远端文件读取位置超时，操作已终止".to_string()),
        }
    }

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut read_bytes = 0u64;
    let target_read_limit = if total_size > start_offset {
        total_size - start_offset
    } else {
        tail_limit
    }
    .min(tail_limit);

    use tokio::io::AsyncReadExt;
    while read_bytes < target_read_limit {
        if is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        let to_read = (target_read_limit - read_bytes).min(chunk.len() as u64) as usize;
        let n = match tokio::time::timeout(SFTP_CONTROL_TIMEOUT, reader.read(&mut chunk[..to_read]))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(closed_remote_error("读取远端文件日志失败")),
            Err(_) => return Err("读取远端文件日志超时，操作已终止".to_string()),
        };
        read_bytes += n as u64;
        buf.extend_from_slice(&chunk[..n]);
    }

    // Check for in-place shrink or early EOF:
    // A nonzero-size file that yielded 0 bytes or fewer bytes than expected must fail closed
    // rather than masquerading as an empty file or partial snapshot.
    if total_size > 0 && (buf.is_empty() || read_bytes < target_read_limit) {
        return Err("文件在读取过程中发生变更，请刷新重试".to_string());
    }

    let text = decode_utf8_lossless_or_trim_boundaries(&buf, byte_truncated)?;

    // Bounded lines (up to MAX_LOG_LINES = 500)
    // Preserves raw line delimiters losslessly with split_inclusive so trailing
    // delimiters (\n or \r\n) are retained without dropping characters or injecting phantom lines.
    let all_lines: Vec<&str> = text.split_inclusive('\n').collect();
    let (bounded_lines, line_truncated) = if all_lines.len() > MAX_LOG_LINES {
        let skip = all_lines.len() - MAX_LOG_LINES;
        (&all_lines[skip..], true)
    } else {
        (&all_lines[..], false)
    };

    let truncated = byte_truncated || line_truncated;
    let final_content = bounded_lines.concat();
    let line_count = bounded_lines.len();

    Ok(RawLogTailResult {
        content: final_content,
        total_bytes: total_size,
        read_bytes,
        truncated,
        is_empty: false,
        line_count,
    })
}

/// One bounded follow step after a previous snapshot.
///
/// `since_offset` is the file size already shown. The read stays inside the same
/// 64 KiB cap as a tail snapshot. It is a polled check, not an unbounded stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFollowRead {
    pub content: String,
    pub total_bytes: u64,
    pub read_bytes: u64,
    pub truncated: bool,
    pub is_empty: bool,
    pub line_count: usize,
    pub follow: &'static str,
    pub end_offset: u64,
}

pub async fn read_log_follow_from_reader<R, F>(
    reader: &mut R,
    total_size: u64,
    is_regular: bool,
    max_bytes: Option<u64>,
    since_offset: u64,
    is_disconnected: F,
) -> Result<LogFollowRead, String>
where
    R: tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin,
    F: Fn() -> bool,
{
    if !is_regular {
        return Err("目标不是常规文件 (特殊设备、目录或 FIFO)，无法作为日志查看".to_string());
    }
    if is_disconnected() {
        return Err("SSH 会话已断开连接".to_string());
    }

    let tail_limit = max_bytes
        .unwrap_or(DEFAULT_LOG_TAIL_BYTES)
        .clamp(1, MAX_LOG_TAIL_BYTES);

    if total_size == since_offset {
        return Ok(LogFollowRead {
            content: String::new(),
            total_bytes: total_size,
            read_bytes: 0,
            truncated: false,
            is_empty: total_size == 0,
            line_count: 0,
            follow: "unchanged",
            end_offset: total_size,
        });
    }

    if total_size < since_offset || total_size - since_offset > tail_limit {
        let tail =
            read_log_tail_from_reader(reader, total_size, true, Some(tail_limit), is_disconnected)
                .await?;
        let follow = if total_size < since_offset {
            "rotated"
        } else {
            "gap"
        };
        return Ok(LogFollowRead {
            content: tail.content,
            total_bytes: tail.total_bytes,
            read_bytes: tail.read_bytes,
            truncated: follow == "gap" || tail.truncated,
            is_empty: tail.is_empty,
            line_count: tail.line_count,
            follow,
            end_offset: tail.total_bytes,
        });
    }

    let growth = total_size - since_offset;
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    match tokio::time::timeout(
        SFTP_CONTROL_TIMEOUT,
        reader.seek(std::io::SeekFrom::Start(since_offset)),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => return Err(closed_remote_error("定位远端文件读取位置失败")),
        Err(_) => return Err("定位远端文件读取位置超时，操作已终止".to_string()),
    }

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut read_bytes = 0u64;
    while read_bytes < growth {
        if is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        let to_read = (growth - read_bytes).min(chunk.len() as u64) as usize;
        let n = match tokio::time::timeout(SFTP_CONTROL_TIMEOUT, reader.read(&mut chunk[..to_read]))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(closed_remote_error("读取远端文件日志失败")),
            Err(_) => return Err("读取远端文件日志超时，操作已终止".to_string()),
        };
        read_bytes += n as u64;
        buf.extend_from_slice(&chunk[..n]);
    }
    if buf.is_empty() || read_bytes < growth {
        return Err("文件在读取过程中发生变更，请刷新重试".to_string());
    }

    let text = decode_utf8_lossless_or_trim_boundaries(&buf, false)?;
    if text.len() != buf.len() {
        let tail =
            read_log_tail_from_reader(reader, total_size, true, Some(tail_limit), is_disconnected)
                .await?;
        return Ok(LogFollowRead {
            content: tail.content,
            total_bytes: tail.total_bytes,
            read_bytes: tail.read_bytes,
            truncated: true,
            is_empty: tail.is_empty,
            line_count: tail.line_count,
            follow: "gap",
            end_offset: tail.total_bytes,
        });
    }

    Ok(LogFollowRead {
        content: text.clone(),
        total_bytes: total_size,
        read_bytes,
        truncated: false,
        is_empty: text.is_empty(),
        line_count: if text.is_empty() {
            0
        } else {
            text.lines().count()
        },
        follow: "appended",
        end_offset: total_size,
    })
}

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
    /// Native evidence only: never deserialized from an IPC payload.
    pub original_revision: Option<TextOriginalRevision>,
}

#[derive(Debug, Clone)]
pub struct TextOriginalRevision(super::sftp_text_revision::SftpTextRevisionRecord);

impl TextOriginalRevision {
    pub(crate) fn new(record: super::sftp_text_revision::SftpTextRevisionRecord) -> Self {
        Self(record)
    }

    pub(crate) fn matches(&self, handle: &SshSessionHandle, path: &str) -> bool {
        let ctx = self.0.context();
        !self.0.is_expired(std::time::Instant::now())
            && ctx.host_id() == handle.host_id
            && ctx.session_id() == handle.session_id
            && ctx.session_generation() == handle.generation
            && ctx.endpoint() == handle.endpoint()
            && ctx.remote_path() == path
    }

    pub(crate) fn record(&self) -> &super::sftp_text_revision::SftpTextRevisionRecord {
        &self.0
    }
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
    /// Housekeeping before native lifecycle guards are taken. Retain a failed
    /// upload cleanup record for retry instead of losing its owned file path.
    pub(crate) fn try_prune_expired_before_text(&self, now: i64) -> Result<(), String> {
        let mut map = self
            .tickets
            .try_lock()
            .map_err(|_| "Text ticket store busy")?;
        let expired: Vec<String> = map
            .iter()
            .filter_map(|(key, ticket)| {
                let created = match ticket {
                    BackendTicket::Text(t) => t.created_at_utc,
                    BackendTicket::Upload(t) => t.created_at_utc,
                };
                (now >= created.saturating_add(TICKET_TTL_SECS)).then(|| key.clone())
            })
            .collect();
        for key in expired {
            if let Some(BackendTicket::Upload(t)) = map.get(&key) {
                if t.staging_path.parent() != Some(self.staging_dir()) {
                    return Err("过期上传凭据的暂存路径不属于当前暂存目录".into());
                }
                match std::fs::symlink_metadata(&t.staging_path) {
                    Ok(meta) => {
                        #[cfg(windows)]
                        let reparse = {
                            use std::os::windows::fs::MetadataExt;
                            meta.file_attributes() & 0x400 != 0
                        };
                        #[cfg(not(windows))]
                        let reparse = false;
                        if meta.file_type().is_symlink() || reparse || !meta.is_file() {
                            return Err("过期上传暂存文件类型不安全，已保留以便检查".into());
                        }
                        std::fs::remove_file(&t.staging_path)
                            .map_err(|e| format!("清理过期上传暂存失败，请稍后重试：{e}"))?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("检查过期上传暂存失败：{e}")),
                }
            }
            map.remove(&key);
        }
        Ok(())
    }
    /// Register a text proposal and its ticket together. No filesystem work and
    /// no waiting while the caller holds native lifecycle / revision guards.
    pub(crate) fn insert_text_with<T>(
        &self,
        ticket: TextTicket,
        register: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let mut map = self
            .tickets
            .try_lock()
            .map_err(|_| "Text ticket store busy")?;
        // Upload cleanup uses the existing out-of-band path. Only expired text
        // records may be removed here, as they own no filesystem resources.
        let now = chrono::Utc::now().timestamp();
        map.retain(|_, t| !matches!(t, BackendTicket::Text(t) if now >= t.created_at_utc.saturating_add(TICKET_TTL_SECS)));
        if map.len() >= MAX_PENDING_TICKETS {
            return Err("待处理提议凭据达到上限 (32)，请先完成或取消现有操作".into());
        }
        let key = ticket.proposal_id.to_string();
        if map.contains_key(&key) {
            return Err("该提议已存在后端暂存凭据，拒绝覆盖".into());
        }
        let result = register()?;
        map.insert(key, BackendTicket::Text(ticket));
        Ok(result)
    }
    fn with_staging(staging: StagingDirectory) -> Self {
        Self {
            tickets: Mutex::new(HashMap::new()),
            staging,
        }
    }

    pub fn new() -> Result<Self, String> {
        Ok(Self::with_staging(StagingDirectory::new()?))
    }

    /// Constructor that isolates the staging base for testing or isolated runtime profiles.
    pub(crate) fn new_in(base: PathBuf) -> Result<Self, String> {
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
    text: Arc<Mutex<HashMap<String, String>>>,
}

impl Default for DemoSftpBackend {
    fn default() -> Self {
        let mut b = Self {
            vfs: Arc::new(Mutex::new(HashMap::new())),
            text: Arc::new(Mutex::new(HashMap::new())),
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
        if let Some(content) = self.text.lock().unwrap().get(&norm).cloned() {
            return Ok(content);
        }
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
        self.text.lock().unwrap().insert(norm, String::new());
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
                    let mut text = self.text.lock().unwrap();
                    if let Some(content) = text.remove(&src_norm) {
                        text.insert(dst_norm, content);
                    }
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
                self.text.lock().unwrap().remove(&norm);
                return Ok(true);
            }
        }
        Err("目标未找到".to_string())
    }

    pub fn write_text(&self, path: &str, content: &[u8]) -> Result<bool, String> {
        if content.len() as u64 > MAX_PREVIEW_BYTES || content.contains(&0) {
            return Err("演示文本超过 512 KiB 或含空字符".into());
        }
        let content_text = std::str::from_utf8(content).map_err(|_| "演示文本必须为 UTF-8")?;
        let norm = canonicalize_remote_path(path)?;
        let (parent, filename) = split_unix_parent_filename(&norm)?;
        let mut map = self.vfs.lock().unwrap();
        let entries = map.entry(parent).or_default();
        for e in entries.iter_mut() {
            if e.name == filename {
                if e.is_directory {
                    return Err("不能将文本写入目录".into());
                }
                e.size_bytes = content.len() as u64;
                e.formatted_size = format_file_size(e.size_bytes);
                e.modified_at = "刚刚".to_string();
                self.text.lock().unwrap().insert(norm, content_text.into());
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
        self.text.lock().unwrap().insert(norm, content_text.into());
        Ok(true)
    }
}

// Native editor reads use an owned channel, one outstanding SFTP request and no
// library background runtime. Ordinary String previews keep their existing path.
pub(crate) struct NativeTextRead {
    pub(crate) content: String,
    pub(crate) revision_token: String,
    pub(crate) context: SftpRevisionContext,
}

pub(crate) struct NativeTextReadCandidate {
    pub(crate) content: String,
    pub(crate) snapshot: SftpTextReadSnapshot,
    pub(crate) context: SftpRevisionContext,
}

async fn revision_wait<T>(
    deadline: tokio::time::Instant,
    live: &impl Fn() -> Result<(), String>,
    future: impl Future<Output = T>,
) -> Result<T, String> {
    live()?;
    if tokio::time::Instant::now() >= deadline {
        return Err("Native text read total deadline expired".into());
    }
    let value = tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| "Native text read total deadline expired".to_string())?;
    live()?;
    Ok(value)
}

#[async_trait::async_trait]
trait RevisionReadWire: Send {
    async fn exchange(
        &mut self,
        request: russh_sftp::protocol::Packet,
    ) -> Result<russh_sftp::protocol::Packet, String>;
}

/// The existing per-handle gate also serializes these editor reads with future
/// atomic writes. A cancelled unknown channel open requires reconnect; a known
/// channel is closed without spawning a detached cleanup task.
struct RevisionReadChannel {
    channel: Option<russh::Channel<russh::client::Msg>>,
    gate: Arc<crate::session::transport::AtomicSftpGate>,
    open_pending: bool,
    acquired: bool,
    receive: Vec<u8>,
}

impl Drop for RevisionReadChannel {
    fn drop(&mut self) {
        let closed = self.channel.take().is_none_or(|ch| {
            matches!(
                futures_util::FutureExt::now_or_never(ch.close()),
                Some(Ok(()))
            )
        });
        if self.open_pending || !closed {
            // Never repeatedly leak channels after an unconfirmed open/close.
            self.gate.mark_indeterminate();
        } else if self.acquired {
            let _ = self.gate.release_acquired();
        } else {
            let _ = self.gate.release_opening_to_idle();
        }
    }
}

#[async_trait::async_trait]
impl RevisionReadWire for RevisionReadChannel {
    async fn exchange(
        &mut self,
        request: russh_sftp::protocol::Packet,
    ) -> Result<russh_sftp::protocol::Packet, String> {
        use russh_sftp::protocol::Packet;
        let bytes: bytes::Bytes = request
            .try_into()
            .map_err(|e| format!("SFTP encode: {e}"))?;
        let channel = self
            .channel
            .as_mut()
            .ok_or("Native read channel is closed")?;
        channel
            .data(bytes.as_ref())
            .await
            .map_err(|e| format!("SFTP send: {e}"))?;
        loop {
            if self.receive.len() >= 4 {
                let length = u32::from_be_bytes(
                    self.receive[..4]
                        .try_into()
                        .map_err(|_| "Invalid SFTP header")?,
                ) as usize;
                if length == 0 || length > 64 * 1024 {
                    return Err("Invalid or oversized SFTP read response".into());
                }
                if self.receive.len() >= length + 4 {
                    if self.receive.len() != length + 4 {
                        return Err("Unsolicited data on native SFTP read channel".into());
                    }
                    let mut body = bytes::Bytes::copy_from_slice(&self.receive[4..]);
                    self.receive.clear();
                    return Packet::try_from(&mut body).map_err(|e| format!("SFTP decode: {e}"));
                }
            }
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    if self.receive.len() + data.len() > 64 * 1024 + 4 {
                        return Err("Oversized SFTP read frame".into());
                    }
                    self.receive.extend_from_slice(&data);
                }
                Some(russh::ChannelMsg::WindowAdjusted { .. }) => {}
                _ => {
                    return Err(
                        "Native SFTP read channel closed or returned unexpected data".into(),
                    )
                }
            }
        }
    }
}

fn revision_attributes(
    attrs: russh_sftp::protocol::FileAttributes,
) -> Result<SftpFileAttributes, String> {
    let (Some(size), Some(mode), Some(uid), Some(gid), Some(mtime)) = (
        attrs.size,
        attrs.permissions,
        attrs.uid,
        attrs.gid,
        attrs.mtime,
    ) else {
        return Err("Native text revision requires complete POSIX metadata".into());
    };
    if size > MAX_PREVIEW_BYTES || mode & 0o170000 != 0o100000 || mode & 0o7000 != 0 {
        return Err(
            "Native text revision requires a bounded regular file without special mode bits".into(),
        );
    }
    Ok(SftpFileAttributes::regular(size, mode, uid, gid, mtime))
}

fn revision_reply_id(packet: &russh_sftp::protocol::Packet) -> Option<u32> {
    use russh_sftp::protocol::Packet;
    match packet {
        Packet::Attrs(p) => Some(p.id),
        Packet::Handle(p) => Some(p.id),
        Packet::Data(p) => Some(p.id),
        Packet::Status(p) => Some(p.id),
        _ => None,
    }
}

async fn revision_rpc<W: RevisionReadWire>(
    wire: &mut W,
    request: russh_sftp::protocol::Packet,
    id: u32,
    deadline: tokio::time::Instant,
    live: &impl Fn() -> Result<(), String>,
) -> Result<russh_sftp::protocol::Packet, String> {
    let reply = revision_wait(deadline, live, wire.exchange(request)).await??;
    if revision_reply_id(&reply) != Some(id) {
        return Err("SFTP native read response ID mismatch".into());
    }
    Ok(reply)
}

/// Reads exactly one file through SFTP v3 without requiring write extensions.
async fn read_revision_wire<W: RevisionReadWire>(
    wire: &mut W,
    path: &str,
    deadline: tokio::time::Instant,
    live: &impl Fn() -> Result<(), String>,
) -> Result<(String, SftpTextReadSnapshot), String> {
    use russh_sftp::protocol::{
        Close, FileAttributes, Fstat, Init, Lstat, Open, Packet, Read, StatusCode,
    };
    let version = revision_wait(deadline, live, wire.exchange(Packet::Init(Init::new()))).await??;
    if !matches!(version, Packet::Version(v) if v.version == 3) {
        return Err("Native text read requires SFTP v3".into());
    }
    let before = match revision_rpc(
        wire,
        Packet::Lstat(Lstat {
            id: 1,
            path: path.into(),
        }),
        1,
        deadline,
        live,
    )
    .await?
    {
        Packet::Attrs(p) => revision_attributes(p.attrs)?,
        _ => return Err("Cannot inspect native text read target".into()),
    };
    let handle = match revision_rpc(
        wire,
        Packet::Open(Open {
            id: 2,
            filename: path.into(),
            pflags: OpenFlags::READ,
            attrs: FileAttributes::default(),
        }),
        2,
        deadline,
        live,
    )
    .await?
    {
        Packet::Handle(p) if !p.handle.is_empty() && p.handle.len() <= 256 => p.handle,
        _ => return Err("Cannot open native text read target".into()),
    };
    let first = match revision_rpc(
        wire,
        Packet::Fstat(Fstat {
            id: 3,
            handle: handle.clone(),
        }),
        3,
        deadline,
        live,
    )
    .await?
    {
        Packet::Attrs(p) => revision_attributes(p.attrs)?,
        _ => return Err("Cannot inspect opened native text file".into()),
    };
    if before != first {
        return Err("Native text target changed while opening".into());
    }
    let mut bytes = Vec::new();
    let mut id = 4u32;
    loop {
        let length = (8192usize).min(MAX_PREVIEW_BYTES as usize + 1 - bytes.len()) as u32;
        let reply = revision_rpc(
            wire,
            Packet::Read(Read {
                id,
                handle: handle.clone(),
                offset: bytes.len() as u64,
                len: length,
            }),
            id,
            deadline,
            live,
        )
        .await?;
        id += 1;
        match reply {
            Packet::Status(p) if p.status_code == StatusCode::Eof => break,
            Packet::Data(p) if !p.data.is_empty() && p.data.len() <= length as usize => {
                if bytes.len() + p.data.len() > MAX_PREVIEW_BYTES as usize {
                    return Err("Native text read exceeds 512 KiB".into());
                }
                bytes.extend_from_slice(&p.data);
            }
            _ => return Err("Invalid SFTP text data or non-progressing read".into()),
        }
    }
    let last = match revision_rpc(
        wire,
        Packet::Fstat(Fstat {
            id,
            handle: handle.clone(),
        }),
        id,
        deadline,
        live,
    )
    .await?
    {
        Packet::Attrs(p) => revision_attributes(p.attrs)?,
        _ => return Err("Cannot recheck opened native text file".into()),
    };
    id += 1;
    let path_after = match revision_rpc(
        wire,
        Packet::Lstat(Lstat {
            id,
            path: path.into(),
        }),
        id,
        deadline,
        live,
    )
    .await?
    {
        Packet::Attrs(p) => revision_attributes(p.attrs)?,
        _ => return Err("Cannot recheck native text path".into()),
    };
    if path_after != last {
        return Err("Native text path changed during read".into());
    }
    let snapshot = SftpTextReadSnapshot::from_verified_read(&bytes, &first, &last)
        .map_err(|e| e.to_string())?;
    id += 1;
    match revision_rpc(
        wire,
        Packet::Close(Close { id, handle }),
        id,
        deadline,
        live,
    )
    .await?
    {
        Packet::Status(p) if p.status_code == StatusCode::Ok => {}
        _ => return Err("Native text file close was not confirmed".into()),
    }
    let content = String::from_utf8(bytes).map_err(|_| "Invalid UTF-8 native text".to_string())?;
    Ok((content, snapshot))
}

/// Helper to safely report the variant category of an untrusted russh::ChannelMsg
/// without debug-dumping raw payloads, banners, or channel metadata.
fn revision_channel_msg_category(msg: &russh::ChannelMsg) -> &'static str {
    match msg {
        russh::ChannelMsg::Open { .. } => "Open",
        russh::ChannelMsg::Data { .. } => "Data",
        russh::ChannelMsg::ExtendedData { .. } => "ExtendedData",
        russh::ChannelMsg::Eof => "Eof",
        russh::ChannelMsg::Close => "Close",
        russh::ChannelMsg::RequestPty { .. } => "RequestPty",
        russh::ChannelMsg::RequestShell { .. } => "RequestShell",
        russh::ChannelMsg::Exec { .. } => "Exec",
        russh::ChannelMsg::Signal { .. } => "Signal",
        russh::ChannelMsg::RequestSubsystem { .. } => "RequestSubsystem",
        russh::ChannelMsg::RequestX11 { .. } => "RequestX11",
        russh::ChannelMsg::SetEnv { .. } => "SetEnv",
        russh::ChannelMsg::WindowChange { .. } => "WindowChange",
        russh::ChannelMsg::AgentForward { .. } => "AgentForward",
        russh::ChannelMsg::XonXoff { .. } => "XonXoff",
        russh::ChannelMsg::ExitStatus { .. } => "ExitStatus",
        russh::ChannelMsg::ExitSignal { .. } => "ExitSignal",
        russh::ChannelMsg::WindowAdjusted { .. } => "WindowAdjusted",
        russh::ChannelMsg::Success => "Success",
        russh::ChannelMsg::Failure => "Failure",
        russh::ChannelMsg::OpenFailure(_) => "OpenFailure",
        _ => "Unknown",
    }
}

/// Private receive seam for subsystem confirmation waiting.
/// Real production loop calls this on `russh::Channel<russh::client::Msg>`.
trait RevisionSubsystemReceiver {
    fn recv_msg(&mut self) -> impl std::future::Future<Output = Option<russh::ChannelMsg>> + Send;
}

impl RevisionSubsystemReceiver for russh::Channel<russh::client::Msg> {
    fn recv_msg(&mut self) -> impl std::future::Future<Output = Option<russh::ChannelMsg>> + Send {
        self.wait()
    }
}

async fn wait_read_subsystem_confirmation<R>(
    receiver: &mut R,
    deadline: tokio::time::Instant,
    live: &impl Fn() -> Result<(), String>,
) -> Result<(), String>
where
    R: RevisionSubsystemReceiver,
{
    loop {
        let msg = revision_wait(deadline, live, receiver.recv_msg()).await?;
        match msg {
            Some(russh::ChannelMsg::WindowAdjusted { .. }) => {
                // RFC 4254 section 5.2 flow control message sent by OpenSSH when activating
                // session FDs before subsystem confirmation. Ignore and continue waiting.
                continue;
            }
            Some(russh::ChannelMsg::Success) => {
                return Ok(());
            }
            Some(russh::ChannelMsg::Failure) => {
                return Err("SFTP read subsystem was not confirmed: remote server explicitly rejected sftp subsystem request".into());
            }
            Some(russh::ChannelMsg::Close) | Some(russh::ChannelMsg::Eof) => {
                return Err(
                    "SFTP read subsystem was not confirmed: channel closed before confirmation"
                        .into(),
                );
            }
            Some(russh::ChannelMsg::Data { .. }) | Some(russh::ChannelMsg::ExtendedData { .. }) => {
                return Err("SFTP read subsystem was not confirmed: unexpected early data before confirmation".into());
            }
            None => {
                return Err(
                    "SFTP read subsystem was not confirmed: channel closed before confirmation"
                        .into(),
                );
            }
            Some(other) => {
                let category = revision_channel_msg_category(&other);
                return Err(format!(
                    "SFTP read subsystem was not confirmed: unexpected channel message before confirmation: {category}"
                ));
            }
        }
    }
}

pub(crate) async fn read_native_revision_candidate(
    manager: &crate::session::manager::SessionManager,
    handle: Arc<SshSessionHandle>,
    path: &str,
    deadline: tokio::time::Instant,
) -> Result<NativeTextReadCandidate, String> {
    let path = canonicalize_remote_path(path)?;
    let context = SftpRevisionContext::new(
        handle.host_id.clone(),
        handle.session_id.clone(),
        handle.endpoint(),
        handle.generation,
        path.clone(),
    )
    .map_err(|e| e.to_string())?;
    let live = || manager.validate_revision_read_handle(&handle, deadline);
    live()?;
    let gate = handle.atomic_sftp_gate().clone();
    gate.try_start_opening().map_err(|e| e.to_string())?;
    let mut wire = RevisionReadChannel {
        channel: None,
        gate,
        open_pending: false,
        acquired: false,
        receive: Vec::new(),
    };
    let client = revision_wait(deadline, &live, handle.client_handle.lock()).await?;
    wire.open_pending = true;
    // Do not use revision_wait here: after a successful open, ownership must be
    // captured before a liveness check can return early.
    let opened = tokio::time::timeout_at(deadline, client.channel_open_session()).await;
    drop(client);
    match opened {
        Ok(Ok(channel)) => {
            wire.channel = Some(channel);
            wire.open_pending = false;
        }
        Ok(Err(russh::Error::ChannelOpenFailure(_))) => {
            wire.open_pending = false;
            return Err("SFTP read channel open refused".into());
        }
        _ => return Err("SFTP read channel open unconfirmed; reconnect required".into()),
    }
    live()?;
    let channel = wire.channel.as_mut().ok_or("Missing native read channel")?;
    revision_wait(deadline, &live, channel.request_subsystem(true, "sftp"))
        .await?
        .map_err(|e| e.to_string())?;
    wait_read_subsystem_confirmation(channel, deadline, &live).await?;
    wire.gate.mark_acquired().map_err(|e| e.to_string())?;
    wire.acquired = true;
    let (content, snapshot) = read_revision_wire(&mut wire, &path, deadline, &live).await?;
    if let Some(channel) = wire.channel.as_ref() {
        revision_wait(deadline, &live, channel.close())
            .await?
            .map_err(|e| e.to_string())?;
    }
    wire.channel.take();
    drop(wire);
    live()?;
    Ok(NativeTextReadCandidate {
        content,
        snapshot,
        context,
    })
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

/// One terminal event per registered transfer, including early returns and dropped futures.
/// Keep the last confirmed chunk counters; never include a local path in a broadcast error.
struct TransferGuard<'a> {
    manager: &'a TransferManager,
    sink: Arc<dyn SftpEventSink>,
    cancel: Arc<AtomicBool>,
    event: SftpTransferProgressEvent,
    phase: TransferPhase,
}

enum TransferPhase {
    Streaming,
    Committing,
    Complete,
}

impl<'a> TransferGuard<'a> {
    fn register(
        manager: &'a TransferManager,
        sink: Arc<dyn SftpEventSink>,
        transfer_id: &str,
        session_id: &str,
        generation: u64,
        direction: &str,
        filename: &str,
    ) -> Result<Self, String> {
        let cancel = manager.register_transfer(transfer_id, session_id, generation)?;
        Ok(Self {
            manager,
            sink,
            cancel,
            phase: TransferPhase::Streaming,
            event: SftpTransferProgressEvent {
                transfer_id: transfer_id.to_string(),
                session_id: session_id.to_string(),
                generation,
                direction: direction.to_string(),
                filename: filename.to_string(),
                bytes_completed: 0,
                bytes_total: 0,
                progress_percent: 0,
                speed_formatted: String::new(),
                status: "in_progress".to_string(),
                error_message: None,
            },
        })
    }

    fn progress(&mut self, bytes: u64, total: u64, start: std::time::Instant) {
        let elapsed = start.elapsed().as_secs_f64();
        self.event.bytes_completed = bytes;
        self.event.bytes_total = total;
        self.event.progress_percent = bytes
            .saturating_mul(100)
            .checked_div(total)
            .unwrap_or(0)
            .min(100) as u8;
        self.event.speed_formatted = if elapsed > 0.1 {
            format_file_size((bytes as f64 / elapsed) as u64) + "/s"
        } else {
            "计算中...".to_string()
        };
        let _ = self.sink.emit_transfer_progress(&self.event);
    }

    fn complete(mut self, total: u64) {
        self.phase = TransferPhase::Complete;
        self.event.bytes_completed = total;
        self.event.bytes_total = total;
        self.event.progress_percent = 100;
        self.event.speed_formatted = "完成".to_string();
    }
}

impl Drop for TransferGuard<'_> {
    fn drop(&mut self) {
        self.manager.remove_transfer(&self.event.transfer_id);
        // Once publication starts, a late cancellation cannot prove the target was unchanged.
        let (status, message) = match self.phase {
            TransferPhase::Complete => ("completed", None),
            TransferPhase::Committing => ("failed", Some("提交结果未确认，请核对目标文件")),
            TransferPhase::Streaming if self.cancel.load(Ordering::SeqCst) => ("cancelled", None),
            TransferPhase::Streaming => ("failed", Some("传输未完成，请检查连接及文件状态")),
        };
        self.event.status = status.to_string();
        self.event.error_message = message.map(str::to_string);
        if status != "completed" {
            self.event.speed_formatted = "0 B/s".to_string();
        }
        let _ = self.sink.emit_transfer_progress(&self.event);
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
    text_revisions: Mutex<SftpTextRevisionRegistry>,
    text_revisions_available: AtomicBool,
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
            text_revisions: Mutex::new(SftpTextRevisionRegistry::new()),
            text_revisions_available: AtomicBool::new(true),
            tickets,
            transfers: Arc::new(TransferManager::new()),
            event_sink: Arc::new(std::sync::RwLock::new(Arc::new(
                InMemorySftpEventSink::new(),
            ))),
        })
    }

    pub fn try_new_in(staging_base: PathBuf) -> Result<Self, String> {
        let tickets = Arc::new(BackendTicketStore::new_in(staging_base)?);
        Ok(Self {
            demo: DemoSftpBackend::new(),
            prod: ProductionSftpBackend::new(),
            text_revisions: Mutex::new(SftpTextRevisionRegistry::new()),
            text_revisions_available: AtomicBool::new(true),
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

    pub fn staging_dir(&self) -> &Path {
        self.tickets.staging_dir()
    }

    pub fn transfers(&self) -> Arc<TransferManager> {
        self.transfers.clone()
    }

    pub fn demo_backend(&self) -> &DemoSftpBackend {
        &self.demo
    }

    // Called only while SessionManager holds the native lifecycle locks. The
    // asynchronous legacy client cleanup below must not clear newer revisions.
    pub(crate) fn revoke_native_text_revisions(&self, session_id: &str, cutoff: u64) {
        match self.text_revisions.try_lock() {
            Ok(mut revisions) => {
                revisions.revoke_through_generation(session_id, cutoff);
            }
            Err(_) => {
                self.text_revisions_available.store(false, Ordering::SeqCst);
            }
        }
    }

    pub(crate) fn publish_native_text_revision(
        &self,
        candidate: NativeTextReadCandidate,
        live: impl Fn() -> Result<(), String>,
    ) -> Result<NativeTextRead, String> {
        if !self.text_revisions_available.load(Ordering::SeqCst) {
            return Err("Native revision store unavailable after failed lifecycle cleanup; restart required".into());
        }
        let mut revisions = self
            .text_revisions
            .try_lock()
            .map_err(|_| "Native revision store lock unavailable".to_string())?;
        live()?;
        let token = revisions
            .issue(candidate.context.clone(), candidate.snapshot)
            .map_err(|e| e.to_string())?;
        if let Err(e) = live() {
            revisions.revoke_token(&token);
            return Err(e);
        }
        Ok(NativeTextRead {
            content: candidate.content,
            revision_token: token,
            context: candidate.context,
        })
    }

    pub(crate) fn with_native_text_revision<T>(
        &self,
        token: &str,
        context: &SftpRevisionContext,
        use_record: impl FnOnce(super::sftp_text_revision::SftpTextRevisionRecord) -> Result<T, String>,
    ) -> Result<T, String> {
        if !self.text_revisions_available.load(Ordering::SeqCst) {
            return Err("Native revision store unavailable; restart required".into());
        }
        let mut revisions = self
            .text_revisions
            .try_lock()
            .map_err(|_| "Native revision store busy")?;
        let record = revisions
            .lookup_validated_cloned(token, context)
            .map_err(|e| e.to_string())?;
        use_record(record)
    }

    /// Release only the exact editor lease. Does not revoke evidence cloned into
    /// a pending ticket, perform I/O or require a still-connected SSH handle.
    pub(crate) fn release_native_text_revision(
        &self,
        token: &str,
        context: &SftpRevisionContext,
    ) -> Result<bool, String> {
        let mut revisions = self
            .text_revisions
            .try_lock()
            .map_err(|_| "Native revision store busy")?;
        match revisions.lookup_validated(token, context) {
            Ok(_) => {}
            Err(
                super::sftp_text_revision::RevisionError::TokenExpired
                | super::sftp_text_revision::RevisionError::TokenNotFound,
            ) => return Ok(false),
            Err(e) => return Err(e.to_string()),
        }
        Ok(revisions.revoke_token(token))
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
    // Read remote log tail (bounded, regular file, seek near EOF, read-only)
    // -----------------------------------------------------------------------
    pub async fn read_log_tail(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<RawLogTailResult, String> {
        let norm_path = canonicalize_remote_path(path)?;
        if is_demo {
            return Err("Demo 会话不支持生产级远端日志读取".to_string());
        }

        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = match tokio::time::timeout(SFTP_CONTROL_TIMEOUT, client_lock.lock()).await {
            Ok(guard) => guard,
            Err(_) => return Err("等待远端 SFTP 客户端超时，操作已终止".to_string()),
        };

        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }

        // 1. Pre-open type and existence check
        let pre_meta =
            bounded_remote(sftp.metadata(&norm_path), "获取远端日志文件元数据失败").await?;
        validate_log_file_metadata(pre_meta.permissions, pre_meta.size)?;

        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }

        // 2. Open file handle
        let mut file = bounded_remote(sftp.open(&norm_path), "打开远端日志文件失败").await?;

        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }

        // 3. Bind metadata / size / type to the OPEN FILE HANDLE (fstat)
        let file_meta = bounded_remote(file.metadata(), "获取已打开远端文件元数据失败").await?;
        let total_size = validate_log_file_metadata(file_meta.permissions, file_meta.size)?;

        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }

        let is_disc = || handle.is_disconnected();
        read_log_tail_from_reader(&mut file, total_size, true, max_bytes, is_disc).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn read_log_follow(
        &self,
        handle: Option<&SshSessionHandle>,
        is_demo: bool,
        session_id: &str,
        generation: u64,
        path: &str,
        max_bytes: Option<u64>,
        since_offset: u64,
    ) -> Result<LogFollowRead, String> {
        let norm_path = canonicalize_remote_path(path)?;
        if is_demo {
            return Err("Demo 会话不支持生产级远端日志读取".to_string());
        }

        let handle = Self::validate_production_handle(handle, session_id, generation)?;
        let client_lock = self.prod.get_client(handle).await?;
        let sftp = match tokio::time::timeout(SFTP_CONTROL_TIMEOUT, client_lock.lock()).await {
            Ok(guard) => guard,
            Err(_) => return Err("等待远端 SFTP 客户端超时，操作已终止".to_string()),
        };
        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        let pre_meta =
            bounded_remote(sftp.metadata(&norm_path), "获取远端日志文件元数据失败").await?;
        validate_log_file_metadata(pre_meta.permissions, pre_meta.size)?;
        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        let mut file = bounded_remote(sftp.open(&norm_path), "打开远端日志文件失败").await?;
        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        let file_meta = bounded_remote(file.metadata(), "获取已打开远端文件元数据失败").await?;
        let total_size = validate_log_file_metadata(file_meta.permissions, file_meta.size)?;
        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        let is_disc = || handle.is_disconnected();
        read_log_follow_from_reader(
            &mut file,
            total_size,
            true,
            max_bytes,
            since_offset,
            is_disc,
        )
        .await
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

        let start_upload = || {
            TransferGuard::register(
                &self.transfers,
                self.event_sink(),
                &transfer_id,
                &ticket.session_id,
                ticket.session_generation,
                "upload",
                &ticket.display_filename,
            )
        };
        if is_demo {
            let guard = start_upload()?;
            let result = self.demo.create_file(&norm);
            let _ = std::fs::remove_file(&ticket.staging_path);
            if matches!(result, Ok(true)) {
                guard.complete(ticket.size_bytes);
            }
            return result;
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

        let mut xfer_guard = start_upload()?;
        let cancel_token = xfer_guard.cancel.clone();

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
        let start_time = std::time::Instant::now();

        loop {
            if cancel_token.load(Ordering::SeqCst) || handle.is_disconnected() {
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

            xfer_guard.progress(transferred, total, start_time);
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

        if cancel_token.load(Ordering::SeqCst) || handle.is_disconnected() {
            remove_remote_temp_best_effort(&sftp, &remote_temp).await;
            return Err("上传在最终提交前被取消或连接断开".to_string());
        }
        xfer_guard.phase = TransferPhase::Committing;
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

        xfer_guard.complete(total);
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
        let mut xfer_guard = TransferGuard::register(
            &self.transfers,
            self.event_sink(),
            &transfer_id,
            session_id,
            generation,
            "download",
            &filename,
        )?;
        let cancel_token = xfer_guard.cancel.clone();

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
            if cancel_token.load(Ordering::SeqCst) {
                return Err("下载在最终提交前被取消".to_string());
            }
            xfer_guard.phase = TransferPhase::Committing;
            atomic_replace_or_fail(&part_path, dest_path)?;
            part_guard.disarm();
            xfer_guard.complete(content.len() as u64);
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

            xfer_guard.progress(transferred, total_size, start_time);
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

        xfer_guard.phase = TransferPhase::Committing;
        atomic_replace_or_fail(&part_path, dest_path)?;
        part_guard.disarm();
        xfer_guard.complete(transferred);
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
mod native_revision_tests {
    #![allow(clippy::await_holding_lock, clippy::type_complexity)]

    use super::*;
    use crate::session::known_hosts::KnownHostsStore;
    use crate::session::manager::SessionManager;
    use crate::session::model::{SessionInfo, SessionStatus};
    use crate::session::transport::{AtomicSftpGateState, SshClientHandler};
    use crate::settings::secrets::InMemorySecretStore;
    use futures_util::{future::LocalBoxFuture, FutureExt};
    use russh_sftp::protocol::{Attrs, Data, FileAttributes, Handle, Packet, StatusCode, Version};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    struct PeerControl {
        data: Mutex<Vec<u8>>,
        calls: Mutex<Vec<String>>,
        hold: &'static str,
        held: AtomicBool,
        entered: Notify,
        release: Notify,
        drift: bool,
        bad_id: bool,
        attr_case: &'static str,
        delay: Duration,
        fstats: AtomicUsize,
        closes: AtomicUsize,
        server_done: AtomicBool,
    }

    impl PeerControl {
        fn new(data: &[u8], hold: &'static str) -> Self {
            Self {
                data: Mutex::new(data.to_vec()),
                calls: Mutex::new(Vec::new()),
                hold,
                held: AtomicBool::new(false),
                entered: Notify::new(),
                release: Notify::new(),
                drift: false,
                bad_id: false,
                attr_case: "",
                delay: Duration::ZERO,
                fstats: AtomicUsize::new(0),
                closes: AtomicUsize::new(0),
                server_done: AtomicBool::new(false),
            }
        }

        async fn visit(&self, name: &str) {
            self.calls.lock().unwrap().push(name.into());
            if self.hold == name && !self.held.swap(true, Ordering::SeqCst) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
        }

        fn attrs(&self, changed: bool) -> FileAttributes {
            let mut attrs = FileAttributes {
                size: Some(self.data.lock().unwrap().len() as u64),
                permissions: Some(0o100644),
                uid: Some(1000),
                gid: Some(1000),
                mtime: Some(if changed { 2 } else { 1 }),
                atime: Some(1),
                ..Default::default()
            };
            match self.attr_case {
                "missing-size" => attrs.size = None,
                "missing-mode" => attrs.permissions = None,
                "missing-uid" => {
                    attrs.uid = None;
                    attrs.gid = None;
                }
                "missing-time" => {
                    attrs.mtime = None;
                    attrs.atime = None;
                }
                "symlink" => attrs.permissions = Some(0o120777),
                "directory" => attrs.permissions = Some(0o040755),
                "special" => attrs.permissions = Some(0o104644),
                _ => {}
            }
            attrs
        }
    }

    struct ReadPeer {
        control: Arc<PeerControl>,
        buffers: HashMap<russh::ChannelId, Vec<u8>>,
        sftp_channels: std::collections::HashSet<russh::ChannelId>,
    }

    impl russh::server::Handler for ReadPeer {
        type Error = russh::Error;
        async fn auth_password(
            &mut self,
            _: &str,
            _: &str,
        ) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }
        async fn channel_open_session(
            &mut self,
            _: russh::Channel<russh::server::Msg>,
            _: &mut russh::server::Session,
        ) -> Result<bool, Self::Error> {
            self.control.visit("channel-open").await;
            Ok(true)
        }
        async fn subsystem_request(
            &mut self,
            channel: russh::ChannelId,
            name: &str,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.control.visit("subsystem").await;
            assert_eq!(name, "sftp");
            self.sftp_channels.insert(channel);
            session.channel_success(channel)?;
            Ok(())
        }
        async fn channel_close(
            &mut self,
            channel: russh::ChannelId,
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.control.closes.fetch_add(1, Ordering::SeqCst);
            self.buffers.remove(&channel);
            self.sftp_channels.remove(&channel);
            session.close(channel)?;
            Ok(())
        }
        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            if !self.sftp_channels.contains(&channel) {
                session.data(channel, bytes::Bytes::copy_from_slice(data))?;
                return Ok(());
            }
            self.buffers
                .entry(channel)
                .or_default()
                .extend_from_slice(data);
            loop {
                let buffer = self.buffers.entry(channel).or_default();
                if buffer.len() < 4 {
                    break;
                }
                let size = u32::from_be_bytes(buffer[..4].try_into().unwrap()) as usize;
                assert!(size < 64 * 1024);
                if buffer.len() < size + 4 {
                    break;
                }
                let mut body = bytes::Bytes::copy_from_slice(&buffer[4..size + 4]);
                buffer.drain(..size + 4);
                let packet = Packet::try_from(&mut body).unwrap();
                assert_ne!(
                    self.control.attr_case, "peer-panic",
                    "intentional peer panic for harness regression"
                );
                if self.control.attr_case == "bad-frame" {
                    session.data(
                        channel,
                        bytes::Bytes::copy_from_slice(&u32::MAX.to_be_bytes()),
                    )?;
                    continue;
                }
                let reply = match packet {
                    Packet::Init(_) => {
                        self.control.visit("init").await;
                        Packet::Version(Version {
                            version: if self.control.attr_case == "version" {
                                2
                            } else {
                                3
                            },
                            extensions: HashMap::new(),
                        })
                    }
                    Packet::Lstat(p) => {
                        self.control.visit("lstat").await;
                        assert_eq!(p.path, "/fixture.txt");
                        Packet::Attrs(Attrs {
                            id: if self.control.bad_id { p.id + 1 } else { p.id },
                            attrs: self.control.attrs(false),
                        })
                    }
                    Packet::Open(p) => {
                        self.control.visit("open").await;
                        assert_eq!(p.filename, "/fixture.txt");
                        assert_eq!(
                            p.pflags.bits(),
                            OpenFlags::READ.bits(),
                            "no write flags permitted"
                        );
                        Packet::Handle(Handle {
                            id: p.id,
                            handle: "owned-read".into(),
                        })
                    }
                    Packet::Fstat(p) => {
                        self.control.visit("fstat").await;
                        assert_eq!(p.handle, "owned-read");
                        let count = self.control.fstats.fetch_add(1, Ordering::SeqCst);
                        Packet::Attrs(Attrs {
                            id: p.id,
                            attrs: self.control.attrs(self.control.drift && count % 2 == 1),
                        })
                    }
                    Packet::Read(p) => {
                        self.control.visit("read").await;
                        assert_eq!(p.handle, "owned-read");
                        assert!(p.len <= 8192);
                        let data = self.control.data.lock().unwrap();
                        if self.control.attr_case == "empty-data" {
                            Packet::Data(Data {
                                id: p.id,
                                data: Vec::new(),
                            })
                        } else if p.offset >= data.len() as u64 {
                            Packet::error(p.id, StatusCode::Eof)
                        } else {
                            let start = p.offset as usize;
                            Packet::Data(Data {
                                id: p.id,
                                data: data[start..(start + p.len as usize).min(data.len())]
                                    .to_vec(),
                            })
                        }
                    }
                    Packet::Close(p) => {
                        self.control.visit("file-close").await;
                        assert_eq!(p.handle, "owned-read");
                        Packet::error(
                            p.id,
                            if self.control.attr_case == "close-error" {
                                StatusCode::PermissionDenied
                            } else {
                                StatusCode::Ok
                            },
                        )
                    }
                    other => panic!("unexpected write or unsupported request: {other:?}"),
                };
                let bytes: bytes::Bytes = reply.try_into().unwrap();
                session.data(channel, bytes)?;
            }
            Ok(())
        }
    }

    struct OwnedPeer(Option<tokio::task::JoinHandle<Result<(), russh::Error>>>);
    impl Drop for OwnedPeer {
        fn drop(&mut self) {
            if let Some(task) = &self.0 {
                task.abort();
            }
        }
    }
    impl OwnedPeer {
        fn check_exit(result: Result<(), russh::Error>) -> Result<(), String> {
            match result {
                Ok(()) => Ok(()),
                Err(e) => {
                    let message = e.to_string().to_lowercase();
                    if [
                        "disconnect",
                        "closed",
                        "eof",
                        "broken pipe",
                        "connection reset",
                        "send error",
                    ]
                    .iter()
                    .any(|s| message.contains(s))
                    {
                        Ok(())
                    } else {
                        Err(format!("peer session failed: {e}"))
                    }
                }
            }
        }
        async fn reap(&mut self) -> Result<(), String> {
            if let Some(mut task) = self.0.take() {
                match tokio::time::timeout(Duration::from_secs(1), &mut task).await {
                    Ok(Err(e)) => return Err(format!("peer task failed: {e}")),
                    Ok(Ok(result)) => Self::check_exit(result)?,
                    Err(_) => {
                        task.abort();
                        match tokio::time::timeout(Duration::from_secs(1), &mut task).await {
                            Ok(Err(e)) if e.is_cancelled() => {}
                            Ok(Err(e)) => return Err(format!("peer panic during cleanup: {e}")),
                            Ok(Ok(result)) => Self::check_exit(result)?,
                            Err(_) => return Err("owned peer failed to terminate".into()),
                        }
                    }
                }
            }
            Ok(())
        }
    }

    struct NativeFixture {
        manager: Arc<SessionManager>,
        handle: Arc<SshSessionHandle>,
        control: Arc<PeerControl>,
        peer: OwnedPeer,
    }
    impl NativeFixture {
        async fn start(control: Arc<PeerControl>) -> Self {
            let key = ssh_key::PrivateKey::random(
                &mut ssh_key::rand_core::OsRng,
                ssh_key::Algorithm::Ed25519,
            )
            .unwrap();
            let encoded = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
            let key = russh::keys::decode_secret_key(encoded.as_str(), None).unwrap();
            let known = KnownHostsStore::new(None);
            let fingerprint =
                crate::session::transport::compute_public_key_fingerprint(key.public_key());
            known
                .trust_host_key("127.0.0.1", 2222, &fingerprint, "ssh-ed25519", 1)
                .unwrap();
            let config = Arc::new(russh::server::Config {
                keys: vec![key],
                auth_rejection_time: Duration::ZERO,
                ..Default::default()
            });
            let (client, server) = tokio::io::duplex(256 * 1024);
            let done = control.clone();
            let peer_control = control.clone();
            let mut peer = OwnedPeer(Some(tokio::spawn(async move {
                struct Done(Arc<PeerControl>);
                impl Drop for Done {
                    fn drop(&mut self) {
                        self.0.server_done.store(true, Ordering::SeqCst);
                    }
                }
                let _done = Done(done);
                russh::server::run_stream(
                    config,
                    server,
                    ReadPeer {
                        control: peer_control,
                        buffers: HashMap::new(),
                        sftp_channels: std::collections::HashSet::new(),
                    },
                )
                .await?
                .await
            })));
            let handler = SshClientHandler::new_test_handler(
                "127.0.0.1".into(),
                2222,
                known.clone(),
                1,
                Arc::new(Mutex::new(None)),
            );
            let startup = tokio::time::timeout(Duration::from_secs(5), async {
                let mut client = russh::client::connect_stream(
                    Arc::new(russh::client::Config::default()),
                    client,
                    handler,
                )
                .await
                .map_err(|e| e.to_string())?;
                let auth = client
                    .authenticate_password("fixture", "public-sample")
                    .await
                    .map_err(|e| e.to_string())?;
                if !matches!(auth, russh::client::AuthResult::Success) {
                    return Err("fixture auth refused".to_string());
                }
                let base = std::env::var_os("SHELLAXON_TEST_FIXTURES_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(std::env::temp_dir)
                    .join(format!("native-read-{}", uuid::Uuid::new_v4()));
                let manager = SessionManager::try_new_with_staging(
                    known,
                    Arc::new(InMemorySecretStore::new()),
                    Some(base),
                )
                .map_err(|e| e.to_string())?;
                let handle = SshSessionHandle::new_test_handle(
                    "native-read".into(),
                    "native-host".into(),
                    "127.0.0.1".into(),
                    2222,
                    Arc::new(tokio::sync::Mutex::new(client)),
                    Arc::new(AtomicBool::new(false)),
                    1,
                    1,
                    Arc::new(AtomicBool::new(false)),
                );
                manager
                    .seed_test_connected_session(
                        SessionInfo {
                            session_id: "native-read".into(),
                            host_id: "native-host".into(),
                            host_name: "Memory peer".into(),
                            status: SessionStatus::Connected,
                            connected_at_utc: Some(1),
                            last_activity_utc: 1,
                            error_message: None,
                            is_demo: false,
                            pending_host_key_challenge: None,
                            generation: 1,
                        },
                        handle.clone(),
                    )
                    .await;
                Ok::<_, String>((manager, handle))
            })
            .await;
            match startup {
                Ok(Ok((manager, handle))) => Self {
                    manager: Arc::new(manager),
                    handle,
                    control,
                    peer,
                },
                other => {
                    let reason = match other {
                        Ok(Err(e)) => e,
                        Err(e) => e.to_string(),
                        _ => unreachable!(),
                    };
                    control.release.notify_one();
                    peer.reap().await.expect("startup task cleanup");
                    panic!("native fixture startup failed: {reason}");
                }
            }
        }
        async fn close(mut self) -> Result<(), String> {
            self.control.release.notify_one();
            let disconnected = tokio::time::timeout(
                Duration::from_secs(2),
                self.manager.disconnect_session("native-read", 2),
            )
            .await;
            let reaped = self.peer.reap().await;
            if disconnected.is_err() {
                return Err("fixture disconnect timed out".into());
            }
            reaped?;
            if !self.control.server_done.load(Ordering::SeqCst) {
                return Err("peer did not drop its live task guard".into());
            }
            Ok(())
        }
        async fn read(&self) -> Result<NativeTextRead, String> {
            self.manager
                .read_sftp_text_with_revision("native-read", "/fixture.txt", Duration::from_secs(3))
                .await
        }
    }

    async fn native_case<F>(control: Arc<PeerControl>, body: F)
    where
        F: for<'a> FnOnce(&'a NativeFixture) -> LocalBoxFuture<'a, ()>,
    {
        let fixture = NativeFixture::start(control).await;
        let result = std::panic::AssertUnwindSafe(body(&fixture))
            .catch_unwind()
            .await;
        fixture
            .close()
            .await
            .expect("native fixture cleanup must finish");
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    fn editor_state(f: &NativeFixture) -> crate::api::AppState {
        let base = std::path::PathBuf::from(
            std::env::var_os("SHELLAXON_TEST_FIXTURES_DIR")
                .expect("editor tests require the owned fixture root"),
        )
        .join(format!("editor-state-{}", uuid::Uuid::new_v4()));
        let storage = crate::storage::StorageManager::new(&base);
        let mut state =
            crate::api::AppState::try_new(Arc::new(InMemorySecretStore::new()), Some(storage))
                .unwrap();
        state.sessions = f.manager.clone();
        state
    }

    fn editor_request(
        token: Option<String>,
        path: &str,
        content: &str,
    ) -> crate::api::SftpWriteTextRequest {
        crate::api::SftpWriteTextRequest {
            session_id: "native-read".into(),
            path: path.into(),
            content: content.into(),
            revision_token: token,
        }
    }

    #[tokio::test]
    async fn test_editor_revision_full_read_dto_and_owned_release() {
        let full = format!("{}\r\n末行\n", "line\n".repeat(2000));
        native_case(Arc::new(PeerControl::new(full.as_bytes(), "")), |f| {
            Box::pin(async move {
                let state = editor_state(f);
                let doc = crate::api::read_sftp_editor_text_impl(
                    &state,
                    crate::api::SftpPathRequest {
                        session_id: "native-read".into(),
                        path: "/fixture.txt".into(),
                    },
                )
                .await
                .unwrap();
                assert!(doc.content.len() > 8000);
                assert_eq!(doc.content.as_bytes(), *f.control.data.lock().unwrap());
                assert_eq!(
                    (
                        doc.host_id.as_str(),
                        doc.session_id.as_str(),
                        doc.generation
                    ),
                    ("native-host", "native-read", 1)
                );
                assert!(!doc.is_demo && doc.save_supported);
                let token = doc.revision_token.unwrap();
                let req = |host: &str, path: &str| crate::api::SftpEditorReleaseRequest {
                    host_id: host.into(),
                    session_id: "native-read".into(),
                    generation: 1,
                    path: path.into(),
                    revision_token: token.clone(),
                };
                {
                    let held = f.manager.lock_sessions_write_for_test();
                    let blocked = tokio::time::timeout(
                        Duration::from_secs(1),
                        crate::api::release_sftp_editor_revision_impl(
                            &state,
                            req("native-host", "/fixture.txt"),
                        ),
                    )
                    .await
                    .expect("release must not block on lifecycle locks")
                    .unwrap_err();
                    assert!(blocked.contains("lock unavailable"), "{blocked}");
                    drop(held);
                    assert!(
                        f.manager
                            .sftp()
                            .text_revisions_available
                            .load(Ordering::SeqCst),
                        "failed release must not poison lifecycle cleanup availability"
                    );
                }
                assert!(!crate::api::release_sftp_editor_revision_impl(
                    &state,
                    req("other-host", "/fixture.txt")
                )
                .await
                .unwrap());
                assert!(crate::api::release_sftp_editor_revision_impl(
                    &state,
                    req("native-host", "/other.txt")
                )
                .await
                .is_err());
                assert!(crate::api::release_sftp_editor_revision_impl(
                    &state,
                    req("native-host", "/fixture.txt")
                )
                .await
                .unwrap());
                assert!(!crate::api::release_sftp_editor_revision_impl(
                    &state,
                    req("native-host", "/fixture.txt")
                )
                .await
                .unwrap());
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_editor_revision_text_ticket_is_bound_to_native_original() {
        native_case(Arc::new(PeerControl::new(b"original\r\n", "")), |f| {
            Box::pin(async move {
                let state = editor_state(f);
                let read = f.read().await.unwrap();
                let result = crate::api::prepare_sftp_write_text_impl(
                    &state,
                    editor_request(
                        Some(read.revision_token.clone()),
                        "/fixture.txt",
                        "new\r\n文本\n",
                    ),
                )
                .await
                .unwrap();
                assert_eq!(state.broker.lock().unwrap().pending_proposals_count(), 1);
                assert_eq!(
                    f.manager.sftp().text_revisions.lock().unwrap().len(),
                    1,
                    "fresh conflict reads must not mint leases"
                );
                assert!(f
                    .manager
                    .sftp()
                    .release_native_text_revision(&read.revision_token, &read.context)
                    .unwrap());
                let Some(BackendTicket::Text(t)) =
                    f.manager.sftp().tickets().take(&result.proposal_id)
                else {
                    panic!("text ticket missing")
                };
                assert_eq!(t.content, "new\r\n文本\n".as_bytes());
                assert_eq!(
                    t.content_hash,
                    hex::encode(sha2::Sha256::digest(&t.content))
                );
                let native = t.original_revision.unwrap();
                assert!(native.matches(&f.handle, "/fixture.txt"));
                assert!(!native.matches(&f.handle, "/other.txt"));
                assert_eq!(
                    native.0.snapshot().content_sha256(),
                    hex::encode(sha2::Sha256::digest(b"original\r\n"))
                );
                assert!(f
                    .manager
                    .sftp()
                    .tickets()
                    .take(&result.proposal_id)
                    .is_none());
                assert_eq!(
                    *f.control.data.lock().unwrap(),
                    b"original\r\n",
                    "proposal preparation must never mutate the server"
                );
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_editor_revision_missing_forged_and_wrong_path_rejected_before_io() {
        native_case(Arc::new(PeerControl::new(b"original", "")), |f| Box::pin(async move {
            let state = editor_state(f);
            let read = f.read().await.unwrap();
            let before = f.control.calls.lock().unwrap().len();
            for req in [editor_request(None, "/fixture.txt", "new"), editor_request(Some("forged".into()), "/fixture.txt", "new"),
                editor_request(Some(read.revision_token), "/other.txt", "new")] {
                assert!(crate::api::prepare_sftp_write_text_impl(&state, req).await.is_err());
            }
            assert_eq!(f.control.calls.lock().unwrap().len(), before);
            assert_eq!(state.broker.lock().unwrap().pending_proposals_count(), 0);
            assert!(f.manager.sftp().tickets().tickets.lock().unwrap().is_empty());
            assert!(serde_json::from_value::<crate::api::SftpWriteTextRequest>(serde_json::json!({
                "sessionId":"native-read", "path":"/fixture.txt", "content":"new", "originalHash":"renderer-forged"
            })).is_err());
        })).await;
    }

    #[tokio::test]
    async fn test_editor_revision_content_conflict_does_not_register_proposal() {
        native_case(Arc::new(PeerControl::new(b"original", "")), |f| {
            Box::pin(async move {
                let state = editor_state(f);
                let read = f.read().await.unwrap();
                *f.control.data.lock().unwrap() = b"modified".to_vec();
                let error = crate::api::prepare_sftp_write_text_impl(
                    &state,
                    editor_request(Some(read.revision_token), "/fixture.txt", "new"),
                )
                .await
                .unwrap_err();
                assert!(error.contains("发生变化"), "{error}");
                assert_eq!(state.broker.lock().unwrap().pending_proposals_count(), 0);
                assert!(f
                    .manager
                    .sftp()
                    .tickets()
                    .tickets
                    .lock()
                    .unwrap()
                    .is_empty());
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_editor_revision_release_during_fresh_read_prevents_registration() {
        let control = Arc::new(PeerControl::new(b"original", "read"));
        control.held.store(true, Ordering::SeqCst);
        native_case(control, |f| Box::pin(async move {
            let state = editor_state(f);
            let read = f.read().await.unwrap();
            f.control.held.store(false, Ordering::SeqCst);
            let mut prepare = Box::pin(crate::api::prepare_sftp_write_text_impl(&state,
                editor_request(Some(read.revision_token.clone()), "/fixture.txt", "new")));
            tokio::select! {
                _ = f.control.entered.notified() => {},
                result = &mut prepare => panic!("preparation completed before fresh read hold: {result:?}"),
                _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("fresh read did not reach causal hold"),
            }
            assert!(f.manager.sftp().release_native_text_revision(&read.revision_token, &read.context).unwrap());
            f.control.release.notify_one();
            assert!(tokio::time::timeout(Duration::from_secs(3), prepare).await.unwrap().is_err());
            assert_eq!(state.broker.lock().unwrap().pending_proposals_count(), 0);
            assert!(f.manager.sftp().tickets().tickets.lock().unwrap().is_empty());
        })).await;
    }

    #[tokio::test]
    async fn test_editor_revision_busy_ticket_store_leaves_no_orphan_proposal() {
        native_case(Arc::new(PeerControl::new(b"original", "")), |f| {
            Box::pin(async move {
                let state = editor_state(f);
                let read = f.read().await.unwrap();
                let sftp = f.manager.sftp();
                let tickets = sftp.tickets();
                let held = tickets.tickets.lock().unwrap();
                let error = crate::api::prepare_sftp_write_text_impl(
                    &state,
                    editor_request(Some(read.revision_token), "/fixture.txt", "new"),
                )
                .await
                .unwrap_err();
                assert!(error.contains("busy"), "{error}");
                assert_eq!(state.broker.lock().unwrap().pending_proposals_count(), 0);
                assert!(held.is_empty());
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_editor_revision_demo_roundtrip_does_not_use_native_revision() {
        native_case(Arc::new(PeerControl::new(b"native untouched", "")), |f| {
            Box::pin(async move {
                let native_state = editor_state(f);
                let state = crate::api::AppState::try_new_with_demo_fixtures(
                    Arc::new(InMemorySecretStore::new()),
                    Some(native_state.storage.clone()),
                )
                .unwrap();
                let sid = crate::api::DEMO_SESSION_ID;
                let path = "/var/www/nginx.conf";
                let doc = crate::api::read_sftp_editor_text_impl(
                    &state,
                    crate::api::SftpPathRequest {
                        session_id: sid.into(),
                        path: path.into(),
                    },
                )
                .await
                .unwrap();
                assert!(doc.is_demo && doc.save_supported && doc.revision_token.is_none());
                let content = "演示内容\r\nexact\n";
                let proposal = crate::api::prepare_sftp_write_text_impl(
                    &state,
                    crate::api::SftpWriteTextRequest {
                        session_id: sid.into(),
                        path: path.into(),
                        content: content.into(),
                        revision_token: None,
                    },
                )
                .await
                .unwrap();
                let Some(BackendTicket::Text(ticket)) =
                    state.sessions.sftp().tickets().take(&proposal.proposal_id)
                else {
                    panic!("demo ticket missing")
                };
                assert!(ticket.original_revision.is_none());
                state
                    .sessions
                    .sftp()
                    .execute_write_text(None, true, sid, doc.generation, path, &ticket.content)
                    .await
                    .unwrap();
                let saved = crate::api::read_sftp_editor_text_impl(
                    &state,
                    crate::api::SftpPathRequest {
                        session_id: sid.into(),
                        path: path.into(),
                    },
                )
                .await
                .unwrap();
                assert_eq!(saved.content, content);
                let demo = state.sessions.sftp();
                demo.demo_backend()
                    .rename(path, "/var/www/renamed.conf")
                    .unwrap();
                assert_eq!(
                    demo.demo_backend()
                        .read_file("/var/www/renamed.conf")
                        .unwrap(),
                    content
                );
                demo.demo_backend()
                    .delete("/var/www/renamed.conf", false)
                    .unwrap();
                assert!(crate::api::read_sftp_editor_text_impl(
                    &state,
                    crate::api::SftpPathRequest {
                        session_id: sid.into(),
                        path: "/var/www/renamed.conf".into(),
                    }
                )
                .await
                .is_err());
                assert!(
                    f.control.calls.lock().unwrap().is_empty(),
                    "demo must not touch the native peer"
                );
                assert!(demo.text_revisions.lock().unwrap().is_empty());
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_native_revision_success_and_existing_preview_compatibility() {
        native_case(
            Arc::new(PeerControl::new("一行\r\nline\n".as_bytes(), "")),
            |f| {
                Box::pin(async move {
                    for _ in 0..18 {
                        let preview = f
                            .manager
                            .sftp()
                            .read_file(Some(&f.handle), false, "native-read", 1, "/fixture.txt")
                            .await
                            .unwrap();
                        assert_eq!(preview, "一行\r\nline\n");
                    }
                    assert!(
                        f.manager.sftp().text_revisions.lock().unwrap().is_empty(),
                        "legacy previews must not consume tokens"
                    );
                    let first = f.read().await.unwrap();
                    assert_eq!(first.content, "一行\r\nline\n");
                    let original = f
                        .manager
                        .sftp()
                        .text_revisions
                        .lock()
                        .unwrap()
                        .lookup_validated_cloned(&first.revision_token, &first.context)
                        .unwrap();
                    *f.control.data.lock().unwrap() = "二行\r\nline\n".as_bytes().to_vec();
                    let changed = f.read().await.unwrap();
                    let fresh = f
                        .manager
                        .sftp()
                        .text_revisions
                        .lock()
                        .unwrap()
                        .lookup_validated_cloned(&changed.revision_token, &changed.context)
                        .unwrap();
                    assert!(original
                        .snapshot()
                        .check_conflict(fresh.snapshot())
                        .is_err());
                    assert_eq!(
                        f.handle.atomic_sftp_gate().state(),
                        AtomicSftpGateState::Idle
                    );
                    assert!(!f.control.calls.lock().unwrap().iter().any(|x| x == "write"));
                    assert!(
                        f.control
                            .calls
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|x| *x == "file-close")
                            .count()
                            >= 2
                    );
                })
            },
        )
        .await;
    }

    #[tokio::test]
    async fn test_native_revision_empty_and_invalid_bytes_never_publish() {
        for bytes in [
            Vec::new(),
            vec![0xff],
            b"a\0b".to_vec(),
            vec![b'a'; MAX_PREVIEW_BYTES as usize + 1],
        ] {
            native_case(Arc::new(PeerControl::new(&bytes, "")), |f| {
                Box::pin(async move {
                    let bytes = f.control.data.lock().unwrap().clone();
                    let result = f.read().await;
                    if bytes.is_empty() {
                        assert_eq!(result.unwrap().content, "");
                    } else {
                        assert!(result.is_err());
                        assert!(f.manager.sftp().text_revisions.lock().unwrap().is_empty());
                    }
                })
            })
            .await;
        }
    }

    #[tokio::test]
    async fn test_native_revision_drift_and_wrong_reply_id_refused() {
        for bad_id in [false, true] {
            let mut control = PeerControl::new(b"content", "");
            control.bad_id = bad_id;
            control.drift = !bad_id;
            native_case(Arc::new(control), |f| {
                Box::pin(async move {
                    let error = match f.read().await {
                        Err(e) => e,
                        Ok(_) => panic!("invalid reply accepted"),
                    };
                    assert!(error.contains("changed") || error.contains("mismatch"));
                    assert!(f.manager.sftp().text_revisions.lock().unwrap().is_empty());
                })
            })
            .await;
        }
    }

    #[tokio::test]
    async fn test_native_revision_metadata_and_protocol_failures_never_publish() {
        for case in [
            "missing-size",
            "missing-mode",
            "missing-uid",
            "missing-time",
            "symlink",
            "directory",
            "special",
            "empty-data",
            "bad-frame",
            "version",
            "close-error",
        ] {
            let mut control = PeerControl::new(b"content", "");
            control.attr_case = case;
            native_case(Arc::new(control), |f| {
                Box::pin(async move {
                    assert!(
                        f.read().await.is_err(),
                        "invalid metadata or protocol accepted"
                    );
                    assert!(f.manager.sftp().text_revisions.lock().unwrap().is_empty());
                    if [
                        "missing-size",
                        "missing-mode",
                        "missing-uid",
                        "missing-time",
                        "symlink",
                        "directory",
                        "special",
                    ]
                    .contains(&f.control.attr_case)
                    {
                        assert!(!f.control.calls.lock().unwrap().iter().any(|x| x == "open"));
                    }
                })
            })
            .await;
        }
    }

    #[tokio::test]
    async fn test_native_revision_total_deadline_across_requests() {
        let mut control = PeerControl::new(b"content", "");
        control.delay = Duration::from_millis(35);
        native_case(Arc::new(control), |f| {
            Box::pin(async move {
                let result = f
                    .manager
                    .read_sftp_text_with_revision(
                        "native-read",
                        "/fixture.txt",
                        Duration::from_millis(160),
                    )
                    .await;
                assert!(
                    matches!(result, Err(ref e) if e.contains("deadline") || e.contains("expired"))
                );
                assert!(
                    f.control.calls.lock().unwrap().len() > 2,
                    "must expire after real progress, not pre-dispatch"
                );
                assert!(f.manager.sftp().text_revisions.lock().unwrap().is_empty());
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_native_revision_held_stage_timeout_and_future_drop() {
        for hold in ["channel-open", "init", "read", "file-close"] {
            native_case(Arc::new(PeerControl::new(b"content", hold)), |f| Box::pin(async move {
                let mut sibling = if f.control.hold == "read" {
                    Some(f.handle.client_handle.lock().await.channel_open_session().await.unwrap())
                } else { None };
                let mut read=Box::pin(f.manager.read_sftp_text_with_revision("native-read", "/fixture.txt", Duration::from_millis(600)));
                tokio::select! { _=f.control.entered.notified()=>{}, _=&mut read=>panic!("read ended before causal hold") }
                if f.control.hold == "read" {
                    drop(read);
                } else {
                    let result=tokio::time::timeout(Duration::from_secs(2), &mut read).await.expect("root deadline must terminate");
                    assert!(result.is_err());
                }
                assert!(f.manager.sftp().text_revisions.lock().unwrap().is_empty());
                if f.control.hold == "channel-open" {
                    assert_eq!(f.handle.atomic_sftp_gate().state(), AtomicSftpGateState::Indeterminate);
                    let again=f.read().await;
                    assert!(matches!(again, Err(ref e) if e.contains("reconnect")));
                    assert_eq!(f.control.calls.lock().unwrap().iter().filter(|x| *x == "channel-open").count(), 1);
                }
                f.control.release.notify_one();
                if let Some(channel) = sibling.as_mut() {
                    channel.data(&b"sibling-alive"[..]).await.unwrap();
                    let reply=tokio::time::timeout(Duration::from_secs(1), channel.wait()).await.unwrap();
                    assert!(matches!(reply, Some(russh::ChannelMsg::Data { data }) if data.as_ref()==b"sibling-alive"));
                    channel.close().await.unwrap();
                }
            })).await;
        }
    }

    #[tokio::test]
    async fn test_native_revision_eof_publication_interleavings_and_generation_scope() {
        native_case(Arc::new(PeerControl::new(b"content", "")), |f| {
            Box::pin(async move {
                let first = f.read().await.unwrap();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                let completed = read_native_revision_candidate(
                    &f.manager,
                    f.handle.clone(),
                    "/fixture.txt",
                    deadline,
                )
                .await
                .unwrap();
                assert_eq!(completed.content, "content");
                f.manager.handle_pty_eof_closure("native-read", 1);
                assert!(
                    f.manager
                        .publish_sftp_text_revision(&f.handle, completed, deadline)
                        .is_err(),
                    "completed old read must not mint after EOF cleanup"
                );
                assert!(
                    f.manager
                        .sftp()
                        .text_revisions
                        .lock()
                        .unwrap()
                        .lookup_validated(&first.revision_token, &first.context)
                        .is_err(),
                    "publication-before-EOF must also be revoked"
                );
                assert!(f.read().await.is_err());
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_native_revision_busy_native_locks_and_invalid_budget() {
        native_case(Arc::new(PeerControl::new(b"content", "")), |f| {
            Box::pin(async move {
                for budget in [Duration::ZERO, Duration::from_secs(16)] {
                    assert!(f
                        .manager
                        .read_sftp_text_with_revision("native-read", "/fixture.txt", budget)
                        .await
                        .is_err());
                }
                {
                    let _held = f.manager.lock_sessions_write_for_test();
                    assert!(f
                        .manager
                        .validate_revision_read_handle(
                            &f.handle,
                            tokio::time::Instant::now() + Duration::from_secs(1)
                        )
                        .is_err());
                }
                {
                    let _held = f.manager.lock_generations_write_for_test();
                    assert!(f
                        .manager
                        .validate_revision_read_handle(
                            &f.handle,
                            tokio::time::Instant::now() + Duration::from_secs(1)
                        )
                        .is_err());
                }
                assert!(f.control.calls.lock().unwrap().is_empty());
                {
                    let _client = f.handle.client_handle.lock().await;
                    let result = f
                        .manager
                        .read_sftp_text_with_revision(
                            "native-read",
                            "/fixture.txt",
                            Duration::from_millis(60),
                        )
                        .await;
                    assert!(matches!(result, Err(ref e) if e.contains("deadline")));
                    assert_eq!(
                        f.handle.atomic_sftp_gate().state(),
                        AtomicSftpGateState::Idle
                    );
                    assert!(
                        f.control.calls.lock().unwrap().is_empty(),
                        "held parent client lock must fail before channel dispatch"
                    );
                }
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                let candidate = read_native_revision_candidate(
                    &f.manager,
                    f.handle.clone(),
                    "/fixture.txt",
                    deadline,
                )
                .await
                .unwrap();
                let checks = AtomicUsize::new(0);
                assert!(f
                    .manager
                    .sftp()
                    .publish_native_text_revision(candidate, || {
                        if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                            Ok(())
                        } else {
                            Err("late native invalidation".into())
                        }
                    })
                    .is_err());
                assert_eq!(checks.load(Ordering::SeqCst), 2);
                assert!(
                    f.manager.sftp().text_revisions.lock().unwrap().is_empty(),
                    "failed post-publication check must roll back the token"
                );
                let _first = f.read().await.unwrap();
                f.handle.cancel_token.store(true, Ordering::SeqCst);
                assert!(f.read().await.is_err());
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_native_revision_reconnect_revokes_only_captured_generations() {
        native_case(Arc::new(PeerControl::new(b"content", "")), |f| {
            Box::pin(async move {
                let first = f.read().await.unwrap();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                let candidate = read_native_revision_candidate(
                    &f.manager,
                    f.handle.clone(),
                    "/fixture.txt",
                    deadline,
                )
                .await
                .unwrap();
                let next_context = SftpRevisionContext::new(
                    "native-host",
                    "native-read",
                    "127.0.0.1:2222",
                    100,
                    "/newer.txt",
                )
                .unwrap();
                let other_context = SftpRevisionContext::new(
                    "other-host",
                    "other-session",
                    "other:22",
                    1,
                    "/other.txt",
                )
                .unwrap();
                let (newer, other) = {
                    let store = f.manager.sftp();
                    let mut store = store.text_revisions.lock().unwrap();
                    (
                        store
                            .issue(next_context.clone(), candidate.snapshot.clone())
                            .unwrap(),
                        store
                            .issue(other_context.clone(), candidate.snapshot.clone())
                            .unwrap(),
                    )
                };
                let host = crate::hosts::model::HostProfile {
                    id: "native-host".into(),
                    name: "Memory demo reconnect".into(),
                    host: "127.0.0.1".into(),
                    port: 2222,
                    protocol: crate::hosts::model::HostProtocol::Ssh,
                    username: "fixture".into(),
                    auth_method: crate::hosts::model::AuthMethod::Password,
                    serial_baud_rate: 115_200,
                    key_path: None,
                    group: String::new(),
                    os: "Linux".into(),
                    notes: String::new(),
                    is_favorite: false,
                    is_demo: true,
                    latency_ms: 0,
                    created_at_utc: 1,
                    updated_at_utc: 1,
                };
                let connected = f
                    .manager
                    .reconnect_session("native-read", &host, 2)
                    .await
                    .unwrap();
                assert!(
                    connected.is_demo,
                    "fixture reconnect must never dial an external server"
                );
                assert!(f
                    .manager
                    .publish_sftp_text_revision(&f.handle, candidate, deadline)
                    .is_err());
                let store = f.manager.sftp();
                let mut store = store.text_revisions.lock().unwrap();
                assert!(store
                    .lookup_validated(&first.revision_token, &first.context)
                    .is_err());
                assert!(store.lookup_validated(&newer, &next_context).is_ok());
                assert!(store.lookup_validated(&other, &other_context).is_ok());
            })
        })
        .await;
    }

    #[tokio::test]
    async fn test_native_revision_fixture_reaps_on_assertion_failure() {
        let control = Arc::new(PeerControl::new(b"content", ""));
        let result = std::panic::AssertUnwindSafe(native_case(control.clone(), |f| {
            Box::pin(async move {
                let _read = f.read().await.unwrap();
                panic!("intentional body failure for cleanup proof");
            })
        }))
        .catch_unwind()
        .await;
        assert!(result.is_err());
        assert!(
            control.server_done.load(Ordering::SeqCst),
            "must reap the actual server before resuming a body panic"
        );
    }

    #[tokio::test]
    async fn test_native_revision_fixture_surfaces_peer_failure() {
        let mut control = PeerControl::new(b"content", "");
        control.attr_case = "peer-panic";
        let control = Arc::new(control);
        let result = std::panic::AssertUnwindSafe(native_case(control.clone(), |f| {
            Box::pin(async move {
                assert!(f.read().await.is_err());
            })
        }))
        .catch_unwind()
        .await;
        assert!(
            result.is_err(),
            "a peer panic must fail teardown, not be swallowed"
        );
        assert!(control.server_done.load(Ordering::SeqCst));
    }

    #[derive(Default)]
    struct MockRevisionSubsystemReceiver {
        messages: std::collections::VecDeque<Option<russh::ChannelMsg>>,
    }

    impl MockRevisionSubsystemReceiver {
        fn new(msgs: Vec<Option<russh::ChannelMsg>>) -> Self {
            Self {
                messages: msgs.into(),
            }
        }
    }

    impl RevisionSubsystemReceiver for MockRevisionSubsystemReceiver {
        async fn recv_msg(&mut self) -> Option<russh::ChannelMsg> {
            self.messages.pop_front().unwrap_or(None)
        }
    }

    #[tokio::test]
    async fn test_read_subsystem_window_adjusted_then_success() {
        let mut rx = MockRevisionSubsystemReceiver::new(vec![
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(russh::ChannelMsg::Success),
        ]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let live = || Ok(());
        let res = wait_read_subsystem_confirmation(&mut rx, deadline, &live).await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_read_subsystem_multiple_window_adjusted_then_success() {
        let mut rx = MockRevisionSubsystemReceiver::new(vec![
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 1024 }),
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 2048 }),
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(russh::ChannelMsg::Success),
        ]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let live = || Ok(());
        let res = wait_read_subsystem_confirmation(&mut rx, deadline, &live).await;
        assert!(res.is_ok());
    }

    #[tokio::test]
    async fn test_read_subsystem_window_adjusted_then_failure_refused() {
        let mut rx = MockRevisionSubsystemReceiver::new(vec![
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(russh::ChannelMsg::Failure),
        ]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let live = || Ok(());
        let err = wait_read_subsystem_confirmation(&mut rx, deadline, &live)
            .await
            .unwrap_err();
        assert!(err.contains("SFTP read subsystem was not confirmed"));
        assert!(err.contains("rejected"));
    }

    #[tokio::test]
    async fn test_read_subsystem_window_adjusted_then_close_refused() {
        let mut rx = MockRevisionSubsystemReceiver::new(vec![
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(russh::ChannelMsg::Close),
        ]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let live = || Ok(());
        let err = wait_read_subsystem_confirmation(&mut rx, deadline, &live)
            .await
            .unwrap_err();
        assert!(err.contains("SFTP read subsystem was not confirmed"));
        assert!(err.contains("closed before confirmation"));
    }

    #[tokio::test]
    async fn test_read_subsystem_window_adjusted_then_early_data_refused() {
        let mut rx = MockRevisionSubsystemReceiver::new(vec![
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(russh::ChannelMsg::Data {
                data: bytes::Bytes::from_static(b"early"),
            }),
        ]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let live = || Ok(());
        let err = wait_read_subsystem_confirmation(&mut rx, deadline, &live)
            .await
            .unwrap_err();
        assert!(err.contains("SFTP read subsystem was not confirmed"));
        assert!(err.contains("unexpected early data"));
    }

    #[tokio::test]
    async fn test_read_subsystem_window_adjusted_never_ack_times_out() {
        struct PendingReceiver;
        impl RevisionSubsystemReceiver for PendingReceiver {
            async fn recv_msg(&mut self) -> Option<russh::ChannelMsg> {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Some(russh::ChannelMsg::Success)
            }
        }
        let mut rx = PendingReceiver;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let live = || Ok(());
        let err = wait_read_subsystem_confirmation(&mut rx, deadline, &live)
            .await
            .unwrap_err();
        assert!(err.contains("total deadline expired"));
    }

    #[tokio::test]
    async fn test_read_subsystem_window_adjusted_liveness_invalidation() {
        let mut rx = MockRevisionSubsystemReceiver::new(vec![
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(russh::ChannelMsg::Success),
        ]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let checks = AtomicUsize::new(0);
        let live = move || {
            if checks.fetch_add(1, Ordering::SeqCst) >= 2 {
                Err("session invalidated during wait".to_string())
            } else {
                Ok(())
            }
        };
        let err = wait_read_subsystem_confirmation(&mut rx, deadline, &live)
            .await
            .unwrap_err();
        assert!(err.contains("session invalidated during wait"));
    }

    #[tokio::test]
    async fn test_read_subsystem_unexpected_message_diagnostics_safe() {
        let mut rx = MockRevisionSubsystemReceiver::new(vec![
            Some(russh::ChannelMsg::WindowAdjusted { new_size: 4096 }),
            Some(russh::ChannelMsg::ExitStatus { exit_status: 1 }),
        ]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let live = || Ok(());
        let err = wait_read_subsystem_confirmation(&mut rx, deadline, &live)
            .await
            .unwrap_err();
        assert!(err.contains("unexpected channel message before confirmation: ExitStatus"));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::await_holding_lock, clippy::type_complexity)]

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
            original_revision: None,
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
            original_revision: None,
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
            original_revision: None,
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
            original_revision: None,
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
            original_revision: None,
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
            original_revision: None,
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
            original_revision: None,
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
            original_revision: None,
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
                original_revision: None,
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
            original_revision: None,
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
    fn transfer_guard_keeps_last_progress_and_emits_one_final_state() {
        let mgr = TransferManager::new();
        for (is_cancelled, committing, completed, expected) in [
            (false, false, false, "failed"),
            (true, false, false, "cancelled"),
            (true, true, false, "failed"),
            (true, true, true, "completed"),
        ] {
            let sink = Arc::new(InMemorySftpEventSink::new());
            let mut guard = TransferGuard::register(
                &mgr,
                sink.clone(),
                "transfer",
                "session",
                7,
                "upload",
                "test.txt",
            )
            .unwrap();
            guard.progress(40, 100, std::time::Instant::now());
            if committing {
                guard.phase = TransferPhase::Committing;
            }
            if is_cancelled {
                assert!(mgr.cancel_transfer("session", "transfer"));
            }
            if completed {
                guard.complete(100);
            } else {
                drop(guard);
            }
            assert!(!mgr.cancel_transfer("session", "transfer"));
            let events = sink.recorded_events();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].status, "in_progress");
            let last = &events[1];
            assert_eq!(last.status, expected);
            assert_eq!(last.session_id, "session");
            assert_eq!(last.generation, 7);
            assert_eq!(last.direction, "upload");
            assert_eq!(last.filename, "test.txt");
            assert_eq!(last.transfer_id, "transfer");
            assert_eq!(last.bytes_completed, if completed { 100 } else { 40 });
            assert_eq!(last.bytes_total, 100);
            assert_eq!(last.progress_percent, if completed { 100 } else { 40 });
            assert_eq!(last.error_message.is_some(), expected == "failed");
            if committing && !completed {
                assert!(last
                    .error_message
                    .as_ref()
                    .unwrap()
                    .contains("核对目标文件"));
            }
        }
    }

    #[tokio::test]
    async fn transfer_events_follow_actual_download_and_demo_upload_results() {
        let mgr = SftpManager::new();
        let sink = Arc::new(InMemorySftpEventSink::new());
        mgr.set_event_sink(sink.clone());
        let dest = mgr.staging_dir().join("transfer-test.txt");
        let _cleanup = OwnedFileGuard::new(dest.clone());
        let remote = "/var/www/nginx.conf";
        let id = mgr
            .execute_download(None, true, "s1", 4, remote, &dest)
            .await
            .unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        assert!(!bytes.is_empty());
        // Missing production handle fails after registration. A previous local file survives.
        assert!(mgr
            .execute_download(None, false, "s1", 4, remote, &dest)
            .await
            .is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), bytes);
        let ticket = UploadTicket {
            ticket_id: "duplicate".into(),
            proposal_id: ProposalId::new("demo-duplicate"),
            session_id: "s1".into(),
            session_generation: 4,
            remote_path: remote.into(),
            staging_path: dest.clone(),
            size_bytes: bytes.len() as u64,
            file_hash: hex::encode(sha2::Sha256::digest(&bytes)),
            display_filename: "nginx.conf".into(),
            created_at_utc: 1000,
        };
        assert!(mgr.execute_upload(None, true, &ticket).await.is_err());
        assert!(!dest.exists());
        let events = sink.recorded_events();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].transfer_id, id);
        assert_eq!(events[0].status, "completed");
        assert_eq!(events[0].bytes_completed, bytes.len() as u64);
        assert_eq!(events[1].direction, "download");
        assert_eq!(events[1].status, "failed");
        assert_eq!(events[2].direction, "upload");
        assert_eq!(events[2].status, "failed");
    }

    #[test]
    fn test_transfer_guard_cleanup_on_drop() {
        let mgr = TransferManager::new();
        let sink = Arc::new(InMemorySftpEventSink::new());
        {
            let _guard = TransferGuard::register(
                &mgr,
                sink.clone(),
                "guard-xfer",
                "s1",
                1,
                "download",
                "name.txt",
            )
            .unwrap();
        }
        let events = sink.recorded_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, "failed");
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
            original_revision: None,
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

    #[test]
    fn test_validate_log_file_metadata() {
        // Missing permissions
        assert!(validate_log_file_metadata(None, Some(100)).is_err());

        // Ambiguous / zero file type
        assert!(validate_log_file_metadata(Some(0), Some(100)).is_err());
        assert!(validate_log_file_metadata(Some(0o644), Some(100)).is_err());

        // Directory (0o040000)
        assert!(validate_log_file_metadata(Some(0o040755), Some(4096)).is_err());

        // FIFO (0o010000)
        assert!(validate_log_file_metadata(Some(0o010644), Some(0)).is_err());

        // Character device (0o020000)
        assert!(validate_log_file_metadata(Some(0o020666), Some(0)).is_err());

        // Block device (0o060000)
        assert!(validate_log_file_metadata(Some(0o060660), Some(0)).is_err());

        // Symlink (0o120000)
        assert!(validate_log_file_metadata(Some(0o120777), Some(20)).is_err());

        // Socket (0o140000)
        assert!(validate_log_file_metadata(Some(0o140777), Some(0)).is_err());

        // Regular file but missing size
        assert!(validate_log_file_metadata(Some(0o100644), None).is_err());

        // Regular file with valid size
        let size = validate_log_file_metadata(Some(0o100644), Some(8192)).unwrap();
        assert_eq!(size, 8192);

        // Regular file with 0 size (empty file)
        let empty_size = validate_log_file_metadata(Some(0o100755), Some(0)).unwrap();
        assert_eq!(empty_size, 0);
    }

    #[test]
    fn test_decode_utf8_lossless_or_trim_boundaries() {
        // Empty
        assert_eq!(
            decode_utf8_lossless_or_trim_boundaries(b"", false).unwrap(),
            ""
        );

        // Plain ASCII
        assert_eq!(
            decode_utf8_lossless_or_trim_boundaries(b"hello world\n", false).unwrap(),
            "hello world\n"
        );

        // Binary check: NUL byte rejected honestly
        let bin_err =
            decode_utf8_lossless_or_trim_boundaries(b"hello\x00world", false).unwrap_err();
        assert!(bin_err.contains("二进制"));

        // Valid multi-byte UTF-8
        let utf8_sample = "2026-10-09 系统日志：服务启动正常\n".as_bytes();
        assert_eq!(
            decode_utf8_lossless_or_trim_boundaries(utf8_sample, false).unwrap(),
            "2026-10-09 系统日志：服务启动正常\n"
        );

        // Truncated start: seeking into middle of "系统" (3 bytes each)
        // Let's create: [continuation byte] + "统日志"
        let full = "系统日志".as_bytes(); // "系" is [0xe7, 0xb3, 0xbb]
        let truncated_slice = &full[1..]; // starts with continuation byte 0xb3
        let res = decode_utf8_lossless_or_trim_boundaries(truncated_slice, true).unwrap();
        assert_eq!(res, "统日志");

        // Truncated start with 1, 2, and 3 continuation bytes
        let four_byte_char = "𝄞".as_bytes(); // [0xf0, 0x9d, 0x84, 0x9e]
        assert_eq!(
            decode_utf8_lossless_or_trim_boundaries(&four_byte_char[1..], true).unwrap(),
            ""
        );
        assert_eq!(
            decode_utf8_lossless_or_trim_boundaries(&four_byte_char[2..], true).unwrap(),
            ""
        );
        assert_eq!(
            decode_utf8_lossless_or_trim_boundaries(&four_byte_char[3..], true).unwrap(),
            ""
        );

        // Truncated start with invalid leading byte (e.g. 0xFF or 0xFE) must be rejected
        let invalid_leading_ff = b"\xffhello world";
        assert!(decode_utf8_lossless_or_trim_boundaries(invalid_leading_ff, true).is_err());
        let invalid_leading_fe = b"\xfeabc";
        assert!(decode_utf8_lossless_or_trim_boundaries(invalid_leading_fe, true).is_err());

        // Excessive continuation bytes (> 3) at truncated start must be rejected
        let excessive_cont = [0x80, 0x80, 0x80, 0x80, b'a', b'b', b'c'];
        assert!(decode_utf8_lossless_or_trim_boundaries(&excessive_cont, true).is_err());

        // Incomplete UTF-8 sequence at end (e.g. cut EOF)
        let cut_end = &full[..full.len() - 1]; // cuts last byte of "志"
        let res_end = decode_utf8_lossless_or_trim_boundaries(cut_end, false).unwrap();
        assert_eq!(res_end, "系统日");

        // Invalid UTF-8 sequence in the middle
        let invalid = b"invalid \xff\xfe utf8";
        assert!(decode_utf8_lossless_or_trim_boundaries(invalid, false).is_err());
    }

    #[tokio::test]
    async fn test_read_log_tail_from_reader_empty_and_nonregular() {
        use std::io::Cursor;
        let mut cursor = Cursor::new(Vec::<u8>::new());

        // Empty file
        let res = read_log_tail_from_reader(&mut cursor, 0, true, None, || false)
            .await
            .unwrap();
        assert_eq!(res.content, "");
        assert_eq!(res.total_bytes, 0);
        assert_eq!(res.read_bytes, 0);
        assert!(!res.truncated);
        assert!(res.is_empty);
        assert_eq!(res.line_count, 0);

        // Non-regular file (e.g., fifo or device)
        let mut dev_cursor = Cursor::new(b"some device stream".to_vec());
        let err = read_log_tail_from_reader(&mut dev_cursor, 18, false, None, || false)
            .await
            .unwrap_err();
        assert!(err.contains("不是常规文件"));

        // Disconnected session
        let err_disc = read_log_tail_from_reader(&mut dev_cursor, 18, true, None, || true)
            .await
            .unwrap_err();
        assert!(err_disc.contains("断开连接"));
    }

    #[tokio::test]
    async fn test_read_log_tail_from_reader_shrink_and_early_eof() {
        use std::io::Cursor;
        // Reader has only 20 bytes, but metadata reported 100 bytes (shrunk or rotated)
        let mut short_cursor = Cursor::new(b"only twenty bytes!!!".to_vec());
        let err_short = read_log_tail_from_reader(&mut short_cursor, 100, true, None, || false)
            .await
            .unwrap_err();
        assert!(err_short.contains("发生变更"));

        // Reader has 0 bytes, but metadata reported 50 bytes -> must error, never claim 0-byte empty
        let mut empty_cursor = Cursor::new(Vec::<u8>::new());
        let err_empty = read_log_tail_from_reader(&mut empty_cursor, 50, true, None, || false)
            .await
            .unwrap_err();
        assert!(err_empty.contains("发生变更"));
    }

    #[tokio::test]
    async fn test_read_log_tail_from_reader_small_file() {
        use std::io::Cursor;
        let data = b"line 1\nline 2\nline 3\n";
        let mut cursor = Cursor::new(data.to_vec());

        let res = read_log_tail_from_reader(&mut cursor, data.len() as u64, true, None, || false)
            .await
            .unwrap();
        assert_eq!(res.content, "line 1\nline 2\nline 3\n");
        assert_eq!(res.total_bytes, data.len() as u64);
        assert_eq!(res.read_bytes, data.len() as u64);
        assert!(!res.truncated);
        assert!(!res.is_empty);
        assert_eq!(res.line_count, 3);
    }

    #[tokio::test]
    async fn test_read_log_tail_from_reader_large_file_and_clamping() {
        use std::io::Cursor;
        // Construct 100 KiB log: 1000 lines of 100 bytes each
        let mut lines = Vec::new();
        for i in 0..1000 {
            lines.push(format!("log entry {:04} {}", i, "x".repeat(80)));
        }
        let full_text = lines.join("\n");
        let bytes = full_text.into_bytes();
        let total_size = bytes.len() as u64;
        assert!(total_size > 64 * 1024);

        // Test with max_bytes clamped to MAX_LOG_TAIL_BYTES (64 KiB)
        let mut cursor = Cursor::new(bytes.clone());
        let res = read_log_tail_from_reader(
            &mut cursor,
            total_size,
            true,
            Some(100 * 1024), // Request 100 KiB -> should clamp to 64 KiB
            || false,
        )
        .await
        .unwrap();

        assert!(res.truncated);
        assert!(res.read_bytes <= MAX_LOG_TAIL_BYTES);
        // Line cap: MAX_LOG_LINES is 500
        assert_eq!(res.line_count, MAX_LOG_LINES);
        assert!(res
            .content
            .ends_with(&format!("log entry 0999 {}", "x".repeat(80))));

        // Verify default limit (32 KiB)
        let mut cursor_default = Cursor::new(bytes.clone());
        let res_default =
            read_log_tail_from_reader(&mut cursor_default, total_size, true, None, || false)
                .await
                .unwrap();
        assert!(res_default.truncated);
        assert!(res_default.read_bytes <= DEFAULT_LOG_TAIL_BYTES);
    }

    #[test]
    fn test_raw_log_tail_result_serialization() {
        let res = RawLogTailResult {
            content: "sample log".to_string(),
            total_bytes: 1000,
            read_bytes: 500,
            truncated: true,
            is_empty: false,
            line_count: 1,
        };
        let json = serde_json::to_string(&res).unwrap();
        assert!(json.contains("totalBytes"));
        assert!(json.contains("readBytes"));
        assert!(json.contains("isEmpty"));
        assert!(json.contains("lineCount"));
        assert!(!json.contains("total_bytes"));
    }

    #[tokio::test]
    async fn test_read_log_follow_appends_unchanged_rotated_and_gap() {
        use std::io::Cursor;

        let mut same = Cursor::new(b"alpha\n".to_vec());
        let unchanged = read_log_follow_from_reader(&mut same, 6, true, None, 6, || false)
            .await
            .unwrap();
        assert_eq!(unchanged.follow, "unchanged");
        assert_eq!(unchanged.read_bytes, 0);
        assert_eq!(unchanged.content, "");

        let mut grown = Cursor::new(b"alpha\nbeta\n".to_vec());
        let appended = read_log_follow_from_reader(&mut grown, 11, true, None, 6, || false)
            .await
            .unwrap();
        assert_eq!(appended.follow, "appended");
        assert_eq!(appended.content, "beta\n");
        assert_eq!(appended.end_offset, 11);
        assert_eq!(appended.read_bytes, 5);

        let mut shrunk = Cursor::new(b"new\n".to_vec());
        let rotated = read_log_follow_from_reader(&mut shrunk, 4, true, None, 11, || false)
            .await
            .unwrap();
        assert_eq!(rotated.follow, "rotated");
        assert_eq!(rotated.content, "new\n");
        assert!(!rotated.truncated);

        let mut jumped = Cursor::new(b"0123456789abcdefghij".to_vec());
        let gap = read_log_follow_from_reader(&mut jumped, 20, true, Some(4), 0, || false)
            .await
            .unwrap();
        assert_eq!(gap.follow, "gap");
        assert!(gap.truncated);
        assert_eq!(gap.content, "ghij");
    }

    #[tokio::test]
    async fn test_read_log_tail_and_follow_boundary_preservation() {
        use std::io::Cursor;

        // 1. Newline-terminated initial snapshot preserves delimiter, and follow append preserves delimiter
        let data1 = b"alpha\n";
        let mut cursor1 = Cursor::new(data1.to_vec());
        let tail1 =
            read_log_tail_from_reader(&mut cursor1, data1.len() as u64, true, None, || false)
                .await
                .unwrap();
        assert_eq!(tail1.content, "alpha\n");
        assert_eq!(tail1.line_count, 1);

        let data1_grown = b"alpha\nbeta\n";
        let mut cursor1_grown = Cursor::new(data1_grown.to_vec());
        let follow1 = read_log_follow_from_reader(
            &mut cursor1_grown,
            data1_grown.len() as u64,
            true,
            None,
            data1.len() as u64,
            || false,
        )
        .await
        .unwrap();
        assert_eq!(follow1.follow, "appended");
        assert_eq!(follow1.content, "beta\n");
        assert_eq!(follow1.line_count, 1);
        let merged1 = format!("{}{}", tail1.content, follow1.content);
        assert_eq!(merged1, "alpha\nbeta\n");

        // 2. Unterminated initial snapshot: "alpha" without trailing newline followed by "beta\n"
        let data2 = b"alpha";
        let mut cursor2 = Cursor::new(data2.to_vec());
        let tail2 =
            read_log_tail_from_reader(&mut cursor2, data2.len() as u64, true, None, || false)
                .await
                .unwrap();
        assert_eq!(tail2.content, "alpha");
        assert_eq!(tail2.line_count, 1);

        let data2_grown = b"alphabeta\n";
        let mut cursor2_grown = Cursor::new(data2_grown.to_vec());
        let follow2 = read_log_follow_from_reader(
            &mut cursor2_grown,
            data2_grown.len() as u64,
            true,
            None,
            data2.len() as u64,
            || false,
        )
        .await
        .unwrap();
        assert_eq!(follow2.follow, "appended");
        assert_eq!(follow2.content, "beta\n");
        let merged2 = format!("{}{}", tail2.content, follow2.content);
        assert_eq!(merged2, "alphabeta\n");

        // 3. CRLF preservation: raw \r\n must NOT be collapsed to \n
        let crlf_data = b"alpha\r\nbeta\r\n";
        let mut crlf_cursor = Cursor::new(crlf_data.to_vec());
        let crlf_tail =
            read_log_tail_from_reader(&mut crlf_cursor, crlf_data.len() as u64, true, None, || {
                false
            })
            .await
            .unwrap();
        assert_eq!(crlf_tail.content, "alpha\r\nbeta\r\n");
        assert_eq!(crlf_tail.line_count, 2);

        // 4. Exact 500-line cap: 500 lines ending with \n must retain line 0 and NOT be truncated
        let mut lines_500 = Vec::new();
        for i in 0..500 {
            lines_500.push(format!("line-{}\n", i));
        }
        let full_500 = lines_500.concat();
        let mut c500 = Cursor::new(full_500.into_bytes());
        let len_500 = c500.get_ref().len() as u64;
        let res_500 = read_log_tail_from_reader(&mut c500, len_500, true, None, || false)
            .await
            .unwrap();
        assert_eq!(res_500.line_count, 500);
        assert!(!res_500.truncated);
        assert!(res_500.content.starts_with("line-0\n"));
        assert!(res_500.content.ends_with("line-499\n"));

        // 5. 501 lines ending with \n: must drop line-0, keep 500 lines, mark truncated
        let mut lines_501 = Vec::new();
        for i in 0..501 {
            lines_501.push(format!("line-{}\n", i));
        }
        let full_501 = lines_501.concat();
        let mut c501 = Cursor::new(full_501.into_bytes());
        let len_501 = c501.get_ref().len() as u64;
        let res_501 = read_log_tail_from_reader(&mut c501, len_501, true, None, || false)
            .await
            .unwrap();
        assert_eq!(res_501.line_count, 500);
        assert!(res_501.truncated);
        assert!(res_501.content.starts_with("line-1\n"));
        assert!(res_501.content.ends_with("line-500\n"));

        // 6. Focused UTF-8 multi-byte boundary preservation in reader
        let utf8_multibyte = "第一行：系统初始化\n第二行：服务正常运行\r\n第三行：日志结束\n";
        let utf8_bytes = utf8_multibyte.as_bytes().to_vec();
        let mut utf8_cursor = Cursor::new(utf8_bytes);
        let utf8_len = utf8_cursor.get_ref().len() as u64;
        let utf8_res = read_log_tail_from_reader(&mut utf8_cursor, utf8_len, true, None, || false)
            .await
            .unwrap();
        assert_eq!(utf8_res.content, utf8_multibyte);
        assert_eq!(utf8_res.line_count, 3);
        assert!(!utf8_res.truncated);
    }
}
