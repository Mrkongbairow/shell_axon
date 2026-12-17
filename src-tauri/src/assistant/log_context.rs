//! Authoritative remote log snapshot and approval token store.
//!
//! Enforces:
//! 1. Native authoritative source: opaque snapshot ID is minted only on successful
//!    real read_remote_log_tail_impl post-I/O check.
//! 2. Private, bounded native memory state (TTL 5m, max 16 entries).
//! 3. Immutable sanitized excerpt: <= 4096 UTF-8 bytes and <= 50 lines total including markers.
//! 4. Redaction BEFORE excerpt selection so multiline secrets and unclosed keys
//!    are completely masked across chunk boundaries.
//! 5. Excluded files (.env, private keys, etc.) and empty files have explicit status
//!    and NEVER mint a sendable ref.
//! 6. Native issues an opaque short-lived approval token bound to exact previewed
//!    body, draft digest, host/session/generation, options, conversation, provider,
//!    and canonical nonsecret provider configuration fingerprint.
//! 7. Atomic one-use consumption prevents duplicate or replayed dispatches.

use std::collections::HashMap;

pub const MAX_STORED_SNAPSHOTS: usize = 16;
pub const MAX_STORED_APPROVALS: usize = 16;
pub const SNAPSHOT_TTL_SECS: i64 = 300; // 5 minutes
pub const APPROVAL_TTL_SECS: i64 = 300; // 5 minutes
pub const MAX_EXCERPT_BYTES: usize = 4096;
pub const MAX_EXCERPT_LINES: usize = 50;

pub const LINE_TRUNC_MARKER: &str = "[TRUNCATED: earlier lines omitted]";
pub const BYTE_TRUNC_MARKER: &str = "[TRUNCATED: earlier content omitted]\n";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogSnapshot {
    pub snapshot_id: String,
    pub host_id: String,
    pub session_id: String,
    pub generation: u64,
    pub canonical_path: String,
    pub timestamp_utc: i64,
    pub line_count: usize,
    pub read_bytes: u64,
    pub total_bytes: u64,
    pub truncated: bool,
    pub raw_line_count: usize,
    pub raw_read_bytes: u64,
    pub raw_total_bytes: u64,
    pub sanitized_excerpt_bytes: usize,
    pub sanitized_excerpt_lines: usize,
    pub raw_truncated: bool,
    pub excerpt_truncated: bool,
    pub redaction_count: usize,
    pub sanitized_excerpt: String,
    pub created_at_utc: i64,
    pub expires_at_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogApproval {
    pub approval_token: String,
    pub snapshot_id: String,
    pub host_id: String,
    pub session_id: String,
    pub generation: u64,
    pub draft_digest: String,
    pub include_terminal_buffer: bool,
    pub conversation_id: String,
    pub provider_id: String,
    pub provider_config_fingerprint: String,
    pub approved_body: String,
    pub created_at_utc: i64,
    pub expires_at_utc: i64,
}

/// Computes a canonical nonsecret configuration fingerprint covering outbound destination,
/// model, options, and generation parameters.
pub fn compute_provider_config_fingerprint(config: &crate::settings::AiProviderConfig) -> String {
    use sha2::Digest;
    let temp_bits = if config.generation.temperature == 0.0 {
        0u32
    } else {
        config.generation.temperature.to_bits()
    };
    let canonical = format!(
        "id:{}\nproto:{}\nurl:{}\nmodel:{}\ntimeout:{}\ntemp_bits:{:08x}\nmax_tokens:{}\nstream:{}\nretries:{}\nhas_key:{}",
        config.id.trim(),
        config.protocol.trim(),
        config.base_url.trim(),
        config.model.trim(),
        config.timeout_secs,
        temp_bits,
        config.generation.max_tokens,
        config.generation.stream,
        config.generation.max_retries,
        config.has_api_key,
    );
    format!(
        "pcfg-{}",
        hex::encode(sha2::Sha256::digest(canonical.as_bytes()))
    )
}

/// Selects the newest sanitized tail capped to <= 4096 UTF-8 bytes and <= 50 lines total.
/// Truncates at the top (earlier lines) so newest errors are retained, and respects char boundaries.
pub fn select_newest_sanitized_tail(
    sanitized_full: &str,
    raw_truncated: bool,
) -> (String, bool, usize, usize) {
    let lines: Vec<&str> = sanitized_full.lines().collect();
    let total_lines = lines.len();

    let mut line_truncated = false;
    let text_after_lines = if total_lines > MAX_EXCERPT_LINES {
        line_truncated = true;
        // Marker is 1 line, so keep last (MAX_EXCERPT_LINES - 1) lines = 49 lines
        let keep_count = MAX_EXCERPT_LINES.saturating_sub(1);
        let tail_lines = &lines[total_lines - keep_count..];
        format!("{}\n{}", LINE_TRUNC_MARKER, tail_lines.join("\n"))
    } else {
        sanitized_full.to_string()
    };

    let mut byte_truncated = false;
    let final_text = if text_after_lines.len() > MAX_EXCERPT_BYTES {
        byte_truncated = true;
        let marker = BYTE_TRUNC_MARKER;
        let max_body_bytes = MAX_EXCERPT_BYTES.saturating_sub(marker.len());
        let target_start = text_after_lines.len().saturating_sub(max_body_bytes);
        let mut cut = target_start;
        while cut < text_after_lines.len() && !text_after_lines.is_char_boundary(cut) {
            cut += 1;
        }
        let body = &text_after_lines[cut..];
        let mut candidate = format!("{}{}", marker, body);

        // Ensure total lines after byte truncation does not exceed MAX_EXCERPT_LINES
        let candidate_lines: Vec<&str> = candidate.lines().collect();
        if candidate_lines.len() > MAX_EXCERPT_LINES {
            let keep_count = MAX_EXCERPT_LINES.saturating_sub(1);
            let tail = &candidate_lines[candidate_lines.len() - keep_count..];
            candidate = format!("{}\n{}", LINE_TRUNC_MARKER, tail.join("\n"));
        }
        candidate
    } else {
        text_after_lines
    };

    let excerpt_lines = final_text.lines().count();
    let excerpt_bytes = final_text.len();
    let is_truncated = raw_truncated || line_truncated || byte_truncated;

    (final_text, is_truncated, excerpt_bytes, excerpt_lines)
}

#[derive(Debug, Default)]
pub struct LogContextStore {
    snapshots: HashMap<String, LogSnapshot>,
    approvals: HashMap<String, LogApproval>,
}

impl LogContextStore {
    pub fn new() -> Self {
        Self {
            snapshots: HashMap::new(),
            approvals: HashMap::new(),
        }
    }

    /// Records a new snapshot if the raw read content is eligible.
    /// Redacts the entire bounded raw read BEFORE applying excerpt selection.
    /// Returns (Option<snapshot_id>, Option<snapshot_status>).
    #[allow(clippy::too_many_arguments)]
    pub fn record_snapshot_if_eligible(
        &mut self,
        host_id: &str,
        session_id: &str,
        generation: u64,
        canonical_path: &str,
        raw_content: &str,
        total_bytes: u64,
        read_bytes: u64,
        raw_truncated: bool,
        is_empty: bool,
        raw_line_count: usize,
        timestamp_utc: i64,
    ) -> (Option<String>, Option<String>) {
        if is_empty || raw_content.trim().is_empty() {
            return (None, Some("empty".to_string()));
        }

        if let Some(reason) = crate::security::redaction::is_excluded_file(canonical_path) {
            return (None, Some(format!("excluded: {}", reason)));
        }

        // Without the original prefix, this window could start inside a private-key block.
        // The log viewer can still show the requested tail or follow update.
        if raw_truncated || read_bytes < total_bytes {
            return (None, Some("ineligible_incomplete_context".to_string()));
        }

        if raw_content.len() > crate::security::redaction::DEFAULT_MAX_CHUNK_BYTES {
            return (None, Some("ineligible_exceeds_redactor_limit".to_string()));
        }

        // Redact the entire bounded raw read BEFORE applying excerpt selection
        let redaction = crate::security::redaction::redact_and_limit_context(
            Some(canonical_path),
            raw_content,
            crate::security::redaction::DEFAULT_MAX_CHUNK_BYTES,
            crate::security::redaction::DEFAULT_MAX_LINES,
        );

        if redaction.file_excluded || redaction.clean_text.is_empty() {
            return (None, Some("ineligible".to_string()));
        }

        if redaction.truncated {
            return (None, Some("ineligible_redaction_truncated".to_string()));
        }

        let (sanitized_excerpt, excerpt_truncated, excerpt_bytes, excerpt_lines) =
            select_newest_sanitized_tail(&redaction.clean_text, false);

        let now_utc = chrono::Utc::now().timestamp();
        self.prune_expired(now_utc);

        // Enforce capacity bounds by evicting oldest snapshot (oldest-created)
        if self.snapshots.len() >= MAX_STORED_SNAPSHOTS {
            if let Some(oldest_key) = self
                .snapshots
                .iter()
                .min_by_key(|(_, s)| s.created_at_utc)
                .map(|(k, _)| k.clone())
            {
                self.snapshots.remove(&oldest_key);
            }
        }

        let snapshot_id = format!("snap-log-{}", uuid::Uuid::new_v4());
        let expires_at_utc = now_utc + SNAPSHOT_TTL_SECS;

        let snapshot = LogSnapshot {
            snapshot_id: snapshot_id.clone(),
            host_id: host_id.to_string(),
            session_id: session_id.to_string(),
            generation,
            canonical_path: canonical_path.to_string(),
            timestamp_utc,
            line_count: excerpt_lines,
            read_bytes,
            total_bytes,
            truncated: excerpt_truncated,
            raw_line_count,
            raw_read_bytes: read_bytes,
            raw_total_bytes: total_bytes,
            sanitized_excerpt_bytes: excerpt_bytes,
            sanitized_excerpt_lines: excerpt_lines,
            raw_truncated,
            excerpt_truncated,
            redaction_count: redaction.redaction_count,
            sanitized_excerpt,
            created_at_utc: now_utc,
            expires_at_utc,
        };

        self.snapshots.insert(snapshot_id.clone(), snapshot);
        (Some(snapshot_id), Some("ready".to_string()))
    }

    /// Retrieves an unexpired snapshot by ID.
    pub fn get_snapshot(&mut self, snapshot_id: &str, now_utc: i64) -> Option<&LogSnapshot> {
        self.prune_expired(now_utc);
        let s = self.snapshots.get(snapshot_id)?;
        if now_utc > s.expires_at_utc {
            return None;
        }
        Some(s)
    }

    /// Issues an opaque approval token bound to exact preview body, provider configuration fingerprint,
    /// and request attributes. Fails if underlying snapshot is expired or absent.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_approval(
        &mut self,
        snapshot_id: &str,
        host_id: &str,
        session_id: &str,
        generation: u64,
        draft_digest: &str,
        include_terminal_buffer: bool,
        conversation_id: &str,
        provider_id: &str,
        provider_config_fingerprint: &str,
        approved_body: &str,
        now_utc: i64,
    ) -> Result<String, String> {
        self.prune_expired(now_utc);

        let snap = self
            .snapshots
            .get(snapshot_id)
            .ok_or_else(|| "底层日志快照不存在或已过期，请重新读取日志".to_string())?;

        if now_utc > snap.expires_at_utc {
            return Err("底层日志快照已过期，请重新读取日志".to_string());
        }

        if snap.host_id != host_id || snap.session_id != session_id || snap.generation != generation
        {
            return Err("底层日志快照归属与当前会话不匹配".to_string());
        }

        if approved_body.len() > crate::security::redaction::DEFAULT_MAX_TOTAL_BYTES {
            return Err("审批上下文体积超出允许上限".to_string());
        }

        if self.approvals.len() >= MAX_STORED_APPROVALS {
            if let Some(oldest_key) = self
                .approvals
                .iter()
                .min_by_key(|(_, a)| a.created_at_utc)
                .map(|(k, _)| k.clone())
            {
                self.approvals.remove(&oldest_key);
            }
        }

        let approval_token = format!("appr-log-{}", uuid::Uuid::new_v4());
        let expires_at_utc = (now_utc + APPROVAL_TTL_SECS).min(snap.expires_at_utc);
        let approval = LogApproval {
            approval_token: approval_token.clone(),
            snapshot_id: snapshot_id.to_string(),
            host_id: host_id.to_string(),
            session_id: session_id.to_string(),
            generation,
            draft_digest: draft_digest.to_string(),
            include_terminal_buffer,
            conversation_id: conversation_id.to_string(),
            provider_id: provider_id.to_string(),
            provider_config_fingerprint: provider_config_fingerprint.to_string(),
            approved_body: approved_body.to_string(),
            created_at_utc: now_utc,
            expires_at_utc,
        };

        self.approvals.insert(approval_token.clone(), approval);
        Ok(approval_token)
    }

    /// Claims the immutable preview for native confirmation. A preview token
    /// alone does not authorize a send.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_approval(
        &mut self,
        token: &str,
        snapshot_id: &str,
        host_id: &str,
        session_id: &str,
        generation: u64,
        draft_digest: &str,
        include_terminal: bool,
        conversation_id: &str,
        provider_id: &str,
        provider_config_fingerprint: &str,
        now_utc: i64,
    ) -> Result<LogApproval, String> {
        self.prune_expired(now_utc);

        let approval = self
            .approvals
            .remove(token)
            .ok_or_else(|| "审批凭据不存在、已过期或已被使用".to_string())?;

        if now_utc > approval.expires_at_utc {
            return Err("审批凭据已过期，请重新审查并确认".to_string());
        }

        if approval.snapshot_id != snapshot_id {
            return Err("审批凭据绑定的日志快照与当前请求不匹配".to_string());
        }
        if approval.host_id != host_id {
            return Err("审批凭据绑定的主机与当前请求不匹配".to_string());
        }
        if approval.session_id != session_id {
            return Err("审批凭据绑定的会话与当前请求不匹配".to_string());
        }
        if approval.generation != generation {
            return Err("审批凭据绑定的会话代次与当前会话不匹配".to_string());
        }
        if approval.draft_digest != draft_digest {
            return Err("提问草稿内容已被修改，审批凭据失效，请重新审查".to_string());
        }
        if approval.include_terminal_buffer != include_terminal {
            return Err("终端上下文选项已被修改，审批凭据失效，请重新审查".to_string());
        }
        if approval.conversation_id != conversation_id {
            return Err("对话上下文已被修改，审批凭据失效，请重新审查".to_string());
        }
        if approval.provider_id != provider_id {
            return Err("AI 提供商配置已被修改，审批凭据失效，请重新审查".to_string());
        }
        if approval.provider_config_fingerprint != provider_config_fingerprint {
            return Err("AI 提供商配置已被修改，审批凭据失效，请重新审查".to_string());
        }

        // Verify underlying snapshot is still valid
        let snap = self
            .snapshots
            .get(snapshot_id)
            .ok_or_else(|| "底层日志快照已过期或不存在，请重新读取日志".to_string())?;
        if now_utc > snap.expires_at_utc {
            return Err("底层日志快照已过期，请重新读取日志".to_string());
        }

        Ok(approval)
    }

    /// Prunes expired snapshots and approval records.
    pub fn prune_expired(&mut self, now_utc: i64) {
        self.snapshots.retain(|_, s| now_utc <= s.expires_at_utc);
        self.approvals.retain(|_, a| now_utc <= a.expires_at_utc);
    }

    pub fn snapshot_count(&self) -> usize {
        self.snapshots.len()
    }

    pub fn approval_count(&self) -> usize {
        self.approvals.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_log_read_is_not_eligible_for_ai() {
        let mut store = LogContextStore::new();
        let (snapshot, status) = store.record_snapshot_if_eligible(
            "host",
            "session",
            1,
            "/var/log/app.log",
            "placeholder\n",
            24,
            12,
            false,
            false,
            1,
            1000,
        );
        assert!(snapshot.is_none());
        assert_eq!(status.as_deref(), Some("ineligible_incomplete_context"));
    }
    use crate::settings::{AiProviderConfig, GenerationParams, ProviderStatus};

    fn make_test_provider_config(id: &str, model: &str, url: &str) -> AiProviderConfig {
        AiProviderConfig {
            id: id.to_string(),
            name: "Test Provider".to_string(),
            protocol: "openai".to_string(),
            base_url: url.to_string(),
            model: model.to_string(),
            has_api_key: true,
            masked_key: "sk-****".to_string(),
            status: ProviderStatus::Ready,
            timeout_secs: 30,
            is_default: true,
            generation: GenerationParams::default(),
        }
    }

    #[test]
    fn test_record_snapshot_eligible_and_sanitized() {
        let mut store = LogContextStore::new();
        let now = 1000;
        let raw = "line 1\npassword = 'super_secret_password_123'\nline 3\n";
        let (id, status) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            2,
            "/var/log/app.log",
            raw,
            100,
            100,
            false,
            false,
            3,
            now,
        );

        assert!(id.is_some());
        assert_eq!(status.as_deref(), Some("ready"));
        let snap_id = id.unwrap();
        let snap = store.get_snapshot(&snap_id, now).expect("snapshot found");
        assert_eq!(snap.canonical_path, "/var/log/app.log");
        assert_eq!(snap.generation, 2);
        assert!(!snap.sanitized_excerpt.contains("super_secret_password_123"));
        assert!(snap.sanitized_excerpt.contains("[REDACTED_SECRET]"));
        assert_eq!(snap.redaction_count, 1);
        assert_eq!(snap.timestamp_utc, now);
        assert_eq!(snap.raw_read_bytes, 100);
        assert_eq!(snap.raw_total_bytes, 100);
        assert_eq!(snap.raw_line_count, 3);
        assert!(!snap.raw_truncated);
        assert!(!snap.excerpt_truncated);
    }

    #[test]
    fn test_record_snapshot_excluded_file() {
        let mut store = LogContextStore::new();
        let (id, status) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/home/user/.env",
            "API_KEY=sk-12345678901234567890\n",
            50,
            50,
            false,
            false,
            1,
            1000,
        );

        assert!(id.is_none());
        assert!(status.unwrap().contains("excluded"));
        assert_eq!(store.snapshot_count(), 0);
    }

    #[test]
    fn test_record_snapshot_empty_file() {
        let mut store = LogContextStore::new();
        let (id, status) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/empty.log",
            "   \n",
            0,
            0,
            false,
            true,
            0,
            1000,
        );

        assert!(id.is_none());
        assert_eq!(status.as_deref(), Some("empty"));
        assert_eq!(store.snapshot_count(), 0);
    }

    #[test]
    fn test_record_snapshot_redaction_before_truncation_unclosed_key() {
        let mut store = LogContextStore::new();
        let mut raw = String::new();
        for i in 0..20 {
            raw.push_str(&format!("noise line {}\n", i));
        }
        raw.push_str("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...\n");
        for i in 20..100 {
            raw.push_str(&format!("trailing line {}\n", i));
        }

        let (id, status) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/syslog",
            &raw,
            raw.len() as u64,
            raw.len() as u64,
            false,
            false,
            102,
            1000,
        );

        assert!(id.is_some());
        assert_eq!(status.as_deref(), Some("ready"));
        let snap = store.get_snapshot(&id.unwrap(), 1000).unwrap();
        assert!(!snap.sanitized_excerpt.contains("MIIEowIBAAKCAQEA0"));
        assert!(snap.sanitized_excerpt.contains("[REDACTED_PRIVATE_KEY]"));
    }

    #[test]
    fn test_select_newest_sanitized_tail_keeps_latest_lines_and_markers_within_50_lines() {
        let mut lines = Vec::new();
        for i in 1..=100 {
            lines.push(format!("log line {:03} error-code-{:03}", i, i));
        }
        let full = lines.join("\n");
        let (excerpt, is_trunc, bytes, line_cnt) = select_newest_sanitized_tail(&full, false);

        assert!(is_trunc);
        assert_eq!(
            line_cnt, 50,
            "Total lines including marker must be exactly 50"
        );
        assert!(excerpt.starts_with(LINE_TRUNC_MARKER));
        // Must contain newest errors at the end
        assert!(excerpt.contains("error-code-100"));
        assert!(excerpt.contains("error-code-052"));
        // Earlier lines before cut must be omitted
        assert!(!excerpt.contains("error-code-001"));
        assert_eq!(excerpt.lines().count(), 50);
        assert!(bytes <= MAX_EXCERPT_BYTES);
    }

    #[test]
    fn test_select_newest_sanitized_tail_multibyte_boundary_safe_within_4096_bytes() {
        // Build a string with multibyte Chinese characters that exceeds 4096 bytes
        let mut text = String::new();
        for i in 0..600 {
            text.push_str(&format!("日志条目记录测试数据-行号-{:04}\n", i));
        }
        assert!(text.len() > 4096);

        let (excerpt, is_trunc, bytes, line_cnt) = select_newest_sanitized_tail(&text, false);
        assert!(is_trunc);
        assert!(bytes <= MAX_EXCERPT_BYTES);
        assert!(line_cnt <= MAX_EXCERPT_LINES);
        // Valid UTF-8 string check (will panic if boundary was sliced in between code point)
        assert!(std::str::from_utf8(excerpt.as_bytes()).is_ok());
        assert!(excerpt.starts_with(BYTE_TRUNC_MARKER) || excerpt.starts_with(LINE_TRUNC_MARKER));
    }

    #[test]
    fn test_record_snapshot_capacity_eviction_oldest() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();
        for i in 0..(MAX_STORED_SNAPSHOTS + 5) {
            let (id, _) = store.record_snapshot_if_eligible(
                "host-1",
                "sess-1",
                1,
                &format!("/var/log/app_{}.log", i),
                &format!("log message {}\n", i),
                20,
                20,
                false,
                false,
                1,
                now + i as i64,
            );
            assert!(id.is_some());
        }

        assert_eq!(store.snapshot_count(), MAX_STORED_SNAPSHOTS);
    }

    #[test]
    fn test_record_snapshot_ttl_pruning() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();
        let (id, _) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/app.log",
            "content\n",
            10,
            10,
            false,
            false,
            1,
            now,
        );
        let snap_id = id.unwrap();

        // Expired after 301 seconds
        assert!(store
            .get_snapshot(&snap_id, now + SNAPSHOT_TTL_SECS + 1)
            .is_none());
        assert_eq!(store.snapshot_count(), 0);
    }

    #[test]
    fn test_issue_and_consume_approval_success() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();
        let (snap_id_opt, _) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/app.log",
            "sample log content\n",
            20,
            20,
            false,
            false,
            1,
            now,
        );
        let snap_id = snap_id_opt.unwrap();

        let cfg =
            make_test_provider_config("deepseek", "deepseek-chat", "https://api.deepseek.com");
        let pcfg = compute_provider_config_fingerprint(&cfg);

        let token = store
            .issue_approval(
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                "Exact approved body with redactions",
                now,
            )
            .expect("issue approval succeeded");

        assert_eq!(store.approval_count(), 1);

        let consumed = store.consume_approval(
            &token,
            &snap_id,
            "host-1",
            "sess-1",
            1,
            "digest-abc",
            true,
            "conv-1",
            "deepseek",
            &pcfg,
            now + 10,
        );

        assert_eq!(
            consumed.unwrap().approved_body,
            "Exact approved body with redactions"
        );
        // Atomically removed
        assert_eq!(store.approval_count(), 0);

        // Replay fails
        let replay = store.consume_approval(
            &token,
            &snap_id,
            "host-1",
            "sess-1",
            1,
            "digest-abc",
            true,
            "conv-1",
            "deepseek",
            &pcfg,
            now + 15,
        );
        assert!(replay.is_err());
    }

    #[test]
    fn test_consume_approval_mismatches_fail() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();
        let (snap_id_opt, _) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/app.log",
            "sample log content\n",
            20,
            20,
            false,
            false,
            1,
            now,
        );
        let snap_id = snap_id_opt.unwrap();

        let cfg =
            make_test_provider_config("deepseek", "deepseek-chat", "https://api.deepseek.com");
        let pcfg = compute_provider_config_fingerprint(&cfg);

        // 1. Wrong generation
        let token1 = store
            .issue_approval(
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                "body",
                now,
            )
            .unwrap();
        assert!(store
            .consume_approval(
                &token1,
                &snap_id,
                "host-1",
                "sess-1",
                2,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                now
            )
            .is_err());

        // 2. Wrong draft digest
        let token2 = store
            .issue_approval(
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                "body",
                now,
            )
            .unwrap();
        assert!(store
            .consume_approval(
                &token2,
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-modified",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                now
            )
            .is_err());

        // 3. Changed provider configuration (same ID, changed model)
        let token3 = store
            .issue_approval(
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                "body",
                now,
            )
            .unwrap();
        let mut modified_cfg = cfg.clone();
        modified_cfg.model = "deepseek-coder".to_string();
        let modified_pcfg = compute_provider_config_fingerprint(&modified_cfg);
        assert_ne!(pcfg, modified_pcfg);
        assert!(store
            .consume_approval(
                &token3,
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &modified_pcfg,
                now
            )
            .is_err());
    }

    #[test]
    fn test_issue_approval_fails_if_snapshot_expired_or_missing() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();
        let cfg =
            make_test_provider_config("deepseek", "deepseek-chat", "https://api.deepseek.com");
        let pcfg = compute_provider_config_fingerprint(&cfg);

        // 1. Missing snapshot
        let res_missing = store.issue_approval(
            "snap-nonexistent",
            "host-1",
            "sess-1",
            1,
            "digest",
            false,
            "conv-1",
            "deepseek",
            &pcfg,
            "body",
            now,
        );
        assert!(res_missing.is_err());

        // 2. Actual expired snapshot
        let (snap_id_opt, _) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/app.log",
            "sample log content\n",
            20,
            20,
            false,
            false,
            1,
            now,
        );
        let snap_id = snap_id_opt.unwrap();
        let expired_time = now + SNAPSHOT_TTL_SECS + 1;
        let res_expired = store.issue_approval(
            &snap_id,
            "host-1",
            "sess-1",
            1,
            "digest",
            false,
            "conv-1",
            "deepseek",
            &pcfg,
            "body",
            expired_time,
        );
        assert!(res_expired.is_err());
    }

    #[test]
    fn test_subtle_f32_temperature_changes_produce_distinct_fingerprints() {
        let mut cfg1 =
            make_test_provider_config("deepseek", "deepseek-chat", "https://api.deepseek.com");
        cfg1.generation.temperature = 0.70001_f32;
        let mut cfg2 = cfg1.clone();
        cfg2.generation.temperature = 0.70002_f32;

        let fp1 = compute_provider_config_fingerprint(&cfg1);
        let fp2 = compute_provider_config_fingerprint(&cfg2);

        assert_ne!(
            fp1, fp2,
            "Distinct f32 temperature values must produce distinct non-colliding fingerprints"
        );
    }

    #[test]
    fn test_approval_expiry_capped_to_snapshot_source_expiry() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();
        let (snap_id_opt, _) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/app.log",
            "sample log content\n",
            20,
            20,
            false,
            false,
            1,
            now,
        );
        let snap_id = snap_id_opt.unwrap();

        // Advance clock by 250s, so snapshot has only 50s left of its 300s TTL
        let issue_time = now + 250;
        let cfg =
            make_test_provider_config("deepseek", "deepseek-chat", "https://api.deepseek.com");
        let pcfg = compute_provider_config_fingerprint(&cfg);

        let token = store
            .issue_approval(
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                "body",
                issue_time,
            )
            .expect("issue approval succeeds");

        // The approval token should expire at snapshot expiry (now + 300), NOT issue_time + 300
        // At issue_time + 40 (now + 290), consumption still succeeds
        let consumed = store.consume_approval(
            &token,
            &snap_id,
            "host-1",
            "sess-1",
            1,
            "digest-abc",
            true,
            "conv-1",
            "deepseek",
            &pcfg,
            issue_time + 40,
        );
        assert!(consumed.is_ok());

        // Re-issue approval near snapshot end
        let token2 = store
            .issue_approval(
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                "body",
                issue_time + 45,
            )
            .expect("issue approval succeeds");

        // At issue_time + 55 (now + 305, after snapshot expired), consumption fails even though within 300s of token issue
        let consumed_late = store.consume_approval(
            &token2,
            &snap_id,
            "host-1",
            "sess-1",
            1,
            "digest-abc",
            true,
            "conv-1",
            "deepseek",
            &pcfg,
            issue_time + 55,
        );
        assert!(
            consumed_late.is_err(),
            "Must reject because snapshot expired"
        );
    }

    #[test]
    fn test_record_snapshot_over_redactor_chunk_cap_returns_explicit_ineligible() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();

        // 64 KiB content (exceeds DEFAULT_MAX_CHUNK_BYTES 32 KiB)
        let mut large_content = "A".repeat(65536);
        large_content.push_str("\nLAST_LINE_SENTINEL\n");

        let (snap_id_opt, status_opt) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/app.log",
            &large_content,
            large_content.len() as u64,
            large_content.len() as u64,
            false,
            false,
            2,
            now,
        );

        assert!(
            snap_id_opt.is_none(),
            "Must return None snapshot ID when exceeding redactor limit"
        );
        assert_eq!(
            status_opt,
            Some("ineligible_exceeds_redactor_limit".to_string()),
            "Must return explicit ineligible status"
        );
    }

    #[test]
    fn test_record_snapshot_under_cap_preserves_newest_tail_sentinel() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();

        // 28 KiB content with sentinel at the very tail within 350 lines (< 500 lines cap and < 32 KiB chunk cap)
        let mut eligible_content =
            "log message line with padding to reach twenty-eight kibibytes payload 0123456789\n"
                .repeat(350);
        eligible_content.push_str("ABSOLUTE_FINAL_TAIL_SENTINEL\n");

        let (snap_id_opt, status_opt) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/app.log",
            &eligible_content,
            eligible_content.len() as u64,
            eligible_content.len() as u64,
            false,
            false,
            351,
            now,
        );

        let snap_id = snap_id_opt.expect("Snapshot should be created for eligible read");
        assert_eq!(status_opt, Some("ready".to_string()));

        let snap = store.get_snapshot(&snap_id, now).unwrap();
        assert!(
            snap.sanitized_excerpt
                .contains("ABSOLUTE_FINAL_TAIL_SENTINEL"),
            "Newest tail sentinel must be retained in the excerpt"
        );
    }

    #[test]
    fn test_consume_approval_expired_fails() {
        let mut store = LogContextStore::new();
        let now = chrono::Utc::now().timestamp();
        let (snap_id_opt, _) = store.record_snapshot_if_eligible(
            "host-1",
            "sess-1",
            1,
            "/var/log/app.log",
            "sample log content\n",
            20,
            20,
            false,
            false,
            1,
            now,
        );
        let snap_id = snap_id_opt.unwrap();
        let cfg =
            make_test_provider_config("deepseek", "deepseek-chat", "https://api.deepseek.com");
        let pcfg = compute_provider_config_fingerprint(&cfg);

        let token = store
            .issue_approval(
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                "body",
                now,
            )
            .unwrap();

        assert!(store
            .consume_approval(
                &token,
                &snap_id,
                "host-1",
                "sess-1",
                1,
                "digest-abc",
                true,
                "conv-1",
                "deepseek",
                &pcfg,
                now + APPROVAL_TTL_SECS + 1
            )
            .is_err());
    }
}
