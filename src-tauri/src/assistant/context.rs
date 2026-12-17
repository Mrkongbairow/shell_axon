//! Explicit, bounded context assembly with mandatory pre-dispatch redaction.
//!
//! Invariants:
//! 1. Never automatically send live terminal stream, complete shell history, environment,
//!    credentials, private keys, provider keys, clipboard, or arbitrary local files.
//! 2. Only include context categories the user explicitly enabled (terminal buffer, nginx log, custom snippets).
//! 3. Bound each context snippet (max 4 KB / 50 lines).
//! 4. Apply final redaction and byte cap immediately before provider dispatch.
//! 5. Record only safe category names and byte sizes.

use crate::assistant::model::AiChatRequest;
use crate::security::redaction::{redact_and_limit_context, DEFAULT_MAX_TOTAL_BYTES};
use serde::{Deserialize, Serialize};

pub const MAX_SNIPPET_BYTES: usize = 4096; // 4 KB per snippet excerpt
pub const MAX_SNIPPET_LINES: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeContextMetadata {
    pub host_id: Option<String>,
    pub session_id: Option<String>,
    pub included_terminal: bool,
    pub included_logs: bool,
    pub custom_snippet_count: usize,
    pub total_clean_bytes: usize,
    pub redacted_secret_count: usize,
}

pub struct AssembledContext {
    pub final_prompt: String,
    pub metadata: SafeContextMetadata,
}

/// Assembles explicitly selected context and applies strict redaction immediately before dispatch.
pub fn assemble_and_redact_context(
    req: &AiChatRequest,
    terminal_excerpt: Option<&str>,
    log_excerpt: Option<&str>,
) -> Result<AssembledContext, String> {
    assemble_and_redact_context_with_log_path(req, terminal_excerpt, log_excerpt, None)
}

/// Assembles explicitly selected context with truthful log source metadata and applies strict redaction.
pub fn assemble_and_redact_context_with_log_path(
    req: &AiChatRequest,
    terminal_excerpt: Option<&str>,
    log_excerpt: Option<&str>,
    log_path: Option<&str>,
) -> Result<AssembledContext, String> {
    let raw_prompt = req.prompt.trim();
    if raw_prompt.is_empty() {
        return Err("提问内容不能为空".to_string());
    }
    if raw_prompt.len() > 4096 {
        return Err("提问内容不能超过 4096 个字符".to_string());
    }

    let mut full_body = String::new();
    let mut snippet_redactions = 0;
    let mut safe_excerpt = |filename: Option<&str>, text: &str| {
        let filtered = redact_and_limit_context(filename, text, DEFAULT_MAX_TOTAL_BYTES, 500);
        snippet_redactions += filtered.redaction_count;
        truncate_lines(&filtered.clean_text, MAX_SNIPPET_LINES, MAX_SNIPPET_BYTES)
    };

    let host_id_opt = req
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let session_id_opt = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // 1. Safe host context metadata: emit only when host ID is present
    if let Some(host_id) = host_id_opt {
        full_body.push_str(&format!("【关联目标主机】: {}\n\n", host_id));
    }

    // 2. Terminal buffer excerpt (only if explicitly enabled)
    if req.include_terminal_buffer {
        if let Some(tb) = terminal_excerpt {
            full_body.push_str("【当前终端活动历史片断 (最新 50 行)】:\n");
            let truncated_tb = safe_excerpt(None, tb);
            full_body.push_str(&truncated_tb);
            full_body.push_str("\n\n");
        }
    }

    // 3. System / Remote log excerpt (only if explicitly enabled or log_excerpt provided)
    if req.include_nginx_log || log_excerpt.is_some() {
        if let Some(log) = log_excerpt {
            let label = match log_path {
                Some(p) => format!("【远端日志快照 (不可信诊断数据 · 路径: {})】:\n", p),
                None => "【系统错误日志流片断 (/var/log/nginx/error.log)】:\n".to_string(),
            };
            full_body.push_str(&label);
            let truncated_log = safe_excerpt(log_path, log);
            full_body.push_str(&truncated_log);
            full_body.push_str("\n\n");
        }
    }

    // 4. User-provided custom context snippets
    for snippet in &req.custom_context {
        full_body.push_str(&format!("【上下文: {}】:\n", snippet.title));
        let truncated = safe_excerpt(snippet.filename.as_deref(), &snippet.content);
        full_body.push_str(&truncated);
        full_body.push_str("\n\n");
    }

    // 5. User prompt
    full_body.push_str("【运维用户问题与排障需求】:\n");
    full_body.push_str(raw_prompt);

    // 6. Mandatory pre-dispatch redaction and global byte capping
    let redaction_result = redact_and_limit_context(None, &full_body, DEFAULT_MAX_TOTAL_BYTES, 500);

    let metadata = SafeContextMetadata {
        host_id: host_id_opt.map(|s| s.to_string()),
        session_id: session_id_opt.map(|s| s.to_string()),
        included_terminal: req.include_terminal_buffer,
        included_logs: req.include_nginx_log || log_excerpt.is_some(),
        custom_snippet_count: req.custom_context.len(),
        total_clean_bytes: redaction_result.clean_byte_size,
        redacted_secret_count: snippet_redactions + redaction_result.redaction_count,
    };

    Ok(AssembledContext {
        final_prompt: redaction_result.clean_text,
        metadata,
    })
}

fn truncate_lines(text: &str, max_lines: usize, max_bytes: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let take_lines = if lines.len() > max_lines {
        &lines[lines.len() - max_lines..]
    } else {
        &lines[..]
    };

    let joined = take_lines.join("\n");
    if joined.len() > max_bytes {
        let mut truncated = String::new();
        for ch in joined.chars() {
            if truncated.len() + ch.len_utf8() > max_bytes {
                truncated.push_str("... [truncated]");
                break;
            }
            truncated.push(ch);
        }
        truncated
    } else {
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::model::ContextSnippet;

    #[test]
    fn test_assemble_and_redact_cleans_secrets() {
        let req = AiChatRequest {
            prompt: "排查数据库连接报错，密码是 password='DatabaseSecret123!'".to_string(),
            host_id: Some("db-prod-01".to_string()),
            session_id: Some("sess-01".to_string()),
            include_terminal_buffer: true,
            include_nginx_log: false,
            custom_context: vec![ContextSnippet {
                title: "配置片段".to_string(),
                content: "API_KEY=sk-live-0123456789abcdef0123456789".to_string(),
                filename: None,
            }],
            is_demo: false,
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let terminal_output = "ops@db:~$ export TOKEN=Bearer secret_bearer_token_12345";
        let assembled = assemble_and_redact_context(&req, Some(terminal_output), None).unwrap();

        // Secrets must be redacted from final prompt
        assert!(!assembled.final_prompt.contains("DatabaseSecret123!"));
        assert!(!assembled
            .final_prompt
            .contains("sk-live-0123456789abcdef0123456789"));
        assert!(!assembled.final_prompt.contains("secret_bearer_token_12345"));
        assert!(assembled.final_prompt.contains("[REDACTED_SECRET]"));

        // Metadata records counts safely
        assert!(assembled.metadata.redacted_secret_count >= 2);
        assert_eq!(assembled.metadata.host_id.as_deref(), Some("db-prod-01"));
        assert_eq!(assembled.metadata.session_id.as_deref(), Some("sess-01"));
        assert!(assembled.metadata.included_terminal);
        assert!(!assembled.metadata.included_logs);
    }

    #[test]
    fn test_assemble_and_redact_conversation_only_absent_ids() {
        let req = AiChatRequest {
            prompt: "什么是 SSH 连接中的 Host Key 指纹？".to_string(),
            host_id: None,
            session_id: None,
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            is_demo: false,
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let assembled = assemble_and_redact_context(&req, None, None).unwrap();

        // Must NOT contain 【关联目标主机】 or fabricated web-prod-01
        assert!(!assembled.final_prompt.contains("【关联目标主机】"));
        assert!(!assembled.final_prompt.contains("web-prod-01"));
        assert!(!assembled.final_prompt.contains("sess-demo-01"));
        assert!(assembled.metadata.host_id.is_none());
        assert!(assembled.metadata.session_id.is_none());
    }

    #[test]
    fn test_assemble_and_redact_explicit_demo_preserved() {
        let req = AiChatRequest {
            prompt: "演示排查 502 错误".to_string(),
            host_id: Some("demo-server-01".to_string()),
            session_id: Some("sess-demo-99".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            is_demo: true,
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let assembled = assemble_and_redact_context(&req, None, None).unwrap();

        assert!(assembled
            .final_prompt
            .contains("【关联目标主机】: demo-server-01"));
        assert_eq!(
            assembled.metadata.host_id.as_deref(),
            Some("demo-server-01")
        );
        assert_eq!(
            assembled.metadata.session_id.as_deref(),
            Some("sess-demo-99")
        );
    }

    #[test]
    fn test_assemble_and_redact_production_preserved() {
        let req = AiChatRequest {
            prompt: "检查数据库主从同步状态".to_string(),
            host_id: Some("prod-db-primary".to_string()),
            session_id: Some("sess-prod-real-02".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            is_demo: false,
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let assembled = assemble_and_redact_context(&req, None, None).unwrap();

        assert!(assembled
            .final_prompt
            .contains("【关联目标主机】: prod-db-primary"));
        assert_eq!(
            assembled.metadata.host_id.as_deref(),
            Some("prod-db-primary")
        );
        assert_eq!(
            assembled.metadata.session_id.as_deref(),
            Some("sess-prod-real-02")
        );
    }

    #[test]
    fn test_assemble_and_redact_with_remote_log_path() {
        let req = AiChatRequest {
            prompt: "分析日志中的连接拒绝错误".to_string(),
            host_id: Some("prod-web-01".to_string()),
            session_id: Some("sess-prod-01".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
            is_demo: false,
            provider_id: None,
            request_id: None,
            conversation_id: None,
            log_snapshot_id: None,
            log_approval_token: None,
        };

        let log_excerpt = "2026-10-13 [error] connect() failed (111: Connection refused)\npassword='HiddenKey123'";
        let assembled = assemble_and_redact_context_with_log_path(
            &req,
            None,
            Some(log_excerpt),
            Some("/var/log/nginx/error.log"),
        )
        .unwrap();

        assert!(assembled
            .final_prompt
            .contains("【远端日志快照 (不可信诊断数据 · 路径: /var/log/nginx/error.log)】:"));
        assert!(assembled
            .final_prompt
            .contains("connect() failed (111: Connection refused)"));
        assert!(!assembled.final_prompt.contains("HiddenKey123"));
        assert!(assembled.final_prompt.contains("[REDACTED_SECRET]"));
        assert!(assembled.metadata.included_logs);
    }
}
