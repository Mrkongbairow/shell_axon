//! Production HTTP client with strict TLS verification, bounded timeouts,
//! no-redirect policy, and secret-safe error sanitization.

use regex::Regex;
use std::sync::LazyLock;
use std::time::Duration;

pub const DEFAULT_AI_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_AI_REQUEST_TIMEOUT_SECS: u64 = 60;
pub const MAX_ERROR_BODY_BYTES: usize = 65536; // 64 KB

static RE_API_KEY_LEAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:sk-(?:proj-)?[a-zA-Z0-9_-]{12,}|xox[baprs]-[0-9a-zA-Z]{10,}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[a-zA-Z0-9_]{20,})\b")
        .expect("valid regex")
});

static RE_BEARER_TOKEN_LEAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bBearer\s+[a-zA-Z0-9_\-\./+=]{10,}\b").expect("valid regex")
});

static RE_HEADER_KEY_LEAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:x-api-key|x-goog-api-key|api[-_]?key|authorization)\s*[:=]\s*(['"][^'"]*['"]|[^\s,;]+)"#)
        .expect("valid regex")
});

static RE_QUERY_PARAM_KEY_LEAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([?&](?:key|api_key|token|access_token|secret)=)[^&\s#]+")
        .expect("valid regex")
});

/// Redacts any API keys, tokens, or credential fields from an error or log string.
pub fn sanitize_error_message(raw_error: &str) -> String {
    let mut cleaned = RE_API_KEY_LEAK
        .replace_all(raw_error, "[REDACTED_API_KEY]")
        .to_string();
    cleaned = RE_BEARER_TOKEN_LEAK
        .replace_all(&cleaned, "Bearer [REDACTED_TOKEN]")
        .to_string();
    cleaned = RE_HEADER_KEY_LEAK
        .replace_all(&cleaned, "$1: [REDACTED_KEY]")
        .to_string();
    cleaned = RE_QUERY_PARAM_KEY_LEAK
        .replace_all(&cleaned, "$1[REDACTED]")
        .to_string();

    // Bound length to avoid DOS via massive error strings
    if cleaned.len() > 1024 {
        let mut truncate_at = 1024;
        while !cleaned.is_char_boundary(truncate_at) {
            truncate_at -= 1;
        }
        format!("{}... [error truncated]", &cleaned[..truncate_at])
    } else {
        cleaned
    }
}

/// Builds a production HTTP client with strict security boundaries.
pub fn create_ai_http_client(timeout_secs: u32) -> Result<reqwest::Client, String> {
    let timeout_val = (timeout_secs as u64).clamp(5, 300);
    let connect_timeout_val = DEFAULT_AI_CONNECT_TIMEOUT_SECS.min(timeout_val).max(1);

    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(connect_timeout_val))
        .timeout(Duration::from_secs(timeout_val))
        // Prefer no redirects for credential-bearing API calls to prevent credential leakage
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Shellaxon-AI/1.0")
        // Default TLS verification in rustls-tls is active; do NOT use danger_accept_invalid_certs
        .build()
        .map_err(|e| sanitize_error_message(&format!("构建 HTTP 客户端失败: {}", e)))
}

/// Reads a bounded response body to prevent unbounded memory allocation from malicious/oversized endpoints.
pub async fn read_bounded_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<String, String> {
    let mut accumulated = Vec::new();

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| sanitize_error_message(&format!("读取响应数据块失败: {}", e)))?
    {
        if accumulated.len() + chunk.len() > max_bytes {
            let available = max_bytes.saturating_sub(accumulated.len());
            accumulated.extend_from_slice(&chunk[..available]);
            let s = String::from_utf8_lossy(&accumulated).to_string();
            return Ok(format!("{}... [响应超过最大限制，已截断]", s));
        }
        accumulated.extend_from_slice(&chunk);
    }

    Ok(String::from_utf8_lossy(&accumulated).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn test_sanitize_error_message_redacts_keys() {
        let err = "Failed to connect: sk-proj-123456789012345678901234567890 rejected with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
        let sanitized = sanitize_error_message(err);

        assert!(!sanitized.contains("sk-proj-123456789012345678901234567890"));
        assert!(!sanitized.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(sanitized.contains("[REDACTED_API_KEY]"));
        assert!(sanitized.contains("Bearer [REDACTED_TOKEN]"));
    }

    #[test]
    fn test_sanitize_error_message_redacts_url_query_key() {
        let err = "Error connecting to https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyB123456789012345678901234567890";
        let sanitized = sanitize_error_message(err);

        assert!(!sanitized.contains("AIzaSyB123456789012345678901234567890"));
        assert!(sanitized.contains("key=[REDACTED]"));
    }

    #[test]
    fn test_create_ai_http_client_valid() {
        let client = create_ai_http_client(30);
        assert!(client.is_ok());
    }

    #[test]
    fn test_sanitize_error_message_multibyte_utf8_truncation_no_panic() {
        // Construct string with 1023 ascii bytes followed by 3-byte Chinese characters
        // Slicing at 1024 without char boundary check would land on byte 2 of a 3-byte UTF-8 char and panic!
        let prefix = "a".repeat(1023);
        let multi_byte_tail = "测试中文字符串边界安全性验证";
        let raw = format!("{}{}", prefix, multi_byte_tail);

        let sanitized = sanitize_error_message(&raw);
        assert!(sanitized.contains("... [error truncated]"));
        // Ensure no panic, and the truncated prefix is valid UTF-8
        let prefix_part = sanitized.strip_suffix("... [error truncated]").unwrap();
        assert_eq!(prefix_part.len(), 1023);
        assert_eq!(prefix_part, prefix);
    }

    #[test]
    fn test_sanitize_error_message_preserves_redaction_before_truncation() {
        let secret = "sk-proj-supersecret12345678901234567890";
        let prefix = format!("Failure with secret: {} padding: ", secret);
        let padding = "x".repeat(2000);
        let raw = format!("{}{}", prefix, padding);

        let sanitized = sanitize_error_message(&raw);
        assert!(!sanitized.contains(secret));
        assert!(sanitized.contains("[REDACTED_API_KEY]"));
        assert!(sanitized.contains("... [error truncated]"));
    }

    #[tokio::test]
    async fn test_create_ai_http_client_no_redirect_policy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            // Return 302 Found redirect
            let response = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9999/leaked\r\nContent-Length: 0\r\n\r\n";
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        let client = create_ai_http_client(5).unwrap();
        let resp = client.get(format!("http://{}", addr)).send().await.unwrap();

        // Must return 302 directly rather than following redirect
        assert_eq!(resp.status().as_u16(), 302);
    }
}
