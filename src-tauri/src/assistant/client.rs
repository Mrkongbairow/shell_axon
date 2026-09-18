//! Production HTTP client with strict TLS verification, bounded timeouts,
//! no-redirect policy, and secret-safe error sanitization.

use std::time::Duration;

pub const DEFAULT_AI_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_AI_REQUEST_TIMEOUT_SECS: u64 = 60;
pub const MAX_ERROR_BODY_BYTES: usize = 65536; // 64 KB

/// Credential scrubbing for untrusted text lives in the security domain, where the
/// "error messages must never contain secret material" invariant is stated, so that
/// non-AI callers (SSH transport errors) can enforce it without depending on the
/// assistant module.
pub use crate::security::redaction::sanitize_error_message;

/// Builds a production HTTP client with strict security boundaries.
pub fn create_ai_http_client(timeout_secs: u32) -> Result<reqwest::Client, String> {
    let timeout_val = (timeout_secs as u64).clamp(5, 300);
    let connect_timeout_val = DEFAULT_AI_CONNECT_TIMEOUT_SECS.min(timeout_val).max(1);

    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(connect_timeout_val))
        .timeout(Duration::from_secs(timeout_val))
        // Prefer no redirects for credential-bearing API calls to prevent credential leakage
        .redirect(reqwest::redirect::Policy::none())
        // Credentials must never travel through an ambient system proxy.
        //
        // `reqwest` honours `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` from the
        // environment by default. On a machine with a corporate or sandbox proxy
        // configured, that would silently route `Authorization: Bearer <api-key>`
        // headers (and Ollama traffic that must stay on loopback) through a third
        // party. Provider endpoints are a fixed allow-list reached directly over
        // TLS, so ambient proxy inheritance is refused rather than trusted.
        //
        // If proxy support is ever required, it must be an explicit, per-provider
        // opt-in with its own threat model — not an inherited environment default.
        .no_proxy()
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
    fn test_create_ai_http_client_valid() {
        let client = create_ai_http_client(30);
        assert!(client.is_ok());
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

    /// Regression guard: the AI client must never route through an ambient system proxy.
    ///
    /// This assertion is load-bearing on any machine that exports
    /// `HTTP_PROXY`/`HTTPS_PROXY` (corporate laptops and sandboxed CI alike).
    /// Before `.no_proxy()` was applied, a loopback request was handed to the
    /// proxy instead of the local listener: the test failed intermittently, and
    /// in production the `Authorization: Bearer <api-key>` header of a real
    /// provider call would have been disclosed to that proxy.
    #[tokio::test]
    async fn test_ai_client_bypasses_ambient_system_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let body = "{\"ok\":true}";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });

        let client = create_ai_http_client(5).unwrap();
        let resp = client
            .get(format!("http://{}", addr))
            .send()
            .await
            .expect("loopback request must reach the local server directly, never a proxy");

        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.text().await.unwrap(), "{\"ok\":true}");
    }
}
