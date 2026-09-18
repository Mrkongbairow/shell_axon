//! Real authenticated HTTPS/HTTP AI provider adapters and streaming pipeline.
//!
//! Supports:
//! 1. OpenAI-compatible / DeepSeek / Qwen / Zhipu / Kimi: Bearer auth, /chat/completions, SSE data deltas and [DONE].
//! 2. Anthropic: x-api-key, anthropic-version, /v1/messages, content_block_delta and message_stop.
//! 3. Google Gemini: x-goog-api-key, streamGenerateContent?alt=sse, candidates.parts.text deltas.
//! 4. Ollama: local/dev /api/chat, NDJSON streaming chunks.
//!
//! Enforces:
//! - Closed authoritative provider registry (no custom/unknown remote endpoints).
//! - API keys loaded from SecretStore right before dispatch and never persisted in memory or logs.
//! - Endpoint policy enforcement (strict HTTPS for remote cloud, localhost-only HTTP for Ollama).
//! - Bounded event/delta size (16 KB), total accumulated size (128 KB), and bounded incremental stream buffer (32 KB).
//! - No raw TCP probe; real authenticated HTTP test with honest status.
//! - Secret sanitization on all debug and error strings.
//! - Strict URL construction through url::Url path/query APIs and fixed operation segments.

use crate::assistant::client::{create_ai_http_client, read_bounded_body, sanitize_error_message};
use crate::assistant::policy::{
    is_operation_endpoint_path, validate_and_canonicalize_endpoint, validate_api_key,
    validate_model_id, validate_provider_id, AuthoritativeProvider,
};
use crate::assistant::streaming::{
    AiEventSink, AiTokenEvent, TerminalStateGuard, MAX_ACCUMULATED_MESSAGE_BYTES,
    MAX_DELTA_CHUNK_BYTES, MAX_STREAM_BUFFER_BYTES,
};
use crate::security::redaction::redact_and_limit_context;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderRequest {
    pub prompt: String,
    pub model: String,
    pub system_prompt: Option<String>,
    pub temperature: f32,
    pub max_tokens: u32,
    pub stream: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderResponse {
    pub content: String,
    pub model: String,
    pub usage_tokens: Option<u32>,
    pub finish_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionTestOutcome {
    pub success: bool,
    pub latency_ms: u64,
    pub message: String,
}

/// Abstract provider protocol adapter.
pub trait AiProviderAdapter: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str;
    fn build_chat_endpoint(&self, base_url: &str, model: &str) -> Result<String, String>;
    fn build_test_endpoint(&self, base_url: &str) -> Result<String, String>;
    fn build_headers(&self, api_key: Option<&str>) -> Result<HeaderMap, String>;
    fn build_request_body(&self, req: &ProviderRequest) -> Result<String, String>;
    fn parse_stream_line(&self, line: &str) -> Result<Option<String>, String>;
    fn parse_response_body(&self, body: &str) -> Result<ProviderResponse, String>;
}

// ---------------------------------------------------------------------------
// 1. OpenAI / DeepSeek / Compatible Built-in Adapter
// ---------------------------------------------------------------------------
pub struct OpenAiAdapter {
    id: &'static str,
    name: &'static str,
}

impl OpenAiAdapter {
    pub fn new_openai() -> Self {
        Self {
            id: "openai",
            name: "OpenAI",
        }
    }

    pub fn new_deepseek() -> Self {
        Self {
            id: "deepseek",
            name: "DeepSeek 官方",
        }
    }

    pub fn new_qwen() -> Self {
        Self {
            id: "qwen",
            name: "通义千问",
        }
    }

    pub fn new_zhipu() -> Self {
        Self {
            id: "zhipu",
            name: "智谱 GLM",
        }
    }

    pub fn new_kimi() -> Self {
        Self {
            id: "kimi",
            name: "月之暗面 Kimi",
        }
    }
}

impl AiProviderAdapter for OpenAiAdapter {
    fn id(&self) -> &str {
        self.id
    }

    fn name(&self) -> &str {
        self.name
    }

    fn build_chat_endpoint(&self, base_url: &str, model: &str) -> Result<String, String> {
        validate_model_id(model)?;
        let mut url =
            Url::parse(base_url.trim()).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

        if is_operation_endpoint_path(url.path()) {
            return Err(format!(
                "端点基础 URL 不能包含具体操作路径「{}」",
                url.path()
            ));
        }

        let needs_v1 = self.id == "openai" && !url.path().trim_end_matches('/').ends_with("/v1");
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "无法解析端点路径段".to_string())?;
            if needs_v1 {
                segments.push("v1");
            }
            segments.push("chat");
            segments.push("completions");
        }
        Ok(url.to_string())
    }

    fn build_test_endpoint(&self, base_url: &str) -> Result<String, String> {
        let mut url =
            Url::parse(base_url.trim()).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

        if is_operation_endpoint_path(url.path()) {
            return Err(format!(
                "端点基础 URL 不能包含具体操作路径「{}」",
                url.path()
            ));
        }

        let needs_v1 = self.id == "openai" && !url.path().trim_end_matches('/').ends_with("/v1");
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "无法解析端点路径段".to_string())?;
            if needs_v1 {
                segments.push("v1");
            }
            segments.push("models");
        }
        Ok(url.to_string())
    }

    fn build_headers(&self, api_key: Option<&str>) -> Result<HeaderMap, String> {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(key) = api_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                validate_api_key(trimmed)?;
                let auth_val = format!("Bearer {}", trimmed);
                let mut header_val = HeaderValue::from_str(&auth_val)
                    .map_err(|e| format!("构建 Authorization 请求头失败: {}", e))?;
                header_val.set_sensitive(true);
                headers.insert(reqwest::header::AUTHORIZATION, header_val);
            }
        }
        Ok(headers)
    }

    fn build_request_body(&self, req: &ProviderRequest) -> Result<String, String> {
        validate_model_id(&req.model)?;
        let body = serde_json::json!({
            "model": req.model,
            "messages": [
                {
                    "role": "system",
                    "content": req.system_prompt.as_deref().unwrap_or(
                        "You are Shellaxon AI operations advisor. Output structured diagnostic advice.",
                    )
                },
                {
                    "role": "user",
                    "content": req.prompt
                }
            ],
            "temperature": req.temperature,
            "max_tokens": req.max_tokens,
            "stream": req.stream
        });
        Ok(body.to_string())
    }

    fn parse_stream_line(&self, line: &str) -> Result<Option<String>, String> {
        let trimmed = line.trim();
        if !trimmed.starts_with("data: ") {
            return Ok(None);
        }
        let data = &trimmed[6..].trim();
        if *data == "[DONE]" {
            return Ok(None);
        }

        let parsed: serde_json::Value =
            serde_json::from_str(data).map_err(|e| format!("解析流 JSON 失败: {}", e))?;

        if let Some(err) = parsed.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("API 报错");
            return Err(format!("{} API 报错: {}", self.name, msg));
        }

        if let Some(choice) = parsed["choices"].as_array().and_then(|a| a.first()) {
            if let Some(delta) = choice.get("delta") {
                if let Some(content) = delta["content"].as_str() {
                    if !content.is_empty() {
                        return Ok(Some(content.to_string()));
                    }
                } else if let Some(reasoning) = delta["reasoning_content"].as_str() {
                    if !reasoning.is_empty() {
                        return Ok(Some(reasoning.to_string()));
                    }
                }
            }
        }
        Ok(None)
    }

    fn parse_response_body(&self, body: &str) -> Result<ProviderResponse, String> {
        let parsed: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
        if let Some(err) = parsed.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("API error");
            return Err(format!("{} API 报错: {}", self.name, msg));
        }

        let content = parsed["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let finish_reason = parsed["choices"][0]["finish_reason"]
            .as_str()
            .map(|s| s.to_string());
        let usage = parsed["usage"]["total_tokens"].as_u64().map(|u| u as u32);

        Ok(ProviderResponse {
            content,
            model: parsed["model"].as_str().unwrap_or(self.id).to_string(),
            usage_tokens: usage,
            finish_reason,
        })
    }
}

pub type DeepSeekAdapter = OpenAiAdapter;

// ---------------------------------------------------------------------------
// 2. Anthropic Adapter
// ---------------------------------------------------------------------------
pub struct AnthropicAdapter;

impl AiProviderAdapter for AnthropicAdapter {
    fn id(&self) -> &str {
        "anthropic"
    }

    fn name(&self) -> &str {
        "Anthropic"
    }

    fn build_chat_endpoint(&self, base_url: &str, model: &str) -> Result<String, String> {
        validate_model_id(model)?;
        let mut url =
            Url::parse(base_url.trim()).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

        if is_operation_endpoint_path(url.path()) {
            return Err(format!(
                "端点基础 URL 不能包含具体操作路径「{}」",
                url.path()
            ));
        }

        let needs_v1 = !url.path().trim_end_matches('/').ends_with("/v1");
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "无法解析端点路径段".to_string())?;
            if needs_v1 {
                segments.push("v1");
            }
            segments.push("messages");
        }
        Ok(url.to_string())
    }

    fn build_test_endpoint(&self, base_url: &str) -> Result<String, String> {
        let mut url =
            Url::parse(base_url.trim()).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

        if is_operation_endpoint_path(url.path()) {
            return Err(format!(
                "端点基础 URL 不能包含具体操作路径「{}」",
                url.path()
            ));
        }

        let needs_v1 = !url.path().trim_end_matches('/').ends_with("/v1");
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "无法解析端点路径段".to_string())?;
            if needs_v1 {
                segments.push("v1");
            }
            segments.push("models");
        }
        Ok(url.to_string())
    }

    fn build_headers(&self, api_key: Option<&str>) -> Result<HeaderMap, String> {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        headers.insert(
            HeaderName::from_static("anthropic-version"),
            HeaderValue::from_static("2023-06-01"),
        );
        if let Some(key) = api_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                validate_api_key(trimmed)?;
                let mut header_val = HeaderValue::from_str(trimmed)
                    .map_err(|e| format!("构建 x-api-key 失败: {}", e))?;
                header_val.set_sensitive(true);
                headers.insert(HeaderName::from_static("x-api-key"), header_val);
            }
        }
        Ok(headers)
    }

    fn build_request_body(&self, req: &ProviderRequest) -> Result<String, String> {
        validate_model_id(&req.model)?;
        let body = serde_json::json!({
            "model": req.model,
            "max_tokens": req.max_tokens.max(1024),
            "system": req.system_prompt.as_deref().unwrap_or(
                "You are Shellaxon AI operations advisor. Output structured diagnostic advice.",
            ),
            "messages": [
                {
                    "role": "user",
                    "content": req.prompt
                }
            ],
            "stream": req.stream
        });
        Ok(body.to_string())
    }

    fn parse_stream_line(&self, line: &str) -> Result<Option<String>, String> {
        let trimmed = line.trim();
        if !trimmed.starts_with("data: ") {
            return Ok(None);
        }
        let data = &trimmed[6..].trim();
        let parsed: serde_json::Value = serde_json::from_str(data)
            .map_err(|e| format!("解析 Anthropic 流 JSON 失败: {}", e))?;

        if let Some(err) = parsed.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("API error");
            return Err(format!("Anthropic API 报错: {}", msg));
        }

        let event_type = parsed["type"].as_str().unwrap_or("");
        if event_type == "content_block_delta" {
            if let Some(text) = parsed["delta"]["text"].as_str() {
                if !text.is_empty() {
                    return Ok(Some(text.to_string()));
                }
            }
        }
        Ok(None)
    }

    fn parse_response_body(&self, body: &str) -> Result<ProviderResponse, String> {
        let parsed: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
        if let Some(err) = parsed.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("API error");
            return Err(format!("Anthropic API 报错: {}", msg));
        }

        let content = parsed["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        Ok(ProviderResponse {
            content,
            model: parsed["model"]
                .as_str()
                .unwrap_or("claude-3-5-sonnet")
                .to_string(),
            usage_tokens: parsed["usage"]["output_tokens"].as_u64().map(|u| u as u32),
            finish_reason: parsed["stop_reason"].as_str().map(|s| s.to_string()),
        })
    }
}

// ---------------------------------------------------------------------------
// 3. Google Gemini Adapter
// ---------------------------------------------------------------------------
pub struct GeminiAdapter;

impl AiProviderAdapter for GeminiAdapter {
    fn id(&self) -> &str {
        "gemini"
    }

    fn name(&self) -> &str {
        "Google Gemini"
    }

    fn build_chat_endpoint(&self, base_url: &str, model: &str) -> Result<String, String> {
        validate_model_id(model)?;
        let mut url =
            Url::parse(base_url.trim()).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

        if is_operation_endpoint_path(url.path()) {
            return Err(format!(
                "端点基础 URL 不能包含具体操作路径「{}」",
                url.path()
            ));
        }

        let needs_v1beta = {
            let path = url.path().trim_end_matches('/');
            !path.contains("/v1beta") && !path.contains("/v1")
        };
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "无法解析端点路径段".to_string())?;
            if needs_v1beta {
                segments.push("v1beta");
            }
            segments.push("models");
            let action = format!("{}:streamGenerateContent", model);
            segments.push(&action);
        }
        url.query_pairs_mut().append_pair("alt", "sse");
        Ok(url.to_string())
    }

    fn build_test_endpoint(&self, base_url: &str) -> Result<String, String> {
        let mut url =
            Url::parse(base_url.trim()).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

        if is_operation_endpoint_path(url.path()) {
            return Err(format!(
                "端点基础 URL 不能包含具体操作路径「{}」",
                url.path()
            ));
        }

        let needs_v1beta = {
            let path = url.path().trim_end_matches('/');
            !path.contains("/v1beta") && !path.contains("/v1")
        };
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "无法解析端点路径段".to_string())?;
            if needs_v1beta {
                segments.push("v1beta");
            }
            segments.push("models");
        }
        url.query_pairs_mut().append_pair("pageSize", "1");
        Ok(url.to_string())
    }

    fn build_headers(&self, api_key: Option<&str>) -> Result<HeaderMap, String> {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(key) = api_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                validate_api_key(trimmed)?;
                let mut header_val = HeaderValue::from_str(trimmed)
                    .map_err(|e| format!("构建 x-goog-api-key 失败: {}", e))?;
                header_val.set_sensitive(true);
                headers.insert(HeaderName::from_static("x-goog-api-key"), header_val);
            }
        }
        Ok(headers)
    }

    fn build_request_body(&self, req: &ProviderRequest) -> Result<String, String> {
        validate_model_id(&req.model)?;
        let body = serde_json::json!({
            "contents": [
                {
                    "role": "user",
                    "parts": [
                        { "text": req.prompt }
                    ]
                }
            ],
            "generationConfig": {
                "temperature": req.temperature,
                "maxOutputTokens": req.max_tokens
            }
        });
        Ok(body.to_string())
    }

    fn parse_stream_line(&self, line: &str) -> Result<Option<String>, String> {
        let trimmed = line.trim();
        if !trimmed.starts_with("data: ") {
            return Ok(None);
        }
        let data = &trimmed[6..].trim();
        let parsed: serde_json::Value =
            serde_json::from_str(data).map_err(|e| format!("解析 Gemini 流 JSON 失败: {}", e))?;

        if let Some(err) = parsed.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("API error");
            return Err(format!("Gemini API 报错: {}", msg));
        }

        if let Some(candidates) = parsed["candidates"].as_array().and_then(|a| a.first()) {
            if let Some(parts) = candidates["content"]["parts"].as_array() {
                let mut chunk = String::new();
                for p in parts {
                    if let Some(txt) = p["text"].as_str() {
                        chunk.push_str(txt);
                    }
                }
                if !chunk.is_empty() {
                    return Ok(Some(chunk));
                }
            }
        }
        Ok(None)
    }

    fn parse_response_body(&self, body: &str) -> Result<ProviderResponse, String> {
        let parsed: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
        if let Some(err) = parsed.get("error") {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("API error");
            return Err(format!("Gemini API 报错: {}", msg));
        }

        let content = parsed["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        Ok(ProviderResponse {
            content,
            model: "gemini-1.5-pro".to_string(),
            usage_tokens: None,
            finish_reason: parsed["candidates"][0]["finishReason"]
                .as_str()
                .map(|s| s.to_string()),
        })
    }
}

// ---------------------------------------------------------------------------
// 4. Ollama Adapter (Local offline / dev)
// ---------------------------------------------------------------------------
pub struct OllamaAdapter;

impl AiProviderAdapter for OllamaAdapter {
    fn id(&self) -> &str {
        "ollama"
    }

    fn name(&self) -> &str {
        "Ollama 本地"
    }

    fn build_chat_endpoint(&self, base_url: &str, model: &str) -> Result<String, String> {
        validate_model_id(model)?;
        let mut url =
            Url::parse(base_url.trim()).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

        if is_operation_endpoint_path(url.path()) {
            return Err(format!(
                "端点基础 URL 不能包含具体操作路径「{}」",
                url.path()
            ));
        }

        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "无法解析端点路径段".to_string())?;
            segments.push("api");
            segments.push("chat");
        }
        Ok(url.to_string())
    }

    fn build_test_endpoint(&self, base_url: &str) -> Result<String, String> {
        let mut url =
            Url::parse(base_url.trim()).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

        if is_operation_endpoint_path(url.path()) {
            return Err(format!(
                "端点基础 URL 不能包含具体操作路径「{}」",
                url.path()
            ));
        }

        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| "无法解析端点路径段".to_string())?;
            segments.push("api");
            segments.push("tags");
        }
        Ok(url.to_string())
    }

    fn build_headers(&self, api_key: Option<&str>) -> Result<HeaderMap, String> {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(key) = api_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                validate_api_key(trimmed)?;
                let auth_val = format!("Bearer {}", trimmed);
                let mut header_val = HeaderValue::from_str(&auth_val)
                    .map_err(|e| format!("构建 Ollama Authorization 失败: {}", e))?;
                header_val.set_sensitive(true);
                headers.insert(reqwest::header::AUTHORIZATION, header_val);
            }
        }
        Ok(headers)
    }

    fn build_request_body(&self, req: &ProviderRequest) -> Result<String, String> {
        validate_model_id(&req.model)?;
        let body = serde_json::json!({
            "model": req.model,
            "messages": [
                {
                    "role": "user",
                    "content": req.prompt
                }
            ],
            "stream": req.stream
        });
        Ok(body.to_string())
    }

    fn parse_stream_line(&self, line: &str) -> Result<Option<String>, String> {
        let trimmed = line.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            let parsed: serde_json::Value = serde_json::from_str(trimmed)
                .map_err(|e| format!("解析 Ollama NDJSON 失败: {}", e))?;

            if let Some(err) = parsed.get("error").and_then(|e| e.as_str()) {
                return Err(format!("Ollama 报错: {}", err));
            }

            if let Some(content) = parsed["message"]["content"].as_str() {
                if !content.is_empty() {
                    return Ok(Some(content.to_string()));
                }
            }
        }
        Ok(None)
    }

    fn parse_response_body(&self, body: &str) -> Result<ProviderResponse, String> {
        let parsed: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
        let content = parsed["message"]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        Ok(ProviderResponse {
            content,
            model: parsed["model"].as_str().unwrap_or("llama3").to_string(),
            usage_tokens: parsed["eval_count"].as_u64().map(|u| u as u32),
            finish_reason: Some("stop".to_string()),
        })
    }
}

// ---------------------------------------------------------------------------
// Dispatcher: Authenticated Connection Test & Streaming Actor Dispatch
// ---------------------------------------------------------------------------

pub struct ProviderDispatcher;

impl ProviderDispatcher {
    /// Authoritative adapter resolution by exact provider identifier.
    /// Reject every unknown or custom provider ID before any network request.
    pub fn get_adapter(provider_id: &str) -> Result<Box<dyn AiProviderAdapter>, String> {
        let provider = AuthoritativeProvider::from_id(provider_id)?;
        match provider {
            AuthoritativeProvider::OpenAi => Ok(Box::new(OpenAiAdapter::new_openai())),
            AuthoritativeProvider::DeepSeek => Ok(Box::new(OpenAiAdapter::new_deepseek())),
            AuthoritativeProvider::Anthropic => Ok(Box::new(AnthropicAdapter)),
            AuthoritativeProvider::Gemini => Ok(Box::new(GeminiAdapter)),
            AuthoritativeProvider::Ollama => Ok(Box::new(OllamaAdapter)),
            AuthoritativeProvider::Qwen => Ok(Box::new(OpenAiAdapter::new_qwen())),
            AuthoritativeProvider::Zhipu => Ok(Box::new(OpenAiAdapter::new_zhipu())),
            AuthoritativeProvider::Kimi => Ok(Box::new(OpenAiAdapter::new_kimi())),
        }
    }

    /// Redacts context before preparing request to ensure secrets never leak to external providers.
    pub fn sanitize_prompt(raw_prompt: &str) -> String {
        let result = redact_and_limit_context(None, raw_prompt, 32768, 500);
        result.clean_text
    }

    /// Tests provider connectivity with genuine authenticated HTTP/TLS validation.
    pub async fn test_provider_connection(
        base_url: &str,
        provider_id: &str,
        api_key: Option<&str>,
        timeout_secs: u32,
    ) -> Result<ConnectionTestOutcome, String> {
        validate_provider_id(provider_id)?;
        let authoritative = AuthoritativeProvider::from_id(provider_id)?;
        if authoritative.requires_api_key() {
            let key = api_key.unwrap_or("").trim();
            if key.is_empty() {
                return Err("未配置 API 访问密钥。请在设置中输入有效密钥。".to_string());
            }
            validate_api_key(key)?;
        }

        // 1. Authoritative canonical endpoint validation
        let (parsed_url, _) = validate_and_canonicalize_endpoint(provider_id, "", base_url)?;

        // 2. Select adapter and build test endpoint
        let adapter = Self::get_adapter(provider_id)?;
        let test_url = adapter.build_test_endpoint(parsed_url.as_str())?;

        // 3. Build authenticated HTTP client (redirects strictly disabled)
        let client = create_ai_http_client(timeout_secs)?;
        let headers = adapter.build_headers(api_key)?;

        let start = Instant::now();

        // 4. Execute authenticated validation request
        let resp = client
            .get(&test_url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| {
                let sanitized = sanitize_error_message(&format!("{}", e));
                if e.is_timeout() {
                    format!(
                        "连接超时: 提供商「{}」端点在 {} 秒内未响应。",
                        provider_id, timeout_secs
                    )
                } else if e.is_connect() {
                    format!(
                        "无法建立连接至提供商端点: {}。请检查网络与端点配置。",
                        sanitized
                    )
                } else {
                    format!("网络请求失败: {}", sanitized)
                }
            })?;

        let latency_ms = start.elapsed().as_millis() as u64;
        let status = resp.status();

        if status.is_success() {
            Ok(ConnectionTestOutcome {
                success: true,
                latency_ms,
                message: format!(
                    "已成功连通「{}」端点并通过身份认证，延迟 {}ms",
                    adapter.name(),
                    latency_ms
                ),
            })
        } else if status.as_u16() == 401 || status.as_u16() == 403 {
            Err(format!(
                "身份认证失败 (HTTP {}): API 访问密钥无效或未获授权。请检查密钥后重试。",
                status.as_u16()
            ))
        } else if status.as_u16() == 429 {
            Err(
                "请求受限或额度耗尽 (HTTP 429): 提供商返回速率限制，请稍后重试或检查账户额度。"
                    .to_string(),
            )
        } else if status.is_server_error() {
            Err(format!(
                "提供商服务端报错 (HTTP {}): 远端服务出现故障。",
                status.as_u16()
            ))
        } else if status.as_u16() == 404 {
            Err(format!(
                "验证路径未找到 (HTTP 404): 端点 `{}` 不支持元数据探测，请确认基础 URL 是否正确。",
                test_url
            ))
        } else {
            Err(format!("提供商返回非成功状态码 (HTTP {})", status.as_u16()))
        }
    }

    /// Maximum bytes accepted from a provider's model-list response.
    ///
    /// A model list is metadata, not content. Anything larger is either a
    /// misbehaving endpoint or an attempt to make the app buffer an unbounded body.
    pub const MAX_MODEL_LIST_BYTES: usize = 256 * 1024;

    /// Maximum models returned to the UI, after filtering.
    pub const MAX_MODELS_RETURNED: usize = 500;

    /// Fetches the provider's available model ids.
    ///
    /// Runs entirely in Rust and reuses the same endpoint policy as a chat request:
    /// the provider id and base URL are canonicalised against the authoritative
    /// registry, redirects are disabled at the client, the response is read with a
    /// byte ceiling, and the body is parsed strictly.
    pub async fn fetch_provider_models(
        base_url: &str,
        provider_id: &str,
        api_key: Option<&str>,
        timeout_secs: u32,
    ) -> Result<Vec<String>, String> {
        validate_provider_id(provider_id)?;
        let authoritative = AuthoritativeProvider::from_id(provider_id)?;
        if authoritative.requires_api_key() {
            let key = api_key.unwrap_or("").trim();
            if key.is_empty() {
                return Err("未配置 API 访问密钥，无法拉取模型列表。".to_string());
            }
            validate_api_key(key)?;
        }

        // Same canonical endpoint validation as a real request.
        let (parsed_url, _) = validate_and_canonicalize_endpoint(provider_id, "", base_url)?;
        let adapter = Self::get_adapter(provider_id)?;
        let url = adapter.build_test_endpoint(parsed_url.as_str())?;

        // Redirects are disabled by the shared client builder, so a 3xx cannot
        // bounce the request to an internal address.
        let client = create_ai_http_client(timeout_secs)?;
        let headers = adapter.build_headers(api_key)?;

        let resp = client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| {
                let sanitized = sanitize_error_message(&format!("{}", e));
                if e.is_timeout() {
                    format!("拉取模型列表超时: 端点在 {} 秒内未响应。", timeout_secs)
                } else {
                    format!("拉取模型列表失败: {}", sanitized)
                }
            })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(match status.as_u16() {
                401 | 403 => {
                    "拉取模型列表失败 (HTTP 401/403): API 密钥无效或未获授权。".to_string()
                }
                429 => "拉取模型列表失败 (HTTP 429): 请求受限或额度耗尽。".to_string(),
                _ => format!("拉取模型列表失败 (HTTP {})", status.as_u16()),
            });
        }

        let body = read_bounded_body(resp, Self::MAX_MODEL_LIST_BYTES).await?;
        Self::parse_model_list(&body)
    }

    /// Parses a model-list body strictly.
    ///
    /// Accepts the two shapes the supported providers actually return:
    /// OpenAI-compatible `{"data":[{"id":...}]}` and Google's
    /// `{"models":[{"name":"models/..."}]}`. Anything else is an error rather than
    /// a silent empty list, so a policy or endpoint change cannot masquerade as
    /// "this provider has no models".
    pub fn parse_model_list(body: &str) -> Result<Vec<String>, String> {
        let value: serde_json::Value =
            serde_json::from_str(body).map_err(|_| "模型列表响应不是合法 JSON".to_string())?;

        let entries: &Vec<serde_json::Value> =
            if let Some(data) = value.get("data").and_then(|d| d.as_array()) {
                data
            } else if let Some(models) = value.get("models").and_then(|m| m.as_array()) {
                models
            } else {
                return Err("模型列表响应缺少 data 或 models 数组".to_string());
            };

        let mut ids: Vec<String> = Vec::new();
        for entry in entries {
            // OpenAI shape uses `id`; Google uses `name` with a `models/` prefix.
            let raw = entry
                .get("id")
                .and_then(|i| i.as_str())
                .or_else(|| entry.get("name").and_then(|n| n.as_str()));
            let Some(raw) = raw else { continue };

            let id = raw.strip_prefix("models/").unwrap_or(raw);
            // A model id that fails the grammar is dropped rather than surfaced:
            // it would be rejected later anyway, and showing it invites the user to
            // select something that cannot be used.
            if id.is_empty() || validate_model_id(id).is_err() {
                continue;
            }
            ids.push(id.to_string());
            if ids.len() >= Self::MAX_MODELS_RETURNED {
                break;
            }
        }

        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    /// Dispatches streaming request to external provider and delivers real-time token events.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_completion(
        base_url: &str,
        provider_id: &str,
        model_id: &str,
        api_key: Option<&str>,
        prompt: &str,
        timeout_secs: u32,
        params: &crate::settings::model::GenerationParams,
        sink: &dyn AiEventSink,
        request_id: &str,
        conversation_id: &str,
        cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<String, String> {
        // Immediate pre-flight canonical identity and model validation
        validate_provider_id(provider_id)?;
        validate_model_id(model_id)?;
        let authoritative = AuthoritativeProvider::from_id(provider_id)?;
        if authoritative.requires_api_key() {
            let key = api_key.unwrap_or("").trim();
            if key.is_empty() {
                return Err("未配置 API 访问密钥。请在设置中输入有效密钥。".to_string());
            }
            validate_api_key(key)?;
        }

        let (parsed_url, _) = validate_and_canonicalize_endpoint(provider_id, "", base_url)?;
        let adapter = Self::get_adapter(provider_id)?;
        let endpoint = adapter.build_chat_endpoint(parsed_url.as_str(), model_id)?;

        let client = create_ai_http_client(timeout_secs)?;
        let headers = adapter.build_headers(api_key)?;

        let req_body = adapter.build_request_body(&ProviderRequest {
            prompt: prompt.to_string(),
            model: model_id.to_string(),
            system_prompt: None,
            temperature: params.temperature,
            max_tokens: params.max_tokens,
            stream: params.stream,
        })?;

        let mut terminal_guard =
            TerminalStateGuard::new(sink, request_id, conversation_id, provider_id, model_id);
        terminal_guard.emit_started()?;

        // Send the request, retrying a transport failure a bounded number of times.
        //
        // Retrying is only safe here, before any response bytes have been read: once
        // the stream has started, a retry would replay tokens the user has already
        // seen. Only transport failures are retried — a 4xx is a client error and
        // repeating it would just burn the user's quota.
        let mut resp = {
            let mut attempt = 0u8;
            loop {
                // Redirects are strictly disabled by the shared client builder.
                match client
                    .post(&endpoint)
                    .headers(headers.clone())
                    .body(req_body.clone())
                    .send()
                    .await
                {
                    Ok(response) => break response,
                    Err(e) => {
                        let sanitized = sanitize_error_message(&e.to_string());
                        if attempt < params.max_retries {
                            attempt += 1;
                            // Back off a little so a momentarily unavailable endpoint
                            // is not hammered.
                            tokio::time::sleep(std::time::Duration::from_millis(
                                250u64.saturating_mul(attempt as u64),
                            ))
                            .await;
                            continue;
                        }
                        let _ = terminal_guard.emit_error(sanitized.clone());
                        return Err(sanitized);
                    }
                }
            }
        };

        let status = resp.status();
        if !status.is_success() {
            let err_body = read_bounded_body(resp, 16384).await.unwrap_or_default();
            let sanitized_body = sanitize_error_message(&err_body);
            let err_msg = if status.as_u16() == 401 || status.as_u16() == 403 {
                "身份认证失败: API 密钥无效或未获授权".to_string()
            } else if status.as_u16() == 429 {
                "请求过于频繁或额度耗尽 (HTTP 429)".to_string()
            } else {
                format!("提供商错误 (HTTP {}): {}", status.as_u16(), sanitized_body)
            };
            let _ = terminal_guard.emit_error(err_msg.clone());
            return Err(err_msg);
        }

        terminal_guard.emit_streaming()?;

        let mut byte_buffer = Vec::new();
        let mut sequence = 0u64;
        let mut accumulated_text = String::new();

        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            let err = sanitize_error_message(&e.to_string());
            let _ = terminal_guard.emit_error(err.clone());
            err
        })? {
            // Check cancellation
            if *cancel_rx.borrow() {
                terminal_guard.emit_cancelled()?;
                return Ok(accumulated_text);
            }

            // Bound incremental streaming byte buffer even if peer never sends a newline
            if byte_buffer.len() + chunk.len() > MAX_STREAM_BUFFER_BYTES {
                let err = sanitize_error_message(&format!(
                    "流响应单行或单事件缓冲超过安全上限 ({} KB)",
                    MAX_STREAM_BUFFER_BYTES / 1024
                ));
                let _ = terminal_guard.emit_error(err.clone());
                return Err(err);
            }

            byte_buffer.extend_from_slice(&chunk);

            // Process full lines
            while let Some(pos) = byte_buffer.iter().position(|&b| b == b'\n') {
                let line_bytes = byte_buffer.drain(..=pos).collect::<Vec<u8>>();
                let line = String::from_utf8_lossy(&line_bytes).trim().to_string();
                if line.is_empty() {
                    continue;
                }

                if let Some(delta) = adapter.parse_stream_line(&line).map_err(|e| {
                    let err = sanitize_error_message(&e);
                    let _ = terminal_guard.emit_error(err.clone());
                    err
                })? {
                    if delta.len() > MAX_DELTA_CHUNK_BYTES {
                        let err = sanitize_error_message(&format!(
                            "单次流事件数据块超过 {} KB 上限",
                            MAX_DELTA_CHUNK_BYTES / 1024
                        ));
                        let _ = terminal_guard.emit_error(err.clone());
                        return Err(err);
                    }

                    if accumulated_text.len() + delta.len() > MAX_ACCUMULATED_MESSAGE_BYTES {
                        let err = sanitize_error_message(&format!(
                            "模型输出总大小超过 {} KB 安全上限",
                            MAX_ACCUMULATED_MESSAGE_BYTES / 1024
                        ));
                        let _ = terminal_guard.emit_error(err.clone());
                        return Err(err);
                    }

                    accumulated_text.push_str(&delta);

                    sink.emit_token(&AiTokenEvent {
                        request_id: request_id.to_string(),
                        conversation_id: conversation_id.to_string(),
                        sequence,
                        provider_id: provider_id.to_string(),
                        model_id: model_id.to_string(),
                        delta,
                        timestamp: chrono::Utc::now().timestamp(),
                    })?;
                    sequence += 1;
                }
            }
        }

        // Process any trailing bytes in buffer at EOF
        if !byte_buffer.is_empty() {
            if byte_buffer.len() > MAX_STREAM_BUFFER_BYTES {
                let err = sanitize_error_message(&format!(
                    "流末尾残留缓冲超过安全上限 ({} KB)",
                    MAX_STREAM_BUFFER_BYTES / 1024
                ));
                let _ = terminal_guard.emit_error(err.clone());
                return Err(err);
            }

            let line = String::from_utf8_lossy(&byte_buffer).trim().to_string();
            if !line.is_empty() {
                match adapter.parse_stream_line(&line) {
                    Ok(Some(delta)) => {
                        if delta.len() > MAX_DELTA_CHUNK_BYTES {
                            let err = sanitize_error_message(&format!(
                                "单次流事件数据块超过 {} KB 上限",
                                MAX_DELTA_CHUNK_BYTES / 1024
                            ));
                            let _ = terminal_guard.emit_error(err.clone());
                            return Err(err);
                        }
                        if accumulated_text.len() + delta.len() > MAX_ACCUMULATED_MESSAGE_BYTES {
                            let err = sanitize_error_message(&format!(
                                "模型输出总大小超过 {} KB 安全上限",
                                MAX_ACCUMULATED_MESSAGE_BYTES / 1024
                            ));
                            let _ = terminal_guard.emit_error(err.clone());
                            return Err(err);
                        }

                        accumulated_text.push_str(&delta);
                        sink.emit_token(&AiTokenEvent {
                            request_id: request_id.to_string(),
                            conversation_id: conversation_id.to_string(),
                            sequence,
                            provider_id: provider_id.to_string(),
                            model_id: model_id.to_string(),
                            delta,
                            timestamp: chrono::Utc::now().timestamp(),
                        })?;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let err = sanitize_error_message(&e);
                        let _ = terminal_guard.emit_error(err.clone());
                        return Err(err);
                    }
                }
            }
        }

        terminal_guard.emit_completed(Some("stop".to_string()), None)?;
        Ok(accumulated_text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::streaming::MockAiEventSink;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // -----------------------------------------------------------------------
    // Model list fetching
    // -----------------------------------------------------------------------

    /// The OpenAI-compatible shape used by DeepSeek, OpenAI, Anthropic, Qwen,
    /// Zhipu and Kimi.
    #[test]
    fn test_parse_model_list_openai_shape() {
        let body = r#"{"object":"list","data":[{"id":"gpt-4o"},{"id":"gpt-4o-mini"}]}"#;
        let models = ProviderDispatcher::parse_model_list(body).expect("parse");
        assert_eq!(
            models,
            vec!["gpt-4o".to_string(), "gpt-4o-mini".to_string()]
        );
    }

    /// Google returns `name` with a `models/` prefix rather than `id`.
    #[test]
    fn test_parse_model_list_google_shape_strips_prefix() {
        let body =
            r#"{"models":[{"name":"models/gemini-1.5-pro"},{"name":"models/gemini-1.5-flash"}]}"#;
        let models = ProviderDispatcher::parse_model_list(body).expect("parse");
        assert!(models.contains(&"gemini-1.5-pro".to_string()));
        assert!(
            models.iter().all(|m| !m.starts_with("models/")),
            "the models/ prefix must be stripped"
        );
    }

    /// A response that is not JSON, or has an unexpected shape, must be an error
    /// rather than an empty list: "no models" and "we could not read the answer"
    /// are different facts and the UI must not conflate them.
    #[test]
    fn test_parse_model_list_rejects_malformed_and_unexpected_shapes() {
        for body in [
            "",                              // empty
            "not json at all",               // not JSON
            "<html><body>502</body></html>", // an error page
            r#"{"error":"unauthorized"}"#,   // no data/models array
            r#"{"data":"not-an-array"}"#,    // wrong type
            r#"{"models":{}}"#,              // wrong type
        ] {
            assert!(
                ProviderDispatcher::parse_model_list(body).is_err(),
                "expected {body:?} to be rejected"
            );
        }
    }

    #[test]
    fn test_parse_model_list_filters_invalid_ids_and_dedupes() {
        let body = r#"{"data":[
            {"id":"gpt-4o"},
            {"id":"gpt-4o"},
            {"id":""},
            {"id":"has spaces"},
            {"id":"semi;colon"},
            {"id":"../traversal"},
            {"id":"ok-model"},
            {"not_an_id":"x"}
        ]}"#;
        let models = ProviderDispatcher::parse_model_list(body).expect("parse");
        assert_eq!(models, vec!["gpt-4o".to_string(), "ok-model".to_string()]);
    }

    #[test]
    fn test_parse_model_list_is_capped() {
        let entries: Vec<String> = (0..(ProviderDispatcher::MAX_MODELS_RETURNED + 200))
            .map(|i| format!(r#"{{"id":"model-{i}"}}"#))
            .collect();
        let body = format!(r#"{{"data":[{}]}}"#, entries.join(","));
        let models = ProviderDispatcher::parse_model_list(&body).expect("parse");
        assert!(models.len() <= ProviderDispatcher::MAX_MODELS_RETURNED);
    }

    /// The fetch path must reject the same endpoints a chat request would.
    #[tokio::test]
    async fn test_fetch_models_rejects_malicious_endpoints_before_any_network_call() {
        for base_url in [
            "http://api.openai.com/v1",                   // plaintext
            "https://169.254.169.254/latest/meta-data",   // link-local metadata
            "https://127.0.0.1:8080/v1",                  // loopback for a remote provider
            "https://10.0.0.5/v1",                        // private range
            "https://evil.example.com/v1",                // not the authoritative host
            "https://api.openai.com/v1/chat/completions", // operation path
        ] {
            let result = ProviderDispatcher::fetch_provider_models(
                base_url,
                "openai",
                Some("sk-test1234567890"),
                5,
            )
            .await;
            assert!(
                result.is_err(),
                "expected {base_url} to be rejected before any network call"
            );
        }
    }

    #[tokio::test]
    async fn test_fetch_models_requires_a_key_when_the_provider_needs_one() {
        let result = ProviderDispatcher::fetch_provider_models(
            "https://api.openai.com/v1",
            "openai",
            None,
            5,
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_fetch_models_rejects_unknown_provider() {
        let result = ProviderDispatcher::fetch_provider_models(
            "https://api.openai.com/v1",
            "not-a-provider",
            Some("sk-test1234567890"),
            5,
        )
        .await;
        assert!(result.is_err());
    }

    #[test]
    fn test_pre_dispatch_context_redaction() {
        let malicious_prompt =
            "排查问题，服务器密码是 password='Secret123!'，API key 是 sk-live-abcdef1234567890";
        let cleaned = ProviderDispatcher::sanitize_prompt(malicious_prompt);

        assert!(!cleaned.contains("Secret123!"));
        assert!(!cleaned.contains("sk-live-abcdef1234567890"));
        assert!(cleaned.contains("[REDACTED_SECRET]"));
    }

    #[test]
    fn test_deepseek_adapter_request_and_response_parsing() {
        let adapter = OpenAiAdapter::new_deepseek();
        let req = ProviderRequest {
            prompt: "系统 502 错误排障".to_string(),
            model: "deepseek-chat".to_string(),
            system_prompt: None,
            temperature: 0.3,
            max_tokens: 1024,
            stream: false,
        };

        let body = adapter.build_request_body(&req).expect("build body");
        assert!(body.contains("deepseek-chat"));
        assert!(body.contains("系统 502 错误排障"));

        let mock_response = serde_json::json!({
            "model": "deepseek-chat",
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "建议检查 app 服务状态与端口 3000"
                    },
                    "finish_reason": "stop"
                }
            ],
            "usage": {
                "total_tokens": 128
            }
        })
        .to_string();

        let parsed = adapter
            .parse_response_body(&mock_response)
            .expect("parse response");
        assert_eq!(parsed.content, "建议检查 app 服务状态与端口 3000");
        assert_eq!(parsed.usage_tokens, Some(128));
        assert_eq!(parsed.finish_reason, Some("stop".to_string()));
    }

    #[test]
    fn test_anthropic_adapter_request_and_response_parsing() {
        let adapter = AnthropicAdapter;
        let req = ProviderRequest {
            prompt: "排查日志".to_string(),
            model: "claude-3-5-sonnet-20241022".to_string(),
            system_prompt: None,
            temperature: 0.2,
            max_tokens: 2048,
            stream: false,
        };

        let body = adapter.build_request_body(&req).expect("build body");
        assert!(body.contains("claude-3-5-sonnet"));

        let mock_resp = serde_json::json!({
            "model": "claude-3-5-sonnet-20241022",
            "content": [
                { "text": "分析结果：Nginx 正常，应用未启动" }
            ],
            "stop_reason": "end_turn",
            "usage": { "output_tokens": 64 }
        })
        .to_string();

        let parsed = adapter
            .parse_response_body(&mock_resp)
            .expect("parse anthropic");
        assert_eq!(parsed.content, "分析结果：Nginx 正常，应用未启动");
        assert_eq!(parsed.usage_tokens, Some(64));
    }

    #[test]
    fn test_anthropic_adapter_sse_parsing() {
        let adapter = AnthropicAdapter;
        let line = "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Diagnosis: ok\"}}";
        let parsed = adapter.parse_stream_line(line).unwrap();
        assert_eq!(parsed, Some("Diagnosis: ok".to_string()));
    }

    #[test]
    fn test_gemini_adapter_sse_parsing() {
        let adapter = GeminiAdapter;
        let line = "data: {\"candidates\": [{\"content\": {\"parts\": [{\"text\": \"Gemini Response\"}]}}]}";
        let parsed = adapter.parse_stream_line(line).unwrap();
        assert_eq!(parsed, Some("Gemini Response".to_string()));
    }

    #[test]
    fn test_openai_adapter_sse_parsing() {
        let adapter = OpenAiAdapter::new_openai();
        let line = "data: {\"choices\": [{\"delta\": {\"content\": \"Hello world\"}}]}";
        let parsed = adapter.parse_stream_line(line).unwrap();
        assert_eq!(parsed, Some("Hello world".to_string()));

        let done_line = "data: [DONE]";
        assert_eq!(adapter.parse_stream_line(done_line).unwrap(), None);

        let reasoning_line =
            "data: {\"choices\": [{\"delta\": {\"reasoning_content\": \"Thinking process\"}}]}";
        assert_eq!(
            adapter.parse_stream_line(reasoning_line).unwrap(),
            Some("Thinking process".to_string())
        );
    }

    #[tokio::test]
    async fn test_unconfigured_key_testing_fails_closed() {
        let res = ProviderDispatcher::test_provider_connection(
            "https://api.openai.com/v1",
            "openai",
            None,
            5,
        )
        .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("未配置 API 访问密钥"));
    }

    #[tokio::test]
    async fn test_unknown_provider_dispatch_fails_closed() {
        let res = ProviderDispatcher::test_provider_connection(
            "https://evil.com/v1",
            "unknown-provider",
            Some("key"),
            5,
        )
        .await;
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("不支持的 AI 提供商"));
    }

    #[tokio::test]
    async fn test_origin_pinning_rejects_loopback_for_builtins() {
        let sink = MockAiEventSink::new();
        let (_tx, mut rx) = tokio::sync::watch::channel(false);

        // Anthropic must reject loopback
        let res_ant = ProviderDispatcher::stream_chat_completion(
            "http://127.0.0.1:8080",
            "anthropic",
            "claude-3-5-sonnet-20241022",
            Some("ant-key"),
            "test",
            5,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-ant",
            "conv-ant",
            &mut rx,
        )
        .await;
        assert!(res_ant.is_err());
        assert!(res_ant.unwrap_err().contains("安全策略拒绝"));

        // Gemini must reject loopback
        let res_gem = ProviderDispatcher::stream_chat_completion(
            "http://127.0.0.1:8080",
            "gemini",
            "gemini-1.5-pro",
            Some("gem-key"),
            "test",
            5,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-gem",
            "conv-gem",
            &mut rx,
        )
        .await;
        assert!(res_gem.is_err());
        assert!(res_gem.unwrap_err().contains("安全策略拒绝"));

        // OpenAI must reject loopback
        let res_oa = ProviderDispatcher::stream_chat_completion(
            "http://127.0.0.1:8080",
            "openai",
            "gpt-4o",
            Some("sk-test"),
            "test",
            5,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-oa",
            "conv-oa",
            &mut rx,
        )
        .await;
        assert!(res_oa.is_err());
        assert!(res_oa.unwrap_err().contains("安全策略拒绝"));

        // DeepSeek must reject loopback
        let res_ds = ProviderDispatcher::stream_chat_completion(
            "http://127.0.0.1:8080",
            "deepseek",
            "deepseek-chat",
            Some("sk-test"),
            "test",
            5,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-ds",
            "conv-ds",
            &mut rx,
        )
        .await;
        assert!(res_ds.is_err());
        assert!(res_ds.unwrap_err().contains("安全策略拒绝"));
    }

    #[tokio::test]
    async fn test_local_http_mock_ollama_ndjson_streaming() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = socket.read(&mut buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]);
            assert!(req_str.contains("/api/chat"));

            let response_body = "{\"model\":\"llama3\",\"message\":{\"role\":\"assistant\",\"content\":\"Local \"},\"done\":false}\n{\"model\":\"llama3\",\"message\":{\"role\":\"assistant\",\"content\":\"Ollama\"},\"done\":true}\n";
            let http_response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(http_response.as_bytes()).await.unwrap();
        });

        let sink = MockAiEventSink::new();
        let (_tx, mut rx) = tokio::sync::watch::channel(false);

        let result = ProviderDispatcher::stream_chat_completion(
            &base_url,
            "ollama",
            "llama3",
            None,
            "ping",
            10,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-ollama-01",
            "conv-01",
            &mut rx,
        )
        .await
        .unwrap_or_else(|e| panic!("ollama ndjson stream failed: {e}"));

        assert_eq!(result, "Local Ollama");

        let tokens = sink.get_tokens();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].delta, "Local ");
        assert_eq!(tokens[0].sequence, 0);
        assert_eq!(tokens[1].delta, "Ollama");
        assert_eq!(tokens[1].sequence, 1);

        let states = sink.get_states();
        assert_eq!(states.last().unwrap().state, "completed");
    }

    #[tokio::test]
    async fn test_connection_test_auth_failure_401() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let response_body = "{\"error\":{\"message\":\"Invalid credentials\"}}";
            let http_response = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(http_response.as_bytes()).await.unwrap();
        });

        let res = ProviderDispatcher::test_provider_connection(&base_url, "ollama", None, 5).await;

        assert!(res.is_err());
        let err_text = res.unwrap_err();
        assert!(err_text.contains("身份认证失败 (HTTP 401)"));
    }

    #[tokio::test]
    async fn test_connection_test_rate_limit_429() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let response_body = "{\"error\":{\"message\":\"Rate limit exceeded\"}}";
            let http_response = format!(
                "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(http_response.as_bytes()).await.unwrap();
        });

        let res = ProviderDispatcher::test_provider_connection(&base_url, "ollama", None, 5).await;

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("429"));
    }

    #[tokio::test]
    async fn test_connection_test_success_200() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let response_body = "{\"models\": [{\"name\": \"llama3\"}]}";
            let http_response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(http_response.as_bytes()).await.unwrap();
        });

        let outcome = ProviderDispatcher::test_provider_connection(&base_url, "ollama", None, 5)
            .await
            .unwrap();

        assert!(outcome.success);
        assert!(outcome.message.contains("成功连通"));
    }

    #[tokio::test]
    async fn test_connection_test_server_error_500() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let response_body = "{\"error\": \"internal error\"}";
            let http_response = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(http_response.as_bytes()).await.unwrap();
        });

        let res = ProviderDispatcher::test_provider_connection(&base_url, "ollama", None, 5).await;

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("服务端报错 (HTTP 500)"));
    }

    #[tokio::test]
    async fn test_streaming_cancellation_emits_cancelled_terminal_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let chunk1 = "{\"model\":\"llama3\",\"message\":{\"role\":\"assistant\",\"content\":\"First chunk\"},\"done\":false}\n";
            let http_head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
            socket.write_all(http_head.as_bytes()).await.unwrap();
            let chunk_data = format!("{:X}\r\n{}\r\n", chunk1.len(), chunk1);
            socket.write_all(chunk_data.as_bytes()).await.unwrap();

            tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
            let chunk2 = "{\"model\":\"llama3\",\"message\":{\"role\":\"assistant\",\"content\":\"Second chunk\"},\"done\":false}\n";
            let chunk_data2 = format!("{:X}\r\n{}\r\n", chunk2.len(), chunk2);
            let _ = socket.write_all(chunk_data2.as_bytes()).await;
        });

        let sink = MockAiEventSink::new();
        let (tx, mut rx) = tokio::sync::watch::channel(false);

        tx.send(true).unwrap();

        let _ = ProviderDispatcher::stream_chat_completion(
            &base_url,
            "ollama",
            "llama3",
            None,
            "hello",
            5,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-cancel-test",
            "conv-cancel-test",
            &mut rx,
        )
        .await;

        let states = sink.get_states();
        assert!(states.iter().any(|s| s.state == "cancelled"));
    }

    #[tokio::test]
    async fn test_streaming_oversized_delta_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let huge_delta = "A".repeat(17000);
            let response_body = format!(
                "{{\"model\":\"llama3\",\"message\":{{\"role\":\"assistant\",\"content\":\"{}\"}},\"done\":false}}\n",
                huge_delta
            );
            let http_response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            socket.write_all(http_response.as_bytes()).await.unwrap();
        });

        let sink = MockAiEventSink::new();
        let (_tx, mut rx) = tokio::sync::watch::channel(false);

        let res = ProviderDispatcher::stream_chat_completion(
            &base_url,
            "ollama",
            "llama3",
            None,
            "huge delta",
            5,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-huge-delta",
            "conv-huge-delta",
            &mut rx,
        )
        .await;

        assert!(res.is_err());
        let err = res.unwrap_err();
        assert!(err.contains("16 KB 上限"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn test_streaming_newline_free_oversized_buffer_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            // Send 35 KB with NO newline characters
            let huge_chunk = "X".repeat(35 * 1024);
            let http_head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
            socket.write_all(http_head.as_bytes()).await.unwrap();
            let chunk_data = format!("{:X}\r\n{}\r\n", huge_chunk.len(), huge_chunk);
            socket.write_all(chunk_data.as_bytes()).await.unwrap();
        });

        let sink = MockAiEventSink::new();
        let (_tx, mut rx) = tokio::sync::watch::channel(false);

        let res = ProviderDispatcher::stream_chat_completion(
            &base_url,
            "ollama",
            "llama3",
            None,
            "test",
            5,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-newline-free",
            "conv-newline-free",
            &mut rx,
        )
        .await;

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("安全上限"));
        assert_eq!(sink.get_tokens().len(), 0);
    }

    #[tokio::test]
    async fn test_streaming_oversized_trailing_data_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let first_chunk = "{\"model\":\"llama3\",\"message\":{\"role\":\"assistant\",\"content\":\"Start \"},\"done\":false}\n";
            let http_head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
            socket.write_all(http_head.as_bytes()).await.unwrap();
            let chunk_data1 = format!("{:X}\r\n{}\r\n", first_chunk.len(), first_chunk);
            socket.write_all(chunk_data1.as_bytes()).await.unwrap();

            // Trailing oversized delta (> 16 KB) without trailing newline
            let huge_text = "A".repeat(17 * 1024);
            let trailing = format!("{{\"model\":\"llama3\",\"message\":{{\"role\":\"assistant\",\"content\":\"{}\"}},\"done\":true}}", huge_text);
            let chunk_data2 = format!("{:X}\r\n{}\r\n0\r\n\r\n", trailing.len(), trailing);
            socket.write_all(chunk_data2.as_bytes()).await.unwrap();
        });

        let sink = MockAiEventSink::new();
        let (_tx, mut rx) = tokio::sync::watch::channel(false);

        let res = ProviderDispatcher::stream_chat_completion(
            &base_url,
            "ollama",
            "llama3",
            None,
            "test",
            5,
            &crate::settings::model::GenerationParams::default(),
            &sink,
            "req-trailing-oversized",
            "conv-trailing-oversized",
            &mut rx,
        )
        .await;

        assert!(res.is_err());
        let err = res.unwrap_err();
        assert!(err.contains("16 KB 上限"), "unexpected error: {err}");
        let tokens = sink.get_tokens();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].delta, "Start ");
    }

    #[test]
    fn test_adapter_model_injection_rejected() {
        let adapter = GeminiAdapter;
        assert!(adapter
            .build_chat_endpoint("https://generativelanguage.googleapis.com", "../injected")
            .is_err());
        assert!(adapter
            .build_chat_endpoint(
                "https://generativelanguage.googleapis.com",
                "gemini?param=inject"
            )
            .is_err());
        assert!(adapter
            .build_chat_endpoint("https://generativelanguage.googleapis.com", "gemini#frag")
            .is_err());

        let openai = OpenAiAdapter::new_openai();
        assert!(openai
            .build_chat_endpoint("https://api.openai.com/v1", "../bad")
            .is_err());

        let anthropic = AnthropicAdapter;
        assert!(anthropic
            .build_chat_endpoint("https://api.anthropic.com/v1", "claude?param=1")
            .is_err());

        let ollama = OllamaAdapter;
        assert!(ollama
            .build_chat_endpoint("http://localhost:11434", "../../root")
            .is_err());
    }

    #[test]
    fn test_adapter_url_construction_path_query_apis() {
        // OpenAI
        let openai = OpenAiAdapter::new_openai();
        let chat_url = openai
            .build_chat_endpoint("https://api.openai.com/v1", "gpt-4o")
            .unwrap();
        assert_eq!(chat_url, "https://api.openai.com/v1/chat/completions");
        let test_url = openai
            .build_test_endpoint("https://api.openai.com/v1")
            .unwrap();
        assert_eq!(test_url, "https://api.openai.com/v1/models");

        // DeepSeek
        let deepseek = OpenAiAdapter::new_deepseek();
        let ds_chat = deepseek
            .build_chat_endpoint("https://api.deepseek.com", "deepseek-chat")
            .unwrap();
        assert_eq!(ds_chat, "https://api.deepseek.com/chat/completions");
        let ds_test = deepseek
            .build_test_endpoint("https://api.deepseek.com")
            .unwrap();
        assert_eq!(ds_test, "https://api.deepseek.com/models");

        // Qwen
        let qwen = OpenAiAdapter::new_qwen();
        let qwen_chat = qwen
            .build_chat_endpoint(
                "https://dashscope.aliyuncs.com/compatible-mode/v1",
                "qwen-plus",
            )
            .unwrap();
        assert_eq!(
            qwen_chat,
            "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions"
        );
        let qwen_test = qwen
            .build_test_endpoint("https://dashscope.aliyuncs.com/compatible-mode/v1")
            .unwrap();
        assert_eq!(
            qwen_test,
            "https://dashscope.aliyuncs.com/compatible-mode/v1/models"
        );

        // Zhipu
        let zhipu = OpenAiAdapter::new_zhipu();
        let zhipu_chat = zhipu
            .build_chat_endpoint("https://open.bigmodel.cn/api/paas/v4", "glm-4")
            .unwrap();
        assert_eq!(
            zhipu_chat,
            "https://open.bigmodel.cn/api/paas/v4/chat/completions"
        );
        let zhipu_test = zhipu
            .build_test_endpoint("https://open.bigmodel.cn/api/paas/v4")
            .unwrap();
        assert_eq!(zhipu_test, "https://open.bigmodel.cn/api/paas/v4/models");

        // Kimi
        let kimi = OpenAiAdapter::new_kimi();
        let kimi_chat = kimi
            .build_chat_endpoint("https://api.moonshot.cn/v1", "moonshot-v1-8k")
            .unwrap();
        assert_eq!(kimi_chat, "https://api.moonshot.cn/v1/chat/completions");
        let kimi_test = kimi
            .build_test_endpoint("https://api.moonshot.cn/v1")
            .unwrap();
        assert_eq!(kimi_test, "https://api.moonshot.cn/v1/models");

        // Anthropic
        let anthropic = AnthropicAdapter;
        let ant_chat = anthropic
            .build_chat_endpoint("https://api.anthropic.com/v1", "claude-3-5-sonnet-20241022")
            .unwrap();
        assert_eq!(ant_chat, "https://api.anthropic.com/v1/messages");
        let ant_test = anthropic
            .build_test_endpoint("https://api.anthropic.com/v1")
            .unwrap();
        assert_eq!(ant_test, "https://api.anthropic.com/v1/models");

        // Gemini
        let gemini = GeminiAdapter;
        let gem_chat = gemini
            .build_chat_endpoint(
                "https://generativelanguage.googleapis.com/v1beta",
                "gemini-1.5-pro",
            )
            .unwrap();
        assert_eq!(gem_chat, "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-pro:streamGenerateContent?alt=sse");
        let gem_test = gemini
            .build_test_endpoint("https://generativelanguage.googleapis.com/v1beta")
            .unwrap();
        assert_eq!(
            gem_test,
            "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1"
        );

        // Ollama
        let ollama = OllamaAdapter;
        let ol_chat = ollama
            .build_chat_endpoint("http://localhost:11434", "llama3")
            .unwrap();
        assert_eq!(ol_chat, "http://localhost:11434/api/chat");
        let ol_test = ollama
            .build_test_endpoint("http://localhost:11434")
            .unwrap();
        assert_eq!(ol_test, "http://localhost:11434/api/tags");

        // Reject duplicate operation endpoints passed as base URL
        assert!(openai
            .build_chat_endpoint("https://api.openai.com/v1/chat/completions", "gpt-4o")
            .is_err());
        assert!(openai
            .build_test_endpoint("https://api.openai.com/v1/models")
            .is_err());
        assert!(anthropic
            .build_chat_endpoint("https://api.anthropic.com/v1/messages", "claude")
            .is_err());
        assert!(ollama
            .build_chat_endpoint("http://localhost:11434/api/chat", "llama3")
            .is_err());
        assert!(ollama
            .build_test_endpoint("http://localhost:11434/api/tags")
            .is_err());
    }

    #[test]
    fn test_base_path_registry_exact_matches_and_alternate_roots_fail_before_network() {
        // 1. Prove every accepted base produces the exact intended chat and test URL
        let cases = [
            // DeepSeek: "" and "/v1"
            ("deepseek", "https://api.deepseek.com", "deepseek-chat", "https://api.deepseek.com/chat/completions", "https://api.deepseek.com/models"),
            ("deepseek", "https://api.deepseek.com/v1", "deepseek-chat", "https://api.deepseek.com/v1/chat/completions", "https://api.deepseek.com/v1/models"),
            // OpenAI: "/v1" only
            ("openai", "https://api.openai.com/v1", "gpt-4o", "https://api.openai.com/v1/chat/completions", "https://api.openai.com/v1/models"),
            // Anthropic: "" and "/v1"
            ("anthropic", "https://api.anthropic.com", "claude-3-5-sonnet-20241022", "https://api.anthropic.com/v1/messages", "https://api.anthropic.com/v1/models"),
            ("anthropic", "https://api.anthropic.com/v1", "claude-3-5-sonnet-20241022", "https://api.anthropic.com/v1/messages", "https://api.anthropic.com/v1/models"),
            // Gemini: "", "/v1beta", and "/v1"
            ("gemini", "https://generativelanguage.googleapis.com", "gemini-1.5-pro", "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-pro:streamGenerateContent?alt=sse", "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1"),
            ("gemini", "https://generativelanguage.googleapis.com/v1beta", "gemini-1.5-pro", "https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-pro:streamGenerateContent?alt=sse", "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1"),
            ("gemini", "https://generativelanguage.googleapis.com/v1", "gemini-1.5-pro", "https://generativelanguage.googleapis.com/v1/models/gemini-1.5-pro:streamGenerateContent?alt=sse", "https://generativelanguage.googleapis.com/v1/models?pageSize=1"),
            // Qwen: "/compatible-mode/v1" only
            ("qwen", "https://dashscope.aliyuncs.com/compatible-mode/v1", "qwen-plus", "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions", "https://dashscope.aliyuncs.com/compatible-mode/v1/models"),
            // Zhipu: "/api/paas/v4" only
            ("zhipu", "https://open.bigmodel.cn/api/paas/v4", "glm-4", "https://open.bigmodel.cn/api/paas/v4/chat/completions", "https://open.bigmodel.cn/api/paas/v4/models"),
            // Kimi: "/v1" only
            ("kimi", "https://api.moonshot.cn/v1", "moonshot-v1-8k", "https://api.moonshot.cn/v1/chat/completions", "https://api.moonshot.cn/v1/models"),
            // Ollama: root "" only (tested on localhost, 127.0.0.1, and [::1])
            ("ollama", "http://localhost:11434", "llama3", "http://localhost:11434/api/chat", "http://localhost:11434/api/tags"),
            ("ollama", "http://127.0.0.1:11434", "llama3", "http://127.0.0.1:11434/api/chat", "http://127.0.0.1:11434/api/tags"),
            ("ollama", "http://[::1]:11434", "llama3", "http://[::1]:11434/api/chat", "http://[::1]:11434/api/tags"),
        ];

        for (provider_id, base_url, model, expected_chat, expected_test) in cases {
            let (canonical_url, _canonical_id) =
                validate_and_canonicalize_endpoint(provider_id, "", base_url).unwrap_or_else(|e| {
                    panic!("valid endpoint must pass for {}: {}", provider_id, e)
                });
            let adapter = ProviderDispatcher::get_adapter(provider_id).unwrap();
            let chat_url = adapter
                .build_chat_endpoint(canonical_url.as_str(), model)
                .unwrap();
            assert_eq!(
                chat_url, expected_chat,
                "chat endpoint mismatch for {}",
                provider_id
            );
            let test_url = adapter.build_test_endpoint(canonical_url.as_str()).unwrap();
            assert_eq!(
                test_url, expected_test,
                "test endpoint mismatch for {}",
                provider_id
            );
        }

        // 2. Prove every alternate/root form not listed fails before network activity
        let rejected_cases = [
            // DeepSeek alternate
            ("deepseek", "https://api.deepseek.com/v2"),
            // OpenAI alternate/root
            ("openai", "https://api.openai.com"),
            ("openai", "https://api.openai.com/"),
            ("openai", "https://api.openai.com/v2"),
            // Anthropic alternate
            ("anthropic", "https://api.anthropic.com/v2"),
            // Gemini alternate
            ("gemini", "https://generativelanguage.googleapis.com/v2"),
            (
                "gemini",
                "https://generativelanguage.googleapis.com/v1beta/models",
            ),
            // Qwen root or alternate
            ("qwen", "https://dashscope.aliyuncs.com"),
            ("qwen", "https://dashscope.aliyuncs.com/"),
            ("qwen", "https://dashscope.aliyuncs.com/v1"),
            // Zhipu root or alternate
            ("zhipu", "https://open.bigmodel.cn"),
            ("zhipu", "https://open.bigmodel.cn/"),
            ("zhipu", "https://open.bigmodel.cn/v1"),
            ("zhipu", "https://open.bigmodel.cn/api/paas"),
            // Kimi root or alternate
            ("kimi", "https://api.moonshot.cn"),
            ("kimi", "https://api.moonshot.cn/"),
            ("kimi", "https://api.moonshot.cn/v2"),
            // Ollama alternate path
            ("ollama", "http://localhost:11434/v1"),
            ("ollama", "http://localhost:11434/api"),
            ("ollama", "http://127.0.0.1:11434/v1"),
            ("ollama", "http://[::1]:11434/v1"),
        ];

        for (provider_id, base_url) in rejected_cases {
            let res = validate_and_canonicalize_endpoint(provider_id, "", base_url);
            assert!(
                res.is_err(),
                "alternate form `{}` for provider `{}` must fail before network activity",
                base_url,
                provider_id
            );
            let err = res.unwrap_err();
            assert!(
                err.contains("基础路径规范") || err.contains("安全策略拒绝"),
                "error message must explain rejection: {}",
                err
            );
        }
    }

    #[tokio::test]
    async fn test_concurrent_requests_independent_routing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);

        tokio::spawn(async move {
            loop {
                if let Ok((mut socket, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = socket.read(&mut buf).await.unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);

                        let tag = if req_str.contains("prompt_a") {
                            "Response_A"
                        } else {
                            "Response_B"
                        };

                        let response_body = format!("{{\"model\":\"llama3\",\"message\":{{\"role\":\"assistant\",\"content\":\"{}\"}},\"done\":true}}\n", tag);
                        let http_response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n{}",
                            response_body.len(),
                            response_body
                        );
                        let _ = socket.write_all(http_response.as_bytes()).await;
                    });
                }
            }
        });

        let sink_a = MockAiEventSink::new();
        let sink_b = MockAiEventSink::new();

        let (_tx_a, mut rx_a) = tokio::sync::watch::channel(false);
        let (_tx_b, mut rx_b) = tokio::sync::watch::channel(false);

        let url_a = base_url.clone();
        let url_b = base_url.clone();

        // Bound outside the join: `tokio::join!` holds both futures, so a temporary
        // borrowed inline would be dropped while still in use.
        let params = crate::settings::model::GenerationParams::default();
        let (res_a, res_b) = tokio::join!(
            ProviderDispatcher::stream_chat_completion(
                &url_a, "ollama", "llama3", None, "prompt_a", 5, &params, &sink_a, "req-A",
                "conv-A", &mut rx_a,
            ),
            ProviderDispatcher::stream_chat_completion(
                &url_b, "ollama", "llama3", None, "prompt_b", 5, &params, &sink_b, "req-B",
                "conv-B", &mut rx_b,
            ),
        );

        assert_eq!(res_a.unwrap(), "Response_A");
        assert_eq!(res_b.unwrap(), "Response_B");

        let tokens_a = sink_a.get_tokens();
        assert_eq!(tokens_a.len(), 1);
        assert_eq!(tokens_a[0].request_id, "req-A");
        assert_eq!(tokens_a[0].delta, "Response_A");

        let tokens_b = sink_b.get_tokens();
        assert_eq!(tokens_b.len(), 1);
        assert_eq!(tokens_b[0].request_id, "req-B");
        assert_eq!(tokens_b[0].delta, "Response_B");
    }
}
