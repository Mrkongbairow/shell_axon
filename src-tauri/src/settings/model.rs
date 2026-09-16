//! Settings and AI provider models.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderStatus {
    Unconfigured,
    Ready,
    Testing,
    Error,
    Connected,
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiProviderConfig {
    pub id: String,
    pub name: String,
    pub protocol: String,
    #[serde(alias = "baseUrl")]
    pub base_url: String,
    pub model: String,
    #[serde(alias = "hasApiKey")]
    pub has_api_key: bool,
    #[serde(alias = "maskedKey", alias = "keyMasked")]
    pub masked_key: String,
    pub status: ProviderStatus,
    #[serde(alias = "timeoutSecs")]
    pub timeout_secs: u32,
    #[serde(alias = "isDefault")]
    pub is_default: bool,
}

impl AiProviderConfig {
    pub fn validate(&self) -> Result<(), String> {
        let trimmed_id = self.id.trim();
        if trimmed_id.is_empty() {
            return Err("提供商 ID 不能为空".to_string());
        }
        crate::assistant::policy::validate_provider_id(trimmed_id)?;
        let auth = crate::assistant::policy::AuthoritativeProvider::from_id(trimmed_id)?;
        if self.protocol.trim() != auth.default_protocol() {
            return Err(format!(
                "安全策略拒绝: 提供商「{}」的协议必须为权威默认值「{}」，收到「{}」",
                auth.display_name(),
                auth.default_protocol(),
                self.protocol
            ));
        }

        if self.name.trim().is_empty() {
            return Err("提供商名称不能为空".to_string());
        }
        if self.name.len() > 64 {
            return Err("提供商名称不能超过 64 个字符".to_string());
        }

        let url = self.base_url.trim();
        if url.is_empty() {
            return Err("API 端点地址不能为空".to_string());
        }
        if url.len() > 255 {
            return Err("端点地址不能超过 255 个字符".to_string());
        }

        // Validate model identifier against path injection
        crate::assistant::policy::validate_model_id(&self.model)?;

        if self.timeout_secs == 0 || self.timeout_secs > 300 {
            return Err("超时时间必须在 1~300 秒之间".to_string());
        }

        // Validate endpoint against security policy and origin pinning
        let _ = crate::assistant::policy::validate_and_canonicalize_endpoint(
            &self.id,
            &self.protocol,
            &self.base_url,
        )?;

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    /// Non-authoritative legacy setting kept for persistence compatibility.
    /// Security policy and execution mode are governed authoritatively by the native SecurityBroker
    /// and must NOT be used for security decisions or execution controls.
    #[serde(alias = "executionMode")]
    pub execution_mode: String,
    #[serde(alias = "defaultAiProviderId")]
    pub default_ai_provider_id: Option<String>,
    #[serde(alias = "terminalFontSize")]
    pub terminal_font_size: u32,
    #[serde(alias = "terminalScrollbackLines")]
    pub terminal_scrollback_lines: usize,
    #[serde(alias = "autoRedactContext")]
    pub auto_redact_context: bool,
    #[serde(alias = "maxContextBytes")]
    pub max_context_bytes: usize,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            execution_mode: "SuggestOnly".to_string(),
            default_ai_provider_id: Some("deepseek".to_string()),
            terminal_font_size: 13,
            terminal_scrollback_lines: 1000,
            auto_redact_context: true,
            max_context_bytes: 32768,
        }
    }
}
