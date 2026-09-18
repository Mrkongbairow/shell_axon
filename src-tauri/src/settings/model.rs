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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
/// Unknown fields are rejected rather than ignored.
///
/// These files are written only by this application, so an unexpected field means
/// the file is corrupt, hand-edited, or from an incompatible build. Silently
/// dropping it would hide the mismatch; the schema version check already rejects
/// files from a newer build, so failing closed here is consistent.
#[serde(deny_unknown_fields)]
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
    /// Generation parameters. Defaulted so a config written before this field
    /// existed still loads.
    #[serde(default)]
    pub generation: GenerationParams,
}

/// Bounds for generation parameters.
///
/// These are re-checked in Rust. An input control is a convenience, not a boundary:
/// a value outside these ranges would otherwise reach the provider and be rejected
/// there, or worse, be accepted with unintended effect.
pub const TEMPERATURE_MIN: f32 = 0.0;
pub const TEMPERATURE_MAX: f32 = 2.0;
pub const MAX_TOKENS_MIN: u32 = 1;
pub const MAX_TOKENS_MAX: u32 = 128_000;
pub const MAX_RETRIES_MAX: u8 = 5;

/// How a request to a provider is shaped.
///
/// Kept separate from the transport settings so a change to, say, temperature cannot
/// accidentally touch the endpoint or the timeout.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenerationParams {
    #[serde(default = "default_temperature")]
    pub temperature: f32,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
    /// Whether to request a streaming response. Disabling it is supported but makes
    /// long answers arrive all at once.
    #[serde(default = "default_true")]
    pub stream: bool,
    /// Retries after a transport failure. Zero means a single attempt.
    #[serde(default)]
    pub max_retries: u8,
}

fn default_temperature() -> f32 {
    0.3
}

fn default_max_tokens() -> u32 {
    2048
}

fn default_true() -> bool {
    true
}

impl Default for GenerationParams {
    fn default() -> Self {
        Self {
            temperature: default_temperature(),
            max_tokens: default_max_tokens(),
            stream: true,
            max_retries: 0,
        }
    }
}

impl GenerationParams {
    /// Rejects out-of-range values.
    ///
    /// A NaN temperature is rejected explicitly: it compares false against every
    /// bound, so a naive range check would let it through and it would then be
    /// serialised into the request body as `null`.
    pub fn validate(&self) -> Result<(), String> {
        if !self.temperature.is_finite() {
            return Err("temperature 必须是有限数值".to_string());
        }
        if self.temperature < TEMPERATURE_MIN || self.temperature > TEMPERATURE_MAX {
            return Err(format!(
                "temperature 必须在 {}~{} 之间，收到 {}",
                TEMPERATURE_MIN, TEMPERATURE_MAX, self.temperature
            ));
        }
        if self.max_tokens < MAX_TOKENS_MIN || self.max_tokens > MAX_TOKENS_MAX {
            return Err(format!(
                "maxTokens 必须在 {}~{} 之间，收到 {}",
                MAX_TOKENS_MIN, MAX_TOKENS_MAX, self.max_tokens
            ));
        }
        if self.max_retries > MAX_RETRIES_MAX {
            return Err(format!(
                "maxRetries 必须在 0~{} 之间，收到 {}",
                MAX_RETRIES_MAX, self.max_retries
            ));
        }
        Ok(())
    }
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

        // Generation parameters are re-validated here, not only in the UI.
        self.generation.validate()?;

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
/// Unknown fields are rejected rather than ignored.
///
/// These files are written only by this application, so an unexpected field means
/// the file is corrupt, hand-edited, or from an incompatible build. Silently
/// dropping it would hide the mismatch; the schema version check already rejects
/// files from a newer build, so failing closed here is consistent.
#[serde(deny_unknown_fields)]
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

#[cfg(test)]
mod generation_param_tests {
    use super::*;

    #[test]
    fn defaults_are_within_range() {
        let params = GenerationParams::default();
        assert!(params.validate().is_ok());
        assert!(params.stream, "streaming is the default");
        assert_eq!(params.max_retries, 0, "no retry unless asked for");
    }

    #[test]
    fn out_of_range_values_are_rejected() {
        let base = GenerationParams::default();

        for temperature in [-0.1_f32, 2.1, 100.0] {
            let params = GenerationParams {
                temperature,
                ..base.clone()
            };
            assert!(
                params.validate().is_err(),
                "temperature {temperature} must be rejected"
            );
        }

        for max_tokens in [0_u32, MAX_TOKENS_MAX + 1, u32::MAX] {
            let params = GenerationParams {
                max_tokens,
                ..base.clone()
            };
            assert!(
                params.validate().is_err(),
                "maxTokens {max_tokens} must be rejected"
            );
        }

        let params = GenerationParams {
            max_retries: MAX_RETRIES_MAX + 1,
            ..base.clone()
        };
        assert!(params.validate().is_err());
    }

    /// NaN and infinity compare false against every bound, so a naive range check
    /// would let them through and they would serialise into the request body as
    /// `null`.
    #[test]
    fn non_finite_temperature_is_rejected() {
        for temperature in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let params = GenerationParams {
                temperature,
                ..GenerationParams::default()
            };
            assert!(
                params.validate().is_err(),
                "temperature {temperature} must be rejected"
            );
        }
    }

    #[test]
    fn boundary_values_are_accepted() {
        for temperature in [TEMPERATURE_MIN, TEMPERATURE_MAX] {
            let params = GenerationParams {
                temperature,
                ..GenerationParams::default()
            };
            assert!(params.validate().is_ok(), "{temperature} is in range");
        }

        for max_tokens in [MAX_TOKENS_MIN, MAX_TOKENS_MAX] {
            let params = GenerationParams {
                max_tokens,
                ..GenerationParams::default()
            };
            assert!(params.validate().is_ok(), "{max_tokens} is in range");
        }

        let params = GenerationParams {
            max_retries: MAX_RETRIES_MAX,
            ..GenerationParams::default()
        };
        assert!(params.validate().is_ok());
    }

    /// A config written before the field existed must still load, and must pick up
    /// the defaults rather than failing.
    #[test]
    fn a_config_without_generation_params_still_loads() {
        let legacy = r#"{
            "id": "deepseek",
            "name": "DeepSeek",
            "protocol": "DeepSeek 官方",
            "base_url": "https://api.deepseek.com",
            "model": "deepseek-chat",
            "has_api_key": false,
            "masked_key": "",
            "status": "unconfigured",
            "timeout_secs": 30,
            "is_default": true
        }"#;

        let parsed: AiProviderConfig =
            serde_json::from_str(legacy).expect("legacy config must still parse");
        assert_eq!(parsed.generation, GenerationParams::default());
        assert!(parsed.validate().is_ok());
    }

    /// An unknown field inside the generation block is rejected rather than ignored.
    #[test]
    fn unknown_generation_fields_are_rejected() {
        let raw =
            r#"{"temperature":0.5,"maxTokens":1024,"stream":true,"maxRetries":0,"surprise":1}"#;
        assert!(serde_json::from_str::<GenerationParams>(raw).is_err());
    }
}
