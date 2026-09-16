//! Authoritative AI provider endpoint security policy, origin pinning,
//! canonical identity validation, and model/provider identifier validation.
//!
//! Enforces:
//! 1. Closed authoritative provider registry (no untrusted custom/arbitrary remote endpoints).
//! 2. Authoritative canonical identity for every provider endpoint (strictly version-bound).
//! 3. Pinning built-in credential-bearing providers to official HTTPS origins and exact canonical base paths.
//! 4. Strict rejection of lookalike prefixes, operation paths as base URLs, userinfo, URL fragments, query parameters, and scheme downgrade.
//! 5. Ollama restricted strictly to explicit loopback (localhost, 127.0.0.1, [::1]).
//! 6. Rejection of 0.0.0.0, unspecified, link-local, private/LAN, multicast, and cloud metadata addresses.
//! 7. Strict validation of provider IDs, model IDs, and API keys.

use reqwest::Url;
use serde::{Deserialize, Serialize};

pub const DEFAULT_HTTPS_PORT: u16 = 443;
pub const DEFAULT_HTTP_PORT: u16 = 80;

pub const OFFICIAL_OPENAI_HOST: &str = "api.openai.com";
pub const OFFICIAL_DEEPSEEK_HOST: &str = "api.deepseek.com";
pub const OFFICIAL_ANTHROPIC_HOST: &str = "api.anthropic.com";
pub const OFFICIAL_GEMINI_HOST: &str = "generativelanguage.googleapis.com";
pub const OFFICIAL_QWEN_HOST: &str = "dashscope.aliyuncs.com";
pub const OFFICIAL_ZHIPU_HOST: &str = "open.bigmodel.cn";
pub const OFFICIAL_KIMI_HOST: &str = "api.moonshot.cn";

pub const MAX_API_KEY_LENGTH: usize = 512;

/// Authoritative closed enumeration of supported built-in AI providers.
///
/// Disallows arbitrary/custom remote endpoints to prevent native-network/SSRF primitives,
/// DNS rebinding attacks, and credential redirection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthoritativeProvider {
    DeepSeek,
    OpenAi,
    Anthropic,
    Gemini,
    Qwen,
    Zhipu,
    Kimi,
    Ollama,
}

impl AuthoritativeProvider {
    /// Authoritative lookup by exact provider ID.
    pub fn from_id(id: &str) -> Result<Self, String> {
        let trimmed = id.trim();
        match trimmed {
            "deepseek" => Ok(Self::DeepSeek),
            "openai" => Ok(Self::OpenAi),
            "anthropic" => Ok(Self::Anthropic),
            "gemini" => Ok(Self::Gemini),
            "qwen" => Ok(Self::Qwen),
            "zhipu" => Ok(Self::Zhipu),
            "kimi" => Ok(Self::Kimi),
            "ollama" => Ok(Self::Ollama),
            _ => Err(format!(
                "安全策略拒绝: 不支持的 AI 提供商「{}」。原生网络层仅支持官方内置受信任提供商。",
                trimmed
            )),
        }
    }

    pub fn id(&self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::Qwen => "qwen",
            Self::Zhipu => "zhipu",
            Self::Kimi => "kimi",
            Self::Ollama => "ollama",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::DeepSeek => "DeepSeek 官方",
            Self::OpenAi => "OpenAI",
            Self::Anthropic => "Anthropic",
            Self::Gemini => "Google Gemini",
            Self::Qwen => "通义千问",
            Self::Zhipu => "智谱 GLM",
            Self::Kimi => "月之暗面 Kimi",
            Self::Ollama => "Ollama 本地",
        }
    }

    pub fn default_protocol(&self) -> &'static str {
        match self {
            Self::DeepSeek => "DeepSeek 官方",
            Self::OpenAi => "OpenAI 官方",
            Self::Anthropic => "Anthropic",
            Self::Gemini => "Gemini",
            Self::Qwen => "DashScope",
            Self::Zhipu => "ZhipuAI",
            Self::Kimi => "Moonshot",
            Self::Ollama => "Ollama 本地",
        }
    }

    pub fn default_model(&self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek-chat",
            Self::OpenAi => "gpt-4o",
            Self::Anthropic => "claude-3-5-sonnet-20241022",
            Self::Gemini => "gemini-1.5-pro",
            Self::Qwen => "qwen-plus",
            Self::Zhipu => "glm-4",
            Self::Kimi => "moonshot-v1-8k",
            Self::Ollama => "llama3",
        }
    }

    pub fn default_base_url(&self) -> &'static str {
        match self {
            Self::DeepSeek => "https://api.deepseek.com",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com",
            Self::Gemini => "https://generativelanguage.googleapis.com",
            Self::Qwen => "https://dashscope.aliyuncs.com/compatible-mode/v1",
            Self::Zhipu => "https://open.bigmodel.cn/api/paas/v4",
            Self::Kimi => "https://api.moonshot.cn/v1",
            Self::Ollama => "http://localhost:11434",
        }
    }

    /// Ollama is the only keyless provider supported.
    pub fn requires_api_key(&self) -> bool {
        !matches!(self, Self::Ollama)
    }

    pub fn expected_host(&self) -> Option<&'static str> {
        match self {
            Self::DeepSeek => Some(OFFICIAL_DEEPSEEK_HOST),
            Self::OpenAi => Some(OFFICIAL_OPENAI_HOST),
            Self::Anthropic => Some(OFFICIAL_ANTHROPIC_HOST),
            Self::Gemini => Some(OFFICIAL_GEMINI_HOST),
            Self::Qwen => Some(OFFICIAL_QWEN_HOST),
            Self::Zhipu => Some(OFFICIAL_ZHIPU_HOST),
            Self::Kimi => Some(OFFICIAL_KIMI_HOST),
            Self::Ollama => None,
        }
    }

    /// Exact permitted canonical base path families. Lookalike prefixes and operation paths are rejected.
    pub fn allowed_base_paths(&self) -> &'static [&'static str] {
        match self {
            Self::DeepSeek => &["", "/v1"],
            Self::OpenAi => &["/v1"],
            Self::Anthropic => &["", "/v1"],
            Self::Gemini => &["", "/v1beta", "/v1"],
            Self::Qwen => &["/compatible-mode/v1"],
            Self::Zhipu => &["/api/paas/v4"],
            Self::Kimi => &["/v1"],
            Self::Ollama => &[""],
        }
    }

    pub fn canonical_base_path(&self, raw_norm_path: &str) -> Result<&'static str, String> {
        let allowed = self.allowed_base_paths();
        for &p in allowed {
            if raw_norm_path == p {
                return Ok(p);
            }
        }
        Err(format!(
            "安全策略拒绝: 端点路径 `{}` 不符合提供商「{}」官方预期的基础路径规范 ({:?})",
            raw_norm_path,
            self.display_name(),
            allowed
        ))
    }
}

/// Authoritative versioned canonical provider endpoint identity.
///
/// Bound to stored API keys in the OS keyring to prevent credential redirection,
/// endpoint tampering, and configuration confusion attacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalProviderIdentity {
    pub version: u32,
    pub provider_id: String,
    pub protocol: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

impl CanonicalProviderIdentity {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn new(
        provider_id: &str,
        protocol: &str,
        scheme: &str,
        host: &str,
        port: u16,
        base_path: &str,
    ) -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            provider_id: provider_id.trim().to_lowercase(),
            protocol: protocol.trim().to_string(),
            scheme: scheme.trim().to_lowercase(),
            host: host.trim().to_lowercase(),
            port,
            base_path: normalize_base_path(base_path),
        }
    }

    /// Serializes canonical identity to a durable keyring record string.
    pub fn to_keyring_record(&self) -> Result<String, String> {
        self.validate()?;
        serde_json::to_string(self).map_err(|e| format!("序列化端点绑定失败: {}", e))
    }

    /// Deserializes and strictly validates canonical identity from a durable keyring record string.
    /// Rejects every record whose version is not CURRENT_VERSION, and validates all fields.
    pub fn from_keyring_record(record: &str) -> Result<Self, String> {
        let identity: Self =
            serde_json::from_str(record).map_err(|e| format!("解析端点绑定失败: {}", e))?;
        identity.validate()?;
        Ok(identity)
    }

    /// Validates all identity fields against authoritative invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != Self::CURRENT_VERSION {
            return Err(format!(
                "安全策略拒绝: 端点绑定记录版本不匹配 (系统要求版本 {}, 收到版本 {})",
                Self::CURRENT_VERSION,
                self.version
            ));
        }
        validate_provider_id(&self.provider_id)?;
        let auth = AuthoritativeProvider::from_id(&self.provider_id)?;

        // Exact provider ID
        if self.provider_id != auth.id() {
            return Err(format!(
                "安全策略拒绝: 端点绑定提供商 ID「{}」与权威 ID「{}」不匹配",
                self.provider_id,
                auth.id()
            ));
        }

        // Exact canonical protocol/type
        if self.protocol != auth.default_protocol() {
            return Err(format!(
                "安全策略拒绝: 端点绑定协议「{}」与权威协议「{}」不匹配",
                self.protocol,
                auth.default_protocol()
            ));
        }

        if self.host.trim().is_empty() {
            return Err("端点绑定主机不能为空".to_string());
        }

        if self.port == 0 {
            return Err("端点绑定端口号不能为 0".to_string());
        }

        // Scheme, host, and port invariants
        match auth {
            AuthoritativeProvider::Ollama => {
                if self.scheme != "http" && self.scheme != "https" {
                    return Err(format!(
                        "端点绑定包含非法协议方案「{}」，Ollama 仅支持 HTTP 或 HTTPS",
                        self.scheme
                    ));
                }
                if !is_explicit_loopback(&self.host) {
                    return Err(format!(
                        "端点绑定包含非环回主机「{}」，Ollama 仅支持显式本地环回接口",
                        self.host
                    ));
                }
            }
            _ => {
                if self.scheme != "https" {
                    return Err(format!(
                        "端点绑定必须使用 HTTPS 协议，收到「{}」",
                        self.scheme
                    ));
                }
                let expected_h = auth
                    .expected_host()
                    .ok_or_else(|| "缺失权威主机定义".to_string())?;
                if self.host != expected_h {
                    return Err(format!(
                        "端点绑定主机「{}」与权威官方来源「{}」不匹配",
                        self.host, expected_h
                    ));
                }
                if self.port != DEFAULT_HTTPS_PORT {
                    return Err(format!(
                        "端点绑定端口号「{}」不符合官方 HTTPS 默认端口 (443)",
                        self.port
                    ));
                }
            }
        }

        // Host security (SSRF prevention)
        if is_metadata_or_link_local(&self.host) || is_forbidden_private_or_unspecified(&self.host)
        {
            return Err(format!("端点绑定包含禁止访问的主机「{}」", self.host));
        }

        // Base path normalization, safety, and exact allowed path validation
        if self.base_path != normalize_base_path(&self.base_path) {
            return Err("端点绑定基础路径未规范化".to_string());
        }
        if self.base_path.contains("..")
            || self.base_path.contains("//")
            || self.base_path.to_lowercase().contains("%2e")
            || self.base_path.to_lowercase().contains("%2f")
            || is_operation_endpoint_path(&self.base_path)
        {
            return Err("端点绑定基础路径包含非法字符、穿越序列或操作路径".to_string());
        }

        auth.canonical_base_path(&self.base_path)?;

        Ok(())
    }

    /// Compares all security-sensitive identity fields including authoritative version.
    pub fn matches(&self, other: &Self) -> bool {
        self.version == Self::CURRENT_VERSION
            && other.version == Self::CURRENT_VERSION
            && self.version == other.version
            && self.provider_id == other.provider_id
            && self.protocol == other.protocol
            && self.scheme == other.scheme
            && self.host == other.host
            && self.port == other.port
            && self.base_path == other.base_path
    }
}

/// Normalizes URL base paths: strips trailing slashes, ensures empty or leading slash.
pub fn normalize_base_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "".to_string();
    }
    let without_trailing = trimmed.trim_end_matches('/');
    if without_trailing.starts_with('/') {
        without_trailing.to_string()
    } else {
        format!("/{}", without_trailing)
    }
}

/// Validates API keys against size limits and control character injection. Never logs or echoes the key.
pub fn validate_api_key(key: &str) -> Result<(), String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("API 访问密钥不能为空".to_string());
    }
    if trimmed.len() > MAX_API_KEY_LENGTH {
        return Err(format!(
            "API 访问密钥长度超过安全上限 (最大允许 {} 字节)",
            MAX_API_KEY_LENGTH
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c == '\r' || c == '\n')
    {
        return Err("API 访问密钥格式无效: 禁止包含控制字符或回车换行符".to_string());
    }
    if !trimmed.chars().all(|c| c.is_ascii_graphic()) {
        return Err("API 访问密钥包含非法字符，仅允许 ASCII 可见字符".to_string());
    }
    Ok(())
}

/// Checks whether a path contains operation endpoints that must not be used as base URLs.
pub fn is_operation_endpoint_path(path: &str) -> bool {
    let lower = path.trim_end_matches('/').to_lowercase();
    lower.ends_with("/chat/completions")
        || lower.ends_with("/models")
        || lower.ends_with("/messages")
        || lower.ends_with("/api/chat")
        || lower.ends_with("/api/tags")
        || lower.contains("streamgeneratecontent")
}

/// Checks for path traversal and percent-encoded separators/dots.
pub fn validate_path_safety(raw_url: &str, path: &str) -> Result<(), String> {
    let raw_lower = raw_url.to_lowercase();
    if raw_lower.contains("%2e")
        || raw_lower.contains("%2f")
        || raw_lower.contains("%5c")
        || raw_lower.contains("..")
        || path.contains("..")
        || path.contains("//")
    {
        return Err(
            "安全策略拒绝: 端点路径禁止包含路径穿越或转义字符序列 (.. / %2e / %2f)".to_string(),
        );
    }
    if is_operation_endpoint_path(path) {
        return Err(format!(
            "安全策略拒绝: 端点基础 URL 不能包含具体操作路径「{}」，仅允许配置服务基础路径",
            path
        ));
    }
    Ok(())
}

/// Strictly checks whether a host is an explicit local loopback interface.
///
/// Refuses 0.0.0.0, non-loopback local addresses, and unspecified IPs.
pub fn is_explicit_loopback(host: &str) -> bool {
    let lower = host.trim().to_lowercase();
    let unbracketed = lower.trim_start_matches('[').trim_end_matches(']');
    unbracketed == "localhost" || unbracketed == "127.0.0.1" || unbracketed == "::1"
}

/// Checks whether a host points to cloud instance metadata, link-local, or private/LAN addresses.
pub fn is_metadata_or_link_local(host: &str) -> bool {
    let lower = host.trim().to_lowercase();
    let unbracketed = lower.trim_start_matches('[').trim_end_matches(']');

    unbracketed == "169.254.169.254"
        || unbracketed.starts_with("169.254.")
        || unbracketed == "metadata.google.internal"
        || unbracketed == "metadata"
        || unbracketed == "instance-data"
        || unbracketed.starts_with("fe80:")
}

/// Rejects 0.0.0.0, unspecified, link-local, private/LAN, multicast, and other non-loopback local addresses.
pub fn is_forbidden_private_or_unspecified(host: &str) -> bool {
    let lower = host.trim().to_lowercase();
    let unbracketed = lower.trim_start_matches('[').trim_end_matches(']');

    // Unspecified / broadcast addresses
    if unbracketed == "0.0.0.0" || unbracketed == "::" || unbracketed == "0" {
        return true;
    }

    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                if v4.is_unspecified() {
                    return true;
                }
                if v4.is_broadcast() {
                    return true;
                }
                if v4.is_link_local() {
                    return true;
                }
                if v4.is_private() {
                    return true;
                }
                // 127.0.0.0/8 other than explicit 127.0.0.1
                if v4.is_loopback() && v4 != std::net::Ipv4Addr::new(127, 0, 0, 1) {
                    return true;
                }
            }
            std::net::IpAddr::V6(v6) => {
                if v6.is_unspecified() {
                    return true;
                }
                if v6.is_multicast() {
                    return true;
                }
                let segments = v6.segments();
                // fe80::/10 link-local
                if (segments[0] & 0xffc0) == 0xfe80 {
                    return true;
                }
                // fc00::/7 unique local (private IPv6)
                if (segments[0] & 0xfe00) == 0xfc00 {
                    return true;
                }
                // ::1 is the only allowed loopback
                if v6.is_loopback() && v6 != std::net::Ipv6Addr::LOCALHOST {
                    return true;
                }
            }
        }
    } else if unbracketed != "localhost" && !unbracketed.contains('.') {
        // Reject unqualified single-label hostnames (e.g. "intranet", "corp-server")
        return true;
    }

    false
}

/// Strictly validates a provider identifier.
pub fn validate_provider_id(id: &str) -> Result<(), String> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err("提供商 ID 不能为空".to_string());
    }
    if trimmed.len() > 64 {
        return Err("提供商 ID 长度不能超过 64 个字符".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err("提供商 ID 包含非法字符，仅允许字母、数字、'_'、'-'、'.'".to_string());
    }
    Ok(())
}

/// Strictly validates a model identifier to prevent path traversal and injection.
pub fn validate_model_id(model: &str) -> Result<(), String> {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return Err("模型标识符不能为空".to_string());
    }
    if trimmed.len() > 128 {
        return Err("模型标识符长度不能超过 128 个字符".to_string());
    }
    if trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err("模型标识符禁止包含查询参数、锚点或控制字符".to_string());
    }
    if trimmed.contains("..")
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains("//")
    {
        return Err("模型标识符禁止包含路径穿越或非法斜杠序列".to_string());
    }
    if !trimmed.chars().all(|c| {
        c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == ':' || c == '/'
    }) {
        return Err("模型标识符包含非法字符".to_string());
    }
    Ok(())
}

/// Validates that base path exactly matches one of the allowed canonical base paths for the provider.
pub fn validate_expected_path(provider: AuthoritativeProvider, path: &str) -> Result<(), String> {
    provider.canonical_base_path(path).map(|_| ())
}

/// Validates and canonicalizes a provider endpoint against security policies.
pub fn validate_and_canonicalize_endpoint(
    provider_id: &str,
    protocol: &str,
    url_str: &str,
) -> Result<(Url, CanonicalProviderIdentity), String> {
    let trimmed_id = provider_id.trim();
    if trimmed_id.is_empty() {
        return Err("提供商 ID 不能为空".to_string());
    }
    validate_provider_id(trimmed_id)?;
    let provider = AuthoritativeProvider::from_id(trimmed_id)?;

    let trimmed_url = url_str.trim();
    if trimmed_url.is_empty() {
        return Err("API 端点地址不能为空".to_string());
    }

    let parsed = Url::parse(trimmed_url).map_err(|e| format!("端点 URL 格式无效: {}", e))?;

    // 1. Embedded credentials check
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("安全策略拒绝: 端点 URL 中禁止包含嵌入式用户名或密码等敏感凭据。".to_string());
    }

    // 2. Fragment check
    if parsed.fragment().is_some() {
        return Err("安全策略拒绝: 端点 URL 中禁止包含锚点片段 (#)。".to_string());
    }

    // 3. Query check in base URL
    if parsed.query().is_some() {
        return Err("安全策略拒绝: 端点基础 URL 中禁止包含查询参数 (?)。".to_string());
    }

    // 4. Path traversal / percent-encoded safety check
    validate_path_safety(trimmed_url, parsed.path())?;

    // 5. Host validation & SSRF protection
    let host = parsed
        .host_str()
        .ok_or_else(|| "端点 URL 必须包含有效的主机名或 IP 地址".to_string())?
        .to_lowercase();

    if host.is_empty() {
        return Err("端点主机名不能为空".to_string());
    }

    if is_metadata_or_link_local(&host) {
        return Err("安全策略拒绝: 禁止访问云元数据服务及链路本地地址 (SSRF 防护)".to_string());
    }

    if is_forbidden_private_or_unspecified(&host) {
        return Err(format!(
            "安全策略拒绝: 禁止使用未指定、私有局域网或非环回本地地址「{}」",
            host
        ));
    }

    let scheme = parsed.scheme().to_lowercase();
    let port = parsed
        .port_or_known_default()
        .unwrap_or(match scheme.as_str() {
            "https" => DEFAULT_HTTPS_PORT,
            "http" => DEFAULT_HTTP_PORT,
            _ => 0,
        });

    if port == 0 {
        return Err("端点端口号不能为 0".to_string());
    }

    // 6. Provider-specific origin pinning & checks
    match provider {
        AuthoritativeProvider::Ollama => {
            if !is_explicit_loopback(&host) {
                return Err(format!(
                    "安全策略拒绝: Ollama 仅允许使用显式本地环回接口 (localhost, 127.0.0.1, [::1])，拒绝远程或非环回地址 `{}`。",
                    host
                ));
            }
            if scheme != "http" && scheme != "https" {
                return Err(format!(
                    "安全策略拒绝: Ollama 端点不支持协议 `{}`，仅支持 HTTP 或 HTTPS。",
                    scheme
                ));
            }
        }
        _ => {
            if scheme != "https" {
                return Err(format!(
                    "安全策略拒绝: {} 官方提供商必须使用 HTTPS 协议，禁止协议降级。",
                    provider.display_name()
                ));
            }
            if let Some(expected_h) = provider.expected_host() {
                if host != expected_h {
                    return Err(format!(
                        "安全策略拒绝: {} 官方端点必须为官方来源 `{}`，拒绝仿冒或异构主机 `{}`。",
                        provider.display_name(),
                        expected_h,
                        host
                    ));
                }
            }
            if port != DEFAULT_HTTPS_PORT {
                return Err(format!(
                    "安全策略拒绝: {} 官方端点禁止使用非标准端口 ({})。",
                    provider.display_name(),
                    port
                ));
            }
        }
    }

    let norm_path = normalize_base_path(parsed.path());
    let canonical_path = provider.canonical_base_path(&norm_path)?;
    let mut canonical_url = parsed;
    canonical_url.set_path(canonical_path);

    let norm_protocol = if protocol.trim().is_empty() {
        provider.default_protocol()
    } else {
        let trimmed_p = protocol.trim();
        if trimmed_p != provider.default_protocol() {
            return Err(format!(
                "安全策略拒绝: 提供商「{}」的协议/类型必须为权威默认值「{}」，收到「{}」",
                provider.display_name(),
                provider.default_protocol(),
                trimmed_p
            ));
        }
        provider.default_protocol()
    };

    let identity = CanonicalProviderIdentity::new(
        provider.id(),
        norm_protocol,
        &scheme,
        &host,
        port,
        canonical_path,
    );
    identity.validate()?;

    Ok((canonical_url, identity))
}

/// Validates a provider base URL according to security policy (backward compatible wrapper).
pub fn validate_provider_endpoint(url_str: &str, provider_id: &str) -> Result<Url, String> {
    let (url, _) = validate_and_canonicalize_endpoint(provider_id, "", url_str)?;
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_https_cloud_provider_valid() {
        let url = validate_provider_endpoint("https://api.deepseek.com/v1", "deepseek").unwrap();
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("api.deepseek.com"));

        let (u2, id2) = validate_and_canonicalize_endpoint(
            "openai",
            "OpenAI 官方",
            "https://api.openai.com/v1",
        )
        .unwrap();
        assert_eq!(u2.host_str(), Some("api.openai.com"));
        assert_eq!(id2.host, "api.openai.com");
        assert_eq!(id2.port, 443);
        assert_eq!(id2.base_path, "/v1");
    }

    #[test]
    fn test_all_builtin_providers_valid_defaults() {
        let providers = [
            ("deepseek", "https://api.deepseek.com"),
            ("openai", "https://api.openai.com/v1"),
            ("anthropic", "https://api.anthropic.com"),
            ("gemini", "https://generativelanguage.googleapis.com"),
            ("qwen", "https://dashscope.aliyuncs.com/compatible-mode/v1"),
            ("zhipu", "https://open.bigmodel.cn/api/paas/v4"),
            ("kimi", "https://api.moonshot.cn/v1"),
            ("ollama", "http://localhost:11434"),
        ];

        for (id, url) in providers {
            let res = validate_and_canonicalize_endpoint(id, "", url);
            assert!(res.is_ok(), "failed for {}: {:?}", id, res.err());
        }
    }

    #[test]
    fn test_unknown_and_custom_provider_id_rejected_fail_closed() {
        assert!(
            validate_and_canonicalize_endpoint("custom-gw", "", "https://ai.example.com/v1")
                .is_err()
        );
        assert!(validate_and_canonicalize_endpoint(
            "my-custom-provider",
            "",
            "https://api.openai.com/v1"
        )
        .is_err());
        assert!(validate_and_canonicalize_endpoint("evil_corp", "", "https://evil.com").is_err());
        assert!(validate_and_canonicalize_endpoint(
            "openai_compatible",
            "",
            "https://api.openai.com/v1"
        )
        .is_err());
    }

    #[test]
    fn test_loopback_http_valid_for_ollama() {
        let u1 = validate_provider_endpoint("http://localhost:11434", "ollama").unwrap();
        assert_eq!(u1.port(), Some(11434));

        let u2 = validate_provider_endpoint("http://127.0.0.1:11434", "ollama").unwrap();
        assert_eq!(u2.host_str(), Some("127.0.0.1"));

        let u3 = validate_provider_endpoint("http://[::1]:11434", "ollama").unwrap();
        assert_eq!(u3.scheme(), "http");

        let u4 = validate_provider_endpoint("https://localhost:11434", "ollama").unwrap();
        assert_eq!(u4.scheme(), "https");
    }

    #[test]
    fn test_origin_pinning_and_lookalikes() {
        let res1 = validate_provider_endpoint("https://api.deepseek.com.evil.com/v1", "deepseek");
        assert!(res1.is_err());
        assert!(res1.unwrap_err().contains("官方来源"));

        let res2 = validate_provider_endpoint("https://evil-openai.com/v1", "openai");
        assert!(res2.is_err());
        assert!(res2.unwrap_err().contains("官方来源"));

        let res3 =
            validate_provider_endpoint("https://api.anthropic.com.attacker.org/v1", "anthropic");
        assert!(res3.is_err());
        assert!(res3.unwrap_err().contains("官方来源"));

        let res4 = validate_provider_endpoint(
            "https://generativelanguage.googleapis.com.fake/v1beta",
            "gemini",
        );
        assert!(res4.is_err());
        assert!(res4.unwrap_err().contains("官方来源"));

        let res5 = validate_provider_endpoint(
            "https://dashscope.aliyuncs.com.fake/compatible-mode/v1",
            "qwen",
        );
        assert!(res5.is_err());

        let res6 = validate_provider_endpoint("https://open.bigmodel.cn.fake/api/paas/v4", "zhipu");
        assert!(res6.is_err());

        let res7 = validate_provider_endpoint("https://api.moonshot.cn.fake/v1", "kimi");
        assert!(res7.is_err());
    }

    #[test]
    fn test_alternate_ports_rejected_for_pinned_origins() {
        let res1 = validate_provider_endpoint("https://api.openai.com:8443/v1", "openai");
        assert!(res1.is_err());
        assert!(res1.unwrap_err().contains("非标准端口"));

        let res2 = validate_provider_endpoint("https://api.deepseek.com:8080/v1", "deepseek");
        assert!(res2.is_err());
        assert!(res2.unwrap_err().contains("非标准端口"));
    }

    #[test]
    fn test_protocol_downgrade_rejected() {
        let res = validate_provider_endpoint("http://api.openai.com/v1", "openai");
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("必须使用 HTTPS 协议"));

        let res_deepseek = validate_provider_endpoint("http://api.deepseek.com/v1", "deepseek");
        assert!(res_deepseek.is_err());
        assert!(res_deepseek.unwrap_err().contains("必须使用 HTTPS 协议"));
    }

    #[test]
    fn test_loopback_vs_unspecified_private_link_local() {
        let res_zero = validate_provider_endpoint("http://0.0.0.0:11434", "ollama");
        assert!(res_zero.is_err());
        assert!(res_zero.unwrap_err().contains("安全策略拒绝"));

        let res_priv1 = validate_provider_endpoint("http://192.168.1.100:11434", "ollama");
        assert!(res_priv1.is_err());

        let res_priv2 = validate_provider_endpoint("http://10.0.0.1:11434", "ollama");
        assert!(res_priv2.is_err());

        let res_priv3 = validate_provider_endpoint("http://172.16.0.5:11434", "ollama");
        assert!(res_priv3.is_err());

        let res_meta = validate_provider_endpoint("http://169.254.169.254:11434", "ollama");
        assert!(res_meta.is_err());

        let res_fe80 = validate_provider_endpoint("http://[fe80::1]:11434", "ollama");
        assert!(res_fe80.is_err());
    }

    #[test]
    fn test_embedded_credentials_and_fragments_and_queries_rejected() {
        let res1 =
            validate_provider_endpoint("https://admin:secret123@api.openai.com/v1", "openai");
        assert!(res1.is_err());
        assert!(res1.unwrap_err().contains("禁止包含嵌入式用户名或密码"));

        let res2 = validate_provider_endpoint("https://api.openai.com/v1#section2", "openai");
        assert!(res2.is_err());
        assert!(res2.unwrap_err().contains("禁止包含锚点片段"));

        let res3 = validate_provider_endpoint("https://api.openai.com/v1?token=stolen", "openai");
        assert!(res3.is_err());
        assert!(res3.unwrap_err().contains("禁止包含查询参数"));
    }

    #[test]
    fn test_lookalike_and_evil_base_paths_rejected() {
        // Lookalike path /v1evil must be rejected
        assert!(validate_provider_endpoint("https://api.openai.com/v1evil", "openai").is_err());
        assert!(validate_provider_endpoint("https://api.deepseek.com/v1evil", "deepseek").is_err());
        assert!(
            validate_provider_endpoint("https://api.anthropic.com/v1evil", "anthropic").is_err()
        );
        assert!(validate_provider_endpoint("https://api.moonshot.cn/v1evil", "kimi").is_err());

        // Path traversal /v1/../... must be rejected
        assert!(
            validate_provider_endpoint("https://api.openai.com/v1/../../evil", "openai").is_err()
        );
        assert!(validate_provider_endpoint("https://api.openai.com/v1/../v1", "openai").is_err());

        // Percent-encoded traversal and separators must be rejected
        assert!(validate_provider_endpoint("https://api.openai.com/v1%2fevil", "openai").is_err());
        assert!(
            validate_provider_endpoint("https://api.openai.com/v1/%2e%2e/evil", "openai").is_err()
        );
        assert!(
            validate_provider_endpoint("https://api.openai.com/v1/%2E%2E/evil", "openai").is_err()
        );

        // Operation endpoints passed as base URLs must be rejected
        assert!(
            validate_provider_endpoint("https://api.openai.com/v1/chat/completions", "openai")
                .is_err()
        );
        assert!(validate_provider_endpoint("https://api.openai.com/v1/models", "openai").is_err());
        assert!(
            validate_provider_endpoint("https://api.anthropic.com/v1/messages", "anthropic")
                .is_err()
        );
        assert!(validate_provider_endpoint("http://localhost:11434/api/chat", "ollama").is_err());
        assert!(validate_provider_endpoint("http://localhost:11434/api/tags", "ollama").is_err());
    }

    #[test]
    fn test_trailing_slash_normalization() {
        let (u1, id1) = validate_and_canonicalize_endpoint(
            "openai",
            "OpenAI 官方",
            "https://api.openai.com/v1/",
        )
        .unwrap();
        assert_eq!(u1.path(), "/v1");
        assert_eq!(id1.base_path, "/v1");

        let (u2, id2) = validate_and_canonicalize_endpoint(
            "deepseek",
            "DeepSeek 官方",
            "https://api.deepseek.com/",
        )
        .unwrap();
        assert_eq!(u2.path(), "/");
        assert_eq!(id2.base_path, "");
    }

    #[test]
    fn test_api_key_validation() {
        assert!(validate_api_key("sk-proj-valid-api-key-1234567890").is_ok());
        assert!(validate_api_key("").is_err());
        assert!(validate_api_key("   ").is_err());
        assert!(validate_api_key(&"a".repeat(513)).is_err());
        assert!(validate_api_key("key\rwith\nnewlines").is_err());
        assert!(validate_api_key("key\0withnull").is_err());
        assert!(validate_api_key("key with spaces").is_err());
        assert!(validate_api_key("key\twithtab").is_err());
    }

    #[test]
    fn test_model_and_provider_id_validation() {
        assert!(validate_model_id("gpt-4o").is_ok());
        assert!(validate_model_id("claude-3-5-sonnet-20241022").is_ok());
        assert!(validate_model_id("gemini-1.5-pro").is_ok());
        assert!(validate_model_id("llama3:8b").is_ok());
        assert!(validate_model_id("meta-llama/Llama-3-8b").is_ok());

        assert!(validate_model_id("../traversal").is_err());
        assert!(validate_model_id("gpt-4o?alt=inject").is_err());
        assert!(validate_model_id("gpt-4o#anchor").is_err());
        assert!(validate_model_id("model\0null").is_err());
        assert!(validate_model_id("model with space").is_err());
        assert!(validate_model_id("").is_err());
        assert!(validate_model_id(&"m".repeat(150)).is_err());

        assert!(validate_provider_id("openai").is_ok());
        assert!(validate_provider_id("deepseek").is_ok());
        assert!(validate_provider_id("").is_err());
        assert!(validate_provider_id("prov/bad").is_err());
        assert!(validate_provider_id("prov?bad").is_err());
    }

    #[test]
    fn test_canonical_identity_version_binding_and_matching() {
        let id1 = CanonicalProviderIdentity::new(
            "deepseek",
            "DeepSeek 官方",
            "https",
            "api.deepseek.com",
            443,
            "/v1",
        );

        let record = id1.to_keyring_record().unwrap();
        let parsed = CanonicalProviderIdentity::from_keyring_record(&record).unwrap();
        assert!(id1.matches(&parsed));

        // Different path
        let id2 = CanonicalProviderIdentity::new(
            "deepseek",
            "DeepSeek 官方",
            "https",
            "api.deepseek.com",
            443,
            "",
        );
        assert!(!id1.matches(&id2));

        // Version mismatch
        let mut tampered_version = id1.clone();
        tampered_version.version = 2;
        assert!(!id1.matches(&tampered_version));

        // from_keyring_record rejects version 0
        let json_v0 = serde_json::json!({
            "version": 0,
            "provider_id": "deepseek",
            "protocol": "DeepSeek 官方",
            "scheme": "https",
            "host": "api.deepseek.com",
            "port": 443,
            "base_path": "/v1"
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_v0).is_err());

        // from_keyring_record rejects future version 2
        let json_v2 = serde_json::json!({
            "version": 2,
            "provider_id": "deepseek",
            "protocol": "DeepSeek 官方",
            "scheme": "https",
            "host": "api.deepseek.com",
            "port": 443,
            "base_path": "/v1"
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_v2).is_err());

        // from_keyring_record rejects tampered forbidden host
        let json_evil_host = serde_json::json!({
            "version": 1,
            "provider_id": "deepseek",
            "protocol": "DeepSeek 官方",
            "scheme": "https",
            "host": "169.254.169.254",
            "port": 443,
            "base_path": "/v1"
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_evil_host).is_err());

        // from_keyring_record rejects malformed noncanonical path
        let json_evil_path = serde_json::json!({
            "version": 1,
            "provider_id": "deepseek",
            "protocol": "DeepSeek 官方",
            "scheme": "https",
            "host": "api.deepseek.com",
            "port": 443,
            "base_path": "/v1/chat/completions"
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_evil_path).is_err());
    }

    #[test]
    fn test_from_keyring_record_rejects_public_host_tampering() {
        // DeepSeek with public attacker host
        let json_attacker = serde_json::json!({
            "version": 1,
            "provider_id": "deepseek",
            "protocol": "DeepSeek 官方",
            "scheme": "https",
            "host": "evil-attacker.com",
            "port": 443,
            "base_path": "/v1"
        })
        .to_string();
        let err = CanonicalProviderIdentity::from_keyring_record(&json_attacker).unwrap_err();
        assert!(err.contains("官方来源") || err.contains("不匹配"));

        // DeepSeek with lookalike subdomain
        let json_lookalike = serde_json::json!({
            "version": 1,
            "provider_id": "deepseek",
            "protocol": "DeepSeek 官方",
            "scheme": "https",
            "host": "api.deepseek.com.attacker.org",
            "port": 443,
            "base_path": "/v1"
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_lookalike).is_err());

        // OpenAI with DeepSeek host (host cross-wiring)
        let json_cross = serde_json::json!({
            "version": 1,
            "provider_id": "openai",
            "protocol": "OpenAI 官方",
            "scheme": "https",
            "host": "api.deepseek.com",
            "port": 443,
            "base_path": "/v1"
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_cross).is_err());
    }

    #[test]
    fn test_from_keyring_record_rejects_protocol_tampering() {
        // Tampered protocol string for deepseek
        let json_bad_proto = serde_json::json!({
            "version": 1,
            "provider_id": "deepseek",
            "protocol": "OpenAI Compatible",
            "scheme": "https",
            "host": "api.deepseek.com",
            "port": 443,
            "base_path": "/v1"
        })
        .to_string();
        let err = CanonicalProviderIdentity::from_keyring_record(&json_bad_proto).unwrap_err();
        assert!(err.contains("协议") && err.contains("不匹配"));

        // Empty protocol
        let json_empty_proto = serde_json::json!({
            "version": 1,
            "provider_id": "openai",
            "protocol": "",
            "scheme": "https",
            "host": "api.openai.com",
            "port": 443,
            "base_path": "/v1"
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_empty_proto).is_err());
    }

    #[test]
    fn test_from_keyring_record_rejects_scheme_and_port_tampering() {
        // Scheme downgrade to http for remote cloud provider
        let json_http = serde_json::json!({
            "version": 1,
            "provider_id": "deepseek",
            "protocol": "DeepSeek 官方",
            "scheme": "http",
            "host": "api.deepseek.com",
            "port": 80,
            "base_path": "/v1"
        })
        .to_string();
        let err = CanonicalProviderIdentity::from_keyring_record(&json_http).unwrap_err();
        assert!(err.contains("HTTPS") || err.contains("协议方案"));

        // Non-standard port for official remote cloud provider
        let json_bad_port = serde_json::json!({
            "version": 1,
            "provider_id": "openai",
            "protocol": "OpenAI 官方",
            "scheme": "https",
            "host": "api.openai.com",
            "port": 8443,
            "base_path": "/v1"
        })
        .to_string();
        let err2 = CanonicalProviderIdentity::from_keyring_record(&json_bad_port).unwrap_err();
        assert!(err2.contains("端口") || err2.contains("443"));

        // Zero port
        let json_zero_port = serde_json::json!({
            "version": 1,
            "provider_id": "ollama",
            "protocol": "Ollama 本地",
            "scheme": "http",
            "host": "localhost",
            "port": 0,
            "base_path": ""
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_zero_port).is_err());
    }

    #[test]
    fn test_from_keyring_record_rejects_invalid_but_normalized_base_paths() {
        // OpenAI does not accept root ""
        let json_openai_root = serde_json::json!({
            "version": 1,
            "provider_id": "openai",
            "protocol": "OpenAI 官方",
            "scheme": "https",
            "host": "api.openai.com",
            "port": 443,
            "base_path": ""
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_openai_root).is_err());

        // Qwen does not accept root ""
        let json_qwen_root = serde_json::json!({
            "version": 1,
            "provider_id": "qwen",
            "protocol": "DashScope",
            "scheme": "https",
            "host": "dashscope.aliyuncs.com",
            "port": 443,
            "base_path": ""
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_qwen_root).is_err());

        // Zhipu does not accept root ""
        let json_zhipu_root = serde_json::json!({
            "version": 1,
            "provider_id": "zhipu",
            "protocol": "ZhipuAI",
            "scheme": "https",
            "host": "open.bigmodel.cn",
            "port": 443,
            "base_path": ""
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_zhipu_root).is_err());

        // Kimi does not accept root ""
        let json_kimi_root = serde_json::json!({
            "version": 1,
            "provider_id": "kimi",
            "protocol": "Moonshot",
            "scheme": "https",
            "host": "api.moonshot.cn",
            "port": 443,
            "base_path": ""
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_kimi_root).is_err());

        // Ollama does not accept /v1
        let json_ollama_v1 = serde_json::json!({
            "version": 1,
            "provider_id": "ollama",
            "protocol": "Ollama 本地",
            "scheme": "http",
            "host": "localhost",
            "port": 11434,
            "base_path": "/v1"
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_ollama_v1).is_err());
    }

    #[test]
    fn test_from_keyring_record_rejects_ollama_non_loopback() {
        let json_lan = serde_json::json!({
            "version": 1,
            "provider_id": "ollama",
            "protocol": "Ollama 本地",
            "scheme": "http",
            "host": "192.168.1.100",
            "port": 11434,
            "base_path": ""
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_lan).is_err());

        let json_public = serde_json::json!({
            "version": 1,
            "provider_id": "ollama",
            "protocol": "Ollama 本地",
            "scheme": "http",
            "host": "remote-ollama.example.com",
            "port": 11434,
            "base_path": ""
        })
        .to_string();
        assert!(CanonicalProviderIdentity::from_keyring_record(&json_public).is_err());
    }

    #[test]
    fn test_from_keyring_record_accepts_valid_records_and_paths() {
        // DeepSeek "" and "/v1"
        for path in &["", "/v1"] {
            let id = CanonicalProviderIdentity::new(
                "deepseek",
                "DeepSeek 官方",
                "https",
                "api.deepseek.com",
                443,
                path,
            );
            let rec = id.to_keyring_record().unwrap();
            assert!(CanonicalProviderIdentity::from_keyring_record(&rec).is_ok());
        }

        // OpenAI "/v1" only
        let openai_id = CanonicalProviderIdentity::new(
            "openai",
            "OpenAI 官方",
            "https",
            "api.openai.com",
            443,
            "/v1",
        );
        let rec = openai_id.to_keyring_record().unwrap();
        assert!(CanonicalProviderIdentity::from_keyring_record(&rec).is_ok());

        // Anthropic "" and "/v1"
        for path in &["", "/v1"] {
            let id = CanonicalProviderIdentity::new(
                "anthropic",
                "Anthropic",
                "https",
                "api.anthropic.com",
                443,
                path,
            );
            let rec = id.to_keyring_record().unwrap();
            assert!(CanonicalProviderIdentity::from_keyring_record(&rec).is_ok());
        }

        // Gemini "", "/v1beta", "/v1"
        for path in &["", "/v1beta", "/v1"] {
            let id = CanonicalProviderIdentity::new(
                "gemini",
                "Gemini",
                "https",
                "generativelanguage.googleapis.com",
                443,
                path,
            );
            let rec = id.to_keyring_record().unwrap();
            assert!(CanonicalProviderIdentity::from_keyring_record(&rec).is_ok());
        }

        // Qwen "/compatible-mode/v1"
        let qwen_id = CanonicalProviderIdentity::new(
            "qwen",
            "DashScope",
            "https",
            "dashscope.aliyuncs.com",
            443,
            "/compatible-mode/v1",
        );
        let rec = qwen_id.to_keyring_record().unwrap();
        assert!(CanonicalProviderIdentity::from_keyring_record(&rec).is_ok());

        // Zhipu "/api/paas/v4"
        let zhipu_id = CanonicalProviderIdentity::new(
            "zhipu",
            "ZhipuAI",
            "https",
            "open.bigmodel.cn",
            443,
            "/api/paas/v4",
        );
        let rec = zhipu_id.to_keyring_record().unwrap();
        assert!(CanonicalProviderIdentity::from_keyring_record(&rec).is_ok());

        // Kimi "/v1"
        let kimi_id = CanonicalProviderIdentity::new(
            "kimi",
            "Moonshot",
            "https",
            "api.moonshot.cn",
            443,
            "/v1",
        );
        let rec = kimi_id.to_keyring_record().unwrap();
        assert!(CanonicalProviderIdentity::from_keyring_record(&rec).is_ok());

        // Ollama loopback variants with root ""
        for host in &["localhost", "127.0.0.1", "[::1]"] {
            let id =
                CanonicalProviderIdentity::new("ollama", "Ollama 本地", "http", host, 11434, "");
            let rec = id.to_keyring_record().unwrap();
            assert!(CanonicalProviderIdentity::from_keyring_record(&rec).is_ok());
        }
    }
}
