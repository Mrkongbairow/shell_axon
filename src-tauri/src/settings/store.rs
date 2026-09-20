//! Settings and secure provider storage.
//!
//! Keeps non-secret configuration durable in AppData while storing sensitive API keys
//! strictly within the native SecretStore, authoritatively bound to their canonical endpoint identity.

use super::model::{AiProviderConfig, AppSettings, ProviderStatus};
use crate::assistant::policy::{
    validate_and_canonicalize_endpoint, validate_api_key, validate_model_id, validate_provider_id,
    AuthoritativeProvider, CanonicalProviderIdentity,
};
use crate::assistant::providers::ProviderDispatcher;
use crate::settings::secrets::{InMemorySecretStore, SecretStore};
use crate::storage::{PersistedEnvelope, StorageManager};
use std::collections::HashMap;
use std::sync::Arc;

pub struct SettingsStore {
    settings: AppSettings,
    providers: HashMap<String, AiProviderConfig>,
    provider_order: Vec<String>,
    secret_store: Arc<dyn SecretStore>,
    storage: Option<StorageManager>,
}

impl Default for SettingsStore {
    fn default() -> Self {
        Self::new(Arc::new(InMemorySecretStore::new()), None)
    }
}

/// Maximum number of configured AI providers.
///
/// The authoritative registry has eight entries, so this is generous. It exists so a
/// caller cannot grow the provider map without bound.
pub const MAX_PROVIDERS: usize = 32;

impl SettingsStore {
    pub fn new(secret_store: Arc<dyn SecretStore>, storage: Option<StorageManager>) -> Self {
        let mut store = Self {
            settings: AppSettings::default(),
            providers: HashMap::new(),
            provider_order: Vec::new(),
            secret_store,
            storage,
        };
        if !store.load_from_storage() {
            store.load_default_providers();
        }
        store
    }

    fn mask_key(has_key: bool, id: &str) -> String {
        if id == "ollama" {
            "本地无需密钥".to_string()
        } else if has_key {
            "sk-••••••••••••••••••••••••••••".to_string()
        } else {
            "".to_string()
        }
    }

    fn load_from_storage(&mut self) -> bool {
        let mut loaded = false;
        if let Some(ref storage) = self.storage {
            if let Ok(Some(envelope)) = storage.load_envelope::<AppSettings>("settings.json") {
                self.settings = envelope.payload;
                loaded = true;
            }
            if let Ok(Some(envelope)) =
                storage.load_envelope::<Vec<AiProviderConfig>>("providers.json")
            {
                if !envelope.payload.is_empty() {
                    for mut p in envelope.payload {
                        let auth = match AuthoritativeProvider::from_id(&p.id) {
                            Ok(auth) => auth,
                            Err(_) => {
                                p.has_api_key = false;
                                p.masked_key = "未知或不受支持的提供商".to_string();
                                p.status = ProviderStatus::Error;
                                self.provider_order.push(p.id.clone());
                                self.providers.insert(p.id.clone(), p);
                                continue;
                            }
                        };

                        if p.protocol.trim() != auth.default_protocol() {
                            p.has_api_key = false;
                            p.masked_key = "协议配置被篡改，需重新配置".to_string();
                            p.status = ProviderStatus::Error;
                            self.provider_order.push(p.id.clone());
                            self.providers.insert(p.id.clone(), p);
                            continue;
                        }

                        if !auth.requires_api_key() {
                            // Keyless Ollama: MUST NOT read secret store!
                            p.has_api_key = false;
                            p.masked_key = Self::mask_key(false, &p.id);
                            let is_valid =
                                validate_and_canonicalize_endpoint(&p.id, &p.protocol, &p.base_url)
                                    .is_ok();
                            // A real connection-test verdict must survive a restart: only
                            // fall back to "configured, untested" (`Ready`) when no verdict
                            // was ever recorded. An endpoint that no longer validates is
                            // always an error.
                            let has_tested_verdict = matches!(
                                p.status,
                                ProviderStatus::Connected | ProviderStatus::Error
                            );
                            p.status = if !is_valid {
                                ProviderStatus::Error
                            } else if has_tested_verdict {
                                p.status
                            } else {
                                ProviderStatus::Ready
                            };
                            self.provider_order.push(p.id.clone());
                            self.providers.insert(p.id.clone(), p);
                            continue;
                        }

                        let secret_key = format!("ai_provider:{}:api_key", p.id);
                        let binding_key = format!("ai_provider:{}:binding", p.id);

                        let raw_key_res = self.secret_store.get_secret(&secret_key);
                        let binding_res = self.secret_store.get_secret(&binding_key);

                        match (raw_key_res, binding_res) {
                            (Ok(Some(raw_key)), Ok(Some(record))) => {
                                if raw_key.trim().is_empty() {
                                    p.has_api_key = false;
                                    p.masked_key = "密钥为空，需重新输入".to_string();
                                    p.status = ProviderStatus::Unconfigured;
                                } else if let (Ok(binding), Ok((_, canonical_id))) = (
                                    CanonicalProviderIdentity::from_keyring_record(&record),
                                    validate_and_canonicalize_endpoint(
                                        &p.id,
                                        &p.protocol,
                                        &p.base_url,
                                    ),
                                ) {
                                    if binding.matches(&canonical_id) {
                                        p.has_api_key = true;
                                        p.masked_key = Self::mask_key(true, &p.id);
                                    } else {
                                        p.has_api_key = false;
                                        p.masked_key = "端点变更，需重新输入密钥".to_string();
                                        p.status = ProviderStatus::Error;
                                    }
                                } else {
                                    p.has_api_key = false;
                                    p.masked_key = "端点无效或绑定记录损坏".to_string();
                                    p.status = ProviderStatus::Error;
                                }
                            }
                            (Ok(Some(_)), Ok(None)) => {
                                // Existing unbound legacy keys are unusable until re-entered
                                p.has_api_key = false;
                                p.masked_key = "旧版未绑定凭据，需重新输入".to_string();
                                p.status = ProviderStatus::Unconfigured;
                            }
                            (Ok(None), Ok(_)) => {
                                p.has_api_key = false;
                                p.masked_key = Self::mask_key(false, &p.id);
                            }
                            (Err(_), _) | (_, Err(_)) => {
                                p.has_api_key = false;
                                p.masked_key = "安全保密仓读取失败".to_string();
                                p.status = ProviderStatus::Error;
                            }
                        }

                        self.provider_order.push(p.id.clone());
                        self.providers.insert(p.id.clone(), p);
                    }
                    return true;
                }
            }
        }
        loaded
    }

    fn persist_settings(&self) {
        if let Some(ref storage) = self.storage {
            let envelope =
                PersistedEnvelope::new(self.settings.clone(), chrono::Utc::now().timestamp());
            let _ = storage.save_envelope("settings.json", &envelope);
        }
    }

    fn persist_providers(&self) {
        if let Some(ref storage) = self.storage {
            let envelope =
                PersistedEnvelope::new(self.list_providers(), chrono::Utc::now().timestamp());
            let _ = storage.save_envelope("providers.json", &envelope);
        }
    }

    /// Loads authoritative built-in provider defaults.
    ///
    /// INVARIANT: Default fixtures must NEVER seed fake/placeholder credentials into the OS keyring.
    /// Providers requiring keys start as `Unconfigured` with no key or binding.
    /// Only Ollama starts as `Ready` without any secret store writes.
    fn load_default_providers(&mut self) {
        let defaults = vec![
            (
                AuthoritativeProvider::DeepSeek,
                "deepseek-chat",
                true, // is_default
            ),
            (AuthoritativeProvider::OpenAi, "gpt-4o", false),
            (
                AuthoritativeProvider::Anthropic,
                "claude-3-5-sonnet-20241022",
                false,
            ),
            (AuthoritativeProvider::Gemini, "gemini-1.5-pro", false),
            (AuthoritativeProvider::Qwen, "qwen-plus", false),
            (AuthoritativeProvider::Zhipu, "glm-4", false),
            (AuthoritativeProvider::Kimi, "moonshot-v1-8k", false),
            (AuthoritativeProvider::Ollama, "llama3", false),
        ];

        for (auth, model, is_def) in defaults {
            let id = auth.id().to_string();
            let name = auth.display_name().to_string();
            let proto = auth.default_protocol().to_string();
            let url = auth.default_base_url().to_string();

            let (has_key, masked_key, status) = if auth.requires_api_key() {
                (false, "".to_string(), ProviderStatus::Unconfigured)
            } else {
                let is_valid_loopback =
                    validate_and_canonicalize_endpoint(&id, &proto, &url).is_ok();
                if is_valid_loopback {
                    (false, "本地无需密钥".to_string(), ProviderStatus::Ready)
                } else {
                    (false, "".to_string(), ProviderStatus::Error)
                }
            };

            self.provider_order.push(id.clone());
            self.providers.insert(
                id.clone(),
                AiProviderConfig {
                    id,
                    name,
                    protocol: proto,
                    base_url: url,
                    model: model.to_string(),
                    has_api_key: has_key,
                    masked_key,
                    status,
                    timeout_secs: 30,
                    is_default: is_def,
                    generation: crate::settings::model::GenerationParams::default(),
                },
            );
            // INVARIANT: Do NOT write any placeholder secrets or bindings to secret_store!
        }
    }

    pub fn get_settings(&self) -> AppSettings {
        self.settings.clone()
    }

    pub fn save_settings(&mut self, settings: AppSettings) -> Result<AppSettings, String> {
        if settings.terminal_font_size < 10 || settings.terminal_font_size > 32 {
            return Err("终端字号必须在 10~32 之间".to_string());
        }
        if settings.terminal_scrollback_lines < 100 || settings.terminal_scrollback_lines > 50000 {
            return Err("终端历史行数必须在 100~50000 之间".to_string());
        }
        self.settings = settings;
        self.persist_settings();
        Ok(self.settings.clone())
    }

    pub fn list_providers(&self) -> Vec<AiProviderConfig> {
        let mut list = Vec::with_capacity(self.provider_order.len());
        for id in &self.provider_order {
            if let Some(p) = self.providers.get(id) {
                list.push(p.clone());
            }
        }
        list
    }

    pub fn get_provider(&self, id: &str) -> Option<&AiProviderConfig> {
        self.providers.get(id)
    }

    pub fn get_provider_mut(&mut self, id: &str) -> Option<&mut AiProviderConfig> {
        self.providers.get_mut(id)
    }

    pub fn update_provider_status(&mut self, id: &str, status: ProviderStatus) {
        if let Some(p) = self.providers.get_mut(id) {
            p.status = status;
            self.persist_providers();
        }
    }

    /// Records that a connection test is in flight for this provider.
    ///
    /// Deliberately **not** persisted. "Testing" is a transient state owned by the
    /// in-flight request; writing it to disk would leave a provider stuck on
    /// "testing" if the process exits mid-test, which is less honest than the last
    /// real verdict. Only the terminal outcomes (`Connected` / `Error`) are written,
    /// by `update_provider_status`.
    pub fn mark_provider_testing(&mut self, id: &str) {
        if let Some(p) = self.providers.get_mut(id) {
            p.status = ProviderStatus::Testing;
        }
    }

    /// Verifies canonical endpoint identity and OS keyring binding immediately before key retrieval.
    /// Secret-store failures are strictly propagated (never silently downgraded to None).
    /// Providers requiring credentials must fail before any test/stream network request when the key is
    /// missing, empty, unbound, corrupted, mismatched, or unreadable.
    pub fn get_verified_provider_and_key(
        &self,
        id: &str,
    ) -> Result<(AiProviderConfig, Option<String>, CanonicalProviderIdentity), String> {
        let trimmed_id = id.trim();
        validate_provider_id(trimmed_id)?;
        let auth_provider = AuthoritativeProvider::from_id(trimmed_id)?;

        let provider = self
            .providers
            .get(trimmed_id)
            .ok_or_else(|| format!("未找到指定的 AI 提供商「{}」", trimmed_id))?
            .clone();

        validate_provider_id(&provider.id)?;
        validate_model_id(&provider.model)?;

        if provider.protocol.trim() != auth_provider.default_protocol() {
            return Err(format!(
                "安全策略拒绝: 提供商「{}」的协议必须为权威默认值「{}」，当前为「{}」",
                auth_provider.display_name(),
                auth_provider.default_protocol(),
                provider.protocol
            ));
        }

        let (_parsed_url, canonical_id) = validate_and_canonicalize_endpoint(
            &provider.id,
            &provider.protocol,
            &provider.base_url,
        )?;

        if !auth_provider.requires_api_key() {
            // Keyless provider (Ollama) - strictly DO NOT touch secret store!
            return Ok((provider, None, canonical_id));
        }

        let secret_key = format!("ai_provider:{}:api_key", provider.id);
        let binding_key = format!("ai_provider:{}:binding", provider.id);

        // Propagate backend secret store errors strictly
        let key_opt = self
            .secret_store
            .get_secret(&secret_key)
            .map_err(|e| format!("读取安全保密仓 API 密钥失败: {}", e))?;
        let binding_opt = self
            .secret_store
            .get_secret(&binding_key)
            .map_err(|e| format!("读取安全保密仓端点绑定记录失败: {}", e))?;

        let key =
            key_opt.ok_or_else(|| "未配置 API 访问密钥。请在设置中输入有效密钥。".to_string())?;
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err("API 访问密钥为空。请在设置中输入有效密钥。".to_string());
        }
        validate_api_key(trimmed)?;

        let binding_str = binding_opt.ok_or_else(|| {
            "安全策略拒绝: 现有凭据属于未绑定的旧版凭据，出于安全策略已禁用，请重新在设置中输入密钥建立安全绑定。".to_string()
        })?;

        let binding = CanonicalProviderIdentity::from_keyring_record(&binding_str)
            .map_err(|e| format!("端点绑定记录校验失败: {}，请重新输入密钥。", e))?;

        if !binding.matches(&canonical_id) {
            return Err(format!(
                "安全策略拒绝: 端点配置与已存储密钥的安全绑定不匹配，拒绝使用。\n已绑定: {}://{}:{}{}\n当前端点: {}://{}:{}{}",
                binding.scheme, binding.host, binding.port, binding.base_path,
                canonical_id.scheme, canonical_id.host, canonical_id.port, canonical_id.base_path
            ));
        }

        Ok((provider, Some(trimmed.to_string()), canonical_id))
    }

    pub fn secret_store(&self) -> Arc<dyn SecretStore> {
        self.secret_store.clone()
    }

    /// Saves provider configuration and credentials using a fail-closed replacement protocol:
    /// 1. Invalidate/delete the binding first.
    /// 2. Write the new credential.
    /// 3. Publish the new binding last.
    ///
    /// Any intermediate failure leaves the credential unusable.
    pub fn save_provider(
        &mut self,
        mut config: AiProviderConfig,
        new_key: Option<String>,
    ) -> Result<AiProviderConfig, String> {
        let trimmed_id = config.id.trim();
        if trimmed_id.is_empty() {
            return Err("提供商 ID 不能为空".to_string());
        }

        // The cap applies to new providers only; updating an existing one must keep
        // working once the map is full.
        if !self.providers.contains_key(trimmed_id) && self.providers.len() >= MAX_PROVIDERS {
            return Err(format!("AI 提供商数量已达上限 ({})", MAX_PROVIDERS));
        }

        validate_provider_id(trimmed_id)?;
        let auth_provider = AuthoritativeProvider::from_id(trimmed_id)?;

        if config.protocol.trim() != auth_provider.default_protocol() {
            return Err(format!(
                "安全策略拒绝: 提供商「{}」的协议必须为权威默认值「{}」，收到「{}」",
                auth_provider.display_name(),
                auth_provider.default_protocol(),
                config.protocol
            ));
        }

        config.validate()?;
        validate_model_id(&config.model)?;

        let (_parsed_url, canonical_id) =
            validate_and_canonicalize_endpoint(&config.id, &config.protocol, &config.base_url)?;

        if !auth_provider.requires_api_key() {
            // Keyless provider (Ollama)
            if let Some(ref k) = new_key {
                if !k.trim().is_empty() {
                    return Err(
                        "安全策略拒绝: Ollama 为免密钥本地提供商，禁止为其提供或存储 API 密钥"
                            .to_string(),
                    );
                }
            }
            // DO NOT touch secret store at all!
            config.has_api_key = false;
            config.masked_key = Self::mask_key(false, &config.id);
            config.status = ProviderStatus::Ready;
        } else {
            // Key-requiring provider
            let secret_key = format!("ai_provider:{}:api_key", config.id);
            let binding_key = format!("ai_provider:{}:binding", config.id);

            let existing_key = self
                .secret_store
                .get_secret(&secret_key)
                .map_err(|e| format!("读取安全保密仓 API 密钥失败: {}", e))?;
            let existing_binding_str = self
                .secret_store
                .get_secret(&binding_key)
                .map_err(|e| format!("读取安全保密仓端点绑定记录失败: {}", e))?;

            let has_new_key = new_key
                .as_ref()
                .map(|k| !k.trim().is_empty())
                .unwrap_or(false);

            if has_new_key {
                let key = new_key.unwrap();
                let trimmed = key.trim();
                validate_api_key(trimmed)?;

                // FAIL-CLOSED REPLACEMENT PROTOCOL:
                // Step 1: Invalidate/delete existing binding before replacing credential.
                self.secret_store
                    .delete_secret(&binding_key)
                    .map_err(|e| format!("更换密钥前失效旧端点绑定失败: {}", e))?;

                // Step 2: Write new credential.
                self.secret_store
                    .set_secret(&secret_key, trimmed)
                    .map_err(|e| format!("保存 API 密钥失败: {}", e))?;

                // Step 3: Publish new binding last.
                let record_str = canonical_id.to_keyring_record()?;
                self.secret_store
                    .set_secret(&binding_key, &record_str)
                    .map_err(|e| format!("保存端点绑定记录失败: {}", e))?;

                config.has_api_key = true;
                config.masked_key = Self::mask_key(true, &config.id);
                config.status = ProviderStatus::Ready;
            } else if let Some(_current_key) = existing_key {
                let existing_binding_raw = existing_binding_str.ok_or_else(|| {
                    "安全策略拒绝: 现有凭据属于未绑定的旧版凭据，必须重新输入 API 密钥建立端点绑定。".to_string()
                })?;

                let existing_binding =
                    CanonicalProviderIdentity::from_keyring_record(&existing_binding_raw)
                        .map_err(|_| "存储的端点绑定记录损坏，请重新输入 API 密钥。".to_string())?;

                if !existing_binding.matches(&canonical_id) {
                    return Err(format!(
                        "安全策略拒绝: 变更已绑定端点字段必须重新提供 API 密钥。\n原有绑定: {}://{}:{}{}\n当前尝试: {}://{}:{}{}",
                        existing_binding.scheme, existing_binding.host, existing_binding.port, existing_binding.base_path,
                        canonical_id.scheme, canonical_id.host, canonical_id.port, canonical_id.base_path,
                    ));
                }

                config.has_api_key = true;
                config.masked_key = Self::mask_key(true, &config.id);
            } else {
                config.has_api_key = false;
                config.masked_key = "".to_string();
                config.status = ProviderStatus::Unconfigured;
            }
        }

        if config.is_default {
            for p in self.providers.values_mut() {
                p.is_default = false;
            }
            self.settings.default_ai_provider_id = Some(config.id.clone());
        }

        if !self.providers.contains_key(&config.id) {
            self.provider_order.push(config.id.clone());
        }

        self.providers.insert(config.id.clone(), config.clone());
        self.persist_providers();
        Ok(config)
    }

    /// Deleting a provider consistently removes configuration, API key, and keyring binding.
    /// Invalidation protocol:
    /// 1. Authoritatively validate provider ID and closed classification before touching the secret store.
    /// 2. For keyless providers (Ollama), do NOT touch the secret store.
    /// 3. For key-requiring providers: invalidate/delete binding first, invalidate/delete key second.
    /// 4. Propagate backend failure; only remove and persist config after safe invalidation succeeds.
    pub fn delete_provider(&mut self, id: &str) -> Result<bool, String> {
        let trimmed_id = id.trim();
        if trimmed_id.is_empty() {
            return Err("提供商 ID 不能为空".to_string());
        }
        validate_provider_id(trimmed_id)?;
        let auth_provider = AuthoritativeProvider::from_id(trimmed_id)?;

        // Only touch secret store if provider requires credentials
        if auth_provider.requires_api_key() {
            let binding_key = format!("ai_provider:{}:binding", auth_provider.id());
            let secret_key = format!("ai_provider:{}:api_key", auth_provider.id());

            // Step 1: Invalidate binding first, propagate errors
            self.secret_store
                .delete_secret(&binding_key)
                .map_err(|e| format!("删除端点绑定记录失败: {}", e))?;

            // Step 2: Delete key second, propagate errors
            self.secret_store
                .delete_secret(&secret_key)
                .map_err(|e| format!("删除 API 密钥失败: {}", e))?;
        }

        // Step 3: Remove from config only after safe invalidation
        if self.providers.remove(trimmed_id).is_some() {
            self.provider_order.retain(|item| item != trimmed_id);
            if self.settings.default_ai_provider_id.as_deref() == Some(trimmed_id) {
                self.settings.default_ai_provider_id = self.provider_order.first().cloned();
            }
            self.persist_providers();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Performs real endpoint test via ProviderDispatcher with pre-flight identity and binding verification.
    pub fn test_provider(&self, id: &str) -> Result<String, String> {
        let (provider, key_opt, _canonical_id) = self.get_verified_provider_and_key(id)?;
        let auth_provider = AuthoritativeProvider::from_id(&provider.id)?;

        if auth_provider.requires_api_key() && key_opt.as_deref().unwrap_or("").trim().is_empty() {
            return Err("未配置 API 访问密钥。请在设置中输入有效密钥。".to_string());
        }

        match tokio::runtime::Handle::try_current() {
            Ok(handle) => tokio::task::block_in_place(|| {
                handle.block_on(ProviderDispatcher::test_provider_connection(
                    &provider.base_url,
                    &provider.id,
                    key_opt.as_deref(),
                    provider.timeout_secs,
                ))
            })
            .map(|outcome| outcome.message),
            Err(_) => {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("启动测试运行时失败: {}", e))?;
                rt.block_on(ProviderDispatcher::test_provider_connection(
                    &provider.base_url,
                    &provider.id,
                    key_opt.as_deref(),
                    provider.timeout_secs,
                ))
                .map(|outcome| outcome.message)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::RwLock;

    /// Recording SecretStore to verify default fixtures never seed credentials into the keyring
    /// and track all keyring interactions.
    #[derive(Default)]
    struct RecordingSecretStore {
        inner: InMemorySecretStore,
        get_calls: RwLock<Vec<String>>,
        set_calls: RwLock<Vec<(String, String)>>,
        delete_calls: RwLock<Vec<String>>,
    }

    impl RecordingSecretStore {
        fn new() -> Self {
            Self::default()
        }
    }

    impl SecretStore for RecordingSecretStore {
        fn get_secret(&self, key: &str) -> Result<Option<String>, String> {
            self.get_calls.write().unwrap().push(key.to_string());
            self.inner.get_secret(key)
        }

        fn set_secret(&self, key: &str, value: &str) -> Result<(), String> {
            self.set_calls
                .write()
                .unwrap()
                .push((key.to_string(), value.to_string()));
            self.inner.set_secret(key, value)
        }

        fn delete_secret(&self, key: &str) -> Result<bool, String> {
            self.delete_calls.write().unwrap().push(key.to_string());
            self.inner.delete_secret(key)
        }
    }

    /// SecretStore that always returns errors simulating a locked or unavailable OS keyring.
    struct AlwaysErroringSecretStore;

    impl SecretStore for AlwaysErroringSecretStore {
        fn get_secret(&self, _key: &str) -> Result<Option<String>, String> {
            Err("Keyring is locked or unavailable".to_string())
        }

        fn set_secret(&self, _key: &str, _value: &str) -> Result<(), String> {
            Err("Keyring is locked or unavailable".to_string())
        }

        fn delete_secret(&self, _key: &str) -> Result<bool, String> {
            Err("Keyring is locked or unavailable".to_string())
        }
    }

    /// Fault-injecting SecretStore for deterministic failure step testing.
    #[derive(Default)]
    struct FaultInjectingSecretStore {
        inner: InMemorySecretStore,
        fail_delete_for_key: RwLock<Option<String>>,
        fail_set_for_key: RwLock<Option<String>>,
        fail_get_for_key: RwLock<Option<String>>,
    }

    impl FaultInjectingSecretStore {
        fn new() -> Self {
            Self::default()
        }

        fn inject_fail_delete(&self, key_contains: &str) {
            *self.fail_delete_for_key.write().unwrap() = Some(key_contains.to_string());
        }

        fn inject_fail_set(&self, key_contains: &str) {
            *self.fail_set_for_key.write().unwrap() = Some(key_contains.to_string());
        }

        fn inject_fail_get(&self, key_contains: &str) {
            *self.fail_get_for_key.write().unwrap() = Some(key_contains.to_string());
        }

        fn clear_faults(&self) {
            *self.fail_delete_for_key.write().unwrap() = None;
            *self.fail_set_for_key.write().unwrap() = None;
            *self.fail_get_for_key.write().unwrap() = None;
        }
    }

    impl SecretStore for FaultInjectingSecretStore {
        fn get_secret(&self, key: &str) -> Result<Option<String>, String> {
            if let Some(ref needle) = *self.fail_get_for_key.read().unwrap() {
                if key.contains(needle) {
                    return Err(format!("Fault injected get failure for '{}'", key));
                }
            }
            self.inner.get_secret(key)
        }

        fn set_secret(&self, key: &str, value: &str) -> Result<(), String> {
            if let Some(ref needle) = *self.fail_set_for_key.read().unwrap() {
                if key.contains(needle) {
                    return Err(format!("Fault injected set failure for '{}'", key));
                }
            }
            self.inner.set_secret(key, value)
        }

        fn delete_secret(&self, key: &str) -> Result<bool, String> {
            if let Some(ref needle) = *self.fail_delete_for_key.read().unwrap() {
                if key.contains(needle) {
                    return Err(format!("Fault injected delete failure for '{}'", key));
                }
            }
            self.inner.delete_secret(key)
        }
    }

    #[test]
    fn test_default_fixtures_never_seed_fake_secrets_into_keyring() {
        let recording = Arc::new(RecordingSecretStore::new());
        let store = SettingsStore::new(recording.clone(), None);

        // Prove that NO set_secret call was made during initialization
        let sets = recording.set_calls.read().unwrap();
        assert!(
            sets.is_empty(),
            "Default fixtures must NEVER seed secrets into OS keyring, found: {:?}",
            *sets
        );

        // Prove providers requiring keys are Unconfigured with no key
        let list = store.list_providers();
        for p in list {
            if p.id == "ollama" {
                assert_eq!(p.status, ProviderStatus::Ready);
                assert!(!p.has_api_key);
                assert_eq!(p.masked_key, "本地无需密钥");
            } else {
                assert_eq!(
                    p.status,
                    ProviderStatus::Unconfigured,
                    "Provider '{}' must be unconfigured by default",
                    p.id
                );
                assert!(!p.has_api_key);
                assert_eq!(p.masked_key, "");
            }
        }
    }

    #[test]
    fn test_fault_injecting_secret_store_replacement_failure_steps() {
        let faults = Arc::new(FaultInjectingSecretStore::new());
        let mut store = SettingsStore::new(faults.clone(), None);

        let p = store.get_provider("openai").unwrap().clone();

        // 1. Initial valid key save
        store
            .save_provider(p.clone(), Some("sk-initial-valid-key".to_string()))
            .expect("save initial");
        assert!(store.get_verified_provider_and_key("openai").is_ok());

        // Step 1 failure: delete binding fails during replacement
        faults.inject_fail_delete("binding");
        let err1 = store
            .save_provider(p.clone(), Some("sk-new-key-1".to_string()))
            .unwrap_err();
        assert!(err1.contains("更换密钥前失效旧端点绑定失败"));
        faults.clear_faults();

        // Step 2 failure: set api_key fails during replacement
        // Binding was deleted in step 1 of replacement!
        faults.inject_fail_set("api_key");
        let err2 = store
            .save_provider(p.clone(), Some("sk-new-key-2".to_string()))
            .unwrap_err();
        assert!(err2.contains("保存 API 密钥失败"));
        faults.clear_faults();
        // Since binding was deleted in step 1, provider is left unusable (fails closed)!
        let verify_res2 = store.get_verified_provider_and_key("openai");
        assert!(verify_res2.is_err());

        // Step 3 failure: set binding fails during replacement
        faults.inject_fail_set("binding");
        let err3 = store
            .save_provider(p.clone(), Some("sk-new-key-3".to_string()))
            .unwrap_err();
        assert!(err3.contains("保存端点绑定记录失败"));
        faults.clear_faults();
        // Missing binding -> unusable!
        let verify_res3 = store.get_verified_provider_and_key("openai");
        assert!(verify_res3.is_err());
        assert!(verify_res3.unwrap_err().contains("未绑定的旧版凭据"));
    }

    #[test]
    fn test_fault_injecting_secret_store_deletion_failure_steps() {
        let faults = Arc::new(FaultInjectingSecretStore::new());
        let mut store = SettingsStore::new(faults.clone(), None);

        let p = store.get_provider("deepseek").unwrap().clone();
        store
            .save_provider(p.clone(), Some("sk-deepseek-key".to_string()))
            .expect("save");

        // Step 1 failure: delete binding fails
        faults.inject_fail_delete("binding");
        let err1 = store.delete_provider("deepseek").unwrap_err();
        assert!(err1.contains("删除端点绑定记录失败"));
        // Config must NOT be removed on failure
        assert!(store.get_provider("deepseek").is_some());
        faults.clear_faults();

        // Step 2 failure: delete api_key fails
        faults.inject_fail_delete("api_key");
        let err2 = store.delete_provider("deepseek").unwrap_err();
        assert!(err2.contains("删除 API 密钥失败"));
        assert!(store.get_provider("deepseek").is_some());
        faults.clear_faults();

        // Successful deletion
        let deleted = store.delete_provider("deepseek").unwrap();
        assert!(deleted);
        assert!(store.get_provider("deepseek").is_none());
        assert!(!faults.has_secret("ai_provider:deepseek:api_key").unwrap());
        assert!(!faults.has_secret("ai_provider:deepseek:binding").unwrap());
    }

    #[test]
    fn test_secret_store_backend_read_error_propagated() {
        let faults = Arc::new(FaultInjectingSecretStore::new());
        let mut store = SettingsStore::new(faults.clone(), None);

        let p = store.get_provider("openai").unwrap().clone();
        store
            .save_provider(p, Some("sk-valid-key".to_string()))
            .unwrap();

        // Inject read failure
        faults.inject_fail_get("api_key");
        let res = store.get_verified_provider_and_key("openai");
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("读取安全保密仓 API 密钥失败"));

        let test_res = store.test_provider("openai");
        assert!(test_res.is_err());
        assert!(test_res
            .unwrap_err()
            .contains("读取安全保密仓 API 密钥失败"));
    }

    #[test]
    fn test_settings_save_and_validation() {
        let mut store = SettingsStore::default();

        let mut settings = store.get_settings();
        settings.terminal_font_size = 14;
        settings.terminal_scrollback_lines = 2000;
        let saved = store.save_settings(settings).expect("save settings");
        assert_eq!(saved.terminal_font_size, 14);
        assert_eq!(saved.terminal_scrollback_lines, 2000);

        let mut bad_settings = store.get_settings();
        bad_settings.terminal_font_size = 5;
        assert!(store.save_settings(bad_settings).is_err());
    }

    #[test]
    fn test_provider_key_vault_masking_and_isolation() {
        let secrets = Arc::new(InMemorySecretStore::new());
        let mut store = SettingsStore::new(secrets.clone(), None);

        let p = store.get_provider("deepseek").unwrap().clone();
        let secret_key = "sk-super-secret-key-1234567890".to_string();
        let saved = store
            .save_provider(p, Some(secret_key.clone()))
            .expect("save provider");

        assert_ne!(saved.masked_key, secret_key);
        assert!(saved.masked_key.contains("••••"));
        assert!(saved.has_api_key);
        assert_eq!(saved.status, ProviderStatus::Ready);

        let stored_key = secrets
            .get_secret(&format!("ai_provider:{}:api_key", saved.id))
            .unwrap()
            .unwrap();
        assert_eq!(stored_key, secret_key);

        let stored_binding = secrets
            .get_secret(&format!("ai_provider:{}:binding", saved.id))
            .unwrap()
            .unwrap();
        assert!(stored_binding.contains("api.deepseek.com"));

        let json = serde_json::to_string(&saved).unwrap();
        assert!(!json.contains(&secret_key));
    }

    #[test]
    fn test_endpoint_changes_with_and_without_replacement_key() {
        let secrets = Arc::new(InMemorySecretStore::new());
        let mut store = SettingsStore::new(secrets.clone(), None);

        let p = store.get_provider("deepseek").unwrap().clone();

        // 1. Initial save with key
        store
            .save_provider(p.clone(), Some("sk-original-key".to_string()))
            .expect("save initial");

        // 2. Change endpoint to invalid operation endpoint -> FAILS validation
        let mut mutated = p.clone();
        mutated.base_url = "https://api.deepseek.com/chat/completions".to_string();
        let err = store.save_provider(mutated.clone(), None).unwrap_err();
        assert!(err.contains("安全策略拒绝"));

        // 3. Change endpoint without replacement key -> FAILS
        let mut mutated_path = p.clone();
        mutated_path.base_url = "https://api.deepseek.com/v1".to_string();
        let err2 = store.save_provider(mutated_path.clone(), None).unwrap_err();
        assert!(err2.contains("必须重新提供 API 密钥") || err2.contains("安全策略拒绝"));

        // 4. Change endpoint with replacement key -> SUCCEEDS
        let updated = store
            .save_provider(mutated_path.clone(), Some("sk-replacement-key".to_string()))
            .expect("save with new key");
        assert!(updated.has_api_key);
    }

    #[test]
    fn test_locked_keyring_leaves_ollama_usable_while_key_requiring_providers_fail_closed() {
        let erroring_store = Arc::new(AlwaysErroringSecretStore);
        let mut store = SettingsStore::new(erroring_store, None);

        // 1. Ollama is Ready by default without touching secret store
        let ollama = store.get_provider("ollama").unwrap().clone();
        assert_eq!(ollama.status, ProviderStatus::Ready);
        assert!(!ollama.has_api_key);
        assert_eq!(ollama.masked_key, "本地无需密钥");

        // 2. get_verified_provider_and_key for Ollama succeeds with None key and valid canonical id
        let (v_ollama, key_opt, canonical_id) = store
            .get_verified_provider_and_key("ollama")
            .expect("Ollama must be usable even if keyring is locked");
        assert_eq!(v_ollama.id, "ollama");
        assert!(key_opt.is_none());
        assert_eq!(canonical_id.host, "localhost");
        assert_eq!(canonical_id.base_path, "");

        // 3. save_provider for Ollama succeeds without key
        let saved_ollama = store
            .save_provider(ollama.clone(), None)
            .expect("Ollama save must not touch erroring keyring");
        assert_eq!(saved_ollama.status, ProviderStatus::Ready);

        // 4. save_provider for Ollama REJECTS a supplied non-empty key (fail-closed, no secret stored)
        let key_err = store
            .save_provider(ollama.clone(), Some("unneeded-secret-key".to_string()))
            .unwrap_err();
        assert!(key_err.contains("免密钥本地提供商"));

        // 5. delete_provider for Ollama succeeds without touching erroring secret store
        let del_res = store
            .delete_provider("ollama")
            .expect("Ollama delete must not touch keyring");
        assert!(del_res);
        assert!(store.get_provider("ollama").is_none());

        // 6. Prove EVERY key-requiring provider strictly fails closed when secret store errors
        for key_req_id in &[
            "deepseek",
            "openai",
            "anthropic",
            "gemini",
            "qwen",
            "zhipu",
            "kimi",
        ] {
            // Verification fails closed
            let v_res = store.get_verified_provider_and_key(key_req_id);
            assert!(v_res.is_err(), "Provider {} must fail closed", key_req_id);
            assert!(v_res.unwrap_err().contains("安全保密仓"));

            // Save with key fails closed
            let p = store.get_provider(key_req_id).unwrap().clone();
            let save_res = store.save_provider(p, Some("sk-valid-token".to_string()));
            assert!(
                save_res.is_err(),
                "Provider {} save must fail closed",
                key_req_id
            );

            // Delete fails closed
            let del_err = store.delete_provider(key_req_id);
            assert!(
                del_err.is_err(),
                "Provider {} delete must fail closed",
                key_req_id
            );
        }
    }

    #[test]
    fn test_delete_provider_does_not_touch_secret_store_for_invalid_or_unknown_ids() {
        let recording = Arc::new(RecordingSecretStore::new());
        let mut store = SettingsStore::new(recording.clone(), None);

        // 1. Empty ID rejected before secret store
        assert!(store.delete_provider("").is_err());
        assert!(recording.delete_calls.read().unwrap().is_empty());

        // 2. Whitespace ID rejected before secret store
        assert!(store.delete_provider("   ").is_err());
        assert!(recording.delete_calls.read().unwrap().is_empty());

        // 3. Invalid characters rejected before secret store
        assert!(store.delete_provider("bad/id/../../traversal").is_err());
        assert!(recording.delete_calls.read().unwrap().is_empty());

        // 4. Unknown/custom provider rejected before secret store
        assert!(store.delete_provider("custom-gateway").is_err());
        assert!(recording.delete_calls.read().unwrap().is_empty());
        assert!(store.delete_provider("openai-compatible").is_err());
        assert!(recording.delete_calls.read().unwrap().is_empty());

        // 5. Ollama deletion does NOT touch secret store
        let del_ol = store.delete_provider("ollama").unwrap();
        assert!(del_ol);
        assert!(recording.delete_calls.read().unwrap().is_empty());

        // 6. Authorized key-requiring provider deletion DOES touch secret store
        let del_ds = store.delete_provider("deepseek").unwrap();
        assert!(del_ds);
        let deletes = recording.delete_calls.read().unwrap().clone();
        assert_eq!(deletes.len(), 2);
        assert_eq!(deletes[0], "ai_provider:deepseek:binding");
        assert_eq!(deletes[1], "ai_provider:deepseek:api_key");
    }

    #[test]
    fn test_protocol_tampering_rejected_in_save_and_verified_get() {
        let mut store = SettingsStore::default();
        let mut p = store.get_provider("deepseek").unwrap().clone();

        // Tamper protocol
        p.protocol = "OpenAI Compatible".to_string();
        let save_err = store
            .save_provider(p.clone(), Some("sk-valid-key".to_string()))
            .unwrap_err();
        assert!(save_err.contains("安全策略拒绝") && save_err.contains("协议"));

        // Tamper directly in map to verify get_verified_provider_and_key enforces protocol match
        let valid_p = store.get_provider("deepseek").unwrap().clone();
        store
            .save_provider(valid_p.clone(), Some("sk-valid-key".to_string()))
            .unwrap();
        if let Some(in_mem) = store.get_provider_mut("deepseek") {
            in_mem.protocol = "DashScope".to_string();
        }
        let get_err = store.get_verified_provider_and_key("deepseek").unwrap_err();
        assert!(get_err.contains("安全策略拒绝") && get_err.contains("协议"));
    }

    #[test]
    fn test_legacy_unbound_key_treated_as_unusable() {
        let secrets = Arc::new(InMemorySecretStore::new());
        let mut store = SettingsStore::new(secrets.clone(), None);

        let p = store.get_provider("deepseek").unwrap().clone();

        secrets
            .set_secret("ai_provider:deepseek:api_key", "sk-legacy-unbound-key")
            .unwrap();

        let result = store.get_verified_provider_and_key("deepseek");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("未绑定的旧版凭据"));

        let save_err = store.save_provider(p.clone(), None).unwrap_err();
        assert!(save_err.contains("未绑定的旧版凭据"));

        let saved = store
            .save_provider(p, Some("sk-reentered-key".to_string()))
            .expect("re-enter key");
        assert!(saved.has_api_key);
        assert!(store.get_verified_provider_and_key("deepseek").is_ok());
    }

    #[test]
    fn test_settings_durable_persistence() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_settings_test_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secrets = Arc::new(InMemorySecretStore::new());

        let mut store = SettingsStore::new(secrets.clone(), Some(storage.clone()));
        let mut settings = store.get_settings();
        settings.terminal_font_size = 18;
        store.save_settings(settings).expect("save");

        let store2 = SettingsStore::new(secrets, Some(storage));
        assert_eq!(store2.get_settings().terminal_font_size, 18);

        let _ = fs::remove_dir_all(&temp_dir);
    }

    /// CORE INVARIANT: no provider is reported `Connected` until a real connection
    /// test has succeeded. A fresh install has *configured but untested* providers
    /// (Ollama) and *unconfigured* ones — never a verified connection. The UI reads
    /// `Connected` as "已连接", so this is the state that must not be faked.
    #[test]
    fn no_provider_is_connected_before_a_successful_test() {
        let mut store = SettingsStore::default();

        for p in store.list_providers() {
            assert_ne!(
                p.status,
                ProviderStatus::Connected,
                "provider '{}' must not be Connected before any successful test",
                p.id
            );
        }

        // Ollama has a valid default loopback endpoint, but a valid endpoint is not
        // a verdict: it is "configured, not yet tested".
        let ollama = store.get_provider("ollama").expect("ollama").clone();
        assert_eq!(ollama.status, ProviderStatus::Ready);
        assert_ne!(ollama.status, ProviderStatus::Connected);

        // Saving a provider config (even with a key) yields "configured, untested",
        // never a verified connection.
        let keyed = store.get_provider("deepseek").expect("deepseek").clone();
        let saved = store
            .save_provider(keyed, Some("sk-test-key-1234567890".to_string()))
            .expect("save keyed provider");
        assert_eq!(saved.status, ProviderStatus::Ready);
        assert_ne!(saved.status, ProviderStatus::Connected);

        let saved_ollama = store.save_provider(ollama, None).expect("save ollama");
        assert_eq!(saved_ollama.status, ProviderStatus::Ready);
    }

    /// A connection-test verdict survives a store restart, so reopening settings
    /// shows the same result. Both terminal outcomes are covered, including the
    /// keyless provider whose status the loader otherwise recomputes.
    #[test]
    fn a_connection_test_verdict_is_persisted_across_a_restart() {
        let temp_dir = std::env::temp_dir().join(format!(
            "shellaxon_provider_status_{}",
            uuid::Uuid::new_v4()
        ));
        let storage = StorageManager::new(&temp_dir);
        let secrets = Arc::new(InMemorySecretStore::new());

        {
            let mut store = SettingsStore::new(secrets.clone(), Some(storage.clone()));
            store.update_provider_status("deepseek", ProviderStatus::Connected);
            store.update_provider_status("openai", ProviderStatus::Error);
            // A keyless provider's real verdict must not be recomputed away on load.
            store.update_provider_status("ollama", ProviderStatus::Connected);
        }

        let reopened = SettingsStore::new(secrets, Some(storage));
        assert_eq!(
            reopened.get_provider("deepseek").unwrap().status,
            ProviderStatus::Connected
        );
        assert_eq!(
            reopened.get_provider("openai").unwrap().status,
            ProviderStatus::Error
        );
        assert_eq!(
            reopened.get_provider("ollama").unwrap().status,
            ProviderStatus::Connected,
            "a keyless provider's recorded verdict must survive a restart"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }

    /// The in-flight "testing" marker is not persisted: a provider is never left
    /// reporting "testing" after the process restarts, and it never clobbers a
    /// previously recorded verdict on disk.
    #[test]
    fn the_in_flight_testing_marker_is_not_persisted() {
        let temp_dir = std::env::temp_dir().join(format!(
            "shellaxon_provider_testing_{}",
            uuid::Uuid::new_v4()
        ));
        let storage = StorageManager::new(&temp_dir);
        let secrets = Arc::new(InMemorySecretStore::new());

        {
            let mut store = SettingsStore::new(secrets.clone(), Some(storage.clone()));
            store.update_provider_status("deepseek", ProviderStatus::Connected);
            store.mark_provider_testing("deepseek");
            // In memory the provider is now "testing"...
            assert_eq!(
                store.get_provider("deepseek").unwrap().status,
                ProviderStatus::Testing
            );
        }

        // ...but the persisted verdict is unchanged.
        let reopened = SettingsStore::new(secrets, Some(storage));
        assert_eq!(
            reopened.get_provider("deepseek").unwrap().status,
            ProviderStatus::Connected,
            "a transient 'testing' marker must never be persisted"
        );

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
