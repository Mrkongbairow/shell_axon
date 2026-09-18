//! Portable configuration export and import.
//!
//! Secrets are never included
//! --------------------------
//! An export contains host definitions, groups, provider configuration, settings
//! and layout. It contains **no API keys, passwords, private keys or passphrases**,
//! and an import file is never allowed to supply them.
//!
//! That is a deliberate boundary rather than an unfinished feature. Migrating
//! credentials needs its own design — encryption, an explicit authorisation step,
//! and a decision about where the key material lives — and a plaintext export is
//! exactly the shape that turns "back up my config" into "email my secrets".
//!
//! What the export does record is whether a credential *was* configured, so the
//! user can see what needs re-entering after an import.

use serde::{Deserialize, Serialize};

use crate::hosts::groups::HostGroup;
use crate::hosts::model::HostProfile;
use crate::settings::layout::WorkspaceLayout;
use crate::settings::model::AppSettings;

/// Current portable format version.
pub const PORTABLE_FORMAT_VERSION: u32 = 1;

/// Maximum bytes accepted for an import payload.
///
/// The payload is user-supplied and parsed in memory, so it is bounded like any
/// other untrusted input.
pub const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum items accepted in any one collection.
pub const MAX_IMPORT_ITEMS: usize = 500;

/// A provider as it appears in a portable file.
///
/// Deliberately not `AiProviderConfig`: that type carries `has_api_key` and
/// `masked_key`, and reusing it would invite a future change to start serialising a
/// real key through the export path. This type cannot hold a secret by construction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableProvider {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub base_url: String,
    pub model: String,
    pub timeout_secs: u32,
    pub is_default: bool,
    /// Whether a credential is configured for this provider.
    ///
    /// Recorded so the user knows what to re-enter; the credential itself is never
    /// written.
    #[serde(default)]
    pub has_credential: bool,
    #[serde(default)]
    pub generation: crate::settings::model::GenerationParams,
}

/// A complete, secret-free configuration bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortableConfig {
    /// Format version, so a future change can migrate rather than guess.
    pub format_version: u32,
    pub exported_at_utc: i64,
    pub hosts: Vec<HostProfile>,
    pub groups: Vec<HostGroup>,
    pub providers: Vec<PortableProvider>,
    pub settings: AppSettings,
    pub layout: WorkspaceLayout,
    /// Names of the fields this export deliberately omits.
    ///
    /// Carried in the file so the omission is visible to whoever opens it, rather
    /// than looking like the configuration simply had no credentials.
    #[serde(default)]
    pub omitted_secret_fields: Vec<String>,
}

impl PortableConfig {
    /// Checks the bundle's structure before anything is applied.
    ///
    /// Validates counts, the format version, and every item that has its own
    /// authoritative validator. Endpoint and provider validation is delegated to the
    /// same functions a normal save uses, so an import cannot introduce a
    /// configuration the UI would have rejected.
    pub fn validate(&self) -> Result<(), String> {
        if self.format_version > PORTABLE_FORMAT_VERSION {
            return Err(format!(
                "配置文件版本 {} 高于本版本支持的 {}，请升级后再导入",
                self.format_version, PORTABLE_FORMAT_VERSION
            ));
        }

        for (label, count) in [
            ("主机", self.hosts.len()),
            ("分组", self.groups.len()),
            ("AI 提供商", self.providers.len()),
        ] {
            if count > MAX_IMPORT_ITEMS {
                return Err(format!(
                    "{}数量 {} 超过上限 {}",
                    label, count, MAX_IMPORT_ITEMS
                ));
            }
        }

        for host in &self.hosts {
            host.validate()
                .map_err(|e| format!("主机「{}」无效：{}", host.name, e))?;
        }

        for provider in &self.providers {
            crate::assistant::policy::validate_provider_id(&provider.id)?;
            crate::assistant::policy::validate_model_id(&provider.model)?;
            if provider.timeout_secs == 0 || provider.timeout_secs > 300 {
                return Err(format!(
                    "提供商「{}」的超时时间必须在 1~300 秒之间",
                    provider.name
                ));
            }
            // The same endpoint policy a normal save applies, so an import cannot
            // smuggle in an endpoint the UI would reject.
            let _ = crate::assistant::policy::validate_and_canonicalize_endpoint(
                &provider.id,
                &provider.protocol,
                &provider.base_url,
            )
            .map_err(|e| format!("提供商「{}」端点无效：{}", provider.name, e))?;
            provider
                .generation
                .validate()
                .map_err(|e| format!("提供商「{}」的生成参数无效：{}", provider.name, e))?;
        }

        // Group names go through the same validator used when creating one.
        let mut seen_names: Vec<String> = Vec::new();
        for group in &self.groups {
            let normalized = crate::hosts::groups::validate_group_name(&group.name)
                .map_err(|e| format!("分组「{}」无效：{}", group.name, e))?;
            let key = normalized.to_lowercase();
            if seen_names.contains(&key) {
                return Err(format!("分组「{}」在文件中重复出现", normalized));
            }
            seen_names.push(key);
        }

        Ok(())
    }

    /// Builds the list of omitted fields recorded in the export.
    pub fn omitted_fields() -> Vec<String> {
        vec![
            "ai_provider_api_keys".to_string(),
            "host_passwords".to_string(),
            "host_private_keys".to_string(),
            "host_key_passphrases".to_string(),
        ]
    }
}

/// A JSON string produced by an export.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortableExport {
    pub filename_suggestion: String,
    pub json: String,
    /// Byte length of the payload, so the UI can report it without re-encoding.
    pub size_bytes: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_bundle() -> PortableConfig {
        PortableConfig {
            format_version: PORTABLE_FORMAT_VERSION,
            exported_at_utc: 1_700_000_000,
            hosts: Vec::new(),
            groups: Vec::new(),
            providers: Vec::new(),
            settings: AppSettings::default(),
            layout: WorkspaceLayout::default(),
            omitted_secret_fields: PortableConfig::omitted_fields(),
        }
    }

    #[test]
    fn an_empty_bundle_is_valid() {
        assert!(minimal_bundle().validate().is_ok());
    }

    /// A file from a newer build must be refused rather than partially applied.
    #[test]
    fn a_newer_format_version_is_refused() {
        let bundle = PortableConfig {
            format_version: PORTABLE_FORMAT_VERSION + 1,
            ..minimal_bundle()
        };
        let err = bundle.validate().unwrap_err();
        assert!(err.contains("版本"));
    }

    #[test]
    fn oversized_collections_are_refused() {
        let bundle = PortableConfig {
            groups: (0..(MAX_IMPORT_ITEMS + 1))
                .map(|i| HostGroup {
                    id: format!("grp-{i}"),
                    name: format!("group-{i}"),
                    order: i as u32,
                    created_at_utc: 0,
                    updated_at_utc: 0,
                })
                .collect(),
            ..minimal_bundle()
        };
        assert!(bundle.validate().is_err());
    }

    /// Duplicate group names would create two indistinguishable groups.
    #[test]
    fn duplicate_group_names_are_refused() {
        let bundle = PortableConfig {
            groups: vec![
                HostGroup {
                    id: "a".into(),
                    name: "Production".into(),
                    order: 1,
                    created_at_utc: 0,
                    updated_at_utc: 0,
                },
                HostGroup {
                    id: "b".into(),
                    name: "production".into(),
                    order: 2,
                    created_at_utc: 0,
                    updated_at_utc: 0,
                },
            ],
            ..minimal_bundle()
        };
        assert!(bundle.validate().is_err());
    }

    /// A provider endpoint that a normal save would reject must not get in through
    /// an import.
    #[test]
    fn a_provider_with_an_unauthorised_endpoint_is_refused() {
        let bundle = PortableConfig {
            providers: vec![PortableProvider {
                id: "openai".into(),
                name: "OpenAI".into(),
                protocol: "OpenAI 官方".into(),
                base_url: "https://evil.example.com/v1".into(),
                model: "gpt-4o".into(),
                timeout_secs: 30,
                is_default: true,
                has_credential: false,
                generation: Default::default(),
            }],
            ..minimal_bundle()
        };
        assert!(bundle.validate().is_err());
    }

    #[test]
    fn a_provider_with_out_of_range_generation_params_is_refused() {
        let bundle = PortableConfig {
            providers: vec![PortableProvider {
                id: "openai".into(),
                name: "OpenAI".into(),
                protocol: "OpenAI 官方".into(),
                base_url: "https://api.openai.com/v1".into(),
                model: "gpt-4o".into(),
                timeout_secs: 30,
                is_default: true,
                has_credential: false,
                generation: crate::settings::model::GenerationParams {
                    temperature: 9.0,
                    ..Default::default()
                },
            }],
            ..minimal_bundle()
        };
        assert!(bundle.validate().is_err());
    }

    /// The portable types must be structurally incapable of carrying a secret.
    #[test]
    fn the_portable_provider_shape_cannot_hold_a_secret() {
        let json = serde_json::to_string(&PortableProvider {
            id: "openai".into(),
            name: "OpenAI".into(),
            protocol: "OpenAI 官方".into(),
            base_url: "https://api.openai.com/v1".into(),
            model: "gpt-4o".into(),
            timeout_secs: 30,
            is_default: true,
            has_credential: true,
            generation: Default::default(),
        })
        .expect("serialise");

        // Only a boolean is written; there is no field that could carry key material.
        assert!(json.contains("hasCredential"));
        for forbidden in ["apiKey", "api_key", "maskedKey", "password", "passphrase"] {
            assert!(
                !json.contains(forbidden),
                "portable provider must not carry {forbidden}"
            );
        }
    }

    /// An import file may not smuggle extra fields past validation.
    #[test]
    fn unknown_fields_are_refused() {
        let raw = r#"{"formatVersion":1,"exportedAtUtc":0,"hosts":[],"groups":[],"providers":[],"settings":{},"layout":{},"apiKey":"sk-live-secret"}"#;
        assert!(serde_json::from_str::<PortableConfig>(raw).is_err());
    }

    #[test]
    fn the_export_records_what_it_omitted() {
        let omitted = PortableConfig::omitted_fields();
        assert!(omitted.iter().any(|f| f.contains("api_keys")));
        assert!(omitted.iter().any(|f| f.contains("passwords")));
        assert!(omitted.iter().any(|f| f.contains("private_keys")));
    }
}
