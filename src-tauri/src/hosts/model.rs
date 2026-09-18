//! Host profile data models and validation.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HostProtocol {
    #[serde(rename = "SSH", alias = "ssh")]
    Ssh,
    #[serde(rename = "RDP", alias = "rdp")]
    Rdp,
    #[serde(rename = "Serial", alias = "SERIAL", alias = "serial")]
    Serial,
    #[serde(rename = "TIL", alias = "til")]
    Til,
}

impl HostProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            HostProtocol::Ssh => "SSH",
            HostProtocol::Rdp => "RDP",
            HostProtocol::Serial => "Serial",
            HostProtocol::Til => "TIL",
        }
    }

    pub fn default_port(&self) -> u16 {
        match self {
            HostProtocol::Ssh => 22,
            HostProtocol::Rdp => 3389,
            HostProtocol::Serial => 23,
            HostProtocol::Til => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    #[serde(alias = "Password")]
    Password,
    #[serde(alias = "KeyFile")]
    KeyFile,
    #[serde(alias = "Agent")]
    Agent,
}

impl AuthMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthMethod::Password => "password",
            AuthMethod::KeyFile => "key_file",
            AuthMethod::Agent => "agent",
        }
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
pub struct HostProfile {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub protocol: HostProtocol,
    pub username: String,
    #[serde(alias = "authMethod")]
    pub auth_method: AuthMethod,
    #[serde(default, alias = "keyPath")]
    pub key_path: Option<String>,
    pub group: String,
    pub os: String,
    pub notes: String,
    #[serde(default, alias = "isFavorite")]
    pub is_favorite: bool,
    #[serde(default, alias = "isDemo")]
    pub is_demo: bool,
    #[serde(default, alias = "latencyMs")]
    pub latency_ms: u32,
    #[serde(default, alias = "createdAtUtc")]
    pub created_at_utc: i64,
    #[serde(default, alias = "updatedAtUtc")]
    pub updated_at_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostCredentialStatus {
    pub host_id: String,
    pub has_password: bool,
    pub has_private_key: bool,
    pub has_passphrase: bool,
    pub key_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetHostCredentialRequest {
    pub host_id: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub passphrase: Option<String>,
    pub key_path: Option<String>,
    pub clear_password: Option<bool>,
    pub clear_private_key: Option<bool>,
    pub clear_passphrase: Option<bool>,
}

impl HostProfile {
    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("主机名称不能为空".to_string());
        }
        if name.len() > 64 {
            return Err("主机名称不能超过 64 个字符".to_string());
        }

        let host = self.host.trim();
        if host.is_empty() {
            return Err("主机地址不能为空".to_string());
        }
        if host.len() > 255 {
            return Err("主机地址不能超过 255 个字符".to_string());
        }
        if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("主机地址包含非法字符".to_string());
        }

        if self.protocol != HostProtocol::Til && self.port == 0 {
            return Err("此协议的端口号必须在 1~65535 之间".to_string());
        }

        if self.username.len() > 64 {
            return Err("用户名长度不能超过 64 个字符".to_string());
        }

        if let Some(ref path) = self.key_path {
            if path.len() > 512 {
                return Err("私钥路径不能超过 512 个字符".to_string());
            }
            if path.chars().any(|c| c.is_control() || c == '\0') {
                return Err("私钥路径包含非法控制字符".to_string());
            }
        }

        if self.group.len() > 64 {
            return Err("分组名称不能超过 64 个字符".to_string());
        }

        if self.notes.len() > 512 {
            return Err("备注说明不能超过 512 个字符".to_string());
        }

        Ok(())
    }
}
