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
    /// Serial console baud rate. Ignored for non-serial protocols; defaulted so
    /// host files written before the Serial transport existed still load.
    #[serde(
        default = "default_serial_baud_rate",
        alias = "serialBaudRate",
        skip_serializing_if = "is_default_serial_baud_rate"
    )]
    pub serial_baud_rate: u32,
    #[serde(default, alias = "createdAtUtc")]
    pub created_at_utc: i64,
    #[serde(default, alias = "updatedAtUtc")]
    pub updated_at_utc: i64,
}

pub fn default_serial_baud_rate() -> u32 {
    115_200
}

fn is_default_serial_baud_rate(value: &u32) -> bool {
    *value == default_serial_baud_rate()
}

/// Supported serial settings for this transport: 8 data bits, no parity,
/// one stop bit, no flow control.
pub const SERIAL_BAUD_RATES: &[u32] = &[
    1_200, 2_400, 4_800, 9_600, 19_200, 38_400, 57_600, 115_200, 230_400,
];

pub fn validate_serial_baud_rate(baud_rate: u32) -> Result<(), String> {
    if SERIAL_BAUD_RATES.contains(&baud_rate) {
        Ok(())
    } else {
        Err(format!(
            "不支持的串口波特率: {}（支持: {}）",
            baud_rate,
            SERIAL_BAUD_RATES
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

/// Validates a serial device path without opening it.
///
/// Only OS serial-device names are accepted. Arbitrary file paths, raw device
/// namespaces, control characters, whitespace, and traversal segments are
/// rejected before any native open call.
pub fn validate_serial_device_path(device: &str) -> Result<(), String> {
    validate_serial_device_path_for(device, cfg!(windows))
}

fn validate_serial_device_path_for(device: &str, windows: bool) -> Result<(), String> {
    if device.is_empty() || device.len() > 64 {
        return Err("串口设备路径必须为 1..64 个字符".to_string());
    }
    if device
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("串口设备路径包含空白或控制字符".to_string());
    }

    if windows {
        let name = device
            .strip_prefix("\\\\.\\")
            .unwrap_or(device)
            .to_ascii_uppercase();
        if let Some(digits) = name.strip_prefix("COM") {
            if !digits.is_empty()
                && digits.chars().all(|ch| ch.is_ascii_digit())
                && digits
                    .parse::<u16>()
                    .map(|number| (1..=256).contains(&number))
                    .unwrap_or(false)
            {
                return Ok(());
            }
        }
        return Err("Windows 串口设备必须为 COM1..COM256".to_string());
    }

    if device.contains("..") {
        return Err("串口设备路径不得包含 '..'".to_string());
    }
    let allowed_prefix = [
        "/dev/ttyS",
        "/dev/ttyUSB",
        "/dev/ttyACM",
        "/dev/ttyAMA",
        "/dev/serial/by-id/",
        "/dev/serial/by-path/",
    ]
    .iter()
    .any(|prefix| device.starts_with(prefix));
    let allowed_chars = device
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_' | '.' | ':' | '+'));
    if allowed_prefix && allowed_chars {
        Ok(())
    } else {
        Err("串口设备路径必须位于 /dev/tty* 或 /dev/serial/* 下".to_string())
    }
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

/// Shell selectors accepted for the TIL local terminal.
///
/// `local`/`default` picks the platform default. The allowlist prevents a host
/// record from launching an arbitrary executable as a local shell.
pub fn validate_til_shell(selector: &str) -> Result<(), String> {
    validate_til_shell_for(selector, cfg!(windows))
}

fn validate_til_shell_for(selector: &str, windows: bool) -> Result<(), String> {
    let normalized = selector.trim();
    if normalized.is_empty() || normalized.len() > 64 {
        return Err("TIL 本地 Shell 选择必须为 1..64 个字符".to_string());
    }
    if normalized
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("TIL 本地 Shell 选择包含空白或控制字符".to_string());
    }

    if windows {
        let lower = normalized.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "local"
                | "default"
                | "powershell"
                | "powershell.exe"
                | "pwsh"
                | "pwsh.exe"
                | "cmd"
                | "cmd.exe"
        ) {
            return Ok(());
        }
        return Err("Windows TIL 仅支持 local、powershell、pwsh 或 cmd".to_string());
    }

    if matches!(
        normalized,
        "local"
            | "default"
            | "bash"
            | "zsh"
            | "sh"
            | "/bin/bash"
            | "/bin/zsh"
            | "/bin/sh"
            | "/usr/bin/bash"
            | "/usr/bin/zsh"
    ) {
        Ok(())
    } else {
        Err("TIL 本地 Shell 仅支持 local、bash、zsh 或 sh".to_string())
    }
}

/// Resolves an allowlisted TIL selector to the program to spawn.
pub(crate) fn resolve_til_shell(selector: &str) -> Result<String, String> {
    validate_til_shell(selector)?;
    let normalized = selector.trim();

    if cfg!(windows) {
        return Ok(match normalized.to_ascii_lowercase().as_str() {
            "pwsh" | "pwsh.exe" => "pwsh.exe".to_string(),
            "cmd" | "cmd.exe" => "cmd.exe".to_string(),
            _ => "powershell.exe".to_string(),
        });
    }

    Ok(match normalized {
        "local" | "default" => {
            let env_shell = std::env::var("SHELL").unwrap_or_default();
            let basename = env_shell.rsplit('/').next().unwrap_or("");
            match basename {
                "bash" | "zsh" | "sh" => env_shell,
                _ => "/bin/sh".to_string(),
            }
        }
        "bash" => "/bin/bash".to_string(),
        "zsh" => "/bin/zsh".to_string(),
        "sh" => "/bin/sh".to_string(),
        other => other.to_string(),
    })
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

        if self.protocol == HostProtocol::Serial {
            validate_serial_device_path(&self.host)?;
            validate_serial_baud_rate(self.serial_baud_rate)?;
            if self.port != 0 {
                return Err("串口主机的端口字段必须为 0".to_string());
            }
        } else if self.protocol == HostProtocol::Til {
            validate_til_shell(&self.host)?;
            if self.port != 0 {
                return Err("TIL 本地终端主机的端口字段必须为 0".to_string());
            }
        } else if self.port == 0 {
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

#[cfg(test)]
mod serial_validation_tests {
    use super::*;

    fn base_serial_host() -> HostProfile {
        HostProfile {
            id: "serial-1".to_string(),
            name: "console".to_string(),
            host: "COM3".to_string(),
            port: 0,
            protocol: HostProtocol::Serial,
            username: "ops".to_string(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "未分组".to_string(),
            os: "Serial".to_string(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            serial_baud_rate: default_serial_baud_rate(),
            created_at_utc: 0,
            updated_at_utc: 0,
        }
    }

    #[test]
    fn test_windows_serial_device_allowlist() {
        for valid in ["COM1", "COM10", "com256", r"\\.\COM3", r"\\.\COM256"] {
            assert!(
                validate_serial_device_path_for(valid, true).is_ok(),
                "{valid} must be accepted"
            );
        }
        for invalid in [
            "COM0",
            "COM257",
            "COM",
            "COM3:",
            r"\\.\PhysicalDrive0",
            r"C:\temp\file",
            "/dev/ttyUSB0",
            "../COM3",
            "COM 3",
        ] {
            assert!(
                validate_serial_device_path_for(invalid, true).is_err(),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn test_unix_serial_device_allowlist() {
        for valid in [
            "/dev/ttyS0",
            "/dev/ttyUSB0",
            "/dev/ttyACM1",
            "/dev/ttyAMA0",
            "/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_A50285BI-if00-port0",
            "/dev/serial/by-path/pci-0000:00:14.0-usb-0:2:1.0-port0",
        ] {
            assert!(
                validate_serial_device_path_for(valid, false).is_ok(),
                "{valid} must be accepted"
            );
        }
        for invalid in [
            "/dev/sda",
            "/etc/passwd",
            "/dev/ttyUSB0/../sda",
            "dev/ttyUSB0",
            "/dev/ttyUSB0 ",
            "COM3",
        ] {
            assert!(
                validate_serial_device_path_for(invalid, false).is_err(),
                "{invalid} must be rejected"
            );
        }
    }

    #[test]
    fn test_serial_host_profile_validation() {
        base_serial_host().validate().expect("valid serial host");

        let mut wrong_port = base_serial_host();
        wrong_port.port = 22;
        assert!(wrong_port.validate().is_err());

        let mut bad_device = base_serial_host();
        bad_device.host = "/etc/passwd".to_string();
        assert!(bad_device.validate().is_err());

        let mut bad_baud = base_serial_host();
        bad_baud.serial_baud_rate = 12_345;
        assert!(bad_baud.validate().is_err());
    }

    fn base_til_host() -> HostProfile {
        HostProfile {
            id: "til-1".to_string(),
            name: "local".to_string(),
            host: "local".to_string(),
            port: 0,
            protocol: HostProtocol::Til,
            username: String::new(),
            auth_method: AuthMethod::Password,
            key_path: None,
            group: "未分组".to_string(),
            os: String::new(),
            notes: String::new(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            serial_baud_rate: default_serial_baud_rate(),
            created_at_utc: 0,
            updated_at_utc: 0,
        }
    }

    #[test]
    fn test_til_shell_allowlist() {
        for valid in ["local", "default", "powershell", "pwsh", "cmd", "cmd.exe"] {
            assert!(
                validate_til_shell_for(valid, true).is_ok(),
                "{valid} must be a valid Windows TIL shell"
            );
        }
        for invalid in ["bash", "/bin/sh", "calc.exe", "powershell.exe -NoLogo"] {
            assert!(
                validate_til_shell_for(invalid, true).is_err(),
                "{invalid} must be rejected on Windows"
            );
        }

        for valid in ["local", "bash", "zsh", "sh", "/bin/bash", "/usr/bin/zsh"] {
            assert!(
                validate_til_shell_for(valid, false).is_ok(),
                "{valid} must be a valid Unix TIL shell"
            );
        }
        for invalid in ["powershell", "/etc/passwd", "bash -i"] {
            assert!(
                validate_til_shell_for(invalid, false).is_err(),
                "{invalid} must be rejected on Unix"
            );
        }
    }

    #[test]
    fn test_til_host_profile_validation() {
        base_til_host().validate().expect("valid TIL host");

        let mut wrong_port = base_til_host();
        wrong_port.port = 22;
        assert!(wrong_port.validate().is_err());

        let mut bad_shell = base_til_host();
        bad_shell.host = "calc.exe".to_string();
        assert!(bad_shell.validate().is_err());
    }
}
