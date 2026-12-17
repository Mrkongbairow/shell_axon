//! Injectable OS-native confirmation abstraction and deterministic fakes.
//!
//! Enforces:
//! 1. OS-native confirmation dialog owned and invoked by Rust/backend code.
//! 2. Renderer webview clicks are unprivileged and cannot approve operations directly.
//! 3. All dialog inputs and texts are authoritative, bounded, and sanitized.
//! 4. Deterministic fake implementations for testing without GUI dependencies.

use crate::security::capability::Capability;
use serde::{Deserialize, Serialize};

/// Request context shown in an OS-native confirmation dialog for production operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationConfirmationRequest {
    pub proposal_id: String,
    pub host_id: String,
    pub endpoint: String,
    pub session_id: String,
    pub capability: String,
    pub command: String,
    pub exact_fields: Vec<(String, String)>,
    pub risk_level: String,
    pub summary: String,
}

/// Request context shown in an OS-native confirmation dialog for host-key trust.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostKeyConfirmationRequest {
    pub challenge_id: String,
    pub host_id: String,
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub key_type: String,
}

pub struct LogDisclosureConfirmationRequest {
    pub endpoint: String,
    pub path: String,
    pub provider: String,
    pub provider_endpoint: String,
    pub includes_terminal: bool,
    pub body_bytes: usize,
    pub body_sha256: String,
}

/// Asynchronous native confirmation abstraction.
#[async_trait::async_trait]
pub trait NativeConfirmator: Send + Sync {
    async fn confirm_operation(
        &self,
        request: &OperationConfirmationRequest,
    ) -> Result<bool, String>;

    async fn confirm_host_key(&self, request: &HostKeyConfirmationRequest) -> Result<bool, String>;

    async fn confirm_log_disclosure(
        &self,
        _request: &LogDisclosureConfirmationRequest,
    ) -> Result<bool, String> {
        Ok(false)
    }

    async fn confirm_local_terminal(&self, _name: &str, _shell: &str) -> Result<bool, String> {
        Ok(false)
    }
}

/// Default confirmator that fails closed by denying all confirmation attempts.
#[derive(Debug, Default)]
pub struct DenyAllConfirmator;

impl DenyAllConfirmator {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl NativeConfirmator for DenyAllConfirmator {
    async fn confirm_operation(
        &self,
        _request: &OperationConfirmationRequest,
    ) -> Result<bool, String> {
        Ok(false)
    }

    async fn confirm_host_key(
        &self,
        _request: &HostKeyConfirmationRequest,
    ) -> Result<bool, String> {
        Ok(false)
    }
}

/// Action to return from deterministic test confirmator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeConfirmatorAction {
    Allow,
    Deny,
    Timeout,
    Error(String),
}

/// Deterministic fake confirmator for unit and integration testing.
pub struct FakeConfirmator {
    pub op_actions: std::sync::Mutex<Vec<FakeConfirmatorAction>>,
    pub hk_actions: std::sync::Mutex<Vec<FakeConfirmatorAction>>,
    pub recorded_operations: std::sync::Mutex<Vec<OperationConfirmationRequest>>,
    pub recorded_host_keys: std::sync::Mutex<Vec<HostKeyConfirmationRequest>>,
    pub default_allow: bool,
}

impl FakeConfirmator {
    pub fn allow_all() -> Self {
        Self {
            op_actions: std::sync::Mutex::new(Vec::new()),
            hk_actions: std::sync::Mutex::new(Vec::new()),
            recorded_operations: std::sync::Mutex::new(Vec::new()),
            recorded_host_keys: std::sync::Mutex::new(Vec::new()),
            default_allow: true,
        }
    }

    pub fn deny_all() -> Self {
        Self {
            op_actions: std::sync::Mutex::new(Vec::new()),
            hk_actions: std::sync::Mutex::new(Vec::new()),
            recorded_operations: std::sync::Mutex::new(Vec::new()),
            recorded_host_keys: std::sync::Mutex::new(Vec::new()),
            default_allow: false,
        }
    }

    pub fn with_operation_actions(actions: Vec<FakeConfirmatorAction>) -> Self {
        Self {
            op_actions: std::sync::Mutex::new(actions),
            hk_actions: std::sync::Mutex::new(Vec::new()),
            recorded_operations: std::sync::Mutex::new(Vec::new()),
            recorded_host_keys: std::sync::Mutex::new(Vec::new()),
            default_allow: true,
        }
    }

    pub fn with_host_key_actions(actions: Vec<FakeConfirmatorAction>) -> Self {
        Self {
            op_actions: std::sync::Mutex::new(Vec::new()),
            hk_actions: std::sync::Mutex::new(actions),
            recorded_operations: std::sync::Mutex::new(Vec::new()),
            recorded_host_keys: std::sync::Mutex::new(Vec::new()),
            default_allow: true,
        }
    }
}

#[async_trait::async_trait]
impl NativeConfirmator for FakeConfirmator {
    async fn confirm_log_disclosure(
        &self,
        _request: &LogDisclosureConfirmationRequest,
    ) -> Result<bool, String> {
        Ok(self.default_allow)
    }

    async fn confirm_operation(
        &self,
        request: &OperationConfirmationRequest,
    ) -> Result<bool, String> {
        self.recorded_operations
            .lock()
            .unwrap()
            .push(request.clone());
        let next_action = {
            let mut list = self.op_actions.lock().unwrap();
            if list.is_empty() {
                None
            } else {
                Some(list.remove(0))
            }
        };

        match next_action {
            Some(FakeConfirmatorAction::Allow) => Ok(true),
            Some(FakeConfirmatorAction::Deny) => Ok(false),
            Some(FakeConfirmatorAction::Timeout) => Err("dialog_timeout".to_string()),
            Some(FakeConfirmatorAction::Error(msg)) => Err(msg),
            None => Ok(self.default_allow),
        }
    }

    async fn confirm_host_key(&self, request: &HostKeyConfirmationRequest) -> Result<bool, String> {
        self.recorded_host_keys
            .lock()
            .unwrap()
            .push(request.clone());
        let next_action = {
            let mut list = self.hk_actions.lock().unwrap();
            if list.is_empty() {
                None
            } else {
                Some(list.remove(0))
            }
        };

        match next_action {
            Some(FakeConfirmatorAction::Allow) => Ok(true),
            Some(FakeConfirmatorAction::Deny) => Ok(false),
            Some(FakeConfirmatorAction::Timeout) => Err("dialog_timeout".to_string()),
            Some(FakeConfirmatorAction::Error(msg)) => Err(msg),
            None => Ok(self.default_allow),
        }
    }
}

/// Sanitizes text for display in native dialogs:
/// 1. Normalizes all control characters (CR, LF, TAB, NUL, ESC, etc.) to spaces.
/// 2. Collapses consecutive whitespace into a single space and trims leading/trailing whitespace.
/// 3. Safely bounds output by UTF-8 characters (not bytes), appending "..." if truncated.
/// 4. Eliminates formatting/newline injection into OS-native dialogs.
pub fn sanitize_dialog_text(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }

    let mut normalized = String::with_capacity(input.len());
    let mut prev_is_space = false;

    for c in input.chars() {
        if c.is_control() || c.is_whitespace() {
            if !prev_is_space && !normalized.is_empty() {
                normalized.push(' ');
                prev_is_space = true;
            }
        } else {
            normalized.push(c);
            prev_is_space = false;
        }
    }

    let trimmed = normalized.trim();
    let char_count = trimmed.chars().count();
    if char_count <= max_chars {
        trimmed.to_string()
    } else if max_chars <= 3 {
        trimmed.chars().take(max_chars).collect()
    } else {
        let truncated: String = trimmed.chars().take(max_chars - 3).collect();
        format!("{}...", truncated.trim_end())
    }
}

/// Displays values without collapsing whitespace or abbreviating identities.
fn exact_dialog_value(input: &str) -> Result<String, String> {
    let mut display = String::from("\"");
    for ch in input.chars() {
        if ch == ' ' {
            display.push_str("\\x20");
        } else if ch.is_whitespace() {
            display.extend(ch.escape_unicode());
        } else {
            display.extend(ch.escape_debug());
        }
        if display.chars().count() > 512 {
            return Err("目标字段过长，系统确认窗口无法完整显示".to_string());
        }
    }
    display.push('"');
    Ok(display)
}

pub(crate) fn operation_review_fields(capability: &Capability) -> Vec<(String, String)> {
    let field = |label: &str, value: &str| (label.to_string(), value.to_string());
    match capability {
        Capability::SftpRename {
            source_path,
            destination_path,
        } => vec![
            field("源路径", source_path),
            field("目标路径", destination_path),
        ],
        Capability::SftpCreateFile { path }
        | Capability::SftpCreateDir { path }
        | Capability::FileRead { path } => vec![field("路径", path)],
        Capability::SftpDelete { path, is_dir } => vec![
            field("路径", path),
            field("对象类型", if *is_dir { "目录" } else { "文件" }),
        ],
        Capability::SftpWriteText {
            path,
            size_bytes,
            content_hash,
        } => vec![
            field("目标路径", path),
            field("字节数", &size_bytes.to_string()),
            field("内容 SHA-256", content_hash),
        ],
        Capability::SftpUpload {
            display_filename,
            remote_path,
            size_bytes,
            file_hash,
        } => vec![
            field("本地文件名", display_filename),
            field("目标路径", remote_path),
            field("字节数", &size_bytes.to_string()),
            field("内容 SHA-256", file_hash),
        ],
        _ => Vec::new(),
    }
}

fn exact_operation(request: &OperationConfirmationRequest) -> Result<String, String> {
    if request.exact_fields.is_empty() {
        return exact_dialog_value(&request.command);
    }

    let mut lines = Vec::with_capacity(request.exact_fields.len());
    for (label, value) in &request.exact_fields {
        lines.push(format!("{}: {}", label, exact_dialog_value(value)?));
    }
    let display = lines.join("\n");
    if display.chars().count() > 1100 {
        return Err("操作目标过长，系统确认窗口无法完整显示".to_string());
    }
    Ok(display)
}

/// Production OS-native dialog confirmation using `tauri-plugin-dialog`.
pub struct TauriDialogConfirmator {
    app: tauri::AppHandle,
}

impl TauriDialogConfirmator {
    pub fn new(app: tauri::AppHandle) -> Self {
        Self { app }
    }
}

impl TauriDialogConfirmator {
    async fn show_warning(&self, title: &str, message: String) -> Result<bool, String> {
        use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

        let (tx, rx) = tokio::sync::oneshot::channel();
        self.app
            .dialog()
            .message(message)
            .title(title)
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancel)
            .show(move |confirmed| {
                let _ = tx.send(confirmed);
            });

        match tokio::time::timeout(std::time::Duration::from_secs(60), rx).await {
            Ok(Ok(confirmed)) => Ok(confirmed),
            Ok(Err(_)) => Err("dialog_channel_closed".to_string()),
            Err(_) => Err("dialog_timeout".to_string()),
        }
    }
}

#[async_trait::async_trait]
impl NativeConfirmator for TauriDialogConfirmator {
    async fn confirm_operation(
        &self,
        request: &OperationConfirmationRequest,
    ) -> Result<bool, String> {
        let message = format!(
            "安全审计与执行授权提示：\n\n\
            目标主机: {} ({})\n\
            受控能力: {}\n\
            风险等级: {}\n\
            具体操作:\n{}\n\
            操作摘要: {}\n\n\
            是否授权在该远端主机上执行上述操作？",
            exact_dialog_value(&request.host_id)?,
            exact_dialog_value(&request.endpoint)?,
            sanitize_dialog_text(&request.capability, 64),
            sanitize_dialog_text(&request.risk_level, 32),
            exact_operation(request)?,
            sanitize_dialog_text(&request.summary, 256),
        );
        self.show_warning("【Shellaxon】生产操作确认", message)
            .await
    }

    async fn confirm_host_key(&self, request: &HostKeyConfirmationRequest) -> Result<bool, String> {
        let message = format!(
            "连接身份信任提示：\n\n\
            目标主机: {}:{}\n\
            密钥类型: {}\n\
            主机指纹: {}\n\n\
            请通过可信来源核对端点及指纹。是否应用这次信任变更？",
            exact_dialog_value(&request.host)?,
            request.port,
            sanitize_dialog_text(&request.key_type, 64),
            sanitize_dialog_text(&request.fingerprint, 128),
        );
        self.show_warning("【Shellaxon】主机信任确认", message)
            .await
    }

    async fn confirm_log_disclosure(
        &self,
        request: &LogDisclosureConfirmationRequest,
    ) -> Result<bool, String> {
        let message = format!(
            "来源: {}\n日志: {}\n接收方: {} ({})\n\
            同时包含终端上下文: {}\n正文大小: {} 字节\n正文 SHA-256: {}\n\n\
            是否将这份脱敏上下文发送给上述 AI 服务？",
            exact_dialog_value(&request.endpoint)?,
            exact_dialog_value(&request.path)?,
            exact_dialog_value(&request.provider)?,
            exact_dialog_value(&request.provider_endpoint)?,
            if request.includes_terminal {
                "是"
            } else {
                "否"
            },
            request.body_bytes,
            request.body_sha256,
        );
        self.show_warning("【Shellaxon】确认发送日志", message)
            .await
    }

    async fn confirm_local_terminal(&self, name: &str, shell: &str) -> Result<bool, String> {
        let message = format!(
            "连接名称: {}\n本地 Shell: {}\n\n是否以当前用户权限打开独立终端窗口？",
            exact_dialog_value(name)?,
            exact_dialog_value(shell)?,
        );
        self.show_warning("【Shellaxon】打开本地终端", message)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_review_preserves_path_identity_and_refuses_oversize_values() {
        assert_eq!(
            exact_dialog_value("/logs/main file").unwrap(),
            r#""/logs/main\x20file""#
        );
        assert_eq!(
            exact_dialog_value("/logs/main  file").unwrap(),
            r#""/logs/main\x20\x20file""#
        );
        assert!(exact_dialog_value(&"x".repeat(600)).is_err());
        let fields = operation_review_fields(&Capability::SftpRename {
            source_path: "/logs/source".into(),
            destination_path: "/logs/target".into(),
        });
        assert_eq!(fields[0].1, "/logs/source");
        assert_eq!(fields[1].1, "/logs/target");
    }

    #[test]
    fn test_sanitize_dialog_text_collapses_controls_and_whitespace() {
        let input = "line 1\r\n\tline 2   with   spaces\0and\x1b[31m ansi";
        let sanitized = sanitize_dialog_text(input, 100);
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\t'));
        assert!(!sanitized.contains('\0'));
        assert_eq!(sanitized, "line 1 line 2 with spaces and [31m ansi");
    }

    #[test]
    fn test_sanitize_dialog_text_bounds_unicode_safely() {
        let input = "这是一个非常非常长的中文字符串用于测试原生对话框边界";
        let sanitized = sanitize_dialog_text(input, 10);
        assert_eq!(sanitized.chars().count(), 10);
        assert!(sanitized.ends_with("..."));

        let short = sanitize_dialog_text("短文本", 10);
        assert_eq!(short, "短文本");
    }

    #[test]
    fn test_deny_all_confirmator_denies_by_default() {
        let confirmator = DenyAllConfirmator::new();
        let op_req = OperationConfirmationRequest {
            proposal_id: "p1".to_string(),
            host_id: "h1".to_string(),
            endpoint: "10.0.0.1:22".to_string(),
            session_id: "s1".to_string(),
            capability: "cap".to_string(),
            command: "cmd".to_string(),
            exact_fields: Vec::new(),
            risk_level: "high".to_string(),
            summary: "sum".to_string(),
        };
        let hk_req = HostKeyConfirmationRequest {
            challenge_id: "c1".to_string(),
            host_id: "h1".to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            fingerprint: "SHA256:xyz".to_string(),
            key_type: "ed25519".to_string(),
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert!(!confirmator.confirm_operation(&op_req).await.unwrap());
            assert!(!confirmator.confirm_host_key(&hk_req).await.unwrap());
        });
    }
}
