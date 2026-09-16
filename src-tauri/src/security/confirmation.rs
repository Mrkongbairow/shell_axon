//! Injectable OS-native confirmation abstraction and deterministic fakes.
//!
//! Enforces:
//! 1. OS-native confirmation dialog owned and invoked by Rust/backend code.
//! 2. Renderer webview clicks are unprivileged and cannot approve operations directly.
//! 3. All dialog inputs and texts are authoritative, bounded, and sanitized.
//! 4. Deterministic fake implementations for testing without GUI dependencies.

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

/// Asynchronous native confirmation abstraction.
#[async_trait::async_trait]
pub trait NativeConfirmator: Send + Sync {
    async fn confirm_operation(
        &self,
        request: &OperationConfirmationRequest,
    ) -> Result<bool, String>;

    async fn confirm_host_key(&self, request: &HostKeyConfirmationRequest) -> Result<bool, String>;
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

/// Production OS-native dialog confirmation using `tauri-plugin-dialog`.
pub struct TauriDialogConfirmator {
    app: tauri::AppHandle,
}

impl TauriDialogConfirmator {
    pub fn new(app: tauri::AppHandle) -> Self {
        Self { app }
    }
}

#[async_trait::async_trait]
impl NativeConfirmator for TauriDialogConfirmator {
    async fn confirm_operation(
        &self,
        request: &OperationConfirmationRequest,
    ) -> Result<bool, String> {
        use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

        let title = "【Shellaxon】高风险生产操作确认";
        let message = format!(
            "安全审计与执行授权提示：\n\n\
            目标主机: {} ({})\n\
            受控能力: {}\n\
            风险等级: {}\n\
            具体操作: {}\n\n\
            操作摘要: {}\n\n\
            警告: 此操作将在远程主机上实际执行且不可撤销。\n\
            是否确认授权并立即执行？",
            sanitize_dialog_text(&request.host_id, 64),
            sanitize_dialog_text(&request.endpoint, 128),
            sanitize_dialog_text(&request.capability, 64),
            sanitize_dialog_text(&request.risk_level, 32),
            sanitize_dialog_text(&request.command, 512),
            sanitize_dialog_text(&request.summary, 256),
        );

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

    async fn confirm_host_key(&self, request: &HostKeyConfirmationRequest) -> Result<bool, String> {
        use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

        let title = "【Shellaxon】首次连接未信任主机密钥确认";
        let message = format!(
            "SSH 安全握手信任提示：\n\n\
            目标主机: {}:{}\n\
            密钥类型: {}\n\
            主机指纹: {}\n\n\
            警告: 首次连接未在 known_hosts 记录的主机。\n\
            为防止中间人攻击 (MITM)，请核对上述指纹是否与服务器管理员提供的一致。\n\
            是否确认信任并写入本地已知主机记录？",
            sanitize_dialog_text(&request.host, 128),
            request.port,
            sanitize_dialog_text(&request.key_type, 64),
            sanitize_dialog_text(&request.fingerprint, 128),
        );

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

#[cfg(test)]
mod tests {
    use super::*;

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
