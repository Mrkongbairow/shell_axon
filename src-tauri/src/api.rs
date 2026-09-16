//! Safe Tauri IPC commands for Shellaxon.
//!
//! Provides host profile management, session/terminal lifecycle, settings & AI
//! provider configuration, AI diagnostic assistance, and security policy inspection
//! & proposal evaluation. Strictly forbids raw shell bypasses, keeps secrets
//! native-only, and enforces the security broker.

use crate::assistant::engine::DiagnosticEngine;
use crate::assistant::model::{AiChatMessage, AiChatRequest};
use crate::hosts::model::{HostCredentialStatus, HostProfile, SetHostCredentialRequest};
use crate::hosts::store::HostStore;
use crate::security::audit::AuditEvent;
use crate::security::broker::{generate_os_random_id, SecurityBroker};
use crate::security::capability::{Capability, ServiceAction};
use crate::security::confirmation::{
    HostKeyConfirmationRequest, NativeConfirmator, OperationConfirmationRequest,
};
use crate::security::digest::OperationDigest;
use crate::security::ids::{HostId, ProposalId, SessionId};
use crate::security::proposal::{OperationProposal, ProposalOrigin};
use crate::security::redaction::{
    redact_and_limit_context, RedactionResult, DEFAULT_MAX_TOTAL_BYTES,
};
use crate::session::known_hosts::KnownHostsStore;
use crate::session::manager::SessionManager;
use crate::session::model::{SessionInfo, SessionStatus, TerminalOutputChunk};
use crate::session::port_forward::PortForwardRule;
use crate::session::sftp::SftpEntry;
use crate::session::tools::{CronTaskItem, DockerContainerItem, HostProcessItem, HostToolsService};
use crate::settings::model::{AiProviderConfig, AppSettings};
use crate::settings::secrets::{
    create_secret_store, host_passphrase_key, host_password_key, host_private_key_key, SecretStore,
};
use crate::settings::store::SettingsStore;
use crate::storage::StorageManager;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use tauri::State;

pub struct AppState {
    pub broker: Mutex<SecurityBroker>,
    pub hosts: Mutex<HostStore>,
    pub sessions: Arc<SessionManager>,
    pub settings: Mutex<SettingsStore>,
    pub assistant: Mutex<DiagnosticEngine>,
    pub ai_cancellations: Arc<crate::assistant::streaming::AiCancellationRegistry>,
    pub confirmator: std::sync::RwLock<Arc<dyn NativeConfirmator>>,
    pub inflight_approvals: Mutex<HashSet<String>>,
}

pub struct InflightApprovalGuard<'a> {
    inflight: &'a Mutex<HashSet<String>>,
    id: String,
}

struct SftpTicketCleanupGuard {
    tickets: Arc<crate::session::sftp::BackendTicketStore>,
    proposal_id: String,
    armed: bool,
}

impl SftpTicketCleanupGuard {
    fn new(state: &AppState, proposal_id: &str) -> Self {
        Self {
            tickets: state.sessions.sftp().tickets(),
            proposal_id: proposal_id.to_string(),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SftpTicketCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.tickets.remove_and_cleanup(&self.proposal_id);
        }
    }
}

impl<'a> Drop for InflightApprovalGuard<'a> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.inflight.lock() {
            set.remove(&self.id);
        }
    }
}

impl AppState {
    pub fn try_new(
        secret_store: Arc<dyn SecretStore>,
        storage: Option<StorageManager>,
    ) -> Result<Self, String> {
        let storage_mgr = storage.unwrap_or_else(|| {
            let app_data_dir = StorageManager::default_app_data_dir();
            StorageManager::new(&app_data_dir)
        });
        let known_hosts = KnownHostsStore::new(Some(storage_mgr.clone()));

        let broker = SecurityBroker::confirm_per_operation_with_system_clock()
            .expect("valid confirm_per_operation broker initialization");

        let confirmator: Arc<dyn NativeConfirmator> =
            Arc::new(crate::security::confirmation::DenyAllConfirmator::new());

        Ok(Self {
            broker: Mutex::new(broker),
            hosts: Mutex::new(HostStore::new(Some(storage_mgr.clone()))),
            sessions: Arc::new(SessionManager::try_new(known_hosts, secret_store.clone())?),
            settings: Mutex::new(SettingsStore::new(secret_store, Some(storage_mgr.clone()))),
            assistant: Mutex::new(DiagnosticEngine::new(Some(storage_mgr))),
            ai_cancellations: Arc::new(crate::assistant::streaming::AiCancellationRegistry::new()),
            confirmator: std::sync::RwLock::new(confirmator),
            inflight_approvals: Mutex::new(HashSet::new()),
        })
    }

    pub fn new(secret_store: Arc<dyn SecretStore>, storage: Option<StorageManager>) -> Self {
        Self::try_new(secret_store, storage).expect("初始化应用安全状态失败")
    }

    pub fn try_default() -> Result<Self, String> {
        let test_mode = cfg!(test);
        let app_data_dir = StorageManager::default_app_data_dir();
        let storage = StorageManager::new(&app_data_dir);
        let secret_store = create_secret_store(test_mode, Some(app_data_dir));
        Self::try_new(secret_store, Some(storage))
    }

    pub fn confirmator(&self) -> Arc<dyn NativeConfirmator> {
        self.confirmator.read().unwrap().clone()
    }

    pub fn set_confirmator(&self, confirmator: Arc<dyn NativeConfirmator>) {
        let mut guard = self.confirmator.write().unwrap();
        *guard = confirmator;
    }

    pub fn begin_inflight_approval(
        &self,
        proposal_id: &str,
    ) -> Result<InflightApprovalGuard<'_>, String> {
        let mut inflight = self
            .inflight_approvals
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        if inflight.contains(proposal_id) {
            return Err("concurrent_approval_in_progress: 该提议正在等待确认或执行中".to_string());
        }
        inflight.insert(proposal_id.to_string());
        Ok(InflightApprovalGuard {
            inflight: &self.inflight_approvals,
            id: proposal_id.to_string(),
        })
    }

    pub fn secret_store(&self) -> Arc<dyn SecretStore> {
        self.settings.lock().unwrap().secret_store()
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::try_default().expect("初始化应用安全状态失败")
    }
}

pub const DEMO_HOST_ID: &str = "web-prod-01";
pub const DEMO_SESSION_ID: &str = "sess-demo-01";
pub const DEMO_SERVICE_NAME: &str = "app";
pub const DEMO_SUMMARY: &str = "Start upstream application service";

/// Closed, serde-tagged demo operation identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DemoOperation {
    StartAppService,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DemoEvaluationResponse {
    pub proposal_id: String,
    pub digest: String,
    pub host_id: String,
    pub session_id: String,
    pub capability: String,
    pub command: String,
    pub risk_level: String,
    pub permitted: bool,
    pub reason: String,
    pub policy_mode: String,
    pub expires_at_utc: i64,
}

pub fn policy_mode_to_string(mode: crate::security::policy::ExecutionMode) -> String {
    match mode {
        crate::security::policy::ExecutionMode::SuggestOnly => "SuggestOnly".to_string(),
        crate::security::policy::ExecutionMode::ConfirmPerOperation => {
            "ConfirmPerOperation".to_string()
        }
        crate::security::policy::ExecutionMode::AutoExecuteReadOnly => {
            "AutoExecuteReadOnly".to_string()
        }
    }
}

#[tauri::command]
pub fn evaluate_demo_proposal(
    state: State<'_, AppState>,
    operation: DemoOperation,
) -> Result<DemoEvaluationResponse, String> {
    evaluate_demo_proposal_impl(&state, operation)
}

pub fn evaluate_demo_proposal_impl(
    state: &AppState,
    operation: DemoOperation,
) -> Result<DemoEvaluationResponse, String> {
    // 1. Authoritative session validation before taking broker lock
    let session = state
        .sessions
        .get_session(DEMO_SESSION_ID)
        .ok_or_else(|| "未找到指定演示会话".to_string())?;

    if !session.is_demo {
        return Err("指定会话非演示会话".to_string());
    }
    if session.host_id != DEMO_HOST_ID {
        return Err("会话与目标主机不匹配".to_string());
    }
    if session.status != SessionStatus::Connected {
        return Err("会话未处于已连接状态".to_string());
    }
    let session_gen = state.sessions.get_session_generation(DEMO_SESSION_ID);
    if session_gen == 0 {
        return Err("会话代次无效".to_string());
    }

    let mut broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = broker.current_time();

    let (capability, summary) = match operation {
        DemoOperation::StartAppService => (
            Capability::ServiceControl {
                service_name: DEMO_SERVICE_NAME.to_string(),
                action: ServiceAction::Start,
            },
            DEMO_SUMMARY.to_string(),
        ),
    };

    let prop_id_str = generate_os_random_id("prop-demo").map_err(|e| e.to_string())?;

    let proposal = OperationProposal::new(
        ProposalId::new(prop_id_str),
        ProposalOrigin::AiSuggestion {
            model_id: "deepseek-v3".to_string(),
            diagnostic_reason: "Diagnostic evaluation: upstream application service inactive"
                .to_string(),
        },
        HostId::new(DEMO_HOST_ID),
        SessionId::new(DEMO_SESSION_ID),
        session_gen,
        broker.policy().revision,
        capability.clone(),
        summary,
        now,
        now + broker.policy().max_proposal_validity_secs,
    )
    .map_err(|e| e.to_string())?;

    broker
        .store_pending_proposal(proposal.clone())
        .map_err(|e| e.to_string())?;

    let eval = broker.evaluate_proposal(&proposal);
    let policy_mode = policy_mode_to_string(broker.policy().mode);

    Ok(DemoEvaluationResponse {
        proposal_id: proposal.id.to_string(),
        digest: proposal.digest.to_string(),
        host_id: DEMO_HOST_ID.to_string(),
        session_id: DEMO_SESSION_ID.to_string(),
        capability: capability.display_name().to_string(),
        command: proposal.exact_command.clone(),
        risk_level: proposal.risk_level.as_str().to_string(),
        permitted: eval.permitted,
        reason: eval.reason,
        policy_mode,
        expires_at_utc: proposal.expires_at_utc,
    })
}

#[derive(Debug, Deserialize)]
pub struct GeneralProposalRequest {
    pub host_id: String,
    pub session_id: String,
    pub capability_type: String, // "service_control" | "service_inspect" | "file_read"
    pub target: String,          // service name or file path
    pub action: Option<String>,  // "start" | "stop" | "restart" | "reload"
    pub summary: String,
}

#[tauri::command]
pub fn evaluate_operation_proposal(
    state: State<'_, AppState>,
    req: GeneralProposalRequest,
) -> Result<DemoEvaluationResponse, String> {
    evaluate_operation_proposal_impl(&state, req)
}

pub fn evaluate_operation_proposal_impl(
    state: &AppState,
    req: GeneralProposalRequest,
) -> Result<DemoEvaluationResponse, String> {
    let host_id = req.host_id.trim();
    if host_id.is_empty() {
        return Err("主机 ID 不能为空".to_string());
    }

    let session_id = req.session_id.trim();
    if session_id.is_empty() {
        return Err("会话 ID 不能为空".to_string());
    }

    // Authoritative session lookup and validation before taking broker lock
    let session = state
        .sessions
        .get_session(session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    if session.host_id != host_id {
        return Err("会话与目标主机不匹配".to_string());
    }
    if session.status != SessionStatus::Connected {
        return Err("会话未处于已连接状态".to_string());
    }
    let session_gen = state.sessions.get_session_generation(session_id);
    if session_gen == 0 {
        return Err("会话代次无效".to_string());
    }

    let target = req.target.trim();
    if target.is_empty() {
        return Err("目标不能为空".to_string());
    }

    let capability = match req.capability_type.as_str() {
        "service_control" => {
            let act_str = req
                .action
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "服务控制提议缺少动作 (action)，必须显式指定 start|stop|restart|reload"
                        .to_string()
                })?;
            let action = ServiceAction::parse(act_str).map_err(|e| e.to_string())?;
            Capability::ServiceControl {
                service_name: target.to_string(),
                action,
            }
        }
        "service_inspect" => {
            if let Some(ref act) = req.action {
                if !act.trim().is_empty() {
                    return Err("服务状态检查能力 (service_inspect) 不支持 action 参数".to_string());
                }
            }
            Capability::ServiceInspect {
                service_name: target.to_string(),
            }
        }
        "file_read" => {
            if let Some(ref act) = req.action {
                if !act.trim().is_empty() {
                    return Err("文件读取能力 (file_read) 不支持 action 参数".to_string());
                }
            }
            Capability::FileRead {
                path: target.to_string(),
            }
        }
        _ => return Err("不支持的能力类型".to_string()),
    };

    capability.validate().map_err(|e| e.to_string())?;

    let mut broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = broker.current_time();

    let prop_id_str = generate_os_random_id("prop-op").map_err(|e| e.to_string())?;

    let proposal = OperationProposal::new(
        ProposalId::new(prop_id_str),
        ProposalOrigin::UserManual,
        HostId::new(host_id),
        SessionId::new(session_id),
        session_gen,
        broker.policy().revision,
        capability.clone(),
        req.summary,
        now,
        now + broker.policy().max_proposal_validity_secs,
    )
    .map_err(|e| e.to_string())?;

    broker
        .store_pending_proposal(proposal.clone())
        .map_err(|e| e.to_string())?;

    let eval = broker.evaluate_proposal(&proposal);
    let policy_mode = policy_mode_to_string(broker.policy().mode);

    Ok(DemoEvaluationResponse {
        proposal_id: proposal.id.to_string(),
        digest: proposal.digest.to_string(),
        host_id: host_id.to_string(),
        session_id: session_id.to_string(),
        capability: capability.display_name().to_string(),
        command: proposal.exact_command.clone(),
        risk_level: proposal.risk_level.as_str().to_string(),
        permitted: eval.permitted,
        reason: eval.reason,
        policy_mode,
        expires_at_utc: proposal.expires_at_utc,
    })
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DemoApprovalRequest {
    pub proposal_id: String,
    pub digest: String,
    pub user_confirmed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DemoApprovalResponse {
    pub success: bool,
    pub message: String,
    pub demo_only: bool,
    pub audit_recorded: bool,
    pub native_broker_verified: bool,
}

#[tauri::command]
pub async fn approve_demo_proposal(
    state: State<'_, AppState>,
    req: DemoApprovalRequest,
) -> Result<DemoApprovalResponse, String> {
    approve_demo_proposal_impl(&state, req).await
}

pub async fn approve_demo_proposal_impl(
    state: &AppState,
    req: DemoApprovalRequest,
) -> Result<DemoApprovalResponse, String> {
    let pid = req.proposal_id.trim();
    if pid.is_empty()
        || pid.len() > 64
        || !pid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid_proposal_id".to_string());
    }

    let _approval_guard = state.begin_inflight_approval(pid)?;
    let mut ticket_cleanup = SftpTicketCleanupGuard::new(state, pid);

    let digest_str = req.digest.trim();
    if digest_str.len() != 64 || !OperationDigest::is_valid_hex(digest_str) {
        return Err("invalid_digest".to_string());
    }

    let (proposal, outcome) = {
        let mut broker = state
            .broker
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let proposal_id = ProposalId::new(pid.to_string());
        let digest = OperationDigest::from_hex(digest_str);

        let proposal = broker
            .get_pending_proposal(&proposal_id)
            .cloned()
            .ok_or_else(|| "提议不存在或已被消费".to_string())?;

        if proposal.digest != digest {
            return Err("提议摘要不匹配 (Digest mismatch)".to_string());
        }

        let session = state
            .sessions
            .get_session(&proposal.session_id.to_string())
            .ok_or_else(|| "未找到指定会话".to_string())?;

        if session.host_id != proposal.host_id.to_string() {
            return Err("会话与目标主机不匹配".to_string());
        }
        if session.status != SessionStatus::Connected {
            return Err("会话未处于已连接状态".to_string());
        }
        let current_gen = state
            .sessions
            .get_session_generation(&proposal.session_id.to_string());
        if current_gen == 0 || proposal.session_generation != current_gen {
            return Err("会话代次已失效（会话发生重连或代次不匹配）".to_string());
        }

        if !session.is_demo {
            return Err("不能通过演示通道审批生产提议".to_string());
        }

        let outcome =
            match broker.approve_and_consume_pending(&proposal_id, &digest, req.user_confirmed) {
                Ok(outcome) => outcome,
                Err(error) => {
                    broker.invalidate_pending_proposal(&proposal_id, &digest, "user_declined");
                    return Err(error.to_string());
                }
            };

        (proposal, outcome)
    };

    if !outcome.success {
        return Ok(DemoApprovalResponse {
            success: false,
            message: outcome.output_summary,
            demo_only: outcome.demo_only,
            audit_recorded: true,
            native_broker_verified: true,
        });
    }

    // If this was an SFTP mutating capability, execute it on the demo backend
    let (final_success, final_msg) = match &proposal.capability {
        Capability::SftpCreateFile { path } => {
            match state
                .sessions
                .sftp()
                .execute_create_file(None, true, DEMO_SESSION_ID, 1, path)
                .await
            {
                Ok(_) => (true, format!("演示环境成功创建文件: {}", path)),
                Err(e) => (false, format!("演示环境创建文件失败: {}", e)),
            }
        }
        Capability::SftpCreateDir { path } => {
            match state
                .sessions
                .sftp()
                .execute_create_dir(None, true, DEMO_SESSION_ID, 1, path)
                .await
            {
                Ok(_) => (true, format!("演示环境成功创建目录: {}", path)),
                Err(e) => (false, format!("演示环境创建目录失败: {}", e)),
            }
        }
        Capability::SftpRename {
            source_path,
            destination_path,
        } => {
            match state
                .sessions
                .sftp()
                .execute_rename(
                    None,
                    true,
                    DEMO_SESSION_ID,
                    1,
                    source_path,
                    destination_path,
                )
                .await
            {
                Ok(_) => (
                    true,
                    format!(
                        "演示环境成功重命名: {} -> {}",
                        source_path, destination_path
                    ),
                ),
                Err(e) => (false, format!("演示环境重命名失败: {}", e)),
            }
        }
        Capability::SftpDelete { path, is_dir } => {
            match state
                .sessions
                .sftp()
                .execute_delete(None, true, DEMO_SESSION_ID, 1, path, *is_dir)
                .await
            {
                Ok(_) => (true, format!("演示环境成功删除: {}", path)),
                Err(e) => (false, format!("演示环境删除失败: {}", e)),
            }
        }
        Capability::SftpWriteText {
            path,
            size_bytes,
            content_hash,
        } => {
            let pid = proposal.id.to_string();
            let ticket = state.sessions.sftp().tickets().take(&pid);
            if ticket.is_some() {
                ticket_cleanup.disarm();
            }
            match ticket {
                Some(crate::session::sftp::BackendTicket::Text(t)) => {
                    let actual_size = t.content.len() as u64;
                    let actual_hash = hex::encode(sha2::Sha256::digest(&t.content));
                    if t.proposal_id == proposal.id
                        && t.remote_path == *path
                        && t.size_bytes == *size_bytes
                        && t.content_hash == *content_hash
                        && actual_size == *size_bytes
                        && actual_hash == *content_hash
                        && t.session_id == proposal.session_id.to_string()
                        && t.session_generation == proposal.session_generation
                    {
                        match state
                            .sessions
                            .sftp()
                            .execute_write_text(None, true, DEMO_SESSION_ID, 1, path, &t.content)
                            .await
                        {
                            Ok(_) => (true, format!("演示环境成功保存文件: {}", path)),
                            Err(e) => (false, format!("演示环境写入文件失败: {}", e)),
                        }
                    } else {
                        (false, "暂存文本凭据字段不匹配".to_string())
                    }
                }
                Some(other) => {
                    other.cleanup();
                    (false, "暂存凭据类型不匹配".to_string())
                }
                None => (false, "暂存文本凭据缺失或已被消费".to_string()),
            }
        }
        Capability::SftpUpload {
            remote_path,
            size_bytes,
            file_hash,
            display_filename,
        } => {
            let pid = proposal.id.to_string();
            let ticket = state.sessions.sftp().tickets().take(&pid);
            if ticket.is_some() {
                ticket_cleanup.disarm();
            }
            match ticket {
                Some(crate::session::sftp::BackendTicket::Upload(t)) => {
                    if t.proposal_id == proposal.id
                        && t.remote_path == *remote_path
                        && t.size_bytes == *size_bytes
                        && t.file_hash == *file_hash
                        && t.display_filename == *display_filename
                        && t.session_id == proposal.session_id.to_string()
                        && t.session_generation == proposal.session_generation
                    {
                        let res = state.sessions.sftp().execute_upload(None, true, &t).await;
                        match res {
                            Ok(_) => (true, format!("演示环境成功上传文件至: {}", remote_path)),
                            Err(e) => (false, format!("演示环境上传文件失败: {}", e)),
                        }
                    } else {
                        let _ = std::fs::remove_file(&t.staging_path);
                        (false, "暂存上传凭据字段不匹配".to_string())
                    }
                }
                Some(other) => {
                    other.cleanup();
                    (false, "暂存凭据类型不匹配".to_string())
                }
                None => (false, "暂存上传凭据缺失或已被消费".to_string()),
            }
        }
        _ => (
            outcome.success,
            format!("演示环境操作已成功模拟执行: {}", outcome.output_summary),
        ),
    };

    Ok(DemoApprovalResponse {
        success: final_success,
        message: final_msg,
        demo_only: outcome.demo_only,
        audit_recorded: true,
        native_broker_verified: true,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalReviewResponse {
    pub proposal_id: String,
    pub digest: String,
    pub host_id: String,
    pub session_id: String,
    pub session_generation: u64,
    pub capability: String,
    pub command: String,
    pub display_summary: String,
    pub risk_level: String,
    pub permitted: bool,
    pub reason: String,
    pub policy_mode: String,
    pub is_demo: bool,
    pub expires_at_utc: i64,
    pub is_expired: bool,
}

#[tauri::command]
pub async fn get_pending_proposal_review(
    state: State<'_, AppState>,
    proposal_id: String,
    digest: String,
) -> Result<ProposalReviewResponse, String> {
    get_pending_proposal_review_impl(&state, proposal_id, digest).await
}

pub async fn get_pending_proposal_review_impl(
    state: &AppState,
    proposal_id_str: String,
    digest_str: String,
) -> Result<ProposalReviewResponse, String> {
    let pid = proposal_id_str.trim();
    if pid.is_empty()
        || pid.len() > 64
        || !pid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid_proposal_id".to_string());
    }

    let d_str = digest_str.trim();
    if d_str.len() != 64 || !OperationDigest::is_valid_hex(d_str) {
        return Err("invalid_digest".to_string());
    }

    let proposal_id = ProposalId::new(pid.to_string());
    let expected_digest = OperationDigest::from_hex(d_str);

    // 1. Synchronously look up and evaluate under broker lock, then drop lock before async session handle inspection
    let (proposal, is_expired, eval, policy_mode) = {
        let mut broker = state
            .broker
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;

        let proposal = broker
            .get_pending_proposal(&proposal_id)
            .cloned()
            .ok_or_else(|| "提议不存在或已被消费".to_string())?;

        if proposal.digest != expected_digest {
            return Err("提议摘要不匹配 (Digest mismatch)".to_string());
        }

        let now = broker.current_time();
        let is_expired = now >= proposal.expires_at_utc;
        let eval = broker.evaluate_proposal(&proposal);
        let policy_mode = policy_mode_to_string(broker.policy().mode);

        (proposal, is_expired, eval, policy_mode)
    };

    let session_id_str = proposal.session_id.to_string();
    let host_id_str = proposal.host_id.to_string();

    let mut permitted = eval.permitted && !is_expired;
    let mut reason = if is_expired {
        "提议已过期，请重新发起审查".to_string()
    } else {
        eval.reason
    };

    let session_opt = state.sessions.get_session(&session_id_str);
    let is_demo = match &session_opt {
        Some(s) => s.is_demo,
        None => false,
    };

    if let Some(ref session) = session_opt {
        if session.host_id != host_id_str {
            permitted = false;
            reason = "会话与目标主机不匹配".to_string();
        } else if session.status != SessionStatus::Connected {
            permitted = false;
            reason = "会话未处于已连接状态".to_string();
        } else {
            let current_gen = state.sessions.get_session_generation(&session_id_str);
            if current_gen == 0 || proposal.session_generation != current_gen {
                permitted = false;
                reason = "会话代次已失效（会话发生重连或代次不匹配）".to_string();
            } else if !is_demo {
                // In production, only ProcessTerminate and DockerRestart are currently executable
                if !proposal.capability.is_production_executable() {
                    permitted = false;
                    reason = format!(
                        "能力「{}」仅供审查，当前生产执行器暂不支持远程自动执行",
                        proposal.capability.display_name()
                    );
                } else if permitted {
                    match state.sessions.get_ssh_handle(&session_id_str).await {
                        Some(handle) => {
                            if handle.is_disconnected() {
                                permitted = false;
                                reason = "SSH 会话已断开连接".to_string();
                            } else if handle.host_id != host_id_str {
                                permitted = false;
                                reason = "会话句柄与目标主机不匹配".to_string();
                            } else if handle.generation != current_gen
                                || handle.generation != proposal.session_generation
                            {
                                permitted = false;
                                reason = "会话句柄代次与当前会话不匹配".to_string();
                            }
                        }
                        None => {
                            permitted = false;
                            reason = "未找到活动 SSH 连接句柄".to_string();
                        }
                    }
                }
            }
        }
    } else {
        permitted = false;
        reason = "未找到绑定的活动会话".to_string();
    }

    Ok(ProposalReviewResponse {
        proposal_id: proposal.id.to_string(),
        digest: proposal.digest.to_string(),
        host_id: host_id_str,
        session_id: session_id_str,
        session_generation: proposal.session_generation,
        capability: proposal.capability.display_name().to_string(),
        command: proposal.exact_command.clone(),
        display_summary: proposal.display_summary.clone(),
        risk_level: proposal.risk_level.as_str().to_string(),
        permitted,
        reason,
        policy_mode,
        is_demo,
        expires_at_utc: proposal.expires_at_utc,
        is_expired,
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductionApprovalRequest {
    pub proposal_id: String,
    pub digest: String,
}

#[tauri::command]
pub async fn approve_operation_proposal(
    _app: tauri::AppHandle,
    state: State<'_, AppState>,
    req: ProductionApprovalRequest,
) -> Result<DemoApprovalResponse, String> {
    approve_operation_proposal_impl(&state, req).await
}

pub async fn approve_operation_proposal_impl(
    state: &AppState,
    req: ProductionApprovalRequest,
) -> Result<DemoApprovalResponse, String> {
    let pid = req.proposal_id.trim();
    if pid.is_empty()
        || pid.len() > 64
        || !pid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid_proposal_id".to_string());
    }

    // Prevent duplicate/concurrent prompts for the same proposal using backend-owned state.
    // A second simultaneous request must fail closed rather than display another prompt.
    let _guard = state.begin_inflight_approval(pid)?;
    let mut ticket_cleanup = SftpTicketCleanupGuard::new(state, pid);

    let digest_str = req.digest.trim();
    if digest_str.len() != 64 || !OperationDigest::is_valid_hex(digest_str) {
        return Err("invalid_digest".to_string());
    }

    let proposal_id = ProposalId::new(pid.to_string());
    let digest = OperationDigest::from_hex(digest_str);

    // 1. Synchronously look up proposal and authoritative session BEFORE native dialog
    let proposal = {
        let mut broker = state
            .broker
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let proposal = broker
            .get_pending_proposal(&proposal_id)
            .cloned()
            .ok_or_else(|| "提议不存在或已被消费".to_string())?;

        if proposal.digest != digest {
            return Err("提议摘要不匹配 (Digest mismatch)".to_string());
        }

        let now = broker.current_time();
        if proposal.is_expired(now) {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "expired");
            return Err("提议已过期".to_string());
        }

        let eval = broker.evaluate_proposal(&proposal);
        if !eval.permitted {
            return Err(eval.reason);
        }

        let session = state
            .sessions
            .get_session(&proposal.session_id.to_string())
            .ok_or_else(|| "未找到指定会话".to_string())?;

        if session.is_demo {
            return Err("不能通过生产通道审批演示提议".to_string());
        }

        if !proposal.capability.is_production_executable() {
            return Err(format!(
                "能力「{}」不支持生产端 SSH 执行",
                proposal.capability.display_name()
            ));
        }

        proposal.capability.validate().map_err(|e| e.to_string())?;

        proposal
    };

    let host_id_str = proposal.host_id.to_string();
    let session_id_str = proposal.session_id.to_string();

    let session = state
        .sessions
        .get_session(&session_id_str)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    if session.host_id != host_id_str {
        return Err("会话与目标主机不匹配".to_string());
    }
    if session.status != SessionStatus::Connected {
        return Err("会话未处于已连接状态".to_string());
    }
    let current_gen = state.sessions.get_session_generation(&session_id_str);
    if current_gen == 0 || proposal.session_generation != current_gen {
        if let Ok(mut broker) = state.broker.lock() {
            broker.record_execution_outcome(
                &proposal.host_id,
                &proposal.session_id,
                Some(&digest),
                false,
            );
        }
        return Err("会话代次已失效（会话发生重连或代次不匹配）".to_string());
    }

    let handle = match state.sessions.get_ssh_handle(&session_id_str).await {
        Some(h) => h,
        None => return Err("未找到活动 SSH 连接句柄".to_string()),
    };
    if handle.is_disconnected() {
        return Err("SSH 会话已断开连接".to_string());
    }
    if handle.host_id != host_id_str {
        return Err("会话与目标主机不匹配".to_string());
    }
    if handle.generation != current_gen {
        return Err("会话句柄代次与当前会话不匹配".to_string());
    }

    let bound_endpoint = handle.endpoint();

    // 2. OS-Native Confirmation (NO LOCKS HELD!)
    let conf_req = OperationConfirmationRequest {
        proposal_id: proposal.id.to_string(),
        host_id: host_id_str.clone(),
        endpoint: bound_endpoint.clone(),
        session_id: session_id_str.clone(),
        capability: proposal.capability.display_name().to_string(),
        command: proposal.exact_command.clone(),
        risk_level: proposal.risk_level.as_str().to_string(),
        summary: proposal.display_summary.clone(),
    };

    let confirm_result = state.confirmator().confirm_operation(&conf_req).await;
    match confirm_result {
        Ok(true) => {}
        Ok(false) => {
            if let Ok(mut broker) = state.broker.lock() {
                broker.invalidate_pending_proposal(&proposal_id, &digest, "user_declined");
            }
            return Err("用户在原生对话框中取消或拒绝了该操作".to_string());
        }
        Err(e) => {
            if let Ok(mut broker) = state.broker.lock() {
                broker.invalidate_pending_proposal(&proposal_id, &digest, "confirmation_failed");
            }
            return Err(format!("原生确认对话框失败: {}", e));
        }
    }

    // 3. Validate authoritative session state again before taking broker lock (avoids nested locks)
    let session = match state.sessions.get_session(&session_id_str) {
        Some(s) => s,
        None => {
            if let Ok(mut broker) = state.broker.lock() {
                broker.invalidate_pending_proposal(&proposal_id, &digest, "session_lost");
            }
            return Err("未找到绑定的活动会话".to_string());
        }
    };

    if session.is_demo {
        if let Ok(mut broker) = state.broker.lock() {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "demo_session");
        }
        return Err("不能通过生产通道审批演示提议".to_string());
    }

    if session.host_id != host_id_str {
        if let Ok(mut broker) = state.broker.lock() {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "host_mismatch");
        }
        return Err("会话与目标主机不匹配".to_string());
    }

    if session.status != SessionStatus::Connected {
        if let Ok(mut broker) = state.broker.lock() {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "not_connected");
        }
        return Err("会话未处于已连接状态".to_string());
    }

    let current_gen = state.sessions.get_session_generation(&session_id_str);
    if current_gen == 0 || proposal.session_generation != current_gen {
        if let Ok(mut broker) = state.broker.lock() {
            broker.record_execution_outcome(
                &proposal.host_id,
                &proposal.session_id,
                Some(&digest),
                false,
            );
            broker.invalidate_pending_proposal(&proposal_id, &digest, "stale_generation");
        }
        return Err("会话代次已失效（会话发生重连或代次不匹配）".to_string());
    }

    // Atomically re-fetch / revalidate proposal existence, exact digest, expiry, policy, capability,
    // and production execution grammar before issuing/consuming grant!
    let (_grant, proposal) = {
        let mut broker = state
            .broker
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;

        let current_proposal = broker
            .get_pending_proposal(&proposal_id)
            .cloned()
            .ok_or_else(|| "提议不存在或已被消费".to_string())?;

        if current_proposal.digest != digest {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "digest_mismatch");
            return Err("提议摘要不匹配 (Digest mismatch)".to_string());
        }

        let now = broker.current_time();
        if current_proposal.is_expired(now) {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "expired");
            return Err("提议已过期".to_string());
        }

        if !current_proposal.capability.is_production_executable() {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "not_production_executable");
            return Err(format!(
                "能力「{}」不支持生产端 SSH 执行",
                current_proposal.capability.display_name()
            ));
        }

        current_proposal.capability.validate().map_err(|e| {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "invalid_grammar");
            e.to_string()
        })?;

        let eval = broker.evaluate_proposal(&current_proposal);
        if !eval.permitted {
            broker.invalidate_pending_proposal(&proposal_id, &digest, "policy_denied");
            return Err(eval.reason);
        }

        broker
            .prepare_approved_execution(&proposal_id, &digest, true)
            .map_err(|e| e.to_string())?
    };

    // Helper to record failure outcome in audit log on post-consumption failure
    let record_post_consumption_failure = || {
        if let Ok(mut broker) = state.broker.lock() {
            broker.record_execution_outcome(
                &proposal.host_id,
                &proposal.session_id,
                Some(&digest),
                false,
            );
        }
    };

    // 4. Production SSH execution path
    let handle = match state.sessions.get_ssh_handle(&session_id_str).await {
        Some(h) => h,
        None => {
            record_post_consumption_failure();
            return Err("未找到活动 SSH 连接句柄".to_string());
        }
    };

    if handle.is_disconnected() {
        record_post_consumption_failure();
        return Err("SSH 会话已断开连接".to_string());
    }
    if handle.host_id != host_id_str {
        record_post_consumption_failure();
        return Err("会话与目标主机不匹配".to_string());
    }
    let current_gen = state.sessions.get_session_generation(&session_id_str);
    if current_gen == 0
        || proposal.session_generation != current_gen
        || handle.generation != current_gen
    {
        record_post_consumption_failure();
        return Err("会话代次已失效（会话发生重连或代次不匹配）".to_string());
    }
    if handle.endpoint() != bound_endpoint {
        record_post_consumption_failure();
        return Err("SSH 连接端点在确认后发生变更".to_string());
    }

    // Fixed, code-owned command construction or subsystem execution from capability
    let (success, message) = match &proposal.capability {
        Capability::ProcessTerminate { pid } => {
            let command = format!("kill -15 {}", pid);
            let exec_result = handle
                .exec_bounded(
                    &command,
                    &host_id_str,
                    handle.generation,
                    crate::session::transport::DEFAULT_EXEC_TIMEOUT,
                    crate::session::transport::MAX_EXEC_OUTPUT_BYTES,
                )
                .await;
            match exec_result {
                Ok(out) => {
                    if out.exit_status == 0 {
                        (true, format!("操作已成功执行: {}", command))
                    } else {
                        let safe_stderr: String = out
                            .stderr
                            .chars()
                            .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
                            .take(512)
                            .collect();
                        (
                            false,
                            format!(
                                "远端命令执行返回非零状态码 ({}): {}",
                                out.exit_status,
                                safe_stderr.trim()
                            ),
                        )
                    }
                }
                Err(e) => {
                    let safe_err: String = e
                        .to_string()
                        .chars()
                        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
                        .take(512)
                        .collect();
                    (false, format!("远端执行传输失败: {}", safe_err))
                }
            }
        }
        Capability::DockerRestart { container_id } => {
            let command = format!("docker restart {}", container_id);
            let exec_result = handle
                .exec_bounded(
                    &command,
                    &host_id_str,
                    handle.generation,
                    crate::session::transport::DEFAULT_EXEC_TIMEOUT,
                    crate::session::transport::MAX_EXEC_OUTPUT_BYTES,
                )
                .await;
            match exec_result {
                Ok(out) => {
                    if out.exit_status == 0 {
                        (true, format!("操作已成功执行: {}", command))
                    } else {
                        let safe_stderr: String = out
                            .stderr
                            .chars()
                            .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
                            .take(512)
                            .collect();
                        (
                            false,
                            format!(
                                "远端命令执行返回非零状态码 ({}): {}",
                                out.exit_status,
                                safe_stderr.trim()
                            ),
                        )
                    }
                }
                Err(e) => {
                    let safe_err: String = e
                        .to_string()
                        .chars()
                        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
                        .take(512)
                        .collect();
                    (false, format!("远端执行传输失败: {}", safe_err))
                }
            }
        }
        Capability::SftpCreateFile { path } => {
            match state
                .sessions
                .sftp()
                .execute_create_file(Some(&handle), false, &session_id_str, current_gen, path)
                .await
            {
                Ok(_) => (true, format!("操作已成功执行: SFTP 创建文件 {}", path)),
                Err(e) => (false, format!("SFTP 创建文件失败: {}", e)),
            }
        }
        Capability::SftpCreateDir { path } => {
            match state
                .sessions
                .sftp()
                .execute_create_dir(Some(&handle), false, &session_id_str, current_gen, path)
                .await
            {
                Ok(_) => (true, format!("操作已成功执行: SFTP 创建目录 {}", path)),
                Err(e) => (false, format!("SFTP 创建目录失败: {}", e)),
            }
        }
        Capability::SftpRename {
            source_path,
            destination_path,
        } => {
            match state
                .sessions
                .sftp()
                .execute_rename(
                    Some(&handle),
                    false,
                    &session_id_str,
                    current_gen,
                    source_path,
                    destination_path,
                )
                .await
            {
                Ok(_) => (
                    true,
                    format!(
                        "操作已成功执行: SFTP 重命名 {} -> {}",
                        source_path, destination_path
                    ),
                ),
                Err(e) => (false, format!("SFTP 重命名失败: {}", e)),
            }
        }
        Capability::SftpDelete { path, is_dir } => {
            match state
                .sessions
                .sftp()
                .execute_delete(
                    Some(&handle),
                    false,
                    &session_id_str,
                    current_gen,
                    path,
                    *is_dir,
                )
                .await
            {
                Ok(_) => (true, format!("操作已成功执行: SFTP 删除 {}", path)),
                Err(e) => (false, format!("SFTP 删除失败: {}", e)),
            }
        }
        Capability::SftpWriteText {
            path,
            size_bytes,
            content_hash,
        } => {
            let pid = proposal.id.to_string();
            let ticket = state.sessions.sftp().tickets().take(&pid);
            if ticket.is_some() {
                ticket_cleanup.disarm();
            }
            match ticket {
                Some(crate::session::sftp::BackendTicket::Text(t)) => {
                    let actual_size = t.content.len() as u64;
                    let actual_hash = hex::encode(sha2::Sha256::digest(&t.content));
                    if t.proposal_id == proposal.id
                        && t.remote_path == *path
                        && t.size_bytes == *size_bytes
                        && t.content_hash == *content_hash
                        && actual_size == *size_bytes
                        && actual_hash == *content_hash
                        && t.session_id == session_id_str
                        && t.session_generation == current_gen
                    {
                        match state
                            .sessions
                            .sftp()
                            .execute_write_text(
                                Some(&handle),
                                false,
                                &session_id_str,
                                current_gen,
                                path,
                                &t.content,
                            )
                            .await
                        {
                            Ok(_) => (true, format!("操作已成功执行: SFTP 写入文件 {}", path)),
                            Err(e) => (false, format!("SFTP 写入文件失败: {}", e)),
                        }
                    } else {
                        (false, "暂存文本内容字段校验或会话代次不匹配".to_string())
                    }
                }
                Some(other) => {
                    other.cleanup();
                    (false, "暂存凭据类型不匹配".to_string())
                }
                None => (false, "暂存文本内容缺失或已被消费".to_string()),
            }
        }
        Capability::SftpUpload {
            remote_path,
            size_bytes,
            file_hash,
            display_filename,
        } => {
            let pid = proposal.id.to_string();
            let ticket = state.sessions.sftp().tickets().take(&pid);
            if ticket.is_some() {
                ticket_cleanup.disarm();
            }
            match ticket {
                Some(crate::session::sftp::BackendTicket::Upload(t)) => {
                    if t.proposal_id == proposal.id
                        && t.remote_path == *remote_path
                        && t.size_bytes == *size_bytes
                        && t.file_hash == *file_hash
                        && t.display_filename == *display_filename
                        && t.session_id == session_id_str
                        && t.session_generation == current_gen
                    {
                        let res = state
                            .sessions
                            .sftp()
                            .execute_upload(Some(&handle), false, &t)
                            .await;
                        match res {
                            Ok(_) => (
                                true,
                                format!("操作已成功执行: SFTP 上传文件至 {}", remote_path),
                            ),
                            Err(e) => (false, format!("SFTP 上传文件失败: {}", e)),
                        }
                    } else {
                        let _ = std::fs::remove_file(&t.staging_path);
                        (false, "暂存上传文件字段校验或会话代次不匹配".to_string())
                    }
                }
                Some(other) => {
                    other.cleanup();
                    (false, "暂存凭据类型不匹配".to_string())
                }
                None => (false, "暂存上传文件凭据缺失或已被消费".to_string()),
            }
        }
        other => {
            record_post_consumption_failure();
            return Err(format!(
                "能力「{}」不支持生产端 SSH 执行",
                other.display_name()
            ));
        }
    };

    // Record bounded audit event for execution outcome
    {
        let mut broker = state
            .broker
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        broker.record_execution_outcome(
            &proposal.host_id,
            &proposal.session_id,
            Some(&digest),
            success,
        );
    }

    Ok(DemoApprovalResponse {
        success,
        message,
        demo_only: false,
        audit_recorded: true,
        native_broker_verified: true,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SecurityPolicySummary {
    pub revision: u64,
    pub mode: String,
    pub mode_description: String,
    pub allow_generic_shell_auto_exec: bool,
    pub allowed_capabilities: Vec<String>,
    pub max_proposal_validity_secs: i64,
    pub require_human_confirmation: bool,
    pub allow_cross_host_operations: bool,
}

#[tauri::command]
pub fn get_security_policy_summary(
    state: State<'_, AppState>,
) -> Result<SecurityPolicySummary, String> {
    get_security_policy_summary_impl(&state)
}

pub fn get_security_policy_summary_impl(state: &AppState) -> Result<SecurityPolicySummary, String> {
    let broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let policy = broker.policy();

    let mut caps: Vec<String> = policy.allowed_capabilities.iter().cloned().collect();
    caps.sort();

    let (mode_str, mode_desc) = match policy.mode {
        crate::security::policy::ExecutionMode::SuggestOnly => (
            "SuggestOnly".to_string(),
            "仅建议：AI 提议需经由人工审查，所有实时执行均处于隔离锁定状态".to_string(),
        ),
        crate::security::policy::ExecutionMode::ConfirmPerOperation => (
            "ConfirmPerOperation".to_string(),
            "单次操作确认：每次执行均需人工显式审查授权，通过受控通道执行".to_string(),
        ),
        crate::security::policy::ExecutionMode::AutoExecuteReadOnly => (
            "AutoExecuteReadOnly".to_string(),
            "只读自动执行：仅限低风险只读操作自动执行".to_string(),
        ),
    };

    Ok(SecurityPolicySummary {
        revision: policy.revision.0,
        mode: mode_str,
        mode_description: mode_desc,
        allow_generic_shell_auto_exec: false,
        allowed_capabilities: caps,
        max_proposal_validity_secs: policy.max_proposal_validity_secs,
        require_human_confirmation: policy.require_human_confirmation,
        allow_cross_host_operations: policy.allow_cross_host_operations,
    })
}

#[derive(Debug, Deserialize)]
pub struct RedactionPreviewRequest {
    pub filename: Option<String>,
    pub text: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RedactionPreviewResponse {
    pub result: RedactionResult,
}

#[tauri::command]
pub fn preview_context_redaction(
    req: RedactionPreviewRequest,
) -> Result<RedactionPreviewResponse, String> {
    if req.text.len() > DEFAULT_MAX_TOTAL_BYTES {
        return Err("input_size_exceeded".to_string());
    }

    if let Some(ref filename) = req.filename {
        if filename.len() > 256 || filename.chars().any(|c| c.is_control() || c == '\0') {
            return Err("invalid_filename".to_string());
        }
    }

    let result = redact_and_limit_context(req.filename.as_deref(), &req.text, 32768, 500);
    Ok(RedactionPreviewResponse { result })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuditVerificationResponse {
    pub is_valid: bool,
    pub total_events: usize,
    pub error_message: Option<String>,
}

#[tauri::command]
pub fn verify_audit_log(state: State<'_, AppState>) -> Result<AuditVerificationResponse, String> {
    let broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let audit_log = broker.audit_log();

    match audit_log.verify_chain() {
        Ok(()) => Ok(AuditVerificationResponse {
            is_valid: true,
            total_events: audit_log.len(),
            error_message: None,
        }),
        Err(e) => Ok(AuditVerificationResponse {
            is_valid: false,
            total_events: audit_log.len(),
            error_message: Some(e.to_string()),
        }),
    }
}

#[tauri::command]
pub fn get_audit_events(state: State<'_, AppState>) -> Result<Vec<AuditEvent>, String> {
    let broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(broker.audit_log().events().to_vec())
}

// ---------------------------------------------------------------------------
// Host Management Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn list_hosts(state: State<'_, AppState>) -> Result<Vec<HostProfile>, String> {
    let store = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(store.list())
}

#[tauri::command]
pub fn save_host(state: State<'_, AppState>, host: HostProfile) -> Result<HostProfile, String> {
    let mut store = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = chrono::Utc::now().timestamp();
    store.save(host, now)
}

#[tauri::command]
pub fn delete_host(state: State<'_, AppState>, host_id: String) -> Result<bool, String> {
    let secrets = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .secret_store();
    let _ = secrets.delete_secret(&host_password_key(&host_id));
    let _ = secrets.delete_secret(&host_private_key_key(&host_id));
    let _ = secrets.delete_secret(&host_passphrase_key(&host_id));

    let mut store = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    store.delete(&host_id)
}

#[tauri::command]
pub fn toggle_favorite_host(state: State<'_, AppState>, host_id: String) -> Result<bool, String> {
    let mut store = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = chrono::Utc::now().timestamp();
    store.toggle_favorite(&host_id, now)
}

#[tauri::command]
pub fn get_host_credential_status(
    state: State<'_, AppState>,
    host_id: String,
) -> Result<HostCredentialStatus, String> {
    let hosts = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let host = hosts
        .get(&host_id)
        .ok_or_else(|| "未找到指定主机".to_string())?;
    let key_path = host.key_path.clone();
    drop(hosts);

    let secrets = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .secret_store();
    let has_password = secrets.has_secret(&host_password_key(&host_id))?;
    let has_private_key = secrets.has_secret(&host_private_key_key(&host_id))?;
    let has_passphrase = secrets.has_secret(&host_passphrase_key(&host_id))?;

    Ok(HostCredentialStatus {
        host_id,
        has_password,
        has_private_key,
        has_passphrase,
        key_path,
    })
}

#[tauri::command]
pub fn set_host_credentials(
    state: State<'_, AppState>,
    req: SetHostCredentialRequest,
) -> Result<HostCredentialStatus, String> {
    set_host_credentials_impl(&state, req)
}

fn set_host_credentials_impl(
    state: &AppState,
    req: SetHostCredentialRequest,
) -> Result<HostCredentialStatus, String> {
    let host_id = req.host_id.trim();
    if host_id.is_empty() {
        return Err("Host ID cannot be empty".to_string());
    }

    {
        let hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        if hosts.get(host_id).is_none() {
            return Err("未找到指定主机，拒绝保存孤立凭据".to_string());
        }
    }

    let secrets = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .secret_store();

    // Password updates
    if req.clear_password == Some(true) {
        let _ = secrets.delete_secret(&host_password_key(host_id));
    } else if let Some(ref pwd) = req.password {
        if !pwd.is_empty() {
            // Passwords are opaque. Leading/trailing whitespace can be significant.
            secrets.set_secret(&host_password_key(host_id), pwd)?;
        }
    }

    // Private key updates
    if req.clear_private_key == Some(true) {
        let _ = secrets.delete_secret(&host_private_key_key(host_id));
    } else if let Some(ref key) = req.private_key {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            let _ = ssh_key::PrivateKey::from_openssh(trimmed)
                .map_err(|e| format!("私钥格式无效: {}", e))?;
            secrets.set_secret(&host_private_key_key(host_id), trimmed)?;
        }
    }

    // Passphrase updates
    if req.clear_passphrase == Some(true) {
        let _ = secrets.delete_secret(&host_passphrase_key(host_id));
    } else if let Some(ref pass) = req.passphrase {
        if !pass.is_empty() {
            // Passphrases are opaque for the same reason as passwords.
            secrets.set_secret(&host_passphrase_key(host_id), pass)?;
        }
    }

    // Key path update in HostProfile
    if let Some(ref path) = req.key_path {
        let mut hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        if let Some(host) = hosts.get_mut(host_id) {
            host.key_path = if path.trim().is_empty() {
                None
            } else {
                Some(path.trim().to_string())
            };
            let now = chrono::Utc::now().timestamp();
            hosts.persist_now(now);
        }
    }

    // Verify the native store immediately; never report a failed read as "not configured".
    let has_password = secrets.has_secret(&host_password_key(host_id))?;
    let has_private_key = secrets.has_secret(&host_private_key_key(host_id))?;
    let has_passphrase = secrets.has_secret(&host_passphrase_key(host_id))?;

    let hosts = state
        .hosts
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let key_path = hosts.get(host_id).and_then(|h| h.key_path.clone());

    Ok(HostCredentialStatus {
        host_id: host_id.to_string(),
        has_password,
        has_private_key,
        has_passphrase,
        key_path,
    })
}

#[tauri::command]
pub fn delete_host_credentials(
    state: State<'_, AppState>,
    host_id: String,
) -> Result<bool, String> {
    let secrets = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?
        .secret_store();
    let _ = secrets.delete_secret(&host_password_key(&host_id));
    let _ = secrets.delete_secret(&host_private_key_key(&host_id));
    let _ = secrets.delete_secret(&host_passphrase_key(&host_id));
    Ok(true)
}

// ---------------------------------------------------------------------------
// Session & Terminal Commands
// ---------------------------------------------------------------------------

pub struct TauriEventSink {
    app_handle: tauri::AppHandle,
}

impl TauriEventSink {
    pub fn new(app_handle: tauri::AppHandle) -> Self {
        Self { app_handle }
    }
}

impl crate::session::pty::TerminalEventSink for TauriEventSink {
    fn emit_output(&self, event: &crate::session::pty::TerminalOutputEvent) -> Result<(), String> {
        use tauri::Emitter;
        self.app_handle
            .emit(crate::session::pty::EVENT_TERMINAL_OUTPUT, event)
            .map_err(|e| format!("Failed to emit terminal output: {}", e))
    }

    fn emit_state(&self, event: &crate::session::pty::TerminalStateEvent) -> Result<(), String> {
        use tauri::Emitter;
        self.app_handle
            .emit(crate::session::pty::EVENT_TERMINAL_STATE, event)
            .map_err(|e| format!("Failed to emit terminal state: {}", e))
    }
}

impl crate::session::sftp::SftpEventSink for TauriEventSink {
    fn emit_transfer_progress(
        &self,
        event: &crate::session::sftp::SftpTransferProgressEvent,
    ) -> Result<(), String> {
        use tauri::Emitter;
        self.app_handle
            .emit(crate::session::sftp::EVENT_SFTP_PROGRESS, event)
            .map_err(|e| format!("Failed to emit sftp transfer progress: {}", e))
    }
}

#[tauri::command]
pub async fn connect_session(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    host_id: String,
) -> Result<SessionInfo, String> {
    let sink = Arc::new(TauriEventSink::new(app));
    state.sessions.set_event_sink(sink.clone());
    state.sessions.sftp().set_event_sink(sink);
    let host = {
        let hosts_store = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        hosts_store
            .get(&host_id)
            .ok_or_else(|| "未找到指定主机".to_string())?
            .clone()
    };

    let now = chrono::Utc::now().timestamp();
    Ok(state.sessions.connect_host(&host, now).await)
}

#[tauri::command]
pub async fn disconnect_session(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<bool, String> {
    let now = chrono::Utc::now().timestamp();
    state.sessions.disconnect_session(&session_id, now).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmHostKeyTrustRequest {
    #[serde(alias = "challengeId")]
    pub challenge_id: String,
}

#[tauri::command]
pub async fn confirm_host_key_trust(
    state: State<'_, AppState>,
    req: ConfirmHostKeyTrustRequest,
) -> Result<bool, String> {
    confirm_host_key_trust_impl(&state, &req.challenge_id).await
}

pub async fn confirm_host_key_trust_impl(
    state: &AppState,
    challenge_id_str: &str,
) -> Result<bool, String> {
    let cid = challenge_id_str.trim();
    if cid.is_empty()
        || cid.len() > 64
        || !cid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid_challenge_id".to_string());
    }

    let now = chrono::Utc::now().timestamp();

    // 1. Atomically transition challenge to Prompting state
    let challenge = state.sessions.mark_challenge_prompting(cid, now)?;

    // 2. Validate current host profile (drop lock before native dialog)
    {
        let hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let host_profile = hosts.get_host(&challenge.host_profile_id).ok_or_else(|| {
            state.sessions.cancel_challenge(cid);
            "未找到关联的主机配置".to_string()
        })?;

        if host_profile.host != challenge.host || host_profile.port != challenge.port {
            state.sessions.cancel_challenge(cid);
            return Err("主机配置地址或端口发生变更，指纹信任挑战已失效".to_string());
        }
    }

    // 3. Validate session and generation
    let session = state
        .sessions
        .get_session(&challenge.session_id)
        .ok_or_else(|| {
            state.sessions.cancel_challenge(cid);
            "未找到关联的会话".to_string()
        })?;

    if session.host_id != challenge.host_profile_id {
        state.sessions.cancel_challenge(cid);
        return Err("会话与目标主机不匹配".to_string());
    }

    let current_gen = state.sessions.get_session_generation(&challenge.session_id);
    if current_gen == 0 || current_gen != challenge.session_generation {
        state.sessions.cancel_challenge(cid);
        return Err("会话代次已失效，指纹信任挑战已失效".to_string());
    }

    // 4. Show OS-native Rust-owned dialog without holding locks
    let conf_req = HostKeyConfirmationRequest {
        challenge_id: challenge.challenge_id.clone(),
        host_id: challenge.host_profile_id.clone(),
        host: challenge.host.clone(),
        port: challenge.port,
        fingerprint: challenge.fingerprint.clone(),
        key_type: challenge.key_type.clone(),
    };

    let confirm_result = state.confirmator().confirm_host_key(&conf_req).await;
    match confirm_result {
        Ok(true) => {}
        Ok(false) => {
            state.sessions.cancel_challenge(cid);
            return Err("用户在原生对话框中取消或拒绝了该主机密钥".to_string());
        }
        Err(e) => {
            state.sessions.cancel_challenge(cid);
            return Err(format!("原生确认对话框失败: {}", e));
        }
    }

    // 5. Re-fetch fresh host profile and hold host-store mutex across final synchronous revalidation & persistence
    let now_after = chrono::Utc::now().timestamp();
    {
        let hosts = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;

        let fresh_host_profile = hosts.get_host(&challenge.host_profile_id).ok_or_else(|| {
            state.sessions.cancel_challenge(cid);
            "未找到关联的主机配置".to_string()
        })?;

        if fresh_host_profile.host != challenge.host || fresh_host_profile.port != challenge.port {
            state.sessions.cancel_challenge(cid);
            return Err("主机配置地址或端口在确认期间发生变更，指纹信任挑战已失效".to_string());
        }

        state
            .sessions
            .revalidate_and_persist_challenge(cid, fresh_host_profile, now_after)?;
    }

    Ok(true)
}

#[tauri::command]
pub fn list_active_sessions(state: State<'_, AppState>) -> Result<Vec<SessionInfo>, String> {
    Ok(state.sessions.list_sessions())
}

#[tauri::command]
pub fn send_terminal_input(
    state: State<'_, AppState>,
    session_id: String,
    input: String,
) -> Result<TerminalOutputChunk, String> {
    let now = chrono::Utc::now().timestamp();
    state.sessions.send_input(&session_id, &input, now)
}

#[tauri::command]
pub fn get_terminal_buffer(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<TerminalOutputChunk, String> {
    state.sessions.get_terminal_buffer(&session_id)
}

#[tauri::command]
pub fn clear_terminal(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    state.sessions.clear_terminal(&session_id)
}

#[tauri::command]
pub fn resize_terminal(
    state: State<'_, AppState>,
    session_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    state.sessions.resize_terminal(&session_id, cols, rows)
}

// ---------------------------------------------------------------------------
// SFTP Commands
// ---------------------------------------------------------------------------

const MAX_SFTP_SESSION_ID_BYTES: usize = 128;
const MAX_SFTP_TRANSFER_ID_BYTES: usize = 160;

fn validate_sftp_identifier(value: &str, max_bytes: usize, field: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > max_bytes
        || value != value.trim()
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!("{}格式无效", field));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpPathRequest {
    pub session_id: String,
    pub path: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpRenameRequest {
    pub session_id: String,
    pub old_path: String,
    pub new_path: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpDeleteRequest {
    pub session_id: String,
    pub path: String,
    pub is_dir: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpWriteTextRequest {
    pub session_id: String,
    pub path: String,
    pub content: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpUploadRequest {
    pub session_id: String,
    pub remote_dir: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpDownloadRequest {
    pub session_id: String,
    pub remote_path: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SftpCancelTransferRequest {
    pub session_id: String,
    pub transfer_id: String,
}

fn prepare_sftp_proposal_internal(
    state: &AppState,
    session_id: &str,
    capability: Capability,
    summary: String,
) -> Result<DemoEvaluationResponse, String> {
    let session = state
        .sessions
        .get_session(session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    if session.status != SessionStatus::Connected {
        return Err("未连接活动 SSH 会话，无法发起 SFTP 操作".to_string());
    }
    let session_gen = state.sessions.get_session_generation(session_id);
    if session_gen == 0 {
        return Err("会话代次无效".to_string());
    }

    capability.validate().map_err(|e| e.to_string())?;

    let mut broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = broker.current_time();

    let prop_id_str = generate_os_random_id("prop-sftp").map_err(|e| e.to_string())?;

    let proposal = OperationProposal::new(
        ProposalId::new(prop_id_str),
        ProposalOrigin::UserManual,
        HostId::new(&session.host_id),
        SessionId::new(session_id),
        session_gen,
        broker.policy().revision,
        capability.clone(),
        summary,
        now,
        now + broker.policy().max_proposal_validity_secs,
    )
    .map_err(|e| e.to_string())?;

    broker
        .store_pending_proposal(proposal.clone())
        .map_err(|e| e.to_string())?;

    let eval = broker.evaluate_proposal(&proposal);
    let policy_mode = policy_mode_to_string(broker.policy().mode);

    Ok(DemoEvaluationResponse {
        proposal_id: proposal.id.to_string(),
        digest: proposal.digest.to_string(),
        host_id: session.host_id,
        session_id: session_id.to_string(),
        capability: capability.display_name().to_string(),
        command: proposal.exact_command.clone(),
        risk_level: proposal.risk_level.as_str().to_string(),
        permitted: eval.permitted,
        reason: eval.reason,
        policy_mode,
        expires_at_utc: proposal.expires_at_utc,
    })
}

#[tauri::command]
pub async fn list_sftp_files(
    state: State<'_, AppState>,
    req: SftpPathRequest,
) -> Result<Vec<SftpEntry>, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let session_id = req.session_id;
    let path = crate::session::sftp::canonicalize_remote_path(&req.path)?;
    let session = state
        .sessions
        .get_session(&session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    if session.status != SessionStatus::Connected {
        return Err("未连接活动 SSH 会话，无法使用 SFTP 文件管理".to_string());
    }
    let current_gen = state.sessions.get_session_generation(&session_id);

    if session.is_demo {
        state
            .sessions
            .sftp()
            .list_directory(None, true, &session_id, current_gen, &path)
            .await
    } else {
        let handle = state
            .sessions
            .get_ssh_handle(&session_id)
            .await
            .ok_or_else(|| "未找到活动 SSH 连接句柄".to_string())?;
        state
            .sessions
            .sftp()
            .list_directory(Some(&handle), false, &session_id, current_gen, &path)
            .await
    }
}

#[tauri::command]
pub async fn read_sftp_file(
    state: State<'_, AppState>,
    req: SftpPathRequest,
) -> Result<String, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let session_id = req.session_id;
    let path = crate::session::sftp::canonicalize_remote_path(&req.path)?;
    let session = state
        .sessions
        .get_session(&session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    if session.status != SessionStatus::Connected {
        return Err("未连接活动 SSH 会话，无法读取文件".to_string());
    }
    let current_gen = state.sessions.get_session_generation(&session_id);

    if session.is_demo {
        state
            .sessions
            .sftp()
            .read_file(None, true, &session_id, current_gen, &path)
            .await
    } else {
        let handle = state
            .sessions
            .get_ssh_handle(&session_id)
            .await
            .ok_or_else(|| "未找到活动 SSH 连接句柄".to_string())?;
        state
            .sessions
            .sftp()
            .read_file(Some(&handle), false, &session_id, current_gen, &path)
            .await
    }
}

#[tauri::command]
pub fn prepare_sftp_create_file(
    state: State<'_, AppState>,
    req: SftpPathRequest,
) -> Result<DemoEvaluationResponse, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let norm = crate::session::sftp::canonicalize_remote_path(&req.path)?;
    let cap = Capability::SftpCreateFile { path: norm.clone() };
    let summary = format!("SFTP 创建文件: {}", norm);
    prepare_sftp_proposal_internal(&state, &req.session_id, cap, summary)
}

#[tauri::command]
pub fn prepare_sftp_create_dir(
    state: State<'_, AppState>,
    req: SftpPathRequest,
) -> Result<DemoEvaluationResponse, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let norm = crate::session::sftp::canonicalize_remote_path(&req.path)?;
    let cap = Capability::SftpCreateDir { path: norm.clone() };
    let summary = format!("SFTP 创建目录: {}", norm);
    prepare_sftp_proposal_internal(&state, &req.session_id, cap, summary)
}

#[tauri::command]
pub fn prepare_sftp_rename(
    state: State<'_, AppState>,
    req: SftpRenameRequest,
) -> Result<DemoEvaluationResponse, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let src = crate::session::sftp::canonicalize_remote_path(&req.old_path)?;
    let dst = crate::session::sftp::canonicalize_remote_path(&req.new_path)?;
    let cap = Capability::SftpRename {
        source_path: src.clone(),
        destination_path: dst.clone(),
    };
    let summary = format!("SFTP 重命名: {} -> {}", src, dst);
    prepare_sftp_proposal_internal(&state, &req.session_id, cap, summary)
}

#[tauri::command]
pub fn prepare_sftp_delete(
    state: State<'_, AppState>,
    req: SftpDeleteRequest,
) -> Result<DemoEvaluationResponse, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let norm = crate::session::sftp::canonicalize_remote_path(&req.path)?;
    let cap = Capability::SftpDelete {
        path: norm.clone(),
        is_dir: req.is_dir,
    };
    let kind_str = if req.is_dir { "目录" } else { "文件" };
    let summary = format!("SFTP 删除{}: {}", kind_str, norm);
    prepare_sftp_proposal_internal(&state, &req.session_id, cap, summary)
}

#[tauri::command]
pub fn prepare_sftp_write_text(
    state: State<'_, AppState>,
    req: SftpWriteTextRequest,
) -> Result<DemoEvaluationResponse, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let session_id = req.session_id;
    let path = req.path;
    let content = req.content;
    if content.len() as u64 > crate::session::sftp::MAX_PREVIEW_BYTES {
        return Err(format!(
            "文本内容大小超过 {} 字节上限",
            crate::session::sftp::MAX_PREVIEW_BYTES
        ));
    }
    if content.contains('\0') {
        return Err("文本内容包含空字符 (NUL)，禁止写入".to_string());
    }

    let norm_path = crate::session::sftp::canonicalize_remote_path(&path)?;
    let content_bytes = content.into_bytes();
    let size_bytes = content_bytes.len() as u64;
    let content_hash = hex::encode(sha2::Sha256::digest(&content_bytes));

    let _session = state
        .sessions
        .get_session(&session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    let session_gen = state.sessions.get_session_generation(&session_id);
    if session_gen == 0 {
        return Err("会话代次无效".to_string());
    }

    let capability = Capability::SftpWriteText {
        path: norm_path.clone(),
        size_bytes,
        content_hash: content_hash.clone(),
    };
    let summary = format!("SFTP 写入文本文件: {} ({} 字节)", norm_path, size_bytes);

    let eval = prepare_sftp_proposal_internal(&state, &session_id, capability, summary)?;

    let now = chrono::Utc::now().timestamp();
    let ticket = crate::session::sftp::TextTicket {
        ticket_id: generate_os_random_id("txt-ticket").map_err(|e| e.to_string())?,
        proposal_id: ProposalId::new(&eval.proposal_id),
        session_id: session_id.clone(),
        session_generation: session_gen,
        remote_path: norm_path,
        size_bytes,
        content: content_bytes,
        content_hash,
        created_at_utc: now,
    };

    if let Err(e) = state
        .sessions
        .sftp()
        .tickets()
        .insert(crate::session::sftp::BackendTicket::Text(ticket), now)
    {
        state.broker.lock().unwrap().invalidate_pending_proposal(
            &ProposalId::new(&eval.proposal_id),
            &OperationDigest::from_hex(&eval.digest),
            "ticket_insert_failed",
        );
        return Err(e);
    }

    Ok(eval)
}

#[tauri::command]
pub async fn prepare_sftp_upload(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    req: SftpUploadRequest,
) -> Result<DemoEvaluationResponse, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let session_id = req.session_id;
    let remote_dir = req.remote_dir;
    let session = state
        .sessions
        .get_session(&session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    if session.status != SessionStatus::Connected {
        return Err("未连接活动 SSH 会话，无法发起上传".to_string());
    }
    let session_gen = state.sessions.get_session_generation(&session_id);
    if session_gen == 0 {
        return Err("会话代次无效".to_string());
    }

    let remote_dir_norm = crate::session::sftp::canonicalize_remote_path(&remote_dir)?;

    let (staging_path, mut staging_file) = state
        .sessions
        .sftp()
        .tickets()
        .staging()
        .create_staging_file()?;

    let snapshot_res =
        tokio::task::spawn_blocking(move || -> Result<(String, String, u64), String> {
            use tauri_plugin_dialog::DialogExt;
            let picked = app.dialog().file().blocking_pick_file();
            let file_path = match picked {
                Some(p) => p
                    .into_path()
                    .map_err(|_| "无法解析本地文件路径".to_string())?,
                None => return Err("用户取消了文件选择".to_string()),
            };

            let meta =
                std::fs::metadata(&file_path).map_err(|_| "无法读取本地文件元数据".to_string())?;
            if !meta.is_file() {
                return Err("所选路径不是常规文件".to_string());
            }
            let size_bytes = meta.len();
            if size_bytes > crate::session::sftp::MAX_UPLOAD_BYTES {
                return Err(format!(
                    "文件大小超过 {} 字节上传上限",
                    crate::session::sftp::MAX_UPLOAD_BYTES
                ));
            }

            let raw_filename = file_path
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
                .ok_or_else(|| "无法获取本地文件名".to_string())?;

            if !crate::session::sftp::is_safe_entry_name(&raw_filename) || raw_filename.len() > 256
            {
                return Err("文件名包含不安全字符或长度不符合规范".to_string());
            }

            let mut src =
                std::fs::File::open(&file_path).map_err(|_| "无法打开本地文件".to_string())?;
            let mut hasher = sha2::Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            let mut total = 0u64;

            use std::io::{Read, Write};
            loop {
                let n = src
                    .read(&mut buf)
                    .map_err(|_| "读取本地文件失败".to_string())?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                if total > crate::session::sftp::MAX_UPLOAD_BYTES {
                    return Err("文件大小在读取过程中超出上限".to_string());
                }
                hasher.update(&buf[..n]);
                staging_file
                    .write_all(&buf[..n])
                    .map_err(|_| "写入暂存文件失败".to_string())?;
            }
            if total != size_bytes {
                return Err("文件在读取过程中发生变化".to_string());
            }
            staging_file
                .flush()
                .map_err(|_| "刷新暂存文件失败".to_string())?;
            staging_file
                .sync_all()
                .map_err(|_| "同步暂存文件到磁盘失败".to_string())?;

            let hash_hex = hex::encode(hasher.finalize());
            Ok((raw_filename, hash_hex, total))
        })
        .await
        .map_err(|_| "上传快照任务异常终止".to_string())?;

    let (display_filename, file_hash, staged_size) = match snapshot_res {
        Ok(vals) => vals,
        Err(e) => {
            let _ = std::fs::remove_file(&staging_path);
            return Err(e);
        }
    };

    let remote_path = if remote_dir_norm == "/" {
        format!("/{}", display_filename)
    } else {
        format!("{}/{}", remote_dir_norm, display_filename)
    };
    let remote_path_norm = match crate::session::sftp::canonicalize_remote_path(&remote_path) {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_file(&staging_path);
            return Err(e);
        }
    };

    let capability = Capability::SftpUpload {
        remote_path: remote_path_norm.clone(),
        size_bytes: staged_size,
        file_hash: file_hash.clone(),
        display_filename: display_filename.clone(),
    };
    let summary = format!("SFTP 上传文件: {} ({} 字节)", remote_path_norm, staged_size);

    let eval = match prepare_sftp_proposal_internal(&state, &session_id, capability, summary) {
        Ok(ev) => ev,
        Err(e) => {
            let _ = std::fs::remove_file(&staging_path);
            return Err(e);
        }
    };

    let now = chrono::Utc::now().timestamp();
    let ticket = crate::session::sftp::UploadTicket {
        ticket_id: match generate_os_random_id("up-ticket") {
            Ok(id) => id,
            Err(e) => {
                let _ = std::fs::remove_file(&staging_path);
                state.broker.lock().unwrap().invalidate_pending_proposal(
                    &ProposalId::new(&eval.proposal_id),
                    &OperationDigest::from_hex(&eval.digest),
                    "ticket_error",
                );
                return Err(e.to_string());
            }
        },
        proposal_id: ProposalId::new(&eval.proposal_id),
        session_id: session_id.clone(),
        session_generation: session_gen,
        remote_path: remote_path_norm,
        staging_path: staging_path.clone(),
        size_bytes: staged_size,
        file_hash,
        display_filename,
        created_at_utc: now,
    };

    if let Err(e) = state
        .sessions
        .sftp()
        .tickets()
        .insert(crate::session::sftp::BackendTicket::Upload(ticket), now)
    {
        let _ = std::fs::remove_file(&staging_path);
        state.broker.lock().unwrap().invalidate_pending_proposal(
            &ProposalId::new(&eval.proposal_id),
            &OperationDigest::from_hex(&eval.digest),
            "ticket_insert_failed",
        );
        return Err(e);
    }

    Ok(eval)
}

#[tauri::command]
pub async fn download_sftp_file(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    req: SftpDownloadRequest,
) -> Result<String, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    let session_id = req.session_id;
    let remote_path = req.remote_path;
    let session = state
        .sessions
        .get_session(&session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;

    if session.status != SessionStatus::Connected {
        return Err("未连接活动 SSH 会话，无法执行下载".to_string());
    }
    let session_gen = state.sessions.get_session_generation(&session_id);
    if session_gen == 0 {
        return Err("会话代次无效".to_string());
    }

    let norm_path = crate::session::sftp::canonicalize_remote_path(&remote_path)?;
    let (_parent, filename) = crate::session::sftp::split_unix_parent_filename(&norm_path)?;

    let fname = filename.clone();
    let picked = tokio::task::spawn_blocking(move || {
        use tauri_plugin_dialog::DialogExt;
        app.dialog()
            .file()
            .set_file_name(&fname)
            .blocking_save_file()
    })
    .await
    .map_err(|_| "保存文件对话框任务异常终止".to_string())?;

    let dest_path = match picked {
        Some(p) => p
            .into_path()
            .map_err(|_| "无法解析本地保存路径".to_string())?,
        None => return Err("用户取消了下载保存".to_string()),
    };

    if session.is_demo {
        state
            .sessions
            .sftp()
            .execute_download(None, true, &session_id, session_gen, &norm_path, &dest_path)
            .await
    } else {
        let handle = state
            .sessions
            .get_ssh_handle(&session_id)
            .await
            .ok_or_else(|| "未找到活动 SSH 连接句柄".to_string())?;
        state
            .sessions
            .sftp()
            .execute_download(
                Some(&handle),
                false,
                &session_id,
                session_gen,
                &norm_path,
                &dest_path,
            )
            .await
    }
}

#[tauri::command]
pub fn cancel_sftp_transfer(
    state: State<'_, AppState>,
    req: SftpCancelTransferRequest,
) -> Result<bool, String> {
    validate_sftp_identifier(&req.session_id, MAX_SFTP_SESSION_ID_BYTES, "SFTP 会话标识")?;
    validate_sftp_identifier(
        &req.transfer_id,
        MAX_SFTP_TRANSFER_ID_BYTES,
        "SFTP 传输标识",
    )?;
    Ok(state
        .sessions
        .sftp()
        .cancel_transfer(&req.session_id, &req.transfer_id))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpMutationRequest {
    #[serde(alias = "sessionId")]
    pub session_id: String,
    pub path: String,
    #[serde(alias = "newPath", default)]
    pub new_path: Option<String>,
    #[serde(alias = "grantId", default)]
    pub grant_id: Option<String>,
}

pub fn create_sftp_file_impl(_state: &AppState, _req: SftpMutationRequest) -> Result<bool, String> {
    Err("直接文件修改已被禁用，必须通过操作审查提议流程执行".to_string())
}

#[tauri::command]
pub fn create_sftp_file(
    state: State<'_, AppState>,
    req: SftpMutationRequest,
) -> Result<bool, String> {
    create_sftp_file_impl(&state, req)
}

pub fn delete_sftp_file_impl(_state: &AppState, _req: SftpMutationRequest) -> Result<bool, String> {
    Err("直接文件修改已被禁用，必须通过操作审查提议流程执行".to_string())
}

#[tauri::command]
pub fn delete_sftp_file(
    state: State<'_, AppState>,
    req: SftpMutationRequest,
) -> Result<bool, String> {
    delete_sftp_file_impl(&state, req)
}

pub fn rename_sftp_file_impl(_state: &AppState, _req: SftpMutationRequest) -> Result<bool, String> {
    Err("直接文件修改已被禁用，必须通过操作审查提议流程执行".to_string())
}

#[tauri::command]
pub fn rename_sftp_file(
    state: State<'_, AppState>,
    req: SftpMutationRequest,
) -> Result<bool, String> {
    rename_sftp_file_impl(&state, req)
}

// ---------------------------------------------------------------------------
// Port Forwarding Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn list_port_forwards(state: State<'_, AppState>) -> Result<Vec<PortForwardRule>, String> {
    Ok(state.sessions.list_port_forwards())
}

#[tauri::command]
pub fn start_port_forward(
    state: State<'_, AppState>,
    rule: PortForwardRule,
) -> Result<PortForwardRule, String> {
    state.sessions.start_port_forward(rule)
}

#[tauri::command]
pub fn pause_port_forward(state: State<'_, AppState>, rule_id: String) -> Result<bool, String> {
    state.sessions.pause_port_forward(&rule_id)
}

#[tauri::command]
pub fn delete_port_forward(state: State<'_, AppState>, rule_id: String) -> Result<bool, String> {
    state.sessions.delete_port_forward(&rule_id)
}

// ---------------------------------------------------------------------------
// Remote Host Tools Commands (Process & Docker)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn list_host_processes(
    state: State<'_, AppState>,
    host_id: String,
    session_id: Option<String>,
) -> Result<Vec<HostProcessItem>, String> {
    list_host_processes_impl(&state, host_id, session_id).await
}

pub async fn list_host_processes_impl(
    state: &AppState,
    host_id: String,
    session_id: Option<String>,
) -> Result<Vec<HostProcessItem>, String> {
    let sid_opt = session_id.filter(|s| !s.trim().is_empty());
    if let Some(ref sid) = sid_opt {
        let session = state
            .sessions
            .get_session(sid)
            .ok_or_else(|| "未找到指定会话".to_string())?;
        if session.host_id != host_id {
            return Err("会话与目标主机不匹配".to_string());
        }
        if session.status != SessionStatus::Connected {
            return Err("会话未处于已连接状态".to_string());
        }
        if session.is_demo {
            return Ok(crate::session::tools::DemoToolsAdapter::get_processes());
        }

        let handle = state
            .sessions
            .get_ssh_handle(sid)
            .await
            .ok_or_else(|| "未找到活动 SSH 连接句柄".to_string())?;
        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        if handle.host_id != host_id {
            return Err("会话与目标主机不匹配".to_string());
        }
        let current_gen = state.sessions.get_session_generation(sid);
        if handle.generation != current_gen {
            return Err("会话代次已失效".to_string());
        }

        let out = handle
            .exec_bounded(
                HostToolsService::PROCESS_COMMAND,
                &host_id,
                handle.generation,
                crate::session::transport::DEFAULT_EXEC_TIMEOUT,
                crate::session::transport::MAX_EXEC_OUTPUT_BYTES,
            )
            .await
            .map_err(|e| e.to_string())?;

        if out.exit_status != 0 {
            return Err(format!(
                "获取远端进程列表失败 (退出状态码 {}): {}",
                out.exit_status,
                out.stderr.trim()
            ));
        }

        HostToolsService::parse_process_list(&out.stdout)
    } else {
        let hosts_store = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let host = hosts_store
            .get(&host_id)
            .ok_or_else(|| "未找到指定主机".to_string())?
            .clone();
        drop(hosts_store);

        if host.is_demo {
            Ok(crate::session::tools::DemoToolsAdapter::get_processes())
        } else {
            Err("未提供活动会话 ID，无法获取远端主机进程列表".to_string())
        }
    }
}

#[tauri::command]
pub async fn list_docker_containers(
    state: State<'_, AppState>,
    host_id: String,
    session_id: Option<String>,
) -> Result<Vec<DockerContainerItem>, String> {
    list_docker_containers_impl(&state, host_id, session_id).await
}

pub async fn list_docker_containers_impl(
    state: &AppState,
    host_id: String,
    session_id: Option<String>,
) -> Result<Vec<DockerContainerItem>, String> {
    let sid_opt = session_id.filter(|s| !s.trim().is_empty());
    if let Some(ref sid) = sid_opt {
        let session = state
            .sessions
            .get_session(sid)
            .ok_or_else(|| "未找到指定会话".to_string())?;
        if session.host_id != host_id {
            return Err("会话与目标主机不匹配".to_string());
        }
        if session.status != SessionStatus::Connected {
            return Err("会话未处于已连接状态".to_string());
        }
        if session.is_demo {
            return Ok(crate::session::tools::DemoToolsAdapter::get_docker_containers());
        }

        let handle = state
            .sessions
            .get_ssh_handle(sid)
            .await
            .ok_or_else(|| "未找到活动 SSH 连接句柄".to_string())?;
        if handle.is_disconnected() {
            return Err("SSH 会话已断开连接".to_string());
        }
        if handle.host_id != host_id {
            return Err("会话与目标主机不匹配".to_string());
        }
        let current_gen = state.sessions.get_session_generation(sid);
        if handle.generation != current_gen {
            return Err("会话代次已失效".to_string());
        }

        let out = handle
            .exec_bounded(
                HostToolsService::DOCKER_LIST_COMMAND,
                &host_id,
                handle.generation,
                crate::session::transport::DEFAULT_EXEC_TIMEOUT,
                crate::session::transport::MAX_EXEC_OUTPUT_BYTES,
            )
            .await
            .map_err(|e| e.to_string())?;

        if out.exit_status != 0 {
            return Err(format!(
                "获取远端 Docker 容器列表失败 (退出状态码 {}): {}",
                out.exit_status,
                out.stderr.trim()
            ));
        }

        HostToolsService::parse_docker_containers(&out.stdout)
    } else {
        let hosts_store = state
            .hosts
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let host = hosts_store
            .get(&host_id)
            .ok_or_else(|| "未找到指定主机".to_string())?
            .clone();
        drop(hosts_store);

        if host.is_demo {
            Ok(crate::session::tools::DemoToolsAdapter::get_docker_containers())
        } else {
            Err("未提供活动会话 ID，无法获取远端 Docker 容器列表".to_string())
        }
    }
}

#[tauri::command]
pub async fn list_cron_tasks(
    state: State<'_, AppState>,
    host_id: String,
    session_id: String,
) -> Result<Vec<CronTaskItem>, String> {
    list_cron_tasks_impl(&state, host_id, session_id).await
}

pub async fn list_cron_tasks_impl(
    state: &AppState,
    host_id: String,
    session_id: String,
) -> Result<Vec<CronTaskItem>, String> {
    let host_id = host_id.trim();
    let session_id = session_id.trim();
    if host_id.is_empty() || session_id.is_empty() {
        return Err("Host ID 和 Session ID 不能为空".to_string());
    }

    let session = state
        .sessions
        .get_session(session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;
    if session.host_id != host_id {
        return Err("会话与目标主机不匹配".to_string());
    }
    if session.status != SessionStatus::Connected {
        return Err("会话未处于已连接状态".to_string());
    }
    if session.is_demo {
        return Ok(crate::session::tools::DemoToolsAdapter::get_cron_tasks());
    }

    let handle = state
        .sessions
        .get_ssh_handle(session_id)
        .await
        .ok_or_else(|| "未找到活动 SSH 连接句柄".to_string())?;
    if handle.is_disconnected() || handle.host_id != host_id {
        return Err("SSH 会话已断开或与目标主机不匹配".to_string());
    }
    let current_gen = state.sessions.get_session_generation(session_id);
    if handle.generation != current_gen {
        return Err("会话代次已失效".to_string());
    }

    let out = handle
        .exec_bounded(
            HostToolsService::CRON_LIST_COMMAND,
            host_id,
            handle.generation,
            crate::session::transport::DEFAULT_EXEC_TIMEOUT,
            crate::session::transport::MAX_EXEC_OUTPUT_BYTES,
        )
        .await
        .map_err(|error| error.to_string())?;

    if out.exit_status != 0 {
        if out.stdout.trim().is_empty()
            && out.stderr.to_ascii_lowercase().contains("no crontab for")
        {
            return Ok(Vec::new());
        }
        return Err(format!(
            "读取远端 crontab 失败 (退出状态码 {})",
            out.exit_status
        ));
    }

    Ok(HostToolsService::parse_cron_tasks(&out.stdout))
}

#[derive(Debug, Deserialize)]
pub struct DockerLogsRequest {
    pub host_id: String,
    pub session_id: String,
    pub container_id: String,
    pub tail: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerLogsResponse {
    pub container_id: String,
    pub logs: String,
    pub lines_count: usize,
}

#[tauri::command]
pub async fn get_docker_logs(
    state: State<'_, AppState>,
    req: DockerLogsRequest,
) -> Result<DockerLogsResponse, String> {
    get_docker_logs_impl(&state, req).await
}

pub async fn get_docker_logs_impl(
    state: &AppState,
    req: DockerLogsRequest,
) -> Result<DockerLogsResponse, String> {
    let host_id = req.host_id.trim();
    let session_id = req.session_id.trim();
    let container_id = req.container_id.trim();

    if host_id.is_empty() || session_id.is_empty() {
        return Err("Host ID 和 Session ID 不能为空".to_string());
    }

    Capability::validate_docker_id(container_id).map_err(|e| e.to_string())?;

    let session = state
        .sessions
        .get_session(session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;
    if session.host_id != host_id {
        return Err("会话与目标主机不匹配".to_string());
    }
    if session.status != SessionStatus::Connected {
        return Err("会话未处于已连接状态".to_string());
    }

    let tail = req.tail.unwrap_or(50).clamp(1, 1000);

    if session.is_demo {
        let logs = format!(
            "[demo] 容器 {} (最近 {} 行日志)\n2026-09-11 12:00:00 [info] Container started successfully\n2026-09-11 12:00:01 [info] Ready for connections on port 80\n2026-09-11 12:00:05 [info] Health check OK",
            container_id, tail
        );
        let lines_count = logs.lines().count();
        return Ok(DockerLogsResponse {
            container_id: container_id.to_string(),
            logs,
            lines_count,
        });
    }

    let handle = state
        .sessions
        .get_ssh_handle(session_id)
        .await
        .ok_or_else(|| "未找到活动 SSH 会话句柄".to_string())?;

    if handle.is_disconnected() {
        return Err("SSH 会话已断开连接".to_string());
    }
    if handle.host_id != host_id {
        return Err("会话与目标主机不匹配".to_string());
    }
    let current_gen = state.sessions.get_session_generation(session_id);
    if handle.generation != current_gen {
        return Err("会话代次已失效".to_string());
    }

    let cmd = format!("docker logs --tail {} {}", tail, container_id);
    let out = handle
        .exec_bounded(
            &cmd,
            host_id,
            handle.generation,
            crate::session::transport::DEFAULT_EXEC_TIMEOUT,
            crate::session::transport::MAX_EXEC_OUTPUT_BYTES,
        )
        .await
        .map_err(|e| e.to_string())?;

    if out.exit_status != 0 {
        return Err(format!(
            "获取容器日志失败 (退出状态码 {}): {}",
            out.exit_status,
            out.stderr.trim()
        ));
    }

    let combined = if out.stdout.is_empty() {
        out.stderr
    } else if out.stderr.is_empty() {
        out.stdout
    } else {
        format!("{}\n{}", out.stdout, out.stderr)
    };
    let lines_count = combined.lines().count();
    Ok(DockerLogsResponse {
        container_id: container_id.to_string(),
        logs: combined,
        lines_count,
    })
}

#[tauri::command]
pub fn propose_kill_process(
    state: State<'_, AppState>,
    host_id: String,
    session_id: String,
    pid: u32,
    command: String,
) -> Result<DemoEvaluationResponse, String> {
    propose_kill_process_impl(&state, host_id, session_id, pid, command)
}

pub fn propose_kill_process_impl(
    state: &AppState,
    host_id: String,
    session_id: String,
    pid: u32,
    command: String,
) -> Result<DemoEvaluationResponse, String> {
    let session = state
        .sessions
        .get_session(&session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;
    if session.host_id != host_id {
        return Err("会话与目标主机不匹配".to_string());
    }
    if session.status != SessionStatus::Connected {
        return Err("会话未处于已连接状态".to_string());
    }

    let session_generation = state.sessions.get_session_generation(&session_id);
    if session_generation == 0 {
        return Err("会话代次无效".to_string());
    }

    let mut broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = broker.current_time();

    let proposal = HostToolsService::propose_kill_process(
        &mut broker,
        &host_id,
        &session_id,
        session_generation,
        pid,
        &command,
        now,
    )?;
    let eval = broker.evaluate_proposal(&proposal);
    let policy_mode = policy_mode_to_string(broker.policy().mode);

    Ok(DemoEvaluationResponse {
        proposal_id: proposal.id.to_string(),
        digest: proposal.digest.to_string(),
        host_id: host_id.clone(),
        session_id,
        capability: proposal.capability.display_name().to_string(),
        command: proposal.exact_command.clone(),
        risk_level: proposal.risk_level.as_str().to_string(),
        permitted: eval.permitted,
        reason: eval.reason,
        policy_mode,
        expires_at_utc: proposal.expires_at_utc,
    })
}

#[derive(Debug, Deserialize)]
pub struct ProposeRestartContainerPayload {
    pub host_id: String,
    pub session_id: String,
    pub container_id: String,
}

#[tauri::command]
pub fn propose_restart_container(
    state: State<'_, AppState>,
    host_id: String,
    session_id: String,
    container_id: String,
) -> Result<DemoEvaluationResponse, String> {
    propose_restart_container_impl(&state, host_id, session_id, container_id)
}

pub fn propose_restart_container_impl(
    state: &AppState,
    host_id: String,
    session_id: String,
    container_id: String,
) -> Result<DemoEvaluationResponse, String> {
    let trimmed_id = container_id.trim();
    if trimmed_id.is_empty() {
        return Err("Container ID 不能为空".to_string());
    }
    Capability::validate_docker_id(trimmed_id).map_err(|e| e.to_string())?;

    let session = state
        .sessions
        .get_session(&session_id)
        .ok_or_else(|| "未找到指定会话".to_string())?;
    if session.host_id != host_id {
        return Err("会话与目标主机不匹配".to_string());
    }
    if session.status != SessionStatus::Connected {
        return Err("会话未处于已连接状态".to_string());
    }

    let session_generation = state.sessions.get_session_generation(&session_id);
    if session_generation == 0 {
        return Err("会话代次无效".to_string());
    }

    let mut broker = state
        .broker
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    let now = broker.current_time();

    let proposal = HostToolsService::propose_restart_container(
        &mut broker,
        &host_id,
        &session_id,
        session_generation,
        trimmed_id,
        now,
    )?;
    let eval = broker.evaluate_proposal(&proposal);
    let policy_mode = policy_mode_to_string(broker.policy().mode);

    Ok(DemoEvaluationResponse {
        proposal_id: proposal.id.to_string(),
        digest: proposal.digest.to_string(),
        host_id: host_id.clone(),
        session_id,
        capability: proposal.capability.display_name().to_string(),
        command: proposal.exact_command.clone(),
        risk_level: proposal.risk_level.as_str().to_string(),
        permitted: eval.permitted,
        reason: eval.reason,
        policy_mode,
        expires_at_utc: proposal.expires_at_utc,
    })
}

// ---------------------------------------------------------------------------
// Settings & Provider Configuration Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn get_app_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let settings_store = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(settings_store.get_settings())
}

#[tauri::command]
pub fn save_app_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let mut settings_store = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    settings_store.save_settings(settings)
}

#[tauri::command]
pub fn list_ai_providers(state: State<'_, AppState>) -> Result<Vec<AiProviderConfig>, String> {
    let settings_store = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(settings_store.list_providers())
}

#[tauri::command]
pub fn save_ai_provider(
    state: State<'_, AppState>,
    config: AiProviderConfig,
    new_key: Option<String>,
) -> Result<AiProviderConfig, String> {
    let mut settings_store = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    settings_store.save_provider(config, new_key)
}

#[tauri::command]
pub fn delete_ai_provider(state: State<'_, AppState>, provider_id: String) -> Result<bool, String> {
    let mut settings_store = state
        .settings
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    settings_store.delete_provider(&provider_id)
}

#[tauri::command]
pub async fn test_ai_provider(
    state: State<'_, AppState>,
    provider_id: String,
) -> Result<String, String> {
    let (base_url, timeout_secs, key_opt) = {
        let settings = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let (provider, key, _canonical) = settings.get_verified_provider_and_key(&provider_id)?;
        (provider.base_url, provider.timeout_secs, key)
    };

    let outcome = crate::assistant::providers::ProviderDispatcher::test_provider_connection(
        &base_url,
        &provider_id,
        key_opt.as_deref(),
        timeout_secs,
    )
    .await?;

    // On success, update status in settings
    {
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        settings
            .update_provider_status(&provider_id, crate::settings::model::ProviderStatus::Ready);
    }

    Ok(outcome.message)
}

// ---------------------------------------------------------------------------
// AI Assistant Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn send_ai_chat_message(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    request: AiChatRequest,
) -> Result<AiChatMessage, String> {
    let sink = crate::assistant::streaming::TauriAiEventSink::new(app);
    send_ai_chat_message_with_sink(&sink, &state, request).await
}

pub async fn send_ai_chat_message_impl(
    app: &tauri::AppHandle,
    state: &AppState,
    request: AiChatRequest,
) -> Result<AiChatMessage, String> {
    let sink = crate::assistant::streaming::TauriAiEventSink::new(app.clone());
    send_ai_chat_message_with_sink(&sink, state, request).await
}

pub async fn send_ai_chat_message_with_sink(
    sink: &dyn crate::assistant::streaming::AiEventSink,
    state: &AppState,
    request: AiChatRequest,
) -> Result<AiChatMessage, String> {
    send_ai_chat_message_with_runner(
        sink,
        state,
        request,
        |provider_config, api_key_opt, prompt, req_id, conv_id| {
            let cancellations = state.ai_cancellations.clone();
            let base_url = provider_config.base_url.clone();
            let provider_id = provider_config.id.clone();
            let model = provider_config.model.clone();
            let timeout_secs = provider_config.timeout_secs;
            let key = api_key_opt.map(|s| s.to_string());
            let prompt_owned = prompt.to_string();
            let req_id_owned = req_id.to_string();
            let conv_id_owned = conv_id.to_string();

            async move {
                let mut cancel_rx = cancellations.register(&req_id_owned);
                let res = crate::assistant::providers::ProviderDispatcher::stream_chat_completion(
                    &base_url,
                    &provider_id,
                    &model,
                    key.as_deref(),
                    &prompt_owned,
                    timeout_secs,
                    sink,
                    &req_id_owned,
                    &conv_id_owned,
                    &mut cancel_rx,
                )
                .await;
                cancellations.unregister(&req_id_owned);
                res
            }
        },
    )
    .await
}

pub async fn send_ai_chat_message_with_runner<F, Fut>(
    _sink: &dyn crate::assistant::streaming::AiEventSink,
    state: &AppState,
    request: AiChatRequest,
    stream_runner: F,
) -> Result<AiChatMessage, String>
where
    F: FnOnce(&AiProviderConfig, Option<&str>, &str, &str, &str) -> Fut,
    Fut: std::future::Future<Output = Result<String, String>>,
{
    let now = chrono::Utc::now().timestamp();

    // 1. Handle explicit demo mode
    if request.is_demo {
        let mut broker = state
            .broker
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        let mut assistant = state
            .assistant
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        return assistant.process_demo_prompt(&mut broker, request, now);
    }

    // 2. Production AI mode: strictly validate host_id and session_id binding
    let host_id_opt = request
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let session_id_opt = request
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (is_conversation_only, host_id_str, session_id_str, snapshot_gen) =
        match (host_id_opt, session_id_opt) {
            (None, None) => (true, String::new(), String::new(), 0u64),
            (Some(_), None) | (None, Some(_)) => {
                return Err(
                    "生产 AI 请求必须同时提供主机 ID 和会话 ID，或者均不提供进行纯对话".to_string(),
                );
            }
            (Some(hid), Some(sid)) => {
                if hid.len() > 64
                    || !hid
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    return Err("invalid_host_id".to_string());
                }
                if sid.len() > 64
                    || !sid
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    return Err("invalid_session_id".to_string());
                }

                let session = state
                    .sessions
                    .get_session(sid)
                    .ok_or_else(|| "未找到指定会话".to_string())?;

                if session.is_demo {
                    return Err("生产 AI 请求不能绑定演示会话".to_string());
                }
                if session.host_id != hid {
                    return Err("会话与目标主机不匹配".to_string());
                }
                if session.status != SessionStatus::Connected {
                    return Err("会话未处于已连接状态".to_string());
                }
                let gen = state.sessions.get_session_generation(sid);
                if gen == 0 {
                    return Err("会话代次无效".to_string());
                }

                (false, hid.to_string(), sid.to_string(), gen)
            }
        };

    // 3. Resolve selected or default provider configuration and secret key
    let (provider_config, api_key_opt) = {
        let settings = state
            .settings
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;

        let provider_id = match request.provider_id.as_ref() {
            Some(id) if !id.trim().is_empty() => id.clone(),
            _ => {
                let settings_snapshot = settings.get_settings();
                match settings_snapshot.default_ai_provider_id.as_ref() {
                    Some(id) if !id.trim().is_empty() => id.clone(),
                    _ => "deepseek".to_string(),
                }
            }
        };

        let (provider, key, _canonical) = settings.get_verified_provider_and_key(&provider_id)?;
        (provider, key)
    };

    // 4. Fetch excerpted terminal buffer / log if requested (disabled/rejected for conversation-only)
    let terminal_excerpt = if !is_conversation_only && request.include_terminal_buffer {
        state.sessions.get_terminal_buffer(&session_id_str).ok()
    } else {
        None
    };

    let owned_terminal_text = terminal_excerpt.map(|chunk| {
        let max_lines = crate::assistant::context::MAX_SNIPPET_LINES;
        let start = chunk.lines.len().saturating_sub(max_lines);
        chunk.lines[start..]
            .iter()
            .map(|l| l.content.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    });

    // 5. Assemble and redact context (conversation-only strips terminal buffer and IDs)
    let mut modified_request = request.clone();
    if is_conversation_only {
        modified_request.include_terminal_buffer = false;
        modified_request.host_id = None;
        modified_request.session_id = None;
    }
    let assembled = crate::assistant::context::assemble_and_redact_context(
        &modified_request,
        owned_terminal_text.as_deref(),
        None,
    )?;

    // 6. Request and conversation IDs
    let request_id = request
        .request_id
        .clone()
        .unwrap_or_else(|| format!("req-{}", uuid::Uuid::new_v4()));
    let conversation_id = request
        .conversation_id
        .clone()
        .unwrap_or_else(|| format!("conv-{}", uuid::Uuid::new_v4()));

    // 7. Execute streaming completion via runner seam
    let full_assistant_text = stream_runner(
        &provider_config,
        api_key_opt.as_deref(),
        &assembled.final_prompt,
        &request_id,
        &conversation_id,
    )
    .await?;

    // 8. Proposal extraction or quarantine
    let (clean_assistant_text, proposed_op) = if is_conversation_only {
        // Conversation-only: strip/quarantine proposal envelopes without calling proposal registration
        let clean =
            crate::assistant::proposal_envelope::strip_proposal_envelope(&full_assistant_text);
        (clean, None)
    } else {
        // Revalidate session after provider await:
        // Repeat all validations and require unchanged generation. Otherwise register no proposal and fail closed.
        let is_valid_after = {
            if let Some(sess) = state.sessions.get_session(&session_id_str) {
                let current_gen = state.sessions.get_session_generation(&session_id_str);
                sess.host_id == host_id_str
                    && sess.status == SessionStatus::Connected
                    && !sess.is_demo
                    && current_gen != 0
                    && current_gen == snapshot_gen
            } else {
                false
            }
        };

        if is_valid_after {
            let mut broker = state
                .broker
                .lock()
                .map_err(|_| "internal_concurrency_error".to_string())?;

            let extracted = crate::assistant::proposal_envelope::extract_and_validate_proposal(
                &full_assistant_text,
                &host_id_str,
                &session_id_str,
                snapshot_gen,
                &provider_config.model,
                &mut broker,
                now,
            );
            (extracted.clean_text, extracted.card)
        } else {
            // Post-await generation change or disconnect: fail closed, register no proposal, strip envelope
            let clean =
                crate::assistant::proposal_envelope::strip_proposal_envelope(&full_assistant_text);
            (clean, None)
        }
    };

    // 9. Persist final bounded user and assistant exchange
    let assistant_msg = {
        let mut assistant = state
            .assistant
            .lock()
            .map_err(|_| "internal_concurrency_error".to_string())?;
        assistant.record_exchange(
            &request.prompt,
            &clean_assistant_text,
            None,
            None,
            proposed_op,
            now,
        )
    };

    Ok(assistant_msg)
}

#[tauri::command]
pub fn cancel_ai_chat_request(
    state: State<'_, AppState>,
    request_id: String,
) -> Result<bool, String> {
    Ok(state.ai_cancellations.cancel(&request_id))
}

#[tauri::command]
pub fn get_ai_chat_history(state: State<'_, AppState>) -> Result<Vec<AiChatMessage>, String> {
    let assistant = state
        .assistant
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    Ok(assistant.get_history())
}

#[tauri::command]
pub fn clear_ai_chat_history(state: State<'_, AppState>) -> Result<(), String> {
    let mut assistant = state
        .assistant
        .lock()
        .map_err(|_| "internal_concurrency_error".to_string())?;
    assistant.clear_history();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::confirmation::{
        FakeConfirmator, FakeConfirmatorAction, NativeConfirmator,
    };
    use crate::settings::secrets::InMemorySecretStore;

    #[test]
    fn test_app_state_initialization() {
        let temp_dir =
            std::env::temp_dir().join(format!("shellaxon_app_state_test_{}", uuid::Uuid::new_v4()));
        let storage = StorageManager::new(&temp_dir);
        let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secret_store, Some(storage));
        let hosts = state.hosts.lock().unwrap().list();
        assert!(hosts.len() >= 8);

        let sessions = state.sessions.list_sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].host_id, DEMO_HOST_ID);

        let settings = state.settings.lock().unwrap().get_settings();
        assert_eq!(settings.execution_mode, "SuggestOnly");

        let providers = state.settings.lock().unwrap().list_providers();
        assert!(providers.len() >= 6);

        let history = state.assistant.lock().unwrap().get_history();
        assert!(history.len() >= 2);

        drop(state);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_redaction_preview_command_logic() {
        let req = RedactionPreviewRequest {
            filename: Some(".env".to_string()),
            text: "DB_PASS=SecretPass123!".to_string(),
        };
        let res = preview_context_redaction(req).expect("preview");
        assert!(res.result.file_excluded);
        assert!(!res.result.clean_text.contains("SecretPass123!"));
    }

    #[test]
    fn test_redaction_preview_invalid_filename() {
        let req = RedactionPreviewRequest {
            filename: Some("bad\0name".to_string()),
            text: "normal text".to_string(),
        };
        assert!(preview_context_redaction(req).is_err());
    }

    #[test]
    fn test_sftp_create_without_grant_fails_closed() {
        let state = AppState::default();
        let res = create_sftp_file_impl(
            &state,
            SftpMutationRequest {
                session_id: DEMO_SESSION_ID.to_string(),
                path: "/var/www/app/unauthorized.sh".to_string(),
                new_path: None,
                grant_id: None,
            },
        );
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("直接文件修改已被禁用"));
    }

    #[test]
    fn test_propose_kill_process_creates_pending_in_broker() {
        let state = AppState::default();
        let mut broker = state.broker.lock().unwrap();
        let prop = HostToolsService::propose_kill_process(
            &mut broker,
            DEMO_HOST_ID,
            DEMO_SESSION_ID,
            1,
            1204,
            "nginx: worker process",
            1700000000,
        )
        .expect("propose kill");

        assert_eq!(broker.pending_proposals_count(), 1);
        assert!(prop.display_summary.contains("PID 1204"));
    }

    #[test]
    fn test_host_credentials_flow() {
        let in_memory_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(in_memory_store.clone(), None);
        let host_id = "test-cred-host".to_string();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Cred Host".to_string(),
            host: "192.168.1.50".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "root".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 10,
            created_at_utc: 0,
            updated_at_utc: 0,
        };
        state.hosts.lock().unwrap().save(host, 1700000000).unwrap();

        let pwd_key = host_password_key(&host_id);
        let passphrase_key = host_passphrase_key(&host_id);
        assert!(!in_memory_store.has_secret(&pwd_key).unwrap());

        let status = set_host_credentials_impl(
            &state,
            SetHostCredentialRequest {
                host_id: host_id.clone(),
                password: Some("  StrongPwd!  ".to_string()),
                private_key: None,
                passphrase: Some(" key passphrase ".to_string()),
                key_path: None,
                clear_password: Some(false),
                clear_private_key: Some(false),
                clear_passphrase: Some(false),
            },
        )
        .unwrap();
        assert!(status.has_password);
        assert!(status.has_passphrase);
        assert_eq!(
            in_memory_store.get_secret(&pwd_key).unwrap(),
            Some("  StrongPwd!  ".to_string())
        );
        assert_eq!(
            in_memory_store.get_secret(&passphrase_key).unwrap(),
            Some(" key passphrase ".to_string())
        );

        let orphan_result = set_host_credentials_impl(
            &state,
            SetHostCredentialRequest {
                host_id: "missing-host".to_string(),
                password: Some("must-not-be-stored".to_string()),
                private_key: None,
                passphrase: None,
                key_path: None,
                clear_password: Some(false),
                clear_private_key: Some(false),
                clear_passphrase: Some(false),
            },
        );
        assert!(orphan_result.is_err());
        assert!(!in_memory_store
            .has_secret(&host_password_key("missing-host"))
            .unwrap());

        let _ = in_memory_store.delete_secret(&pwd_key);
        let _ = in_memory_store.delete_secret(&passphrase_key);
        state.hosts.lock().unwrap().delete(&host_id).unwrap();
        assert!(!in_memory_store.has_secret(&pwd_key).unwrap());
        assert!(state.hosts.lock().unwrap().get(&host_id).is_none());
    }

    #[test]
    fn test_injected_in_memory_store_shared_by_state_and_commands() {
        let in_memory_store: Arc<dyn SecretStore> =
            Arc::new(crate::settings::secrets::InMemorySecretStore::new());
        let state = AppState::new(in_memory_store.clone(), None);
        let host_id = "injected-host-01";

        let pwd_key = host_password_key(host_id);
        let key_key = host_private_key_key(host_id);
        let pass_key = host_passphrase_key(host_id);

        let secrets = state.secret_store();
        secrets
            .set_secret(&pwd_key, "InjectedSecretPassword")
            .unwrap();
        secrets.set_secret(&key_key, "InjectedSecretKey").unwrap();
        secrets.set_secret(&pass_key, "InjectedPassphrase").unwrap();

        // Must be the exact same injected instance
        assert!(in_memory_store.has_secret(&pwd_key).unwrap());
        assert_eq!(
            in_memory_store.get_secret(&pwd_key).unwrap(),
            Some("InjectedSecretPassword".to_string())
        );
        assert!(secrets.has_secret(&key_key).unwrap());
        assert!(secrets.has_secret(&pass_key).unwrap());

        assert!(secrets.delete_secret(&pwd_key).unwrap());
        assert!(!in_memory_store.has_secret(&pwd_key).unwrap());
    }

    #[tokio::test]
    async fn test_real_ssh_list_processes_and_containers() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|cmd: &str| {
                    if cmd == HostToolsService::PROCESS_COMMAND {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: b"  PID USER     %CPU %MEM STAT ARGS\n    1 root      0.0  0.1 Ss   /sbin/init\n 1450 ops       1.2  3.4 Sl   node server.js\n".to_vec(),
                            stderr: Vec::new(),
                            exit_status: Some(0),
                        }
                    } else if cmd == HostToolsService::DOCKER_LIST_COMMAND {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: b"{\"ID\":\"1a2b3c4d5e01\",\"Names\":\"web-frontend\",\"Image\":\"nginx:alpine\",\"Status\":\"Up 4 days\",\"Ports\":\"0.0.0.0:80->80/tcp\"}\n".to_vec(),
                            stderr: Vec::new(),
                            exit_status: Some(0),
                        }
                    } else {
                        crate::session::transport::tests::TestExecResponse::default()
                    }
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-tools-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Tools Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);
        assert!(!sess.is_demo);

        // 1. List processes over real SSH
        let procs =
            list_host_processes_impl(&state, host_id.clone(), Some(sess.session_id.clone()))
                .await
                .expect("list processes");
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0].pid, 1);
        assert_eq!(procs[1].pid, 1450);
        assert_eq!(procs[1].command, "node server.js");

        // 2. List docker containers over real SSH
        let containers =
            list_docker_containers_impl(&state, host_id.clone(), Some(sess.session_id.clone()))
                .await
                .expect("list containers");
        assert_eq!(containers.len(), 1);
        assert_eq!(containers[0].id, "1a2b3c4d5e01");
        assert_eq!(containers[0].name, "web-frontend");

        // Verify executed commands reached the SSH server exactly
        let cmds = executed_cmds.lock().unwrap().clone();
        assert!(cmds.contains(&HostToolsService::PROCESS_COMMAND.to_string()));
        assert!(cmds.contains(&HostToolsService::DOCKER_LIST_COMMAND.to_string()));
    }

    #[tokio::test]
    async fn test_real_ssh_get_docker_logs() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|cmd: &str| {
                    if cmd.starts_with("docker logs --tail") {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: b"2026-09-11 12:00:00 [info] server listening on port 80\n2026-09-11 12:00:01 [info] connection accepted\n".to_vec(),
                            stderr: Vec::new(),
                            exit_status: Some(0),
                        }
                    } else {
                        crate::session::transport::tests::TestExecResponse::default()
                    }
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-logs-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Logs Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 1. Success case with clamped tail
        let req = DockerLogsRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            container_id: "1a2b3c4d5e01".to_string(),
            tail: Some(25),
        };
        let res = get_docker_logs_impl(&state, req)
            .await
            .expect("docker logs");
        assert_eq!(res.container_id, "1a2b3c4d5e01");
        assert!(res.logs.contains("server listening"));
        assert_eq!(res.lines_count, 2);

        let cmds = executed_cmds.lock().unwrap().clone();
        assert!(cmds.contains(&"docker logs --tail 25 1a2b3c4d5e01".to_string()));

        // 2. Invalid container ID fails closed immediately without running command
        let bad_req = DockerLogsRequest {
            host_id: host_id.clone(),
            session_id: sess.session_id.clone(),
            container_id: "bad_container;rm -rf /".to_string(),
            tail: Some(25),
        };
        assert!(get_docker_logs_impl(&state, bad_req).await.is_err());
    }

    #[tokio::test]
    async fn test_real_ssh_process_terminate_and_single_use_tombstone() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|cmd: &str| {
                    if cmd == "kill -15 1450" {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                            exit_status: Some(0),
                        }
                    } else {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: Vec::new(),
                            stderr: b"unexpected command".to_vec(),
                            exit_status: Some(1),
                        }
                    }
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-kill-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Kill Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 1. Propose kill process
        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            1450,
            "node server.js".to_string(),
        )
        .expect("propose kill");
        assert_eq!(prop.command, "kill -15 1450");
        assert_eq!(prop.capability, "process:terminate");

        // 2. Approve and execute
        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let approval = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await
        .expect("approval outcome");

        assert!(approval.success);
        assert!(!approval.demo_only);
        assert!(approval.audit_recorded);
        assert!(approval.message.contains("kill -15 1450"));

        let cmds = executed_cmds.lock().unwrap().clone();
        assert!(cmds.contains(&"kill -15 1450".to_string()));

        // 3. Replay attack: Re-submitting the exact same proposal MUST fail closed
        let replay = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(replay.is_err());
    }

    #[tokio::test]
    async fn test_real_ssh_docker_restart_non_zero_exit_and_tombstone() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|cmd: &str| {
                    if cmd == "docker restart 1a2b3c4d5e01" {
                        crate::session::transport::tests::TestExecResponse {
                            stdout: Vec::new(),
                            stderr: b"Error response from daemon: No such container: 1a2b3c4d5e01"
                                .to_vec(),
                            exit_status: Some(1),
                        }
                    } else {
                        crate::session::transport::tests::TestExecResponse::default()
                    }
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-restart-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Restart Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 1. Propose container restart
        let prop = propose_restart_container_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            "1a2b3c4d5e01".to_string(),
        )
        .expect("propose restart");
        assert_eq!(prop.command, "docker restart 1a2b3c4d5e01");
        assert_eq!(prop.capability, "docker:restart");

        // 2. Approve and execute (server returns exit status 1)
        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let approval = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await
        .expect("approval outcome");

        assert!(!approval.success);
        assert!(!approval.demo_only);
        assert!(approval.audit_recorded);
        assert!(approval.message.contains("非零状态码 (1)"));

        let cmds = executed_cmds.lock().unwrap().clone();
        assert!(cmds.contains(&"docker restart 1a2b3c4d5e01".to_string()));

        // 3. Failed execution still consumed the proposal; cannot be replayed
        let replay = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(replay.is_err());
    }

    #[tokio::test]
    async fn test_demo_proposal_approval_explicit_noop() {
        let state = AppState::default();
        let prop = propose_kill_process_impl(
            &state,
            DEMO_HOST_ID.to_string(),
            DEMO_SESSION_ID.to_string(),
            1204,
            "nginx: worker process".to_string(),
        )
        .expect("propose kill");

        let approval = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
                user_confirmed: true,
            },
        )
        .await
        .expect("demo approval");

        assert!(approval.success);
        assert!(approval.demo_only);
        assert!(approval.message.contains("演示环境操作已成功模拟执行"));
    }

    #[tokio::test]
    async fn test_query_without_session_id_on_non_demo_host_fails_closed() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let host_id = "prod-node-offline".to_string();
        let host = HostProfile {
            id: host_id.clone(),
            name: "Offline Prod Host".to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "admin".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Production".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 0,
            created_at_utc: 1700000000,
            updated_at_utc: 1700000000,
        };
        state.hosts.lock().unwrap().save(host, 1700000000).unwrap();

        // 1. Process listing without session ID fails closed
        let proc_err = list_host_processes_impl(&state, host_id.clone(), None)
            .await
            .unwrap_err();
        assert!(proc_err.contains("未提供活动会话 ID"));

        // 2. Docker container listing without session ID fails closed
        let docker_err = list_docker_containers_impl(&state, host_id.clone(), None)
            .await
            .unwrap_err();
        assert!(docker_err.contains("未提供活动会话 ID"));

        // 3. Docker logs query with empty session ID fails closed
        let logs_err = get_docker_logs_impl(
            &state,
            DockerLogsRequest {
                host_id: host_id.clone(),
                session_id: "".to_string(),
                container_id: "1a2b3c4d5e01".to_string(),
                tail: Some(50),
            },
        )
        .await
        .unwrap_err();
        assert!(logs_err.contains("Host ID 和 Session ID 不能为空"));
    }

    #[tokio::test]
    async fn test_approval_with_tampered_digest_fails_closed() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-tamper-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Tamper Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            2048,
            "python app.py".to_string(),
        )
        .expect("propose kill");

        // Tamper with digest (flip first char)
        let mut tampered_chars: Vec<char> = prop.digest.chars().collect();
        tampered_chars[0] = if tampered_chars[0] == 'a' { 'b' } else { 'a' };
        let tampered_digest: String = tampered_chars.into_iter().collect();

        let result = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: tampered_digest,
            },
        )
        .await;

        assert!(result.is_err());
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_approval_host_mismatch_and_stale_generation_fail_before_ssh_exec() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-guard-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Guard Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 1. Host mismatch in propose_kill_process fails closed
        let mismatch_res = propose_kill_process_impl(
            &state,
            "different-host".to_string(),
            sess.session_id.clone(),
            1234,
            "test".to_string(),
        );
        assert!(mismatch_res.is_err());
        assert!(mismatch_res.unwrap_err().contains("会话与目标主机不匹配"));

        // 2. Propose on valid session
        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            3050,
            "test process".to_string(),
        )
        .expect("propose kill");

        // Disconnect session so generation changes and status becomes Disconnected
        state
            .sessions
            .disconnect_session(&sess.session_id, now + 1)
            .await
            .expect("disconnect");

        // 3. Approval after disconnect / stale generation fails closed before SSH exec
        let approval_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;

        assert!(approval_res.is_err());
        // Verify SSH exec was never reached
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_raw_metacharacters_cannot_reach_ssh_exec() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-injection-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Injection Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 1. Injected Docker log container ID rejected before SSH exec
        let log_err = get_docker_logs_impl(
            &state,
            DockerLogsRequest {
                host_id: host_id.clone(),
                session_id: sess.session_id.clone(),
                container_id: "c1; rm -rf /".to_string(),
                tail: Some(50),
            },
        )
        .await;
        assert!(log_err.is_err());

        // 2. Injected Docker restart container ID rejected at proposal time
        let restart_err = propose_restart_container_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            "c1 && reboot".to_string(),
        );
        assert!(restart_err.is_err());

        // 3. Invalid PID (0, 1) rejected at proposal time
        let kill_pid0_err = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            0,
            "root".to_string(),
        );
        assert!(kill_pid0_err.is_err());

        let kill_pid1_err = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            1,
            "init".to_string(),
        );
        assert!(kill_pid1_err.is_err());

        // Ensure zero commands executed on server
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_get_pending_proposal_review_authoritative_and_tamper_reject() {
        let (port, server_pubkey, _, _, _executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-review-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Review Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            1450,
            "node server.js".to_string(),
        )
        .expect("propose kill");

        // 1. Valid review fetch returns authoritative backend proposal data
        let review =
            get_pending_proposal_review_impl(&state, prop.proposal_id.clone(), prop.digest.clone())
                .await
                .expect("review fetch succeeds");

        assert_eq!(review.proposal_id, prop.proposal_id);
        assert_eq!(review.digest, prop.digest);
        assert_eq!(review.host_id, host_id);
        assert_eq!(review.command, "kill -15 1450");
        assert_eq!(review.capability, "process:terminate");
        assert_eq!(review.risk_level, "high");
        assert!(review.permitted);
        assert!(!review.is_expired);
        assert!(!review.is_demo);

        // 2. Tampered digest rejected
        let fake_digest =
            "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        let tamper_res =
            get_pending_proposal_review_impl(&state, prop.proposal_id.clone(), fake_digest).await;
        assert!(tamper_res.is_err());
        assert!(tamper_res.unwrap_err().contains("Digest mismatch"));

        // 3. Nonexistent proposal rejected
        let nonexist_res = get_pending_proposal_review_impl(
            &state,
            "prop-nonexistent".to_string(),
            prop.digest.clone(),
        )
        .await;
        assert!(nonexist_res.is_err());
    }

    #[tokio::test]
    async fn test_stale_generation_on_reconnect_fails_and_records_audit() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-reconnect-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Reconnect Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        // Connect session (generation 1)
        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);
        assert_eq!(state.sessions.get_session_generation(&sess.session_id), 1);

        // Propose under generation 1
        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            2020,
            "daemon".to_string(),
        )
        .expect("propose kill under gen 1");

        // Simulate reconnect: reconnect_session increments generation to 2
        let reconnect_sess = state
            .sessions
            .reconnect_session(&sess.session_id, &host, now + 10)
            .await
            .expect("reconnect");
        assert_eq!(reconnect_sess.status, SessionStatus::Connected);
        assert_eq!(state.sessions.get_session_generation(&sess.session_id), 2);

        // Attempting to approve proposal from gen 1 must fail closed due to stale generation!
        let approval_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;

        assert!(approval_res.is_err());
        assert!(approval_res.unwrap_err().contains("会话代次已失效"));

        // Verify SSH exec was never reached
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);

        // Verify failure outcome was recorded in audit log
        let broker = state.broker.lock().unwrap();
        let last_event = broker
            .audit_log()
            .events()
            .last()
            .expect("audit event recorded");
        assert_eq!(
            last_event.event_type,
            crate::security::audit::AuditEventType::ApprovalConsumed
        );
        assert_eq!(
            last_event.decision,
            crate::security::audit::AuditDecision::Denied
        );
    }

    #[tokio::test]
    async fn test_docker_restart_requires_hex_id_and_rejects_container_name() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        // Name fallback rejected
        let name_err = propose_restart_container_impl(
            &state,
            "web-prod-01".to_string(),
            DEMO_SESSION_ID.to_string(),
            "web-frontend".to_string(),
        );
        assert!(name_err.is_err());
        assert!(name_err.unwrap_err().contains("hexadecimal"));

        // Valid 12-char hex accepted
        let valid_res = propose_restart_container_impl(
            &state,
            "web-prod-01".to_string(),
            DEMO_SESSION_ID.to_string(),
            "1a2b3c4d5e01".to_string(),
        );
        assert!(valid_res.is_ok());
    }

    #[tokio::test]
    async fn test_app_state_runtime_is_confirm_per_operation_and_reports_in_summary() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        {
            let broker = state.broker.lock().unwrap();
            assert_eq!(
                broker.policy().mode,
                crate::security::policy::ExecutionMode::ConfirmPerOperation
            );
            assert!(broker.policy().require_human_confirmation);
        }

        // Test summary command reflects ConfirmPerOperation truthfully
        let summary = get_security_policy_summary_impl(&state).expect("summary succeeds");

        assert_eq!(summary.mode, "ConfirmPerOperation");
        assert!(summary.require_human_confirmation);
    }

    #[tokio::test]
    async fn test_suggest_only_broker_cannot_grant_or_execute_production_op() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        // Explicitly set broker policy to fail-closed SuggestOnly default
        {
            let mut broker = state.broker.lock().unwrap();
            let suggest_policy = crate::security::policy::SecurityPolicy {
                revision: crate::security::ids::PolicyRevision(2),
                ..Default::default()
            };
            broker.update_policy(suggest_policy).unwrap();
            assert_eq!(
                broker.policy().mode,
                crate::security::policy::ExecutionMode::SuggestOnly
            );
        }

        // Propose kill process under SuggestOnly broker
        let prop = propose_kill_process_impl(
            &state,
            "web-prod-01".to_string(),
            DEMO_SESSION_ID.to_string(),
            2026,
            "demo-proc".to_string(),
        )
        .expect("proposal created");

        // Review under SuggestOnly must report permitted: false and policy_mode: SuggestOnly
        let review =
            get_pending_proposal_review_impl(&state, prop.proposal_id.clone(), prop.digest.clone())
                .await
                .expect("review fetch succeeds");
        assert_eq!(review.policy_mode, "SuggestOnly");
        assert!(!review.permitted);
        assert!(review.reason.contains("SuggestOnly"));

        // Approval attempt under SuggestOnly must be strictly blocked and fail closed
        let approve_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;

        assert!(approve_res.is_err());
        let err_msg = approve_res.unwrap_err();
        assert!(
            err_msg.contains("SuggestOnly") || err_msg.contains("blocked"),
            "Expected SuggestOnly blocked error, got: {}",
            err_msg
        );
    }

    #[tokio::test]
    async fn test_review_fails_closed_on_missing_session() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        // Store a proposal referencing a non-existent session
        let now = 1700000000;
        let proposal = OperationProposal::new(
            ProposalId::new("prop-missing-sess"),
            ProposalOrigin::UserManual,
            HostId::new("web-prod-01"),
            SessionId::new("sess-ghost-999"),
            1,
            state.broker.lock().unwrap().policy().revision,
            Capability::ProcessTerminate { pid: 9999 },
            "Kill ghost process".to_string(),
            now,
            now + 300,
        )
        .expect("valid proposal");

        state
            .broker
            .lock()
            .unwrap()
            .store_pending_proposal(proposal.clone())
            .unwrap();

        let review = get_pending_proposal_review_impl(
            &state,
            proposal.id.to_string(),
            proposal.digest.to_string(),
        )
        .await
        .expect("review returns response");

        assert!(!review.permitted);
        assert!(!review.is_demo);
        assert!(review.reason.contains("未找到绑定的活动会话"));

        // Approval must also fail closed
        let approve_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: proposal.id.to_string(),
                digest: proposal.digest.to_string(),
            },
        )
        .await;
        assert!(approve_res.is_err());
    }

    #[tokio::test]
    async fn test_review_fails_closed_on_disconnected_session() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;
        let host_id = "test-disconnect-host".to_string();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Disconnect Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        // Connect session (this puts session in Connecting or Connected)
        let sess = state.sessions.connect_host(&host, now).await;
        let sess_id = sess.session_id.clone();

        // Propose kill while connected
        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess_id.clone(),
            4040,
            "svc".to_string(),
        )
        .expect("propose kill");

        // Disconnect session
        state
            .sessions
            .disconnect_session(&sess_id, now + 1)
            .await
            .unwrap();

        // Review must fail closed
        let review =
            get_pending_proposal_review_impl(&state, prop.proposal_id.clone(), prop.digest.clone())
                .await
                .expect("review response");
        assert!(!review.permitted);
        assert!(
            review.reason.contains("未处于已连接状态")
                || review.reason.contains("未找到绑定的活动会话")
        );

        // Approval must fail closed
        let approve_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(approve_res.is_err());
    }

    #[tokio::test]
    async fn test_review_fails_closed_on_host_mismatch() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        // Proposal bound to host-A, but session is for host-B (e.g. DEMO_SESSION_ID is web-prod-01)
        let proposal = OperationProposal::new(
            ProposalId::new("prop-mismatch-host"),
            ProposalOrigin::UserManual,
            HostId::new("different-host-99"),
            SessionId::new(DEMO_SESSION_ID),
            1,
            state.broker.lock().unwrap().policy().revision,
            Capability::ProcessTerminate { pid: 5050 },
            "Kill on wrong host".to_string(),
            now,
            now + 300,
        )
        .expect("valid proposal");

        state
            .broker
            .lock()
            .unwrap()
            .store_pending_proposal(proposal.clone())
            .unwrap();

        let review = get_pending_proposal_review_impl(
            &state,
            proposal.id.to_string(),
            proposal.digest.to_string(),
        )
        .await
        .expect("review response");

        assert!(!review.permitted);
        assert!(review.reason.contains("会话与目标主机不匹配"));

        let approve_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: proposal.id.to_string(),
                digest: proposal.digest.to_string(),
            },
        )
        .await;
        assert!(approve_res.is_err());
    }

    #[tokio::test]
    async fn test_review_forged_demo_id_without_demo_session_fails_closed() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        let now = 1700000000;
        let proposal = OperationProposal::new(
            ProposalId::new("prop-forged-demo"),
            ProposalOrigin::UserManual,
            HostId::new(DEMO_HOST_ID),
            SessionId::new("sess-nonexistent-forged"),
            1,
            state.broker.lock().unwrap().policy().revision,
            Capability::ServiceControl {
                service_name: "app".to_string(),
                action: ServiceAction::Start,
            },
            "Start app".to_string(),
            now,
            now + 300,
        )
        .expect("valid proposal");

        state
            .broker
            .lock()
            .unwrap()
            .store_pending_proposal(proposal.clone())
            .unwrap();

        let review = get_pending_proposal_review_impl(
            &state,
            proposal.id.to_string(),
            proposal.digest.to_string(),
        )
        .await
        .expect("review response");

        // Crucial invariant: Forged demo ID must NOT be classified as demo when authoritative session is absent
        assert!(!review.is_demo);
        assert!(!review.permitted);
        assert!(review.reason.contains("未找到绑定的活动会话"));
    }

    #[tokio::test]
    async fn test_review_and_approval_valid_demo_session_is_authoritative_noop() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        let eval_res = evaluate_demo_proposal_impl(&state, DemoOperation::StartAppService)
            .expect("demo evaluation succeeds");

        let review = get_pending_proposal_review_impl(
            &state,
            eval_res.proposal_id.clone(),
            eval_res.digest.clone(),
        )
        .await
        .expect("review succeeds");

        assert!(review.is_demo);
        assert!(review.permitted);
        assert!(!review.is_expired);
        assert_eq!(review.session_generation, 1);

        // Approval of demo session must succeed as demo_only no-op without network/SSH
        let approval = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: eval_res.proposal_id.clone(),
                digest: eval_res.digest.clone(),
                user_confirmed: true,
            },
        )
        .await
        .expect("approval succeeds");

        assert!(approval.success);
        assert!(approval.demo_only);
        assert!(approval.message.contains("演示环境操作已成功模拟执行"));
    }

    #[tokio::test]
    async fn test_production_live_review_and_single_execution_lifecycle() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-lifecycle-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Lifecycle Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            7788,
            "worker".to_string(),
        )
        .expect("propose kill");

        // 1. Authoritative review succeeds on live connected session
        let review =
            get_pending_proposal_review_impl(&state, prop.proposal_id.clone(), prop.digest.clone())
                .await
                .expect("review succeeds");

        assert!(review.permitted);
        assert!(!review.is_demo);
        assert_eq!(review.policy_mode, "ConfirmPerOperation");
        assert_eq!(review.session_id, sess.session_id);
        assert_eq!(review.session_generation, 1);

        // 2. Unconfirmed approval fails closed (default confirmator denies) and proposal is invalidated single-shot
        let unconfirmed_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(unconfirmed_res.is_err());
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);

        // Replay of the denied proposal must fail closed immediately without executing
        let replay_denied = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(replay_denied.is_err());
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);

        // 3. Create a fresh proposal: confirmed approval executes exactly once
        let prop2 = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            7788,
            "worker".to_string(),
        )
        .expect("propose kill 2");

        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let confirmed_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop2.proposal_id.clone(),
                digest: prop2.digest.clone(),
            },
        )
        .await
        .expect("confirmed approval succeeds");

        assert!(confirmed_res.success);
        assert!(!confirmed_res.demo_only);
        assert_eq!(executed_cmds.lock().unwrap().len(), 1);
        assert_eq!(executed_cmds.lock().unwrap()[0], "kill -15 7788");

        // 4. Replay of consumed approval fails closed
        let replay_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop2.proposal_id.clone(),
                digest: prop2.digest.clone(),
            },
        )
        .await;
        assert!(replay_res.is_err());
        // Command count remains exactly 1
        assert_eq!(executed_cmds.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_evaluate_operation_proposal_session_validation() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        // 1. Missing session_id in serde payload rejected
        let missing_session_json = r#"{
            "host_id": "web-prod-01",
            "capability_type": "service_control",
            "target": "app",
            "action": "start",
            "summary": "Start app"
        }"#;
        let deser_err = serde_json::from_str::<GeneralProposalRequest>(missing_session_json);
        assert!(
            deser_err.is_err(),
            "missing session_id in serde payload must be rejected"
        );

        // 2. Empty session_id string rejected
        let err_empty = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: DEMO_HOST_ID.to_string(),
                session_id: "".to_string(),
                capability_type: "service_control".to_string(),
                target: "app".to_string(),
                action: Some("start".to_string()),
                summary: "Start app".to_string(),
            },
        );
        assert!(err_empty.is_err());
        assert!(err_empty.unwrap_err().contains("会话 ID 不能为空"));

        // 3. Demo-looking but nonexistent session
        let err_nonexistent = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: DEMO_HOST_ID.to_string(),
                session_id: "sess-demo-999".to_string(),
                capability_type: "service_control".to_string(),
                target: "app".to_string(),
                action: Some("start".to_string()),
                summary: "Start app".to_string(),
            },
        );
        assert!(err_nonexistent.is_err());
        assert!(err_nonexistent.unwrap_err().contains("未找到指定会话"));

        // 4. Host mismatch
        let err_mismatch = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: "other-host-01".to_string(),
                session_id: DEMO_SESSION_ID.to_string(),
                capability_type: "service_control".to_string(),
                target: "app".to_string(),
                action: Some("start".to_string()),
                summary: "Start app".to_string(),
            },
        );
        assert!(err_mismatch.is_err());
        assert!(err_mismatch.unwrap_err().contains("会话与目标主机不匹配"));

        // 5. Disconnected session
        let disc_host_id = "disc-host-01".to_string();
        let disc_host = HostProfile {
            id: disc_host_id.clone(),
            name: "Disc Host".to_string(),
            host: "127.0.0.1".to_string(),
            port: 22,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: true,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(disc_host.clone(), now)
            .unwrap();
        let disc_sess = state.sessions.connect_host(&disc_host, now).await;
        state
            .sessions
            .disconnect_session(&disc_sess.session_id, now + 1)
            .await
            .unwrap();

        let err_disc = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: disc_host_id.clone(),
                session_id: disc_sess.session_id.clone(),
                capability_type: "service_control".to_string(),
                target: "app".to_string(),
                action: Some("start".to_string()),
                summary: "Start app".to_string(),
            },
        );
        assert!(err_disc.is_err());
        assert!(err_disc.unwrap_err().contains("会话未处于已连接状态"));

        // 6. Valid demo session
        let demo_eval = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: DEMO_HOST_ID.to_string(),
                session_id: DEMO_SESSION_ID.to_string(),
                capability_type: "service_control".to_string(),
                target: "app".to_string(),
                action: Some("start".to_string()),
                summary: "Start app".to_string(),
            },
        )
        .expect("demo evaluation succeeds");
        assert_eq!(demo_eval.session_id, DEMO_SESSION_ID);
        assert_eq!(demo_eval.host_id, DEMO_HOST_ID);

        // 7. Valid production session
        let prod_host_id = "prod-eval-node-01".to_string();
        let (port, server_pubkey, _, _, _, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;
        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        state
            .secret_store()
            .set_secret(&host_password_key(&prod_host_id), "Pass123!")
            .unwrap();
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let prod_host = HostProfile {
            id: prod_host_id.clone(),
            name: "Prod Eval Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state
            .hosts
            .lock()
            .unwrap()
            .save(prod_host.clone(), now)
            .unwrap();
        let prod_sess = state.sessions.connect_host(&prod_host, now).await;
        assert_eq!(prod_sess.status, SessionStatus::Connected);

        let prod_eval = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: prod_host_id.clone(),
                session_id: prod_sess.session_id.clone(),
                capability_type: "service_inspect".to_string(),
                target: "nginx".to_string(),
                action: None,
                summary: "Inspect nginx".to_string(),
            },
        )
        .expect("production evaluation succeeds");
        assert_eq!(prod_eval.session_id, prod_sess.session_id);
        assert_eq!(prod_eval.host_id, prod_host_id);
    }

    #[tokio::test]
    async fn test_evaluate_operation_proposal_typed_action_contract() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        // 1. service_control missing action fails closed (never defaults to start)
        let err_missing_action = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: DEMO_HOST_ID.to_string(),
                session_id: DEMO_SESSION_ID.to_string(),
                capability_type: "service_control".to_string(),
                target: "app".to_string(),
                action: None,
                summary: "Start app".to_string(),
            },
        );
        assert!(err_missing_action.is_err());
        assert!(err_missing_action
            .unwrap_err()
            .contains("服务控制提议缺少动作 (action)"));

        // 2. service_control empty action fails closed
        let err_empty_action = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: DEMO_HOST_ID.to_string(),
                session_id: DEMO_SESSION_ID.to_string(),
                capability_type: "service_control".to_string(),
                target: "app".to_string(),
                action: Some("   ".to_string()),
                summary: "Start app".to_string(),
            },
        );
        assert!(err_empty_action.is_err());
        assert!(err_empty_action
            .unwrap_err()
            .contains("服务控制提议缺少动作 (action)"));

        // 3. service_control invalid action fails closed
        let err_invalid_action = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: DEMO_HOST_ID.to_string(),
                session_id: DEMO_SESSION_ID.to_string(),
                capability_type: "service_control".to_string(),
                target: "app".to_string(),
                action: Some("destroy".to_string()),
                summary: "Destroy app".to_string(),
            },
        );
        assert!(err_invalid_action.is_err());
        assert!(err_invalid_action
            .unwrap_err()
            .contains("Unknown or invalid service action"));

        // 4. Action supplied to service_inspect rejected
        let err_inspect_action = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: DEMO_HOST_ID.to_string(),
                session_id: DEMO_SESSION_ID.to_string(),
                capability_type: "service_inspect".to_string(),
                target: "app".to_string(),
                action: Some("start".to_string()),
                summary: "Inspect app".to_string(),
            },
        );
        assert!(err_inspect_action.is_err());
        assert!(err_inspect_action
            .unwrap_err()
            .contains("不支持 action 参数"));

        // 5. Action supplied to file_read rejected
        let err_file_action = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: DEMO_HOST_ID.to_string(),
                session_id: DEMO_SESSION_ID.to_string(),
                capability_type: "file_read".to_string(),
                target: "/var/log/app.log".to_string(),
                action: Some("restart".to_string()),
                summary: "Read log".to_string(),
            },
        );
        assert!(err_file_action.is_err());
        assert!(err_file_action.unwrap_err().contains("不支持 action 参数"));

        // 6. Valid explicit actions on service_control succeed
        for act in ["start", "stop", "restart", "reload"] {
            let res = evaluate_operation_proposal_impl(
                &state,
                GeneralProposalRequest {
                    host_id: DEMO_HOST_ID.to_string(),
                    session_id: DEMO_SESSION_ID.to_string(),
                    capability_type: "service_control".to_string(),
                    target: "app".to_string(),
                    action: Some(act.to_string()),
                    summary: format!("{} app service", act),
                },
            )
            .expect("valid explicit action succeeds");
            assert_eq!(res.command, format!("sudo systemctl {} app", act));
            assert_eq!(res.capability, "service:control");
        }
    }

    #[tokio::test]
    async fn test_production_unsupported_capabilities_and_demo_endpoint_isolation() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "prod-caps-test-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Caps Test Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        // 1. Propose service control on production session
        let svc_prop = evaluate_operation_proposal_impl(
            &state,
            GeneralProposalRequest {
                host_id: host_id.clone(),
                session_id: sess.session_id.clone(),
                capability_type: "service_control".to_string(),
                target: "nginx".to_string(),
                action: Some("restart".to_string()),
                summary: "Restart nginx service".to_string(),
            },
        )
        .expect("service control proposal created");

        // Review must be non-permitted for production execution
        let svc_review = get_pending_proposal_review_impl(
            &state,
            svc_prop.proposal_id.clone(),
            svc_prop.digest.clone(),
        )
        .await
        .expect("review succeeds");

        assert!(!svc_review.permitted);
        assert!(svc_review.reason.contains("暂不支持"));

        // Approval must be rejected before grant issue/consumption
        let pending_count_before = state.broker.lock().unwrap().pending_proposals_count();
        let approve_err = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: svc_prop.proposal_id.clone(),
                digest: svc_prop.digest.clone(),
            },
        )
        .await;
        assert!(approve_err.is_err());
        assert!(approve_err.unwrap_err().contains("不支持生产端 SSH 执行"));

        // Invariant: Proposal was NOT consumed/tombstoned because capability is unsupported
        let pending_count_after = state.broker.lock().unwrap().pending_proposals_count();
        assert_eq!(pending_count_before, pending_count_after);

        // 2. Passing production proposal to approve_demo_proposal must fail closed without consumption
        let demo_endpoint_err = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: svc_prop.proposal_id.clone(),
                digest: svc_prop.digest.clone(),
                user_confirmed: true,
            },
        )
        .await;
        assert!(demo_endpoint_err.is_err());
        assert!(demo_endpoint_err
            .unwrap_err()
            .contains("不能通过演示通道审批生产提议"));
        assert_eq!(
            state.broker.lock().unwrap().pending_proposals_count(),
            pending_count_after
        );

        // 3. Process terminate and Docker restart remain permitted and executable
        let kill_prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            8899,
            "worker".to_string(),
        )
        .expect("kill proposal created");

        let kill_review = get_pending_proposal_review_impl(
            &state,
            kill_prop.proposal_id.clone(),
            kill_prop.digest.clone(),
        )
        .await
        .expect("kill review succeeds");
        assert!(kill_review.permitted);

        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let kill_exec = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: kill_prop.proposal_id.clone(),
                digest: kill_prop.digest.clone(),
            },
        )
        .await
        .expect("kill executes");
        assert!(kill_exec.success);
        assert_eq!(
            executed_cmds.lock().unwrap().pop().unwrap(),
            "kill -15 8899"
        );

        let docker_prop = propose_restart_container_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            "1a2b3c4d5e6f".to_string(),
        )
        .expect("docker proposal created");

        let docker_review = get_pending_proposal_review_impl(
            &state,
            docker_prop.proposal_id.clone(),
            docker_prop.digest.clone(),
        )
        .await
        .expect("docker review succeeds");
        assert!(docker_review.permitted);

        let docker_exec = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: docker_prop.proposal_id.clone(),
                digest: docker_prop.digest.clone(),
            },
        )
        .await
        .expect("docker executes");
        assert!(docker_exec.success);
        assert_eq!(
            executed_cmds.lock().unwrap().pop().unwrap(),
            "docker restart 1a2b3c4d5e6f"
        );

        // 4. Valid authoritative demo still no-ops
        let demo_eval = evaluate_demo_proposal_impl(&state, DemoOperation::StartAppService)
            .expect("demo evaluation succeeds");
        let demo_approve = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: demo_eval.proposal_id.clone(),
                digest: demo_eval.digest.clone(),
                user_confirmed: true,
            },
        )
        .await
        .expect("demo approval succeeds");
        assert!(demo_approve.success);
        assert!(demo_approve.demo_only);
    }

    #[test]
    fn test_production_approval_serde_rejects_unknown_fields() {
        // Unknown userConfirmed field must be rejected
        let json_camel = r#"{
            "proposal_id": "prop-123",
            "digest": "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef01",
            "userConfirmed": true
        }"#;
        let res_camel = serde_json::from_str::<ProductionApprovalRequest>(json_camel);
        assert!(
            res_camel.is_err(),
            "userConfirmed must be rejected by deny_unknown_fields"
        );

        // Unknown user_confirmed field must be rejected
        let json_snake = r#"{
            "proposal_id": "prop-123",
            "digest": "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef01",
            "user_confirmed": true
        }"#;
        let res_snake = serde_json::from_str::<ProductionApprovalRequest>(json_snake);
        assert!(
            res_snake.is_err(),
            "user_confirmed must be rejected by deny_unknown_fields"
        );

        // Valid fields only must succeed
        let json_valid = r#"{
            "proposal_id": "prop-123",
            "digest": "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef01"
        }"#;
        let res_valid = serde_json::from_str::<ProductionApprovalRequest>(json_valid);
        assert!(res_valid.is_ok());
    }

    #[test]
    fn test_confirm_host_key_trust_serde_rejects_unknown_fields() {
        // Extra field must be rejected
        let json_extra = r#"{
            "challengeId": "c-123",
            "trusted": true
        }"#;
        let res_extra = serde_json::from_str::<ConfirmHostKeyTrustRequest>(json_extra);
        assert!(res_extra.is_err(), "extra fields must be rejected");

        // Valid challengeId
        let json_camel = r#"{ "challengeId": "c-123" }"#;
        let res_camel = serde_json::from_str::<ConfirmHostKeyTrustRequest>(json_camel);
        assert!(res_camel.is_ok());
        assert_eq!(res_camel.unwrap().challenge_id, "c-123");

        // Valid challenge_id
        let json_snake = r#"{ "challenge_id": "c-123" }"#;
        let res_snake = serde_json::from_str::<ConfirmHostKeyTrustRequest>(json_snake);
        assert!(res_snake.is_ok());
        assert_eq!(res_snake.unwrap().challenge_id, "c-123");
    }

    #[tokio::test]
    async fn test_production_approval_fails_closed_with_default_confirmator() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "prod-default-deny-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Default Deny Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            9901,
            "worker".to_string(),
        )
        .expect("propose kill");

        // By default, state has DenyAllConfirmator installed
        let res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;

        assert!(res.is_err());
        let err_msg = res.unwrap_err();
        assert!(err_msg.contains("用户在原生对话框中取消或拒绝了该操作"));
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_confirm_host_key_trust_lifecycle_and_invalidation() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = chrono::Utc::now().timestamp();

        let host_id = "hk-challenge-host-01".to_string();
        let host = HostProfile {
            id: host_id.clone(),
            name: "HK Challenge Host".to_string(),
            host: "192.168.1.100".to_string(),
            port: 2222,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        // Connect creates a session in Connecting state; let's simulate challenge creation
        let sess = state.sessions.connect_host(&host, now).await;
        let challenge = state
            .sessions
            .create_host_key_challenge(
                &host_id,
                "192.168.1.100",
                2222,
                "SHA256:testfingerprint1234567890abcdef",
                "ssh-ed25519",
                &sess.session_id,
                1,
                now,
            )
            .expect("create challenge");

        // 1. Nonexistent challenge fails closed
        let nonexist_res = confirm_host_key_trust_impl(&state, "c-nonexistent").await;
        assert!(nonexist_res.is_err());

        // 2. Default confirmator denies, challenge fails closed and is cancelled
        let deny_res = confirm_host_key_trust_impl(&state, &challenge.challenge_id).await;
        assert!(deny_res.is_err());
        assert!(deny_res
            .unwrap_err()
            .contains("用户在原生对话框中取消或拒绝了该主机密钥"));

        // 3. Replaying confirmation on cancelled challenge fails closed
        let replay_res = confirm_host_key_trust_impl(&state, &challenge.challenge_id).await;
        assert!(replay_res.is_err());

        // 4. Create new challenge, allow with fake confirmator
        let challenge2 = state
            .sessions
            .create_host_key_challenge(
                &host_id,
                "192.168.1.100",
                2222,
                "SHA256:testfingerprint1234567890abcdef",
                "ssh-ed25519",
                &sess.session_id,
                1,
                now + 1,
            )
            .expect("create challenge 2");

        state.set_confirmator(Arc::new(FakeConfirmator::allow_all()));
        let allow_res = confirm_host_key_trust_impl(&state, &challenge2.challenge_id).await;
        assert!(allow_res.is_ok());
        assert!(allow_res.unwrap());

        // Replay on verified challenge fails closed
        let replay_verified = confirm_host_key_trust_impl(&state, &challenge2.challenge_id).await;
        assert!(replay_verified.is_err());
    }

    #[tokio::test]
    async fn test_production_approval_concurrent_inflight_rejected() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        // Simulate an approval already in-flight
        let _guard = state
            .begin_inflight_approval("prop-concurrent-01")
            .expect("initial inflight ok");

        // Concurrent attempt with same proposal ID must fail closed
        let concurrent_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: "prop-concurrent-01".to_string(),
                digest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_string(),
            },
        )
        .await;

        assert!(concurrent_res.is_err());
        let err = concurrent_res.unwrap_err();
        assert!(err.contains("concurrent_approval_in_progress"));
    }

    #[tokio::test]
    async fn test_confirm_host_key_trust_host_profile_edit_during_prompt_rejects() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = Arc::new(AppState::new(secrets, None));
        let now = chrono::Utc::now().timestamp();

        let host_id = "hk-edit-host-01".to_string();
        let host = HostProfile {
            id: host_id.clone(),
            name: "HK Edit Host".to_string(),
            host: "192.168.1.100".to_string(),
            port: 2222,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        let challenge = state
            .sessions
            .create_host_key_challenge(
                &host_id,
                "192.168.1.100",
                2222,
                "SHA256:testfingerprint1234567890abcdef",
                "ssh-ed25519",
                &sess.session_id,
                1,
                now,
            )
            .expect("create challenge");

        // Mutating confirmator simulates a concurrent host profile edit occurring
        // while the user confirmation prompt is open on screen!
        struct MutatingConfirmator {
            state: Arc<AppState>,
            host_id: String,
            new_port: u16,
            now: i64,
        }

        #[async_trait::async_trait]
        impl NativeConfirmator for MutatingConfirmator {
            async fn confirm_operation(
                &self,
                _req: &crate::security::confirmation::OperationConfirmationRequest,
            ) -> Result<bool, String> {
                Ok(true)
            }

            async fn confirm_host_key(
                &self,
                _req: &crate::security::confirmation::HostKeyConfirmationRequest,
            ) -> Result<bool, String> {
                let mut hosts = self.state.hosts.lock().unwrap();
                let mut h = hosts.get_host(&self.host_id).unwrap().clone();
                h.port = self.new_port;
                hosts.save(h, self.now).unwrap();
                Ok(true)
            }
        }

        state.set_confirmator(Arc::new(MutatingConfirmator {
            state: state.clone(),
            host_id: host_id.clone(),
            new_port: 9999,
            now: now + 1,
        }));

        // Confirming must fail because fresh host profile check detects changed port
        let res = confirm_host_key_trust_impl(&state, &challenge.challenge_id).await;
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("主机配置地址或端口在确认期间发生变更"));
    }

    #[test]
    fn test_capabilities_json_has_only_core_default() {
        let manifest_content = include_str!("../capabilities/default.json");
        let parsed: serde_json::Value =
            serde_json::from_str(manifest_content).expect("valid capabilities json");
        let permissions = parsed["permissions"].as_array().expect("permissions array");
        assert_eq!(permissions.len(), 1);
        assert_eq!(permissions[0], "core:default");
        assert!(!manifest_content.contains("dialog:"));
    }

    #[tokio::test]
    async fn test_host_key_changed_never_creates_challenge() {
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);
        let now = 1700000000;

        // Pre-pin a known host key with fingerprint A
        state
            .sessions
            .insert_trusted_host_key_for_test(
                "10.0.0.88",
                22,
                "SHA256:expected_key",
                "ssh-ed25519",
                now,
            )
            .unwrap();

        // Verify host key with mismatched fingerprint B
        let outcome = state.sessions.known_hosts().verify_host_key(
            "10.0.0.88",
            22,
            "SHA256:attacker_key",
            "ssh-ed25519",
            now + 1,
        );

        match outcome {
            crate::session::known_hosts::HostKeyVerificationResult::HostKeyChanged { .. } => {}
            _ => panic!("Expected HostKeyChanged outcome"),
        }

        // HostKeyChanged never creates a challenge in pending_host_key_challenges
        let challenge = state.sessions.get_host_key_challenge("any");
        assert!(challenge.is_none());
    }

    #[tokio::test]
    async fn test_ai_chat_message_conversation_only_strips_proposal() {
        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        let req = AiChatRequest {
            prompt: "What is the capital of France?".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: None,
            session_id: None,
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: true, // conversation-only must ignore this!
            include_nginx_log: false,
            custom_context: vec![],
        };

        // Simulate an LLM attempting to propose an operation in a pure conversation context
        let fake_ai_output = "The capital is Paris.\n```shellaxon-proposal\n{\"capability_type\":\"process_terminate\",\"target\":\"1234\",\"summary\":\"Kill\"}\n```\nDone.";

        let msg = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req,
            |_config, _key, _prompt, _req_id, _conv_id| {
                let output = fake_ai_output.to_string();
                async move { Ok(output) }
            },
        )
        .await
        .expect("ai message succeeded");

        // Envelope must be stripped
        assert!(!msg.content.contains("shellaxon-proposal"));
        assert!(!msg.content.contains("process_terminate"));
        assert!(msg.content.contains("The capital is Paris"));
        assert!(msg.proposed_operation.is_none());

        // Invariant: Broker pending proposals count remains 0
        let broker = state.broker.lock().unwrap();
        assert_eq!(broker.pending_proposals_count(), 0);
    }

    #[tokio::test]
    async fn test_ai_chat_message_partial_session_binding_fails_closed() {
        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let state = AppState::new(secrets, None);

        // Host ID provided, but session ID missing
        let req1 = AiChatRequest {
            prompt: "Status check".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some("prod-01".to_string()),
            session_id: None,
            is_demo: false,
            provider_id: None,
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
        };

        let res1 = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req1,
            |_c, _k, _p, _r, _co| async move { Ok("hello".to_string()) },
        )
        .await;
        assert!(res1.is_err());
        assert!(res1.unwrap_err().contains("必须同时提供主机 ID 和会话 ID"));

        // Session ID provided, but host ID missing
        let req2 = AiChatRequest {
            prompt: "Status check".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: None,
            session_id: Some("sess-01".to_string()),
            is_demo: false,
            provider_id: None,
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
        };

        let res2 = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req2,
            |_c, _k, _p, _r, _co| async move { Ok("hello".to_string()) },
        )
        .await;
        assert!(res2.is_err());
        assert!(res2.unwrap_err().contains("必须同时提供主机 ID 和会话 ID"));
    }

    #[tokio::test]
    async fn test_ai_chat_message_post_await_generation_change_fails_closed() {
        let sink = crate::assistant::streaming::MockAiEventSink::new();
        let (port, server_pubkey, _, _, _executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "real-node-ai-gen-01".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "AI Gen Host".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let sessions_clone = state.sessions.clone();
        let sess_id_clone = sess.session_id.clone();
        let host_clone = host.clone();

        let req = AiChatRequest {
            prompt: "Please restart docker container".to_string(),
            conversation_id: None,
            request_id: None,
            host_id: Some(host_id.clone()),
            session_id: Some(sess.session_id.clone()),
            is_demo: false,
            provider_id: Some("ollama".to_string()),
            include_terminal_buffer: false,
            include_nginx_log: false,
            custom_context: vec![],
        };

        let fake_ai_output = "I will restart the container.\n```shellaxon-proposal\n{\"capability_type\":\"docker_restart\",\"target\":\"1a2b3c4d5e01\",\"summary\":\"Restart web\"}\n```\nDone.";

        let msg = send_ai_chat_message_with_runner(
            &sink,
            &state,
            req,
            |_config, _key, _prompt, _req_id, _conv_id| {
                let output = fake_ai_output.to_string();
                async move {
                    // Simulate reconnect while provider was awaiting: session generation advances!
                    let _ = sessions_clone
                        .reconnect_session(&sess_id_clone, &host_clone, now + 5)
                        .await;
                    Ok(output)
                }
            },
        )
        .await
        .expect("ai message completed");

        // Post-await generation change fails closed: envelope stripped, no proposal registered
        assert!(!msg.content.contains("shellaxon-proposal"));
        assert!(msg.proposed_operation.is_none());

        let broker = state.broker.lock().unwrap();
        assert_eq!(broker.pending_proposals_count(), 0);
    }

    #[tokio::test]
    async fn test_fake_confirmator_native_reject_single_shot_invalidation() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "reject-test-node".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Reject Test Node".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            9999,
            "worker".to_string(),
        )
        .expect("propose kill");

        let fake_confirmator = Arc::new(FakeConfirmator::with_operation_actions(vec![
            FakeConfirmatorAction::Deny,
        ]));
        state.set_confirmator(fake_confirmator.clone());

        // Call 1: User declines in native dialog
        let reject_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(reject_res.is_err());
        assert!(reject_res.unwrap_err().contains("取消或拒绝"));
        assert_eq!(
            fake_confirmator.recorded_operations.lock().unwrap().len(),
            1
        );
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);

        // Verify rejection was recorded in audit log with accurate detail code
        {
            let broker = state.broker.lock().unwrap();
            let events = broker.audit_log().events();
            let last_rejection = events.iter().rfind(|e| {
                e.event_type == crate::security::audit::AuditEventType::ApprovalRejected
            });
            assert!(last_rejection.is_some());
            let ev = last_rejection.unwrap();
            assert_eq!(
                ev.detail_code,
                crate::security::audit::AuditDetailCode::ApprovalRejectedUserDeclined
            );
        }

        // Call 2 (Replay after reject): Must fail closed WITHOUT displaying another dialog!
        let replay_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(replay_res.is_err());
        assert!(replay_res.unwrap_err().contains("提议不存在或已被消费"));
        // Prompt count must STILL be 1!
        assert_eq!(
            fake_confirmator.recorded_operations.lock().unwrap().len(),
            1
        );
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_fake_confirmator_native_timeout_and_error_single_shot_invalidation() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "timeout-test-node".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Timeout Test Node".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            9998,
            "worker".to_string(),
        )
        .expect("propose kill");

        let fake_confirmator = Arc::new(FakeConfirmator::with_operation_actions(vec![
            FakeConfirmatorAction::Timeout,
        ]));
        state.set_confirmator(fake_confirmator.clone());

        // Call 1: Dialog times out
        let timeout_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(timeout_res.is_err());
        assert!(timeout_res.unwrap_err().contains("dialog_timeout"));
        assert_eq!(
            fake_confirmator.recorded_operations.lock().unwrap().len(),
            1
        );
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);

        // Verify audit log has ConfirmationFailed (NOT UserDeclined!)
        {
            let broker = state.broker.lock().unwrap();
            let events = broker.audit_log().events();
            let last_rejection = events.iter().rfind(|e| {
                e.event_type == crate::security::audit::AuditEventType::ApprovalRejected
            });
            assert!(last_rejection.is_some());
            let ev = last_rejection.unwrap();
            assert_eq!(
                ev.detail_code,
                crate::security::audit::AuditDetailCode::ApprovalRejectedConfirmationFailed
            );
        }

        // Call 2: Replay after timeout must fail closed without displaying prompt
        let replay_res = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(replay_res.is_err());
        assert!(replay_res.unwrap_err().contains("提议不存在或已被消费"));
        assert_eq!(
            fake_confirmator.recorded_operations.lock().unwrap().len(),
            1
        );
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_fake_confirmator_concurrent_duplicate_behavior() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "concurrent-test-node".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Concurrent Test Node".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            9997,
            "worker".to_string(),
        )
        .expect("propose kill");

        let fake_confirmator = Arc::new(FakeConfirmator::allow_all());
        state.set_confirmator(fake_confirmator.clone());

        // Simulate concurrent execution by manually acquiring the in-flight guard
        let guard = state
            .begin_inflight_approval(&prop.proposal_id)
            .expect("acquire inflight guard");

        // Concurrent attempt while guard is held must fail immediately
        let concurrent_attempt = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await;
        assert!(concurrent_attempt.is_err());
        assert!(concurrent_attempt
            .unwrap_err()
            .contains("concurrent_approval_in_progress"));
        // Confirmator must NOT have been prompted!
        assert_eq!(
            fake_confirmator.recorded_operations.lock().unwrap().len(),
            0
        );
        assert_eq!(executed_cmds.lock().unwrap().len(), 0);

        drop(guard);
    }

    #[tokio::test]
    async fn test_dialog_request_uses_connection_bound_endpoint_immutable_to_profile_mutation() {
        let (port, server_pubkey, _, _, executed_cmds, _, _shutdown) =
            crate::session::transport::tests::start_test_ssh_server_custom(
                "Pass123!",
                Some(Arc::new(|_| {
                    crate::session::transport::tests::TestExecResponse::default()
                })),
            )
            .await;

        let fingerprint = crate::session::transport::compute_public_key_fingerprint(&server_pubkey);
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let host_id = "endpoint-immutability-node".to_string();
        secrets
            .set_secret(&host_password_key(&host_id), "Pass123!")
            .unwrap();

        let state = AppState::new(secrets, None);
        let now = 1700000000;
        state
            .sessions
            .insert_trusted_host_key_for_test("127.0.0.1", port, &fingerprint, "ssh-ed25519", now)
            .unwrap();

        let host = HostProfile {
            id: host_id.clone(),
            name: "Endpoint Test Node".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            protocol: crate::hosts::model::HostProtocol::Ssh,
            username: "ops".to_string(),
            auth_method: crate::hosts::model::AuthMethod::Password,
            key_path: None,
            group: "Test".to_string(),
            os: "Linux".to_string(),
            notes: "".to_string(),
            is_favorite: false,
            is_demo: false,
            latency_ms: 1,
            created_at_utc: now,
            updated_at_utc: now,
        };
        state.hosts.lock().unwrap().save(host.clone(), now).unwrap();

        let sess = state.sessions.connect_host(&host, now).await;
        assert_eq!(sess.status, SessionStatus::Connected);

        let prop = propose_kill_process_impl(
            &state,
            host_id.clone(),
            sess.session_id.clone(),
            8888,
            "worker".to_string(),
        )
        .expect("propose kill");

        let fake_confirmator = Arc::new(FakeConfirmator::allow_all());
        state.set_confirmator(fake_confirmator.clone());

        // Mutate the host profile in SQLite / AppState after the connection was established!
        {
            let mut hosts = state.hosts.lock().unwrap();
            let mut mutated_host = hosts.get_host(&host_id).unwrap().clone();
            mutated_host.host = "10.254.254.254".to_string();
            mutated_host.port = 4444;
            hosts.save(mutated_host, now + 10).unwrap();
        }

        // Approve proposal: Dialog must use the connection-bound endpoint ("127.0.0.1:{port}"),
        // NOT the mutated profile ("10.254.254.254:4444")!
        let outcome = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: prop.proposal_id.clone(),
                digest: prop.digest.clone(),
            },
        )
        .await
        .expect("approval succeeds");

        assert!(outcome.success);
        assert_eq!(executed_cmds.lock().unwrap().len(), 1);

        let recorded = fake_confirmator.recorded_operations.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let req = &recorded[0];
        assert_eq!(req.host_id, host_id);
        // Connection-bound endpoint:
        assert_eq!(req.endpoint, format!("127.0.0.1:{}", port));
        // Must NOT match mutated profile endpoint:
        assert_ne!(req.endpoint, "10.254.254.254:4444");
    }

    #[test]
    fn test_sftp_mutation_request_serde_strict_contract() {
        // Unknown field fails closed
        let json_extra = r#"{
            "sessionId": "sess-123",
            "path": "/var/www/test.txt",
            "localPath": "/etc/malicious"
        }"#;
        let res_extra = serde_json::from_str::<SftpMutationRequest>(json_extra);
        assert!(
            res_extra.is_err(),
            "Extra localPath must be rejected by deny_unknown_fields"
        );

        // Unknown authority flag fails closed
        let json_flag = r#"{
            "session_id": "sess-123",
            "path": "/var/www/test.txt",
            "bypassReview": true
        }"#;
        let res_flag = serde_json::from_str::<SftpMutationRequest>(json_flag);
        assert!(
            res_flag.is_err(),
            "Unknown bypassReview must be rejected by deny_unknown_fields"
        );

        // Valid camelCase alias succeeds
        let json_camel = r#"{
            "sessionId": "sess-123",
            "path": "/var/www/test.txt",
            "newPath": "/var/www/renamed.txt",
            "grantId": "g-123"
        }"#;
        let req_camel: SftpMutationRequest =
            serde_json::from_str(json_camel).expect("camelCase valid");
        assert_eq!(req_camel.session_id, "sess-123");
        assert_eq!(req_camel.path, "/var/www/test.txt");
        assert_eq!(req_camel.new_path.as_deref(), Some("/var/www/renamed.txt"));
        assert_eq!(req_camel.grant_id.as_deref(), Some("g-123"));

        // Valid snake_case succeeds
        let json_snake = r#"{
            "session_id": "sess-456",
            "path": "/var/www/test2.txt"
        }"#;
        let req_snake: SftpMutationRequest =
            serde_json::from_str(json_snake).expect("snake_case valid");
        assert_eq!(req_snake.session_id, "sess-456");
        assert_eq!(req_snake.path, "/var/www/test2.txt");
        assert!(req_snake.new_path.is_none());
        assert!(req_snake.grant_id.is_none());
    }

    #[test]
    fn test_real_sftp_request_structs_reject_unknown_fields_and_wrong_casing() {
        let valid_path: SftpPathRequest =
            serde_json::from_str(r#"{"sessionId":"sess-123","path":"/var/www"}"#)
                .expect("valid camelCase path request");
        assert_eq!(valid_path.session_id, "sess-123");

        assert!(serde_json::from_str::<SftpPathRequest>(
            r#"{"sessionId":"sess-123","path":"/var/www","localPath":"C:\\\\secret"}"#,
        )
        .is_err());
        assert!(serde_json::from_str::<SftpPathRequest>(
            r#"{"session_id":"sess-123","path":"/var/www"}"#,
        )
        .is_err());
        assert!(serde_json::from_str::<SftpRenameRequest>(
            r#"{"sessionId":"sess-123","oldPath":"/a","newPath":"/b","grantId":"forged"}"#,
        )
        .is_err());
        assert!(serde_json::from_str::<SftpDeleteRequest>(
            r#"{"sessionId":"sess-123","path":"/a","isDir":false,"approved":true}"#,
        )
        .is_err());
        assert!(serde_json::from_str::<SftpWriteTextRequest>(
            r#"{"sessionId":"sess-123","path":"/a","content":"x","authorityId":"forged"}"#,
        )
        .is_err());
        assert!(serde_json::from_str::<SftpUploadRequest>(
            r#"{"sessionId":"sess-123","remoteDir":"/a","localPath":"/etc/passwd"}"#,
        )
        .is_err());
        assert!(serde_json::from_str::<SftpDownloadRequest>(
            r#"{"sessionId":"sess-123","remotePath":"/a","destination":"C:\\\\secret"}"#,
        )
        .is_err());
        assert!(serde_json::from_str::<SftpCancelTransferRequest>(
            r#"{"sessionId":"sess-123","transferId":"xfer-1","force":true}"#,
        )
        .is_err());

        assert!(validate_sftp_identifier("", MAX_SFTP_SESSION_ID_BYTES, "session").is_err());
        assert!(validate_sftp_identifier(
            &"a".repeat(MAX_SFTP_SESSION_ID_BYTES + 1),
            MAX_SFTP_SESSION_ID_BYTES,
            "session"
        )
        .is_err());
        assert!(
            validate_sftp_identifier("sess/escape", MAX_SFTP_SESSION_ID_BYTES, "session").is_err()
        );
    }

    #[test]
    fn test_sftp_legacy_direct_mutations_fail_closed() {
        let state = AppState::default();
        let req = SftpMutationRequest {
            session_id: DEMO_SESSION_ID.to_string(),
            path: "/var/www/test.txt".to_string(),
            new_path: Some("/var/www/renamed.txt".to_string()),
            grant_id: None,
        };

        let err_create = create_sftp_file_impl(&state, req).unwrap_err();
        assert!(err_create.contains("直接文件修改已被禁用"));

        let req_del = SftpMutationRequest {
            session_id: DEMO_SESSION_ID.to_string(),
            path: "/var/www/test.txt".to_string(),
            new_path: None,
            grant_id: None,
        };
        let err_delete = delete_sftp_file_impl(&state, req_del).unwrap_err();
        assert!(err_delete.contains("直接文件修改已被禁用"));

        let req_ren = SftpMutationRequest {
            session_id: DEMO_SESSION_ID.to_string(),
            path: "/var/www/test.txt".to_string(),
            new_path: Some("/var/www/renamed.txt".to_string()),
            grant_id: None,
        };
        let err_rename = rename_sftp_file_impl(&state, req_ren).unwrap_err();
        assert!(err_rename.contains("直接文件修改已被禁用"));
    }

    #[tokio::test]
    async fn test_sftp_demo_proposal_and_execution_lifecycle() {
        let state = AppState::default();

        // 1. Create file proposal in demo session
        let cap_create = Capability::SftpCreateFile {
            path: "/var/www/app/demo_test.txt".to_string(),
        };
        let eval_create = prepare_sftp_proposal_internal(
            &state,
            DEMO_SESSION_ID,
            cap_create,
            "Create demo_test.txt".to_string(),
        )
        .expect("prepare create proposal");
        assert!(eval_create.permitted);

        let app_req = DemoApprovalRequest {
            proposal_id: eval_create.proposal_id.clone(),
            digest: eval_create.digest.clone(),
            user_confirmed: true,
        };
        let app_res = approve_demo_proposal_impl(&state, app_req)
            .await
            .expect("approve create");
        assert!(app_res.success);

        // Verify file is visible in demo VFS
        let entries = state
            .sessions
            .sftp()
            .demo_backend()
            .list_directory("/var/www/app")
            .expect("list dir");
        assert!(entries.iter().any(|e| e.name == "demo_test.txt"));

        // 2. Rename file in demo session
        let cap_rename = Capability::SftpRename {
            source_path: "/var/www/app/demo_test.txt".to_string(),
            destination_path: "/var/www/app/demo_renamed.txt".to_string(),
        };
        let eval_rename = prepare_sftp_proposal_internal(
            &state,
            DEMO_SESSION_ID,
            cap_rename,
            "Rename demo_test.txt".to_string(),
        )
        .expect("prepare rename proposal");
        let app_ren_res = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: eval_rename.proposal_id.clone(),
                digest: eval_rename.digest.clone(),
                user_confirmed: true,
            },
        )
        .await
        .expect("approve rename");
        assert!(app_ren_res.success);

        let entries_renamed = state
            .sessions
            .sftp()
            .demo_backend()
            .list_directory("/var/www/app")
            .expect("list dir");
        assert!(!entries_renamed.iter().any(|e| e.name == "demo_test.txt"));
        assert!(entries_renamed.iter().any(|e| e.name == "demo_renamed.txt"));

        // 3. Delete file in demo session
        let cap_del = Capability::SftpDelete {
            path: "/var/www/app/demo_renamed.txt".to_string(),
            is_dir: false,
        };
        let eval_del = prepare_sftp_proposal_internal(
            &state,
            DEMO_SESSION_ID,
            cap_del,
            "Delete demo_renamed.txt".to_string(),
        )
        .expect("prepare delete proposal");
        let app_del_res = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: eval_del.proposal_id.clone(),
                digest: eval_del.digest.clone(),
                user_confirmed: true,
            },
        )
        .await
        .expect("approve delete");
        assert!(app_del_res.success);

        let entries_after_del = state
            .sessions
            .sftp()
            .demo_backend()
            .list_directory("/var/www/app")
            .expect("list dir");
        assert!(!entries_after_del
            .iter()
            .any(|e| e.name == "demo_renamed.txt"));
    }

    #[tokio::test]
    async fn test_sftp_upload_ticket_is_cleaned_on_user_rejection_and_replay() {
        use std::io::Write;

        let state = AppState::default();
        let payload = b"approved snapshot";
        let hash = hex::encode(sha2::Sha256::digest(payload));
        let capability = Capability::SftpUpload {
            remote_path: "/var/www/app/rejected.txt".to_string(),
            size_bytes: payload.len() as u64,
            file_hash: hash.clone(),
            display_filename: "rejected.txt".to_string(),
        };
        let eval = prepare_sftp_proposal_internal(
            &state,
            DEMO_SESSION_ID,
            capability,
            "upload rejection cleanup".to_string(),
        )
        .unwrap();
        let tickets = state.sessions.sftp().tickets();
        let (staging_path, mut file) = tickets.staging().create_staging_file().unwrap();
        file.write_all(payload).unwrap();
        drop(file);
        let now = chrono::Utc::now().timestamp();
        tickets
            .insert(
                crate::session::sftp::BackendTicket::Upload(crate::session::sftp::UploadTicket {
                    ticket_id: "ticket-rejected".to_string(),
                    proposal_id: ProposalId::new(&eval.proposal_id),
                    session_id: DEMO_SESSION_ID.to_string(),
                    session_generation: 1,
                    remote_path: "/var/www/app/rejected.txt".to_string(),
                    staging_path: staging_path.clone(),
                    size_bytes: payload.len() as u64,
                    file_hash: hash,
                    display_filename: "rejected.txt".to_string(),
                    created_at_utc: now,
                }),
                now,
            )
            .unwrap();

        let result = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: eval.proposal_id.clone(),
                digest: eval.digest.clone(),
                user_confirmed: false,
            },
        )
        .await;
        assert!(result.is_err());
        assert!(!staging_path.exists());
        assert!(tickets.take(&eval.proposal_id).is_none());

        let replay = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: eval.proposal_id,
                digest: eval.digest,
                user_confirmed: true,
            },
        )
        .await;
        assert!(replay.is_err());
    }

    #[tokio::test]
    async fn test_sftp_upload_ticket_is_cleaned_on_digest_mismatch_and_wrong_channel() {
        use std::io::Write;

        async fn prepare_ticket(
            state: &AppState,
            suffix: &str,
        ) -> (DemoEvaluationResponse, std::path::PathBuf) {
            let payload = suffix.as_bytes();
            let hash = hex::encode(sha2::Sha256::digest(payload));
            let remote_path = format!("/var/www/app/{}.txt", suffix);
            let display_filename = format!("{}.txt", suffix);
            let eval = prepare_sftp_proposal_internal(
                state,
                DEMO_SESSION_ID,
                Capability::SftpUpload {
                    remote_path: remote_path.clone(),
                    size_bytes: payload.len() as u64,
                    file_hash: hash.clone(),
                    display_filename: display_filename.clone(),
                },
                "ticket cleanup".to_string(),
            )
            .unwrap();
            let tickets = state.sessions.sftp().tickets();
            let (staging_path, mut file) = tickets.staging().create_staging_file().unwrap();
            file.write_all(payload).unwrap();
            drop(file);
            let now = chrono::Utc::now().timestamp();
            tickets
                .insert(
                    crate::session::sftp::BackendTicket::Upload(
                        crate::session::sftp::UploadTicket {
                            ticket_id: format!("ticket-{}", suffix),
                            proposal_id: ProposalId::new(&eval.proposal_id),
                            session_id: DEMO_SESSION_ID.to_string(),
                            session_generation: 1,
                            remote_path,
                            staging_path: staging_path.clone(),
                            size_bytes: payload.len() as u64,
                            file_hash: hash,
                            display_filename,
                            created_at_utc: now,
                        },
                    ),
                    now,
                )
                .unwrap();
            (eval, staging_path)
        }

        let state = AppState::default();
        let (digest_eval, digest_path) = prepare_ticket(&state, "digest-mismatch").await;
        let digest_result = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: digest_eval.proposal_id.clone(),
                digest: "0".repeat(64),
                user_confirmed: true,
            },
        )
        .await;
        assert!(digest_result.is_err());
        assert!(!digest_path.exists());
        assert!(state
            .sessions
            .sftp()
            .tickets()
            .take(&digest_eval.proposal_id)
            .is_none());

        let (channel_eval, channel_path) = prepare_ticket(&state, "wrong-channel").await;
        let channel_result = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: channel_eval.proposal_id.clone(),
                digest: channel_eval.digest,
            },
        )
        .await;
        assert!(channel_result.is_err());
        assert!(!channel_path.exists());
        assert!(state
            .sessions
            .sftp()
            .tickets()
            .take(&channel_eval.proposal_id)
            .is_none());
    }

    #[tokio::test]
    async fn test_sftp_production_approval_rejects_demo_session() {
        let state = AppState::default();
        let cap = Capability::SftpCreateFile {
            path: "/var/www/unauth.txt".to_string(),
        };
        let eval = prepare_sftp_proposal_internal(
            &state,
            DEMO_SESSION_ID,
            cap,
            "Create unauth.txt".to_string(),
        )
        .expect("prepare proposal");

        // Calling production approval on demo proposal fails closed
        let err = approve_operation_proposal_impl(
            &state,
            ProductionApprovalRequest {
                proposal_id: eval.proposal_id,
                digest: eval.digest,
            },
        )
        .await
        .unwrap_err();

        assert!(err.contains("不能通过生产通道审批演示提议"));
    }

    #[tokio::test]
    async fn test_sftp_approval_text_ticket_validation_and_one_shot() {
        let state = AppState::default();
        let norm_path = "/var/www/app/test_ticket.txt".to_string();
        let content = b"hello test ticket".to_vec();
        let size_bytes = content.len() as u64;
        let content_hash = hex::encode(sha2::Sha256::digest(&content));

        let cap = Capability::SftpWriteText {
            path: norm_path.clone(),
            size_bytes,
            content_hash: content_hash.clone(),
        };
        let eval = prepare_sftp_proposal_internal(
            &state,
            DEMO_SESSION_ID,
            cap,
            "Write test_ticket.txt".to_string(),
        )
        .expect("prepare proposal");

        let now = chrono::Utc::now().timestamp();
        let ticket = crate::session::sftp::TextTicket {
            ticket_id: generate_os_random_id("txt").unwrap(),
            proposal_id: ProposalId::new(&eval.proposal_id),
            session_id: DEMO_SESSION_ID.to_string(),
            session_generation: 1,
            remote_path: norm_path.clone(),
            size_bytes,
            content: content.clone(),
            content_hash: content_hash.clone(),
            created_at_utc: now,
        };
        state
            .sessions
            .sftp()
            .tickets()
            .insert(crate::session::sftp::BackendTicket::Text(ticket), now)
            .unwrap();

        // First approval consumes ticket
        let app_res = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: eval.proposal_id.clone(),
                digest: eval.digest.clone(),
                user_confirmed: true,
            },
        )
        .await
        .expect("approval succeeds");
        assert!(app_res.success);

        // Ticket is now consumed (one-shot)
        assert!(state
            .sessions
            .sftp()
            .tickets()
            .take(&eval.proposal_id)
            .is_none());
    }

    #[tokio::test]
    async fn test_sftp_text_ticket_recomputes_payload_hash_at_dispatch_boundary() {
        let state = AppState::default();
        let path = "/var/www/app/hash-bound.txt".to_string();
        let authorized = b"authorized".to_vec();
        let tampered = b"unauthoriz".to_vec();
        assert_eq!(authorized.len(), tampered.len());
        let content_hash = hex::encode(sha2::Sha256::digest(&authorized));
        let eval = prepare_sftp_proposal_internal(
            &state,
            DEMO_SESSION_ID,
            Capability::SftpWriteText {
                path: path.clone(),
                size_bytes: authorized.len() as u64,
                content_hash: content_hash.clone(),
            },
            "hash enforcement".to_string(),
        )
        .unwrap();
        let now = chrono::Utc::now().timestamp();
        state
            .sessions
            .sftp()
            .tickets()
            .insert(
                crate::session::sftp::BackendTicket::Text(crate::session::sftp::TextTicket {
                    ticket_id: "tampered-text".to_string(),
                    proposal_id: ProposalId::new(&eval.proposal_id),
                    session_id: DEMO_SESSION_ID.to_string(),
                    session_generation: 1,
                    remote_path: path.clone(),
                    content: tampered,
                    size_bytes: authorized.len() as u64,
                    content_hash,
                    created_at_utc: now,
                }),
                now,
            )
            .unwrap();

        let result = approve_demo_proposal_impl(
            &state,
            DemoApprovalRequest {
                proposal_id: eval.proposal_id.clone(),
                digest: eval.digest,
                user_confirmed: true,
            },
        )
        .await
        .unwrap();
        assert!(!result.success);
        assert!(result.message.contains("字段不匹配"));
        assert!(state
            .sessions
            .sftp()
            .tickets()
            .take(&eval.proposal_id)
            .is_none());
        assert!(!state
            .sessions
            .sftp()
            .demo_backend()
            .list_directory("/var/www/app")
            .unwrap()
            .iter()
            .any(|entry| entry.name == "hash-bound.txt"));
    }
}
